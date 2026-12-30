package main

// Сайты мимо VPN (только rawtun).
//
// Обычно их исключает сам Android, но до версии 13 он вмещает мало маршрутов, а
// у сайта из списка может появиться адрес, которого при подключении не было.
// Соединения с такими адресами приходят в TUN, и ядро ведёт их напрямую: само
// отвечает приложению стеком gVisor и открывает обычный сокет. Сокеты этого
// процесса в VPN не попадают, как и соединения с TURN.
//
// Список присылает приложение: DIRECT_RULES|<0 или 1>|<файл>. В файле по одному
// правилу в строке: сеть, домен или *.домен (вместе с поддоменами). 1 — можно
// мешать шифрованному DNS к серверам туннеля, чтобы видеть ответы DNS. Пустое имя
// файла — списка нет. С флагом -direct-rules ядро ждёт команду до приёма трафика.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	directMaxFile    = 16 << 20
	directMaxLearned = 20_000
	// Приложения помнят адрес дольше срока записи DNS.
	directLearnFor = 2 * time.Hour
	// Сверх этого числа соединений новые идут через VPN: у процесса есть предел сокетов.
	directMaxFlows    = 600
	directDialTimeout = 10 * time.Second
	directHandshake   = 30 * time.Second
	directLinger      = time.Minute
	directHalfClosed  = 2 * time.Minute
	directUDPIdle     = 2 * time.Minute
	directLoadWait    = 5 * time.Second
)

type directRange struct{ from, to uint32 }

type directRules struct {
	ranges []directRange   // по возрастанию, без пересечений
	names  map[string]bool // true — вместе с поддоменами
	// plainDNS — шифрованный DNS к серверам туннеля отбрасывается.
	plainDNS bool
}

func addrNumber(addr netip.Addr) uint32 {
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}

func readDirectRules(input io.Reader) (*directRules, error) {
	rules := &directRules{names: make(map[string]bool)}
	var ranges []directRange
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			prefix, err := netip.ParsePrefix(line)
			if err != nil || !prefix.Addr().Is4() {
				return nil, fmt.Errorf("неверная сеть в списке")
			}
			from := addrNumber(prefix.Masked().Addr())
			ranges = append(ranges, directRange{from, from | uint32(uint64(math.MaxUint32)>>prefix.Bits())})
			continue
		}
		name, wide := strings.CutPrefix(line, "*.")
		rules.names[name] = rules.names[name] || wide
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(ranges, func(a, b directRange) int {
		switch {
		case a.from < b.from:
			return -1
		case a.from > b.from:
			return 1
		}
		return 0
	})
	for _, next := range ranges {
		if last := len(rules.ranges) - 1; last >= 0 && next.from <= rules.ranges[last].to {
			rules.ranges[last].to = max(rules.ranges[last].to, next.to)
			continue
		}
		rules.ranges = append(rules.ranges, next)
	}
	return rules, nil
}

func (r *directRules) hasAddr(addr uint32) bool {
	i := sort.Search(len(r.ranges), func(i int) bool { return r.ranges[i].to >= addr })
	return i < len(r.ranges) && r.ranges[i].from <= addr
}

func (r *directRules) hasName(name string) bool {
	if _, ok := r.names[name]; ok {
		return true
	}
	for {
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		if r.names[parent] {
			return true
		}
		name = parent
	}
}

// directSites — список сайтов и адреса, узнанные для них из ответов DNS.
type directSites struct {
	rules   atomic.Pointer[directRules]
	mu      sync.Mutex
	learned map[uint32]time.Time

	loadOnce sync.Once
	loaded   chan struct{} // закрыт после первой команды DIRECT_RULES
}

func newDirectSites() *directSites {
	return &directSites{learned: make(map[uint32]time.Time), loaded: make(chan struct{})}
}

var tunnelDirect = newDirectSites()

// wait ждёт первую команду DIRECT_RULES: соединение, открытое раньше неё, ушло бы
// в туннель и осталось там.
func (s *directSites) wait(ctx context.Context, limit time.Duration) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-s.loaded:
		return true
	case <-ctx.Done():
	case <-timer.C:
	}
	return false
}

// load принимает «<0 или 1>|<файл>» из stdin.
func (s *directSites) load(command string) {
	defer s.loadOnce.Do(func() { close(s.loaded) })
	plain, path, _ := strings.Cut(command, "|")
	if path == "" {
		s.set(nil)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		log.Printf("[ОБХОД] Список не прочитан: %v", err)
		return
	}
	defer file.Close()
	rules, err := readDirectRules(io.LimitReader(file, directMaxFile))
	if err != nil {
		log.Printf("[ОБХОД] Список не прочитан: %v", err)
		return
	}
	rules.plainDNS = plain == "1" && len(rules.names) > 0
	s.set(rules)
	log.Printf("[ОБХОД] Мимо VPN: доменов %d, сетей %d", len(rules.names), len(rules.ranges))
}

func (s *directSites) set(rules *directRules) {
	s.mu.Lock()
	clear(s.learned)
	s.mu.Unlock()
	s.rules.Store(rules)
}

func (s *directSites) has(addr uint32) bool {
	rules := s.rules.Load()
	if rules == nil {
		return false
	}
	if rules.hasAddr(addr) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.learned[addr]
	return ok && time.Now().Before(until)
}

// learn запоминает адреса сайта из списка по ответу DNS.
func (s *directSites) learn(message []byte) {
	rules := s.rules.Load()
	if rules == nil || len(rules.names) == 0 {
		return
	}
	var parser dnsmessage.Parser
	head, err := parser.Start(message)
	if err != nil || !head.Response || head.RCode != dnsmessage.RCodeSuccess {
		return
	}
	question, err := parser.Question()
	if err != nil || !rules.hasName(strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))) ||
		parser.SkipAllQuestions() != nil {
		return
	}
	for {
		record, err := parser.AnswerHeader()
		if err != nil {
			return
		}
		if record.Type != dnsmessage.TypeA {
			if parser.SkipAnswer() != nil {
				return
			}
			continue
		}
		body, err := parser.AResource()
		if err != nil {
			return
		}
		if addr := netip.AddrFrom4(body.A); addr.IsGlobalUnicast() {
			s.remember(addrNumber(addr), time.Now())
		}
	}
}

func (s *directSites) remember(addr uint32, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.learned[addr]; !known && len(s.learned) >= directMaxLearned {
		for old, until := range s.learned {
			if now.After(until) {
				delete(s.learned, old)
			}
		}
		if len(s.learned) >= directMaxLearned {
			return
		}
	}
	s.learned[addr] = now.Add(directLearnFor)
}

// learnPacket делает то же с пакетом, пришедшим из туннеля.
func (s *directSites) learnPacket(p []byte) {
	if s.rules.Load() == nil || len(p) < 40 || p[0]>>4 != 4 || p[9] != 17 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return
	}
	start := int(p[0]&15) * 4
	if start < 20 || start+20 > len(p) || binary.BigEndian.Uint16(p[start:]) != 53 {
		return
	}
	s.learn(p[start+8:])
}

type directFlow struct {
	active int
	until  time.Time // когда забыть соединение, которое никто не ведёт
}

// directNet ведёт соединения приложений мимо VPN.
type directNet struct {
	ctx   context.Context
	stack *stack.Stack
	link  *channel.Endpoint
	dial  func(ctx context.Context, network, address string) (net.Conn, error)

	mu    sync.Mutex
	flows map[fetchFlow]*directFlow
}

func newDirectNet(ctx context.Context, mtu int) (*directNet, error) {
	if mtu < 576 || mtu > 1500 {
		mtu = 1280
	}
	n := &directNet{ctx: ctx, link: channel.New(512, uint32(mtu), ""), flows: make(map[fetchFlow]*directFlow),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		})}
	n.dial = (&net.Dialer{}).DialContext
	sack := tcpip.TCPSACKEnabled(true)
	delay := tcpip.TCPDelayEnabled(false)
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 1 << 20}
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 1 << 20}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	for _, option := range []tcpip.SettableTransportProtocolOption{&sack, &delay, &receive, &send, &moderate} {
		if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, option); err != nil {
			n.stack.Close()
			return nil, errors.New(err.String())
		}
	}
	err := n.stack.CreateNIC(1, n.link)
	if err == nil {
		// Стек отвечает за любой адрес, к которому обращается приложение.
		err = n.stack.SetPromiscuousMode(1, true)
	}
	if err == nil {
		err = n.stack.SetSpoofing(1, true)
	}
	if err != nil {
		n.stack.Close()
		return nil, errors.New(err.String())
	}
	n.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(n.stack, 0, directMaxFlows, n.serveTCP).HandlePacket)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(n.stack, n.serveUDP).HandlePacket)
	return n, nil
}

// run отдаёт приложениям пакеты стека, пока не закончится ctx.
func (n *directNet) run(output io.Writer) {
	defer n.stack.Close()
	for {
		packet := n.link.ReadContext(n.ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		_, _ = output.Write(view.AsSlice())
		view.Release()
	}
}

// admit решает, вести ли пакет напрямую. Решение принимается один раз, в начале
// соединения: открытое через VPN соединение там и остаётся. first — пакет может быть
// началом соединения, listed — его сайт в списке.
func (n *directNet) admit(flow fetchFlow, first, listed bool, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if known := n.flows[flow]; known != nil {
		// Прочие пакеты срок не проверяют: приложение может долго дочитывать
		// соединение, которое сайт уже закрыл.
		if !first || known.active > 0 || !now.After(known.until) {
			return true
		}
		delete(n.flows, flow) // Те же порты заняло новое соединение.
	}
	if !first || !listed {
		return false
	}
	if len(n.flows) >= directMaxFlows {
		for key, old := range n.flows {
			if old.active == 0 && now.After(old.until) {
				delete(n.flows, key)
			}
		}
		if len(n.flows) >= directMaxFlows {
			return false
		}
	}
	n.flows[flow] = &directFlow{until: now.Add(directHandshake)}
	return true
}

func (n *directNet) hold(flow fetchFlow) {
	n.mu.Lock()
	defer n.mu.Unlock()
	known := n.flows[flow]
	if known == nil {
		known = &directFlow{}
		n.flows[flow] = known
	}
	known.active++
}

func (n *directNet) release(flow fetchFlow, linger time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	known := n.flows[flow]
	if known == nil {
		return
	}
	known.active--
	known.until = time.Now().Add(linger)
	if known.active <= 0 && linger == 0 {
		delete(n.flows, flow)
	}
}

func (n *directNet) inject(packet []byte) {
	buf := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	n.link.InjectInbound(ipv4.ProtocolNumber, buf)
	buf.DecRef()
}

func directTarget(id stack.TransportEndpointID, protocol byte) (fetchFlow, string) {
	addr := netip.AddrFrom4(id.LocalAddress.As4())
	return fetchFlow{addrNumber(addr), id.LocalPort, id.RemotePort, protocol}, netip.AddrPortFrom(addr, id.LocalPort).String()
}

func (n *directNet) serveTCP(request *tcp.ForwarderRequest) {
	flow, address := directTarget(request.ID(), 6)
	n.hold(flow)
	defer n.release(flow, directLinger)
	ctx, cancel := context.WithTimeout(n.ctx, directDialTimeout)
	out, err := n.dial(ctx, "tcp4", address)
	cancel()
	if err != nil {
		request.Complete(true)
		return
	}
	defer out.Close()
	var queue waiter.Queue
	endpoint, failure := request.CreateEndpoint(&queue)
	request.Complete(failure != nil)
	if failure != nil {
		return
	}
	in := gonet.NewTCPConn(&queue, endpoint)
	defer in.Close()
	stop := context.AfterFunc(n.ctx, func() { in.Close(); out.Close() })
	defer stop()
	relayTCP(in, out)
}

// relayTCP передаёт данные в обе стороны. Когда одна сторона закончила, вторая
// может дослать своё, но молчать дольше directHalfClosed ей нельзя.
func relayTCP(a, b net.Conn) {
	var half atomic.Bool
	var wg sync.WaitGroup
	pipe := func(to, from net.Conn) {
		buf := make([]byte, 16<<10)
		for {
			if half.Load() {
				_ = from.SetReadDeadline(time.Now().Add(directHalfClosed))
			}
			size, err := from.Read(buf)
			if size > 0 {
				if _, writeErr := to.Write(buf[:size]); writeErr != nil {
					err = writeErr
				}
			}
			if err == nil {
				continue
			}
			closer, ok := to.(interface{ CloseWrite() error })
			if !errors.Is(err, io.EOF) || !ok || closer.CloseWrite() != nil {
				a.Close()
				b.Close()
				return
			}
			half.Store(true)
			_ = to.SetReadDeadline(time.Now().Add(directHalfClosed))
			return
		}
	}
	wg.Go(func() { pipe(a, b) })
	wg.Go(func() { pipe(b, a) })
	wg.Wait()
}

func (n *directNet) serveUDP(request *udp.ForwarderRequest) bool {
	flow, address := directTarget(request.ID(), 17)
	var queue waiter.Queue
	endpoint, failure := request.CreateEndpoint(&queue)
	if failure != nil {
		return true
	}
	n.hold(flow)
	go func() {
		defer n.release(flow, 0)
		in := gonet.NewUDPConn(&queue, endpoint)
		defer in.Close()
		out, err := n.dial(n.ctx, "udp4", address)
		if err != nil {
			return
		}
		defer out.Close()
		stop := context.AfterFunc(n.ctx, func() { in.Close(); out.Close() })
		defer stop()
		relayUDP(in, out)
	}()
	return true
}

func relayUDP(a, b net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	pipe := func(to, from net.Conn) {
		defer func() { a.Close(); b.Close() }()
		buf := make([]byte, 4<<10)
		for {
			idle := time.Unix(0, last.Load()).Add(directUDPIdle)
			if time.Now().After(idle) {
				return
			}
			_ = from.SetReadDeadline(idle)
			size, err := from.Read(buf)
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					continue // Могла работать другая сторона.
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := to.Write(buf[:size]); err != nil {
				return
			}
		}
	}
	wg.Go(func() { pipe(a, b) })
	wg.Go(func() { pipe(b, a) })
	wg.Wait()
}

// handleDirect забирает пакет, если он идёт мимо VPN. Вызывается только из readLoop.
func (d *Dispatcher) handleDirect(packet []byte, sites *directSites) bool {
	rules := sites.rules.Load()
	if rules == nil {
		return false
	}
	if rules.plainDNS && tunnelDNSRules.encryptedDNSProbe(packet) {
		return true
	}
	flow, ok := fetchPacketFlow(packet, false)
	if !ok || binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
		return false
	}
	first := flow.protocol == 17
	if start := int(packet[0]&15) * 4; !first {
		if len(packet) < start+20 {
			return false
		}
		first = packet[start+13]&0x12 == 0x02 // SYN без ACK
	}
	// DNS туннеля остаётся в туннеле, даже если попал в сеть из списка.
	listed := first && sites.has(flow.remote) && !tunnelDNSRules.isServer(netip.AddrFrom4([4]byte(packet[16:20])))
	if d.direct == nil {
		if !listed {
			return false
		}
		network, err := newDirectNet(d.ctx, d.tunMTU)
		if err != nil {
			log.Printf("[ОБХОД] %v", err)
			sites.rules.Store(nil)
			return false
		}
		if d.directDial != nil {
			network.dial = d.directDial
		}
		d.direct = network
		d.wg.Go(func() { network.run(d.tunFile) })
	}
	if !d.direct.admit(flow, first, listed, time.Now()) {
		return false
	}
	d.direct.inject(packet)
	return true
}
