package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/transport/v4/deadline"
	"github.com/pion/turn/v5"
)

// The bench runs whole sessions against a TURN server and an MRTT-like peer in
// another process, so that only the client is measured. CI also copies this
// file next to an older client to compare the two: it must use nothing that an
// older version lacks.

const benchPassword = "bench-password"

type benchServer struct {
	turnUDP, turnTCP string
	peer             *net.UDPAddr
	kill             func()
}

func startBenchServer(t *testing.T) *benchServer {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSessionBenchServer$", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), "MRTT_BENCH_SERVER=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe() // its end stops the server
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	kill := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			_ = stdin.Close()
			_ = cmd.Wait()
		})
	}
	t.Cleanup(kill)
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) != 4 || fields[0] != "BENCH" {
			continue
		}
		peer, err := net.ResolveUDPAddr("udp4", fields[3])
		if err != nil {
			t.Fatal(err)
		}
		go io.Copy(io.Discard, stdout)
		return &benchServer{turnUDP: fields[1], turnTCP: fields[2], peer: peer, kill: kill}
	}
	t.Fatal("the bench server did not start")
	return nil
}

// TestSessionBenchServer is the other process.
func TestSessionBenchServer(t *testing.T) {
	if os.Getenv("MRTT_BENCH_SERVER") == "" {
		t.Skip("started by the session tests")
	}
	log.SetOutput(io.Discard)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.(*net.UDPConn).SetReadBuffer(8 << 20)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relays := &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "bench",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			return ra.Username, turn.GenerateAuthKey(ra.Username, "bench", "p"), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: udp, RelayAddressGenerator: relays}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: tcp, RelayAddressGenerator: relays}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetReadBuffer(8 << 20)
	go serveBenchPeers(socket)
	fmt.Printf("\nBENCH %s %s %s\n", udp.LocalAddr(), tcp.Addr(), socket.LocalAddr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// benchPeer is one worker as the server sees it: DTLS inside RTP.
type benchPeer struct {
	*net.UDPConn
	addr    net.Addr
	key     []byte
	cfg     *ObfsConfig
	state   *ObfsState
	in      chan []byte
	expired *deadline.Deadline
	ended   atomic.Bool
}

func (p *benchPeer) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case packet := <-p.in:
		return copy(b, packet), p.addr, nil
	case <-p.expired.Done():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (p *benchPeer) WriteTo(b []byte, _ net.Addr) (int, error) {
	wire, err := obfsWrapPacket(p.key, b, p.cfg, p.state)
	if err != nil {
		return 0, err
	}
	if _, err := p.UDPConn.WriteTo(wire, p.addr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *benchPeer) SetReadDeadline(t time.Time) error { p.expired.Set(t); return nil }
func (p *benchPeer) SetWriteDeadline(time.Time) error  { return nil }
func (p *benchPeer) Close() error                      { return nil }

func serveBenchPeers(socket *net.UDPConn) {
	key, err := deriveWrapKey(benchPassword)
	if err != nil {
		panic(err)
	}
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		panic(err)
	}
	config := &dtls.Config{
		Certificates:           []tls.Certificate{cert},
		ExtendedMasterSecret:   dtls.RequireExtendedMasterSecret,
		CipherSuites:           []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ReplayProtectionWindow: 1024,
	}
	peers := map[string]*benchPeer{}
	buf := make([]byte, 2048)
	for {
		n, addr, err := socket.ReadFrom(buf)
		if err != nil {
			return
		}
		plain := make([]byte, 2048)
		m, err := obfsUnwrapPacket(key, buf[:n], plain)
		if err != nil {
			continue
		}
		peer := peers[addr.String()]
		if peer == nil || peer.ended.Load() { // a relay port may be given out again
			cfg, _ := NewObfsConfig("audio")
			state, _ := NewObfsState()
			peer = &benchPeer{UDPConn: socket, addr: addr, key: key, cfg: cfg, state: state,
				in: make(chan []byte, 2048), expired: deadline.New()}
			peers[addr.String()] = peer
			go serveBenchPeer(peer, config)
		}
		select {
		case peer.in <- plain[:m]:
		default:
		}
	}
}

func serveBenchPeer(peer *benchPeer, config *dtls.Config) {
	defer peer.ended.Store(true)
	conn, err := dtls.Server(peer, peer.addr, config)
	if err != nil {
		return
	}
	defer conn.Close()
	b := make([]byte, 2048)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return
		}
		reply := b[:n]
		switch {
		case n > 1 && b[0] == keepaliveByte:
			reply = b[:1]
		case strings.HasPrefix(string(b[:n]), "GETCONF_RAW:"):
			reply = []byte("RAWCONF:10.77.0.2|1.1.1.1|1280")
		case strings.HasPrefix(string(b[:n]), "DISCONNECT_RAW:"):
			_, _ = conn.Write([]byte("RAW_DISCONNECTED"))
			return
		}
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

// benchTUN sends packets as long as fewer than a window of them are on their
// way through the tunnel and back.
type benchTUN struct {
	packet         []byte
	tokens         chan struct{}
	closed         chan struct{}
	once           sync.Once
	active         atomic.Bool
	sent, received atomic.Int64
}

func newBenchTUN(window int) *benchTUN {
	packet := make([]byte, 1280)
	packet[0], packet[8], packet[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:20], []byte{10, 77, 0, 2, 192, 0, 2, 1})
	binary.BigEndian.PutUint16(packet[20:22], 40000)
	binary.BigEndian.PutUint16(packet[22:24], 443)
	packet[32] = 0x50
	return &benchTUN{packet: packet, tokens: make(chan struct{}, window), closed: make(chan struct{})}
}

func (b *benchTUN) Read(p []byte) (int, error) {
	select {
	case <-b.tokens:
		b.sent.Add(1)
		return copy(p, b.packet), nil
	case <-b.closed:
		return 0, net.ErrClosed
	}
}

func (b *benchTUN) Write(p []byte) (int, error) {
	b.received.Add(1)
	if b.active.Load() {
		select {
		case b.tokens <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func (b *benchTUN) Close() error { b.once.Do(func() { close(b.closed) }); return nil }

// load keeps the window full for the given time; what was lost on the way is
// sent anew when nothing has come back for a while.
func (b *benchTUN) load(d time.Duration, sample func()) {
	b.active.Store(true)
	defer b.active.Store(false)
	last := int64(-1)
	for i, end := 0, time.Now().Add(d); time.Now().Before(end); i++ {
		if i%5 == 0 {
			if got := b.received.Load(); got == last || i == 0 {
				for len(b.tokens) < cap(b.tokens) {
					select {
					case b.tokens <- struct{}{}:
					default:
					}
				}
			}
			last = b.received.Load()
		}
		sample()
		time.Sleep(20 * time.Millisecond)
	}
}

type benchRun struct {
	tun    *benchTUN
	stats  *Stats
	d      *Dispatcher
	cancel context.CancelFunc
	ended  chan error
}

func startBenchSessions(t *testing.T, server *benchServer, sessions int, transport string) *benchRun {
	t.Helper()
	key, err := deriveWrapKey(benchPassword)
	if err != nil {
		t.Fatal(err)
	}
	output := log.Writer()
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	r := &benchRun{tun: newBenchTUN(512), stats: NewStats(), cancel: cancel, ended: make(chan error, sessions)}
	r.d = NewDispatcherPendingTUN(ctx, r.stats)
	r.d.AttachTUN(r.tun)
	address := server.turnUDP
	if transport == "tcp" {
		address = server.turnTCP
	}
	t.Cleanup(func() {
		cancel()
		r.d.Shutdown()
		log.SetOutput(output)
	})
	for id := range sessions {
		go func() {
			_, err := RunSession(ctx, &TurnParams{RawMode: true, NativeSRTP: "dtls", WrapKey: key, ObfsMode: "audio", Transport: transport},
				server.peer, r.d, "", false, nil, id+1, 0,
				&Credentials{User: "u", Pass: "p", TurnURLs: []string{"turn:" + address + "?transport=" + transport}},
				"bench-device", benchPassword, r.stats, nil, nil)
			r.ended <- err
		}()
	}
	for deadline := time.Now().Add(time.Minute); int(r.stats.ActiveConnections.Load()) < sessions; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-r.ended:
			t.Fatalf("a session ended while connecting: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d sessions are connected", r.stats.ActiveConnections.Load(), sessions)
		}
	}
	return r
}

func (r *benchRun) wait(t *testing.T, sessions int, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	timeout := time.After(limit)
	for i := range sessions {
		select {
		case <-r.ended:
		case <-timeout:
			t.Fatalf("%d of %d sessions have not ended in %s", sessions-i, sessions, limit)
		}
	}
	return time.Since(start)
}

type benchMemory struct{ total, heap, stacks, goroutines float64 }

func readBenchMemory() benchMemory {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	const mb = 1 << 20
	return benchMemory{float64(m.Sys-m.HeapReleased) / mb, float64(m.HeapInuse) / mb, float64(m.StackInuse) / mb,
		float64(runtime.NumGoroutine())}
}

func settledBenchMemory() benchMemory {
	for range 3 {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
	debug.FreeOSMemory()
	return readBenchMemory()
}

func (m benchMemory) String() string {
	return fmt.Sprintf("%.1f MB (heap %.1f, stacks %.1f), %.0f goroutines", m.total, m.heap, m.stacks, m.goroutines)
}

// benchCPU is the processor time of this process, on Linux.
func benchCPU() time.Duration {
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	user, _ := strconv.Atoi(fields[11])
	system, _ := strconv.Atoi(fields[12])
	return time.Duration(user+system) * 10 * time.Millisecond
}

// TestSessionBench prints what the sessions take. MRTT_BENCH_SESSIONS and
// MRTT_BENCH_TRANSPORT choose them.
func TestSessionBench(t *testing.T) {
	sessions, _ := strconv.Atoi(os.Getenv("MRTT_BENCH_SESSIONS"))
	if sessions < 1 {
		t.Skip("set MRTT_BENCH_SESSIONS")
	}
	transport := os.Getenv("MRTT_BENCH_TRANSPORT")
	server := startBenchServer(t)
	before := settledBenchMemory()

	start := time.Now()
	run := startBenchSessions(t, server, sessions, transport)
	connected := time.Since(start)
	time.Sleep(time.Second)
	idle := settledBenchMemory()

	var peak benchMemory
	var allocated runtime.MemStats
	runtime.ReadMemStats(&allocated)
	bytes, cpu := allocated.TotalAlloc, benchCPU()
	const duration = 5 * time.Second
	run.tun.load(duration, func() {
		m := readBenchMemory()
		peak = benchMemory{max(peak.total, m.total), max(peak.heap, m.heap), max(peak.stacks, m.stacks), max(peak.goroutines, m.goroutines)}
	})
	runtime.ReadMemStats(&allocated)
	cpu = benchCPU() - cpu
	packets := max(run.tun.received.Load(), 1)
	sent := run.tun.sent.Load()

	run.cancel()
	stopped := run.wait(t, sessions, 10*time.Second)
	start = time.Now()
	second := startBenchSessions(t, server, sessions, transport)
	again := time.Since(start)
	second.cancel()
	second.wait(t, sessions, 10*time.Second)

	name := fmt.Sprintf("BENCH %3d %s", sessions, transport)
	fmt.Printf("%s | before      %s\n", name, before)
	fmt.Printf("%s | idle        %s\n", name, idle)
	fmt.Printf("%s | per session %.1f KB, %.1f goroutines\n", name, (idle.total-before.total)*1024/float64(sessions),
		(idle.goroutines-before.goroutines)/float64(sessions))
	fmt.Printf("%s | peak        %s\n", name, peak)
	fmt.Printf("%s | speed       %.0f Mbit/s each way, %.2f%% lost, %.1f us of CPU and %d bytes allocated per packet\n", name,
		float64(packets)*1280*8/duration.Seconds()/1e6, 100*float64(sent-packets)/float64(sent),
		float64(cpu.Microseconds())/float64(packets), int64(allocated.TotalAlloc-bytes)/packets)
	fmt.Printf("%s | connected in %d ms, stopped in %d ms, connected again in %d ms\n", name,
		connected.Milliseconds(), stopped.Milliseconds(), again.Milliseconds())
}
