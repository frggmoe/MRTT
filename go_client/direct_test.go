package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func testDirectRules(t *testing.T, text string) *directRules {
	t.Helper()
	rules, err := readDirectRules(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestDirectRulesMatch(t *testing.T) {
	rules := testDirectRules(t, "192.0.2.0/25\n192.0.2.64/26\n\n198.51.100.7/32\n0.0.0.0/8\nOne.example.test\n*.wide.example.test\n")
	for addr, want := range map[string]bool{"192.0.2.0": true, "192.0.2.127": true, "192.0.2.128": false, "198.51.100.7": true,
		"198.51.100.8": false, "0.255.255.255": true, "1.0.0.0": false, "255.255.255.255": false} {
		if got := rules.hasAddr(addrNumber(netip.MustParseAddr(addr))); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
	for name, want := range map[string]bool{"one.example.test": true, "www.one.example.test": false, "wide.example.test": true,
		"a.b.wide.example.test": true, "notwide.example.test": false, "example.test": false, "test": false} {
		if got := rules.hasName(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if all := testDirectRules(t, "0.0.0.0/0"); !all.hasAddr(0) || !all.hasAddr(0xffffffff) {
		t.Error("the whole space is not covered")
	}
	if _, err := readDirectRules(strings.NewReader("192.0.2.0/99")); err == nil {
		t.Error("a broken network was accepted")
	}
}

func testDNSReply(t *testing.T, name string, addrs ...[4]byte) []byte {
	t.Helper()
	question := dnsmessage.MustNewName(name)
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, Response: true},
		Questions: []dnsmessage.Question{{Name: question, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 5},
			Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")}}}}
	for _, addr := range addrs {
		message.Answers = append(message.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example.net."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
			Body:   &dnsmessage.AResource{A: addr}})
	}
	payload, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[20:], 53)
	copy(packet[28:], payload)
	return packet
}

func TestDirectLearnsSitesFromDNS(t *testing.T) {
	sites := newDirectSites()
	has := func(addr string) bool { return sites.has(addrNumber(netip.MustParseAddr(addr))) }
	reply := testDNSReply(t, "Site.example.test.", [4]byte{192, 0, 2, 1}, [4]byte{192, 0, 2, 2}, [4]byte{127, 0, 0, 1})
	sites.learnPacket(reply)
	if has("192.0.2.1") {
		t.Fatal("learned without a list")
	}
	sites.set(testDirectRules(t, "site.example.test"))
	sites.learnPacket(testDNSReply(t, "other.example.test.", [4]byte{192, 0, 2, 9}))
	sites.learnPacket(reply)
	if !has("192.0.2.1") || !has("192.0.2.2") || has("192.0.2.9") || has("127.0.0.1") {
		t.Fatal("wrong addresses learned")
	}
	for size := range reply {
		sites.learnPacket(reply[:size])
	}
	sites.set(testDirectRules(t, "else.example.test"))
	if has("192.0.2.1") {
		t.Fatal("addresses of the previous list are kept")
	}
}

// Applications behind the TUN reach listed sites past the tunnel, all else goes to a worker.
func TestDirectConnections(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				data, _ := io.ReadAll(conn) // Answers only after the client's FIN.
				_, _ = conn.Write(data)
			}()
		}
	}()
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			size, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:size], from)
		}
	}()

	previous := tunnelDirect.rules.Load()
	tunnelDirect.set(testDirectRules(t, "192.0.2.0/24"))
	defer tunnelDirect.set(previous)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	device, network, err := newTunnelNetwork("10.70.0.2", "192.0.2.53", "1280")
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcherPendingTUN(ctx, NewStats())
	defer d.Shutdown()
	worker := &WorkerSlot{SendCh: make(chan []byte, 64), PrioCh: make(chan []byte, 64)}
	d.Register(worker)
	d.tunMTU = 1280
	d.directDial = func(ctx context.Context, protocol, address string) (net.Conn, error) {
		target := map[string]string{"tcp4 192.0.2.10:443": listener.Addr().String(), "udp4 192.0.2.10:443": echo.LocalAddr().String()}[protocol+" "+address]
		if target == "" {
			return nil, io.ErrUnexpectedEOF
		}
		return (&net.Dialer{}).DialContext(ctx, protocol, target)
	}
	d.AttachTUN(netstackPackets{device})

	conn, err := network.DialContext(ctx, "tcp4", "192.0.2.10:443")
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("direct route "), 40_000)
	go func() {
		_, _ = conn.Write(data)
		_ = conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes of %d: %v", len(got), len(data), err)
	}

	packets, err := network.DialContext(ctx, "udp4", "192.0.2.10:443")
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	_ = packets.SetDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 2048)
	for _, text := range []string{"one", "two"} {
		if _, err := packets.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if size, err := packets.Read(reply); err != nil || string(reply[:size]) != text {
			t.Fatalf("got %q: %v", reply[:size], err)
		}
	}

	started := time.Now()
	if conn, err := network.DialContext(ctx, "tcp4", "192.0.2.11:443"); err == nil {
		conn.Close()
		t.Fatal("connected to a dead site")
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("a refused connection was not reported at once")
	}
	if up := d.stats.TotalBytesUp.Load(); up != 0 || len(worker.PrioCh)+len(worker.SendCh) != 0 {
		t.Fatalf("%d bytes went into the tunnel", up)
	}

	outside, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if conn, err := network.DialContext(outside, "tcp4", "198.51.100.1:443"); err == nil {
		conn.Close()
		t.Fatal("no server answered, but the connection is open")
	}
	select {
	case packet := <-worker.PrioCh:
		if !net.IP(packet[16:20]).Equal(net.IPv4(198, 51, 100, 1)) {
			t.Fatalf("wrong packet in the tunnel: %v", net.IP(packet[16:20]))
		}
	default:
		t.Fatal("a site outside the list did not go to the tunnel")
	}
}

func TestDirectKeepsTheRouteOfAConnection(t *testing.T) {
	n := &directNet{flows: map[fetchFlow]*directFlow{}}
	now := time.Now()
	flow := fetchFlow{1, 443, 40000, 6}
	if n.admit(flow, false, false, now) {
		t.Fatal("took over a connection opened through the tunnel")
	}
	if !n.admit(flow, true, true, now) || !n.admit(flow, false, false, now) {
		t.Fatal("a direct connection is not kept")
	}
	n.hold(flow)
	n.release(flow, directLinger)
	if !n.admit(flow, false, false, now) {
		t.Fatal("the last packets of a connection went to the tunnel")
	}
	for port := range directMaxFlows - 1 {
		n.admit(fetchFlow{2, 443, uint16(port), 6}, true, true, now)
	}
	if n.admit(fetchFlow{3, 443, 1, 6}, true, true, now) {
		t.Fatal("the limit is not applied")
	}
	if !n.admit(fetchFlow{3, 443, 1, 6}, true, true, now.Add(2*directLinger)) {
		t.Fatal("finished connections still take places")
	}
	udp := fetchFlow{4, 443, 1, 17}
	n.hold(udp)
	n.release(udp, 0)
	if n.flows[udp] != nil {
		t.Fatal("a finished UDP flow is kept")
	}
}

// The same ports may be taken by a new connection to a site that is no longer listed.
func TestDirectForgetsFinishedConnections(t *testing.T) {
	n := &directNet{flows: map[fetchFlow]*directFlow{}}
	now := time.Now()
	flow := fetchFlow{1, 443, 40000, 6}
	n.hold(flow)
	if !n.admit(flow, true, false, now.Add(time.Hour)) {
		t.Fatal("a working connection was dropped")
	}
	n.release(flow, directLinger)
	later := now.Add(2 * directLinger)
	if !n.admit(flow, false, false, later) {
		t.Fatal("a slow reader lost the end of its connection")
	}
	if n.admit(flow, true, false, later) || n.flows[flow] != nil {
		t.Fatal("a new connection got the route of a finished one")
	}
	if !n.admit(flow, true, true, later) {
		t.Fatal("a listed site does not go direct again")
	}
}

func TestDirectWaitsForTheList(t *testing.T) {
	sites := newDirectSites()
	if sites.wait(t.Context(), time.Millisecond) {
		t.Fatal("did not wait for the list")
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if sites.wait(stopped, time.Minute) {
		t.Fatal("a stopped core reported a list")
	}
	path := filepath.Join(t.TempDir(), "rules")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	go sites.load("0|" + path)
	if !sites.wait(t.Context(), 10*time.Second) || !sites.has(addrNumber(netip.MustParseAddr("192.0.2.1"))) {
		t.Fatal("traffic was let in before the list")
	}
	sites.load("0|")
	if sites.rules.Load() != nil {
		t.Fatal("an empty command keeps the list")
	}
	for _, command := range []string{"0|", "0|" + path + ".missing"} {
		sites := newDirectSites()
		sites.load(command)
		if !sites.wait(t.Context(), 10*time.Second) {
			t.Fatalf("%q does not let traffic in", command)
		}
	}
}

// blockedOutput holds every packet written to the applications.
type blockedOutput struct {
	netstackPackets
	entered, release chan struct{}
}

func (b blockedOutput) Write(packet []byte) (int, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return len(packet), nil
}

func TestShutdownWaitsForDirectOutput(t *testing.T) {
	previous := tunnelDirect.rules.Load()
	tunnelDirect.set(testDirectRules(t, "192.0.2.0/24"))
	defer tunnelDirect.set(previous)
	device, network, err := newTunnelNetwork("10.70.0.2", "192.0.2.53", "1280")
	if err != nil {
		t.Fatal(err)
	}
	output := blockedOutput{netstackPackets{device}, make(chan struct{}, 1), make(chan struct{})}
	d := NewDispatcherPendingTUN(t.Context(), NewStats())
	d.tunMTU = 1280
	d.directDial = func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }
	d.AttachTUN(output)
	dialCtx, cancel := context.WithCancel(t.Context())
	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		if conn, err := network.DialContext(dialCtx, "tcp4", "192.0.2.10:443"); err == nil {
			conn.Close()
		}
	}()
	select {
	case <-output.entered:
	case <-time.After(10 * time.Second):
		t.Error("the refusal was not written")
	}
	cancel()
	<-dialed
	done := make(chan struct{})
	go func() { d.Shutdown(); close(done) }()
	select {
	case <-done:
		t.Error("Shutdown did not wait for the writer")
	case <-time.After(200 * time.Millisecond):
	}
	close(output.release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown is stuck")
	}
}
