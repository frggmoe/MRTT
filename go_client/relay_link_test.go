package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

func TestRelayedDataIsToldFromAnswers(t *testing.T) {
	message := func(kind stun.MessageType, attrs ...stun.RawAttribute) []byte {
		m := stun.MustBuild(stun.TransactionID, kind)
		for _, a := range attrs {
			m.Add(a.Type, a.Value)
		}
		return m.Raw
	}
	peer := stun.RawAttribute{Type: stun.AttrXORPeerAddress, Value: []byte{0, 1, 2, 3, 4, 5, 6, 7}}
	data := stun.RawAttribute{Type: stun.AttrData, Value: []byte("hello")}
	indication := stun.NewType(stun.MethodData, stun.ClassIndication)
	for name, c := range map[string]struct {
		wire []byte
		want string
		ok   bool
	}{
		"channel":              {[]byte("\x40\x00\x00\x05hello"), "hello", true},
		"padded channel":       {[]byte("\x4f\xff\x00\x05hello\x00\x00\x00"), "hello", true},
		"cut channel":          {[]byte("\x40\x00\x00\x09hello"), "", true},
		"indication":           {message(indication, peer, data), "hello", true},
		"data first":           {message(indication, data, peer), "hello", true},
		"indication, no data":  {message(indication, peer), "", true},
		"answer":               {message(stun.BindingSuccess), "", false},
		"answer with the data": {message(stun.BindingSuccess, data), "", false},
		"short":                {[]byte{0x40}, "", false},
		"empty":                {nil, "", false},
	} {
		got, ok := relayedData(c.wire)
		if ok != c.ok || string(got) != c.want {
			t.Errorf("%s: %q, %v", name, got, ok)
		}
	}
	broken := message(indication, peer, data)
	broken[23] = 0xff // the length of the first attribute
	if got, ok := relayedData(broken); !ok || got != nil {
		t.Errorf("broken attribute: %q, %v", got, ok)
	}
}

func TestTURNStreamConnCutsFrames(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	conn := newTURNStreamConn(client)
	answer := stun.MustBuild(stun.TransactionID, stun.BindingSuccess).Raw
	large := append([]byte{0x40, 0, 0x40, 0}, make([]byte, 0x4000)...)
	var stream []byte
	for _, frame := range [][]byte{answer, []byte("\x40\x00\x00\x05hello\x00\x00\x00"), large, []byte("\x40\x00\x00\x04last"), {0xc0, 0, 0, 0}} {
		stream = append(stream, frame...)
	}
	go func() {
		defer server.Close()
		for len(stream) > 0 { // frames do not match reads
			n := min(7, len(stream))
			if _, err := server.Write(stream[:n]); err != nil {
				return
			}
			stream = stream[n:]
		}
	}()
	b := make([]byte, 2048)
	for _, want := range [][]byte{answer, []byte("\x40\x00\x00\x05hello\x00\x00\x00"), []byte("\x40\x00\x00\x04last")} {
		n, _, err := conn.ReadFrom(b)
		if err != nil || !bytes.Equal(b[:n], want) {
			t.Fatalf("read %q, %v; want %q", b[:n], err, want)
		}
	}
	if _, _, err := conn.ReadFrom(b); !errors.Is(err, errTURNFrame) {
		t.Fatalf("a stream out of step gave %v", err)
	}
}

func TestRelayLinkQueueDeadlineAndEnd(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	socket, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := &connectedUDPConn{socket.(*net.UDPConn)}
	client, err := turn.NewClient(&turn.ClientConfig{Conn: conn, LoggerFactory: &NullLoggerFactory{}})
	if err != nil {
		t.Fatal(err)
	}
	link := newRelayLink(conn, client)
	go link.run()

	b := make([]byte, 100)
	_ = link.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var timeout net.Error
	if _, _, err := link.ReadFrom(b); !errors.As(err, &timeout) || !timeout.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	_ = link.SetReadDeadline(time.Time{})
	// Broken control messages do not end the session, and a full queue loses
	// packets instead of blocking the answers of the TURN server.
	broken := append([]byte{0x01, 0x01, 0, 40, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	for _, wire := range [][]byte{broken, []byte("\x80 not a TURN frame"), []byte("\x40\x00\x00\x02ok")} {
		if _, err := server.WriteTo(wire, socket.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	if n, _, err := link.ReadFrom(b); err != nil || string(b[:n]) != "ok" {
		t.Fatalf("read %q, %v", b[:n], err)
	}
	for range 2 * relayQueue {
		_, _ = server.WriteTo([]byte("\x40\x00\x00\x02ok"), socket.LocalAddr())
		time.Sleep(20 * time.Microsecond)
	}
	for deadline := time.Now().Add(5 * time.Second); len(link.in) < relayQueue; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d packets are queued", len(link.in))
		}
	}
	conn.Close()
	select {
	case <-link.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader has not ended with its socket")
	}
	for len(link.in) > 0 {
		<-link.in
	}
	if _, _, err := link.ReadFrom(b); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed link: %v", err)
	}
}

func TestQueuesOfAllWorkersAreBounded(t *testing.T) {
	var queued atomic.Int32
	workers := make([]*WorkerSlot, 100)
	for i := range workers {
		workers[i] = &WorkerSlot{ID: i, queued: &queued, SendCh: make(chan []byte, workerSendBuf), PrioCh: make(chan []byte, prioBuf)}
	}
	fill := func(workers []*WorkerSlot) {
		for _, w := range workers {
			for w.push(make([]byte, 100)) {
			}
		}
	}
	fill(workers[:9])
	if queued.Load() != queueBudget {
		t.Fatalf("nine workers queue %d packets, their queues hold %d", queued.Load(), queueBudget)
	}
	// Stalled relays do not take the place of those that send.
	fill(workers[9:])
	for _, w := range workers[9:] {
		if len(w.SendCh) != queueFloor {
			t.Fatalf("worker %d queues %d packets, want %d", w.ID, len(w.SendCh), queueFloor)
		}
	}
	for _, w := range workers {
		w.drain()
	}
	if queued.Load() != 0 {
		t.Fatalf("%d packets are still counted", queued.Load())
	}
}

func TestDrainWithoutACommonLimit(t *testing.T) {
	w := &WorkerSlot{SendCh: make(chan []byte, 1), PrioCh: make(chan []byte, 1)}
	if !w.push(make([]byte, 100)) || w.push(make([]byte, 100)) {
		t.Fatal("a queue of one packet must take exactly one")
	}
	w.drain()
	if len(w.SendCh) != 0 {
		t.Fatal("the queue is not empty")
	}
}

func TestPollEveryStopsDuringACall(t *testing.T) {
	running, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	stop := pollEvery(time.Millisecond, func() {
		if calls.Add(1) == 3 {
			close(running)
			<-release
		}
	})
	select {
	case <-running:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll does not repeat")
	}
	stop() // does not wait for the call
	close(release)
	time.Sleep(50 * time.Millisecond)
	if n := calls.Load(); n != 3 {
		t.Fatalf("%d calls, the last ones after the stop", n)
	}
	for range 200 { // the stop meets the timer at any moment
		var after atomic.Bool
		var late atomic.Int32
		stop := pollEvery(20*time.Microsecond, func() {
			if after.Load() {
				late.Add(1)
			}
		})
		time.Sleep(50 * time.Microsecond)
		stop()
		time.Sleep(20 * time.Microsecond)
		after.Store(true)
		time.Sleep(200 * time.Microsecond)
		if late.Load() > 1 { // a call may have been on its way
			t.Fatalf("%d calls after the stop", late.Load())
		}
	}
}

func TestSessionsCarryTrafficAndEndWithTheirRelay(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			const sessions = 6
			server := startBenchServer(t)
			before := runtime.NumGoroutine()
			run := startBenchSessions(t, server, sessions, transport)
			run.tun.load(time.Second, func() {})
			if got := run.tun.received.Load(); got < 500 {
				t.Fatalf("%d packets have come back", got)
			}
			time.Sleep(300 * time.Millisecond)
			// The session, its reader and writer, the TURN socket, three timers
			// of the TURN client, three goroutines of DTLS.
			if each := float64(runtime.NumGoroutine()-before) / sessions; each > 10.5 {
				t.Errorf("%.1f goroutines a session", each)
			}
			// Nobody cancels them: a session finds out itself that its relay is gone.
			server.kill()
			go run.tun.load(3*time.Second, func() {})
			run.wait(t, sessions, 8*time.Second)
			if left := run.d.queued.Load(); left != 0 {
				t.Errorf("%d packets are counted after the end", left)
			}
		})
	}
}
