//go:build relaybench

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Compares our way to spread packets over relays, each of which lets only so much
// through and cuts the rest, with chunks of a fixed size. TCP is the kernel's: a
// sender and a receiver live in two network namespaces, and the packets between
// them pass the scheduler and the modelled relays. CI also copies this file next
// to the client: startScheduler and openBenchTUN are the only things it takes
// from the package. Needs root, iperf3 and the build tag relaybench.

const (
	benchSite   = "10.201.1.1"
	benchClient = "10.201.2.2"
	// What a relay counts for a packet beyond the inner one: DTLS, RTP and its own headers.
	benchOverhead = 90
	benchMTU      = 1300
)

// benchBucket is a token bucket; a zero rate lets everything through.
type benchBucket struct {
	mu          sync.Mutex
	rate, depth float64 // bytes a second, bytes
	tokens      float64
	last        time.Time
}

func newBenchBucket(rate, depth float64) *benchBucket {
	return &benchBucket{rate: rate, depth: depth, tokens: depth, last: time.Now()}
}

func (b *benchBucket) fill() {
	now := time.Now()
	b.tokens = min(b.depth, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
}

func (b *benchBucket) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate == 0 {
		return true
	}
	b.fill()
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

type benchPacket struct {
	at   time.Time
	data []byte
}

// benchPipe is one direction of one relay: the limit, then a constant delay.
type benchPipe struct {
	net.Conn
	bucket        *benchBucket
	delay         time.Duration
	queue         chan benchPacket
	sent, dropped *atomic.Int64
}

func newBenchPipe(rate, depth float64, delay time.Duration, out *os.File, sent, dropped *atomic.Int64) *benchPipe {
	p := &benchPipe{bucket: newBenchBucket(rate, depth), delay: delay, queue: make(chan benchPacket, 1<<14), sent: sent, dropped: dropped}
	go func() {
		for packet := range p.queue {
			if wait := time.Until(packet.at); wait > 0 {
				time.Sleep(wait)
			}
			_, _ = out.Write(packet.data)
		}
	}()
	return p
}

func (p *benchPipe) Write(b []byte) (int, error) {
	p.sent.Add(1)
	if !p.bucket.take(len(b) + benchOverhead) {
		p.dropped.Add(1)
		return len(b), nil
	}
	select {
	case p.queue <- benchPacket{time.Now().Add(p.delay), append([]byte(nil), b...)}:
	default:
		p.dropped.Add(1)
	}
	return len(b), nil
}

func (p *benchPipe) SetWriteDeadline(time.Time) error { return nil }
func (p *benchPipe) Close() error                     { return nil }

// benchChunks sends a fixed number of packets in a row to a relay, at most 15 ms.
func benchChunks(pipes []*benchPipe, size int) func([]byte) {
	var index, count int
	var started time.Time
	return func(pkt []byte) {
		now := time.Now()
		if count >= size || now.Sub(started) >= 15*time.Millisecond {
			index, count, started = (index+1)%len(pipes), 0, now
		}
		count++
		_, _ = pipes[index].Write(pkt)
	}
}

func TestRelayLimits(t *testing.T) {
	run := func(args ...string) string {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	open := func(space, device, address, peer string) *os.File {
		file, err := openBenchTUN(device)
		if err != nil {
			t.Fatal(err)
		}
		_ = exec.Command("ip", "netns", "del", space).Run()
		run("ip", "netns", "add", space)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", space).Run() })
		run("ip", "link", "set", device, "netns", space)
		run("ip", "-n", space, "addr", "add", address, "dev", device)
		run("ip", "-n", space, "link", "set", device, "mtu", fmt.Sprint(benchMTU), "up")
		run("ip", "-n", space, "link", "set", "lo", "up")
		run("ip", "-n", space, "route", "add", peer, "dev", device)
		run("ip", "netns", "exec", space, "sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1")
		return file
	}
	site := open("mrttsite", "mrttbs0", benchSite, benchClient)
	client := open("mrttcli", "mrttbc0", benchClient, benchSite)
	iperf := exec.Command("ip", "netns", "exec", "mrttsite", "iperf3", "-s")
	if err := iperf.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = iperf.Process.Kill(); _ = iperf.Wait() }()
	time.Sleep(time.Second)

	var down, up atomic.Pointer[func([]byte)]
	read := func(file *os.File, handler *atomic.Pointer[func([]byte)]) {
		buf := make([]byte, 2048)
		for {
			n, err := file.Read(buf)
			if err != nil {
				return
			}
			if h := handler.Load(); h != nil && n >= 20 && buf[0]>>4 == 4 {
				(*h)(buf[:n])
			}
		}
	}
	go read(site, &down)
	go read(client, &up)

	const kib = 1024.0
	measure := func(mode string, relays int, limit, depth float64, streams int, congestion string) {
		var sent, dropped, sentUp, droppedUp atomic.Int64
		var pipes, back []*benchPipe
		for i := range relays {
			delay := 25*time.Millisecond + time.Duration(i*7%20)*time.Millisecond
			pipes = append(pipes, newBenchPipe(limit*kib, depth*kib, delay, client, &sent, &dropped))
			back = append(back, newBenchPipe(limit*kib, depth*kib, delay, site, &sentUp, &droppedUp))
		}
		stop := func() {}
		alive := func(int) {}
		var handler func([]byte)
		switch mode {
		case "chunk64":
			handler = benchChunks(pipes, 64)
		case "chunk16":
			handler = benchChunks(pipes, 16)
		case "ours":
			handler, alive, stop = startScheduler(pipes)
		}
		next := 0
		uplink := func(pkt []byte) {
			next = (next + 1) % relays
			alive(next)
			_, _ = back[next].Write(pkt)
		}
		down.Store(&handler)
		up.Store(&uplink)

		ping := exec.Command("ip", "netns", "exec", "mrttcli", "ping", "-q", "-i", "0.1", "-w", "11", benchSite)
		var pingOut strings.Builder
		ping.Stdout = &pingOut
		if err := ping.Start(); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("ip", "netns", "exec", "mrttcli", "iperf3", "-c", benchSite, "-R", "-J", "-t", "10", "-O", "2",
			"-P", fmt.Sprint(streams), "-C", congestion).CombinedOutput()
		_ = ping.Wait()
		var report struct {
			End struct {
				Sent struct {
					Retransmits int `json:"retransmits"`
				} `json:"sum_sent"`
				Received struct {
					Speed float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			} `json:"end"`
		}
		if json.Unmarshal(out, &report) != nil || err != nil {
			t.Errorf("iperf3: %v %.300s", err, out)
		}
		average, loss := "?", "?"
		for line := range strings.SplitSeq(pingOut.String(), "\n") {
			if fields := strings.Split(line, "/"); strings.HasPrefix(line, "rtt") && len(fields) > 5 {
				average = fields[4]
			}
			if _, rest, ok := strings.Cut(line, "received, "); ok {
				loss, _, _ = strings.Cut(rest, " ")
			}
		}
		fmt.Printf("BENCH %-7s | %2d relays, limit %4.0f KiB/s, depth %2.0f KiB, %s, %d TCP | %6.1f Mbit/s | cut %5.2f%% | resent %5d | ping %s ms, lost %s\n",
			mode, relays, limit, depth, congestion, streams, report.End.Received.Speed/1e6,
			100*float64(dropped.Load())/float64(max(1, sent.Load())), report.End.Sent.Retransmits, average, loss)
		down.Store(nil)
		up.Store(nil)
		time.Sleep(300 * time.Millisecond) // a handler may still be at its last packet
		stop()
	}

	for _, s := range []struct {
		relays       int
		limit, depth float64
		congestion   string
	}{
		{9, 256, 32, "cubic"}, {9, 256, 32, "bbr"}, {9, 256, 16, "cubic"}, {9, 256, 64, "cubic"},
		{9, 128, 32, "cubic"}, {9, 1024, 64, "cubic"}, {30, 256, 32, "cubic"}, {9, 0, 0, "cubic"},
	} {
		for _, streams := range []int{1, 6} {
			for _, mode := range []string{"chunk64", "chunk16", "ours"} {
				measure(mode, s.relays, s.limit, s.depth, streams, s.congestion)
			}
		}
	}
}
