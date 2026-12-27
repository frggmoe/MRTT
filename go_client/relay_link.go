package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/transport/v4/deadline"
	"github.com/pion/turn/v5"
)

// relayQueue is how many packets of one session may wait for its reader. The
// reader only decrypts, so the queue covers a pause of the scheduler.
const relayQueue = 256

// relayLink reads the TURN socket of one session and hands on what the peer
// has sent. Pion's own way there takes 64 KB for its read buffer, a copy of
// every packet and a goroutine more, for each of up to a hundred sessions.
// Writing goes straight to the allocation.
type relayLink struct {
	net.PacketConn // the TURN allocation, set before anybody writes
	conn           net.PacketConn
	client         *turn.Client
	in             chan *[]byte
	done           chan struct{} // the socket is gone
	readDeadline   *deadline.Deadline
}

// newRelayLink replaces client.Listen: the caller runs run() instead.
func newRelayLink(conn net.PacketConn, client *turn.Client) *relayLink {
	return &relayLink{conn: conn, client: client, in: make(chan *[]byte, relayQueue),
		done: make(chan struct{}), readDeadline: deadline.New()}
}

func (l *relayLink) run() {
	defer close(l.done)
	buf := obfsWirePool.Get().(*[]byte)
	defer func() { obfsWirePool.Put(buf) }()
	for {
		wire := (*buf)[:cap(*buf)]
		n, from, err := l.conn.ReadFrom(wire)
		if err != nil {
			return
		}
		data, ok := relayedData(wire[:n])
		if !ok {
			// Answers to our requests. A malformed packet is not a reason to stop.
			_, _ = l.client.HandleInbound(wire[:n], from)
			continue
		}
		if len(data) == 0 {
			continue
		}
		*buf = wire[:copy(wire, data)]
		select {
		case l.in <- buf:
			buf = obfsWirePool.Get().(*[]byte)
		default: // A full queue loses the packet, as a network would.
		}
	}
}

// relayedData finds the peer's packet in what the TURN server has sent: a
// ChannelData message, or a Data indication while no channel is bound. An
// allocation has one peer, and the packet itself is authenticated later.
func relayedData(b []byte) ([]byte, bool) {
	if len(b) >= 4 && b[0]>>6 == 1 {
		size := int(binary.BigEndian.Uint16(b[2:4]))
		if size > len(b)-4 {
			return nil, true
		}
		return b[4 : 4+size], true
	}
	if !stun.IsMessage(b) || binary.BigEndian.Uint16(b) != 0x0017 {
		return nil, false
	}
	for attrs := b[20:]; len(attrs) >= 4; {
		size := int(binary.BigEndian.Uint16(attrs[2:4]))
		if size > len(attrs)-4 {
			break
		}
		if stun.AttrType(binary.BigEndian.Uint16(attrs)) == stun.AttrData {
			return attrs[4 : 4+size], true
		}
		attrs = attrs[min(len(attrs), 4+(size+3)&^3):]
	}
	return nil, true
}

// next waits for a packet. The caller returns the buffer to obfsWirePool.
func (l *relayLink) next() (*[]byte, error) {
	expired := l.readDeadline.Done()
	select {
	case <-expired:
		return nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case buf := <-l.in:
		return buf, nil
	case <-expired:
		return nil, os.ErrDeadlineExceeded
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *relayLink) ReadFrom(p []byte) (int, net.Addr, error) {
	buf, err := l.next()
	if err != nil {
		return 0, nil, err
	}
	defer obfsWirePool.Put(buf)
	return copy(p, *buf), nil, nil
}

func (l *relayLink) SetReadDeadline(t time.Time) error {
	l.readDeadline.Set(t)
	return nil
}

// A write never waits for a deadline: it would cut a TURN-over-TCP frame in two.
func (l *relayLink) SetWriteDeadline(time.Time) error { return nil }
func (l *relayLink) SetDeadline(t time.Time) error    { return l.SetReadDeadline(t) }

// nextRelayPacket reads one packet into a buffer of obfsWirePool.
func nextRelayPacket(relay net.PacketConn) (*[]byte, error) {
	if link, ok := relay.(*relayLink); ok {
		return link.next()
	}
	buf := obfsWirePool.Get().(*[]byte)
	wire := (*buf)[:cap(*buf)]
	n, _, err := relay.ReadFrom(wire)
	if err != nil {
		obfsWirePool.Put(buf)
		return nil, err
	}
	*buf = wire[:n]
	return buf, nil
}

// dtlsRelayConn is the socket DTLS works on: every datagram is wrapped into
// RTP and written to the relay by the goroutine that has made it.
type dtlsRelayConn struct {
	*relayLink
	peer      net.Addr
	sessionID int
	wrapKey   []byte // nil: DTLS goes over the relay as it is
	cfg       *ObfsConfig
	state     *ObfsState
	replay    mediaReplay
	received  atomic.Bool
	sent      atomic.Bool
}

func newDTLSRelayConn(link *relayLink, peer net.Addr, tp *TurnParams, sessionID int) (*dtlsRelayConn, error) {
	c := &dtlsRelayConn{relayLink: link, peer: peer, sessionID: sessionID}
	if len(tp.WrapKey) != wrapKeyLen {
		return c, nil
	}
	var err error
	if c.cfg, err = NewObfsConfig(tp.ObfsMode); err != nil {
		return nil, fmt.Errorf("RTP-obfs config: %w", err)
	}
	if c.state, err = NewObfsState(); err != nil {
		return nil, fmt.Errorf("RTP-obfs state: %w", err)
	}
	c.wrapKey = tp.WrapKey
	return c, nil
}

func (c *dtlsRelayConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		buf, err := c.next()
		if err != nil {
			return 0, nil, err
		}
		n, ok := c.unwrap(*buf, p)
		obfsWirePool.Put(buf)
		if !ok {
			continue
		}
		if c.received.CompareAndSwap(false, true) {
			log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно расшифрован/получен ПЕРВЫЙ пакет от TURN Relay (%d байт)", c.sessionID, n)
		}
		return n, c.peer, nil
	}
}

func (c *dtlsRelayConn) unwrap(wire, p []byte) (int, bool) {
	if c.wrapKey == nil {
		return copy(p, wire), len(wire) <= len(p)
	}
	if !obfsIsRTPPacket(wire) {
		log.Printf("[СЕССИЯ #%d] OBFS unwrap: unexpected packet (n=%d)", c.sessionID, len(wire))
		return 0, false
	}
	n, err := obfsUnwrapPacket(c.wrapKey, wire, p)
	if err != nil {
		log.Printf("[СЕССИЯ #%d] OBFS unwrap: %v (n=%d)", c.sessionID, err, len(wire))
		return 0, false
	}
	return n, c.replay.accept(wire, c.state, c.cfg.Unified)
}

func (c *dtlsRelayConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	out := p
	if c.wrapKey != nil {
		buf := obfsWirePool.Get().(*[]byte)
		defer obfsWirePool.Put(buf)
		wrapped, err := obfsWrapPacketTo(c.wrapKey, p, c.cfg, c.state, *buf)
		if err != nil {
			log.Printf("[СЕССИЯ #%d] OBFS wrap: %v", c.sessionID, err)
			return 0, err
		}
		out = wrapped
	}
	if _, err := c.relayLink.WriteTo(out, c.peer); err != nil {
		return 0, err
	}
	if c.sent.CompareAndSwap(false, true) {
		log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно зашифрован/отправлен ПЕРВЫЙ пакет на TURN Relay (%d байт)", c.sessionID, len(out))
	}
	return len(p), nil
}

// Close leaves the relay to the session: the allocation is released after DTLS.
func (c *dtlsRelayConn) Close() error { return nil }

var errTURNFrame = errors.New("not a TURN frame")

// turnStreamConn cuts TURN messages out of a TCP or TLS stream. Pion's STUNConn
// copies every read twice and lets one frame overrun a small buffer.
type turnStreamConn struct {
	net.Conn
	reader *bufio.Reader
}

func newTURNStreamConn(c net.Conn) *turnStreamConn {
	return &turnStreamConn{Conn: c, reader: bufio.NewReaderSize(c, 8<<10)}
}

// ReadFrom has one caller, relayLink.run: a frame is read to its end.
func (c *turnStreamConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		head, err := c.reader.Peek(4)
		if err != nil {
			return 0, nil, err
		}
		size := int(binary.BigEndian.Uint16(head[2:4]))
		switch head[0] >> 6 {
		case 0:
			size += 20
		case 1:
			size = 4 + (size+3)&^3
		default:
			return 0, nil, errTURNFrame
		}
		if size > len(p) {
			if _, err := c.reader.Discard(size); err != nil {
				return 0, nil, err
			}
			continue
		}
		n, err := io.ReadFull(c.reader, p[:size])
		return n, c.RemoteAddr(), err
	}
}

func (c *turnStreamConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
