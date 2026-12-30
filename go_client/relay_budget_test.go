package main

import (
	"testing"
	"time"
)

func TestRelayBudget(t *testing.T) {
	var b relayBudget
	taken := 0
	for b.covers(1000, 1300) {
		b.spend(1000, 1300)
		taken++
	}
	if taken != relayBudgetDepth/(1300+relayOverhead) {
		t.Fatalf("%d packets in a row", taken)
	}
	for range 100 {
		b.spend(1000, 1300)
	}
	if left := b.left(1000); left != -relayBudgetDepth {
		t.Fatalf("the debt has no end: %d", left)
	}
	if left := b.left(900); left != -relayBudgetDepth {
		t.Fatalf("a clock set back changed the budget: %d", left)
	}
	if left := b.left(1000); left != 100*relayBudgetPerMS-relayBudgetDepth {
		t.Fatalf("after 100 ms: %d", left)
	}
	if left := b.left(3_600_000); left != relayBudgetDepth {
		t.Fatalf("after an hour: %d", left)
	}
}

func TestUplinkBurstIsSpread(t *testing.T) {
	d := &Dispatcher{stats: NewStats(), started: time.Now()}
	for i := range 9 {
		d.workers = append(d.workers, &WorkerSlot{ID: i, SendCh: make(chan []byte, workerSendBuf), PrioCh: make(chan []byte, prioBuf)})
	}
	d.workers[4].suspect.Store(true)
	for range 80 {
		d.dispatchPacket(make([]byte, 1300))
	}
	for i, w := range d.workers {
		n := len(w.SendCh)
		if i == 4 && n != 0 || i != 4 && (n < 1 || n > 13) {
			t.Fatalf("relay %d got %d packets of 80", i, n)
		}
		w.drain()
	}
	// Acknowledgements also move on before a relay's limit.
	for range 400 {
		d.dispatchPacket(make([]byte, 52))
		for _, w := range d.workers {
			w.drain()
		}
	}
	busy := 0
	for i, w := range d.workers {
		if i != 4 && w.budget.left(time.Since(d.started).Milliseconds()+1) < relayBudgetDepth/2 {
			busy++
		}
	}
	if busy < 2 {
		t.Fatalf("400 acknowledgements used %d relays", busy)
	}
}
