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

// A burst must not go to one relay in one piece, and every relay gets its share.
func TestDownlinkBurstIsSpread(t *testing.T) {
	r, workers := testDownlinkWorkers(make([]time.Duration, 9)...)
	got := map[*downlinkWorker]int{}
	var last *downlinkWorker
	row := 0
	for i := range 90 {
		w := r.pickDownlinkConn("10.0.0.2", 1300)
		if w != last {
			last, row = w, 0
		}
		if row++; row*(1300+relayOverhead) > relayBudgetDepth+1390 {
			t.Fatalf("packet %d: %d in a row to one relay", i, row)
		}
		got[w]++
	}
	for i, w := range workers {
		if got[w] < 1 || got[w] > 13 {
			t.Fatalf("relay %d got %d packets of 90", i, got[w])
		}
	}
	// Beyond every budget packets still go out, also to all.
	clear(got)
	for range 9 * 16 * 4 {
		got[r.pickDownlinkConn("10.0.0.2", 1300)]++
	}
	if len(got) != len(workers) {
		t.Fatalf("only %d relays work under overload", len(got))
	}
}
