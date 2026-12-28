//go:build relaybench

package main

import (
	"os"
	"time"
)

func openBenchTUN(name string) (*os.File, error) { return createRawTUNFile(name) }

// startScheduler is what downlinkLoop does with a packet.
func startScheduler(pipes []*benchPipe) (send func([]byte), alive func(int), stop func()) {
	router := &rawRouter{sessions: map[string]*rawClientSessions{}}
	workers := make([]*downlinkWorker, len(pipes))
	for i, pipe := range pipes {
		workers[i] = router.register(benchClient, pipe, "bench")
	}
	send = func(pkt []byte) {
		out := getBuf2048()[:len(pkt)]
		copy(out, pkt)
		router.pickDownlinkConn(benchClient, len(pkt)).enqueue(out)
	}
	alive = func(i int) { workers[i].noteRx(time.Now()) }
	stop = func() {
		for _, w := range workers {
			router.unregister(benchClient, w)
		}
	}
	return send, alive, stop
}
