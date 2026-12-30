//go:build relaybench

package main

import (
	"context"
	"os"
	"sync"
	"time"
)

func openBenchTUN(name string) (*os.File, error) { return openCascadeTUN(name) }

// startScheduler gives packets to the dispatcher as if it had read them from the
// TUN; the workers write as a session does.
func startScheduler(pipes []*benchPipe) (send func([]byte), alive func(int), stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{ctx: ctx, tunFile: netstackPackets{}, stats: NewStats(), started: time.Now()}
	var writers sync.WaitGroup
	for i, pipe := range pipes {
		slot := &WorkerSlot{ID: i, queued: &d.queued, SendCh: make(chan []byte, workerSendBuf), PrioCh: make(chan []byte, prioBuf)}
		d.workers = append(d.workers, slot)
		writers.Go(func() {
			for {
				var pkt []byte
				select {
				case pkt = <-slot.PrioCh:
				default:
					select {
					case <-ctx.Done():
						return
					case pkt = <-slot.PrioCh:
					case pkt = <-slot.SendCh:
						d.queued.Add(-1)
					}
				}
				_, _ = pipe.Write(pkt)
				putPktBuf(pkt)
			}
		})
	}
	return d.dispatchPacket, func(int) {}, func() { cancel(); writers.Wait() }
}
