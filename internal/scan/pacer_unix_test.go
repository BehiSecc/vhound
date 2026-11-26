//go:build unix

package scan

import (
	"context"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func cpuTime(t *testing.T) time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// Many requests waiting for a slow rate must not all wake up for every
// start: that costs CPU in proportion to their number (it used to burn
// most of a core at -c 400 -rate 100). Each waits for its own turn, and
// the rate is still met.
func TestWaitingRequestsDoNotAllWakeForEveryStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		gate *gate
		pace *pacer
	}{
		{"global rate", newGate(400, 100), &pacer{}},
		{"paced target", newGate(400, 0), &pacer{interval: 10 * time.Millisecond}},
	} {
		c := &client{gate: tc.gate, pace: tc.pace}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var starts atomic.Int64
		var wg sync.WaitGroup
		before := cpuTime(t)
		for range 400 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if _, err := c.admit(ctx); err != nil {
						return
					}
					starts.Add(1)
					tc.gate.release()
				}
			}()
		}
		wg.Wait()
		cancel()
		used := cpuTime(t) - before
		if n := starts.Load(); n < 85 || n > 115 {
			t.Errorf("%s: %d starts in 1s at 100/s", tc.name, n)
		}
		if used > 400*time.Millisecond {
			t.Errorf("%s: 400 waiting requests used %v of CPU in 1s", tc.name, used.Round(time.Millisecond))
		}
	}
}
