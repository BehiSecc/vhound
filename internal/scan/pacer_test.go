package scan

import (
	"context"
	"testing"
	"time"
)

// sender admits requests the way client.Do does and reports the epoch
// each one was sent in.
func sender(g *gate, p *pacer) func(context.Context) (int, error) {
	c := &client{gate: g, pace: p}
	return func(ctx context.Context) (int, error) {
		epoch, err := c.admit(ctx)
		if err == nil {
			g.release()
		}
		return epoch, err
	}
}

func epochOf(p *pacer) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.epoch
}

func intervalOf(p *pacer) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.interval
}

func TestPacerSlowsDownOnEvidence(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	// Strong evidence slows down at once. With one request sent there is
	// no rate to halve, so the fallback is used.
	p := &pacer{}
	send := sender(newGate(1, 0), p)
	epoch, _ := send(ctx)
	p.throttled(now, 0, epoch, true)
	if intervalOf(p) != firstSlowInterval {
		t.Fatalf("first slow-down: interval %v", intervalOf(p))
	}
	// More throttled answers from the same epoch change nothing.
	p.throttled(now, 0, epoch, true)
	if intervalOf(p) != firstSlowInterval {
		t.Error("stale evidence slowed the pacer again")
	}
	if r, ok := p.confirm(); !ok || r != float64(time.Second)/float64(firstSlowInterval) {
		t.Errorf("confirm: %v %v", r, ok)
	}
	next, _ := send(ctx)
	if next == epoch {
		t.Error("epoch did not advance")
	}
	p.throttled(now, 0, next, true)
	if intervalOf(p) != 2*firstSlowInterval {
		t.Errorf("second slow-down: interval %v", intervalOf(p))
	}

	// Ordinary evidence needs several answers close together: one stray
	// 503 must not slow the scan, nor two that are far apart.
	p = &pacer{}
	p.throttled(now, 0, 0, false)
	p.throttled(now, 0, 0, false)
	if intervalOf(p) != 0 {
		t.Error("two throttled answers slowed the pacer")
	}
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	if intervalOf(p) != 0 {
		t.Error("old evidence was counted")
	}
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	if intervalOf(p) == 0 {
		t.Error("three throttled answers in a row did not slow the pacer")
	}

	// With enough requests sent, the first slow-down halves the real rate.
	p = &pacer{}
	send = sender(newGate(1, 0), p)
	for range 6 {
		send(ctx)
		time.Sleep(2 * time.Millisecond) // about 500 requests/s
	}
	p.throttled(now, 0, 0, true)
	if r := float64(time.Second) / float64(intervalOf(p)); r < 100 || r > 400 {
		t.Errorf("slowed from ~500 requests/s to %.0f, want about half", r)
	}

	// A slow-down that turns out not to be throttling is undone, however
	// many steps it took.
	p = &pacer{}
	p.throttled(now, 0, 0, true)
	p.throttled(now, 0, 1, true)
	p.resume()
	if intervalOf(p) != 0 {
		t.Errorf("resume left interval %v", intervalOf(p))
	}
	if _, ok := p.confirm(); ok {
		t.Error("confirm after resume reported a slow-down")
	}
}

// A request that is already waiting for its turn must still honour a pause
// that begins meanwhile, and must carry the epoch it is really sent in.
// Otherwise the requests queued behind a slow pacer keep hitting a target
// that just asked for a break, and their answers are thrown away as stale.
func TestPacerPauseAppliesToWaitingRequests(t *testing.T) {
	ctx := context.Background()
	p := &pacer{interval: 30 * time.Millisecond}
	send := sender(newGate(4, 0), p)
	send(ctx) // the next start is 30ms away

	type result struct {
		epoch int
		took  time.Duration
	}
	done := make(chan result)
	start := time.Now()
	go func() {
		e, _ := send(ctx)
		done <- result{e, time.Since(start)}
	}()
	time.Sleep(5 * time.Millisecond)
	p.throttled(time.Now(), 200*time.Millisecond, epochOf(p), true)

	r := <-done
	if r.took < 190*time.Millisecond {
		t.Errorf("a waiting request started %v after the pause began, ignoring it", r.took.Round(time.Millisecond))
	}
	if r.epoch != epochOf(p) {
		t.Errorf("the request carries epoch %d, but it was sent in epoch %d", r.epoch, epochOf(p))
	}
}

// Undoing a slow-down lifts the pause that came with it, also for requests
// that are already waiting for it to end.
func TestPacerResumeLiftsThePause(t *testing.T) {
	ctx := context.Background()
	p := &pacer{}
	send := sender(newGate(4, 0), p)
	send(ctx)
	p.throttled(time.Now(), 400*time.Millisecond, epochOf(p), true)

	done := make(chan time.Duration)
	start := time.Now()
	go func() {
		send(ctx)
		done <- time.Since(start)
	}()
	time.Sleep(20 * time.Millisecond)
	p.resume() // it was not throttling after all
	if d := <-done; d > 200*time.Millisecond {
		t.Errorf("the waiting request still took %v after resume", d.Round(time.Millisecond))
	}
	start = time.Now()
	send(ctx)
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("after resume the next request still waited %v", d.Round(time.Millisecond))
	}
}

func TestPacerWaitHonoursCancellation(t *testing.T) {
	p := &pacer{}
	send := sender(newGate(1, 0), p)
	p.throttled(time.Now(), time.Hour, 0, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := send(ctx); err == nil {
		t.Error("a paused request ignored its cancelled context")
	}
}

// A waiting request holds no concurrency slot, so a paused target does not
// starve the others.
func TestPausedTargetHoldsNoSlot(t *testing.T) {
	g := newGate(1, 0) // one slot for everyone
	paused, free := &pacer{}, &pacer{}
	paused.throttled(time.Now(), time.Hour, 0, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sender(g, paused)(ctx) // waits out the pause

	time.Sleep(20 * time.Millisecond)
	fast, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, err := sender(g, free)(fast); err != nil {
		t.Errorf("another target could not send while one was paused: %v", err)
	}
}

func TestGateRate(t *testing.T) {
	ctx := context.Background()
	send := sender(newGate(4, 200), &pacer{}) // one every 5ms
	start := time.Now()
	for range 11 {
		send(ctx)
	}
	if d := time.Since(start); d < 45*time.Millisecond || d > 150*time.Millisecond {
		t.Errorf("11 requests at 200/s took %v, want about 50ms", d.Round(time.Millisecond))
	}

	// A rate too high to space out simply means no limit.
	send = sender(newGate(1, 2_000_000_000), &pacer{})
	start = time.Now()
	for range 100 {
		send(ctx)
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("an effectively unlimited rate took %v for 100 requests", d)
	}
}

// Nearly every candidate matches the baseline with its name masked; the
// second, unmasked fingerprint is only worth computing when that fails.
func TestJudgeFingerprintsOnceWhenItMatches(t *testing.T) {
	bl := newBaseline([]string{"corp.htb"})
	bl.addGroup("*.corp.htb", "corp.htb", true, []probe{
		{host: "k3x9q2.corp.htb", resp: resp(200, "default page")},
		{host: "p0z7m1.corp.htb", resp: resp(200, "default page")},
	})
	if fps, known := bl.judge("corp.htb", resp(200, "default page"), "www.corp.htb"); !known || len(fps) != 1 {
		t.Errorf("matching page: known %v, %d fingerprints, want true and 1", known, len(fps))
	}
	if fps, known := bl.judge("corp.htb", resp(200, "<title>Dev</title> dev tools"), "dev.corp.htb"); known || len(fps) != 2 {
		t.Errorf("distinct page: known %v, %d fingerprints, want false and 2", known, len(fps))
	}
	if fps, known := bl.judge(keyBare, resp(200, "<title>Intra</title>"), "intranet"); known || len(fps) != 1 {
		t.Errorf("bare name: known %v, %d fingerprints, want false and 1", known, len(fps))
	}
	// A page that links to the candidate's own name only matches unmasked.
	page := `default page <a href="http://www.corp.htb/">home</a>`
	bl = newBaseline([]string{"other.org"})
	bl.addGroup("unknown", keyUnknown, true, []probe{
		{host: "k3x9q2.com", resp: resp(200, page)},
		{host: "p0z7m1.com", resp: resp(200, page)},
	})
	if fps, known := bl.judge("corp.htb", resp(200, page), "www.corp.htb"); !known || len(fps) != 2 {
		t.Errorf("page naming the candidate: known %v, %d fingerprints, want true and 2", known, len(fps))
	}
}
