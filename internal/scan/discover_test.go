package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestPermute(t *testing.T) {
	bases := []string{"corp.htb"}
	got := permute("portal-prod.corp.htb", bases)
	for _, want := range []string{"portal-dev.corp.htb", "portal-staging.corp.htb", "portal-uat.corp.htb", "portal.corp.htb"} {
		if !slices.Contains(got, want) {
			t.Errorf("swap: %s missing from %v", want, got)
		}
	}
	if slices.Contains(got, "portal-prod.corp.htb") {
		t.Error("swap returned the name itself")
	}

	got = permute("portal.corp.htb", bases)
	for _, want := range []string{"portal-dev.corp.htb", "dev-portal.corp.htb", "staging.portal.corp.htb"} {
		if !slices.Contains(got, want) {
			t.Errorf("add: %s missing from %v", want, got)
		}
	}

	// Only the leftmost label changes; deeper labels are kept.
	if got := permute("api.dev.corp.htb", bases); !slices.Contains(got, "api-test.dev.corp.htb") {
		t.Errorf("nested: %v", got)
	}
	if got := permute("corp.htb", bases); got != nil {
		t.Errorf("apex was permuted: %v", got)
	}
	if got := permute("www.other.org", bases); got != nil {
		t.Errorf("foreign name was permuted: %v", got)
	}
}

func TestHarvest(t *testing.T) {
	r := resp(200, `<a href="http://git.corp.htb/x">a</a> <script src="//cdn.corp.htb/a.js"></script>
		<img src='https://Static.Example.com/i.png'> // comment.with.dots is not a URL`)
	r.Header.Add("Set-Cookie", "sid=1; Domain=.corp.htb; Path=/")
	r.Header.Set("Access-Control-Allow-Origin", "https://app.corp.htb")
	r.Header.Set("Content-Security-Policy", "default-src 'self' https://api.corp.htb *.assets.corp.htb; img-src data:")

	strong, weak := harvest(r)
	if len(strong) != 2 || strong[0] != (Found{".corp.htb", "cookie"}) || strong[1] != (Found{"app.corp.htb", "cors"}) {
		t.Errorf("strong = %v", strong)
	}
	var names []string
	for _, f := range weak {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	want := []string{"api.corp.htb", "assets.corp.htb", "cdn.corp.htb", "git.corp.htb", "static.example.com"}
	if !slices.Equal(names, want) {
		t.Errorf("weak = %v, want %v", names, want)
	}
}

func TestInternalName(t *testing.T) {
	for name, want := range map[string]bool{
		"portal.corp.htb": true, "dc01.corp.local": true, "www.example.com": false,
		"foo.github.io": false, "localhost": false,
	} {
		if got := internalName(name); got != want {
			t.Errorf("internalName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestInferDomains(t *testing.T) {
	got := inferDomains([]Found{
		{"static.example.com", "page"}, // linked third party: ignored
		{"portal.corp.htb", "page"},    // internal TLD: the target's own
		{"shop.acme.co.uk", "cookie"},  // cookie domain describes the site
		{"login.microsoftonline.com", "redirect"},
		{"host-1-2-3-4.isp.net", "ptr"},
	})
	if want := []string{"acme.co.uk", "corp.htb"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com": "example.com", "a.b.example.co.uk": "example.co.uk",
		"portal.corp.htb": "corp.htb", "intranet": "intranet",
	} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSiblingKey(t *testing.T) {
	for in, want := range map[string]string{
		"api.dev.corp.htb": "dev.corp.htb", "dev.corp.htb": "corp.htb", "corp.htb": "htb",
		"intranet": keyBare, "127.0.0.1": keyIP,
	} {
		if got := siblingKey(in); got != want {
			t.Errorf("siblingKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestErrKind(t *testing.T) {
	for want, err := range map[string]error{
		"dial":    &DialError{errors.New("connection refused")},
		"status":  &StatusError{Status: 429},
		"timeout": fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
		"reject":  errors.New("EOF"),
	} {
		if got := errKind(err); got != want {
			t.Errorf("errKind(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestHeaderSignature(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("Date", "now")
	h.Set("X-Request-Id", "abc")
	h.Set("CF-Ray", "123")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Add("Set-Cookie", "B=2; Path=/")
	h.Add("Set-Cookie", "a=1")
	names, values, cookies := headerSignature(h, nil)
	if names != "content-type,server" {
		t.Errorf("names = %q", names)
	}
	if values != "nginx\n\n\ntext/html" {
		t.Errorf("values = %q", values)
	}
	if cookies != "a,b" {
		t.Errorf("cookies = %q", cookies)
	}
}

func TestPacer(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	rate := func(p *pacer) float64 {
		if p.interval == 0 {
			return 0
		}
		return float64(time.Second) / float64(p.interval)
	}

	// Strong evidence slows down at once. With one request sent there is
	// no rate to halve, so the fallback is used.
	p := &pacer{}
	epoch, _ := p.wait(ctx)
	p.throttled(now, 0, epoch, true)
	if p.interval != firstSlowInterval {
		t.Fatalf("first slow-down: interval %v", p.interval)
	}
	// More throttled answers from the same epoch change nothing.
	p.throttled(now, 0, epoch, true)
	if p.interval != firstSlowInterval {
		t.Error("stale evidence slowed the pacer again")
	}
	if r, ok := p.confirm(); !ok || r != rate(p) {
		t.Errorf("confirm: %v %v", r, ok)
	}
	next, _ := p.wait(ctx)
	if next == epoch {
		t.Error("epoch did not advance")
	}
	p.throttled(now, 0, next, true)
	if p.interval != 2*firstSlowInterval {
		t.Errorf("second slow-down: interval %v", p.interval)
	}

	// Ordinary evidence needs several answers close together: one stray
	// 503 must not slow the scan, nor two that are far apart.
	p = &pacer{}
	p.throttled(now, 0, 0, false)
	p.throttled(now, 0, 0, false)
	if p.interval != 0 {
		t.Error("two throttled answers slowed the pacer")
	}
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	if p.interval != 0 {
		t.Error("old evidence was counted")
	}
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	p.throttled(now.Add(2*evidenceWindow), 0, 0, false)
	if p.interval == 0 {
		t.Error("three throttled answers in a row did not slow the pacer")
	}

	// With enough requests sent, the first slow-down halves the real rate.
	p = &pacer{}
	for range 6 {
		p.wait(ctx)
		time.Sleep(2 * time.Millisecond) // about 500 requests/s
	}
	p.throttled(now, 0, 0, true)
	if r := rate(p); r < 100 || r > 400 {
		t.Errorf("slowed from ~500 requests/s to %.0f, want about half", r)
	}

	// A slow-down that turns out not to be throttling is undone, however
	// many steps it took.
	p = &pacer{}
	p.throttled(now, 0, 0, true)
	p.throttled(now, 0, 1, true)
	p.resume()
	if p.interval != 0 {
		t.Errorf("resume left interval %v", p.interval)
	}
	if _, ok := p.confirm(); ok {
		t.Error("confirm after resume reported a slow-down")
	}

	// Requests wait for the pause to end, and honour cancellation.
	p = &pacer{}
	start := time.Now()
	p.throttled(start, 30*time.Millisecond, 0, true)
	p.wait(ctx)
	if d := time.Since(start); d < 25*time.Millisecond {
		t.Errorf("wait returned after %v, before the pause ended", d)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	p.throttled(time.Now(), time.Hour, p.epoch, true)
	if _, err := p.wait(cctx); err == nil {
		t.Error("wait ignored a cancelled context")
	}
}
