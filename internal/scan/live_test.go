package scan

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fastBackoff shortens every wait of the throttling logic for a test.
func fastBackoff(t *testing.T) {
	b, first, most := backoff, firstSlowInterval, maxSlowInterval
	backoff, firstSlowInterval, maxSlowInterval = 10*time.Millisecond, time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { backoff, firstSlowInterval, maxSlowInterval = b, first, most })
}

func numbered(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func hasNote(notes []string, part string) bool {
	return slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, part) })
}

// The catch-all page changes over time (a clock, a counter). Probes taken
// at the start must not turn every later candidate into a hit.
func TestScanCatchAllThatChangesOverTime(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tick := n.Add(1) / 40
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"timestamp":"2026-11-23T08:%02d:%02d","status":404,"error":"Not Found","path":"/"}`, tick/60, tick%60)
	}))
	defer srv.Close()

	words := append(numbered("w", 400), "dev")
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("%d hits, want only dev.corp.test: %v", len(got), got)
	}
}

// The server starts answering every unknown host with a block page.
func TestScanServerStartsBlocking(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 60 {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "<title>Access denied</title> Your request was blocked. Incident %d.", n.Load())
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: numbered("w", 200), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if len(c.hits) != 0 {
		t.Errorf("block pages reported as vhosts: %v", c.hosts())
	}
	if !hasNote(c.notes, "started returning 403") {
		t.Errorf("no note about the change: %v", c.notes)
	}
}

// A wildcard below a real vhost is reported once, not once per word.
func TestScanNestedWildcard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := hostOnly(r); h == "dev.corp.test" || strings.HasSuffix(h, ".dev.corp.test") {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	// Deeper names come first, so the wildcard is first met two levels
	// down and still has to be reported at its top level.
	c := run(t, Config{
		Words: []string{"a.b.dev", "x.b.dev", "y.c.dev", "www", "dev", "www.dev", "api.dev", "mail.dev",
			"admin.dev", "x.dev", "y.dev", "z.q.r.dev"},
		Domains:     []string{"corp.test"},
		Concurrency: 1,
	}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"*.dev.corp.test", "dev.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, h := range c.hits {
		if h.Host == "*.dev.corp.test" && h.Source != "wildcard" {
			t.Errorf("wildcard source = %q", h.Source)
		}
	}
	if len(c.notes) != 0 {
		t.Errorf("unexpected notes %v", c.notes)
	}
}

// limited answers 503 unless requests are at least gap apart, like nginx
// limit_req without a burst.
func limited(gap time.Duration, next http.Handler) http.Handler {
	var mu sync.Mutex
	var last time.Time
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		now := time.Now()
		ok := now.Sub(last) >= gap
		if ok {
			last = now
		}
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, "<title>503 Service Temporarily Unavailable</title>")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A rate-limited server slows the scan down; its 503s are neither taken
// as the answer for unknown hosts nor reported.
func TestScanRateLimitedServer(t *testing.T) {
	fastBackoff(t)
	srv := httptest.NewServer(limited(3*time.Millisecond, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	})))
	defer srv.Close()

	words := append(numbered("w", 60), "dev")
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}, Concurrency: 20}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v, want only dev.corp.test (errors %v, notes %v)", got, c.errs, c.notes)
	}
	if !hasNote(c.notes, "rate limited") {
		t.Errorf("no rate-limit note: %v", c.notes)
	}
	if len(c.infos) != 1 || hasNote(c.infos[0].Baselines, "503") {
		t.Errorf("503 became part of the baseline: %+v", c.infos)
	}
}

// A server that answers 429 for good is abandoned instead of retried for
// hours, and nothing is reported.
func TestScanRateLimitedForGood(t *testing.T) {
	fastBackoff(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 15 {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "slow down")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: numbered("w", 200), Domains: []string{"corp.test"}, Concurrency: 20}, serverTarget(t, srv.URL))
	if len(c.hits) != 0 {
		t.Errorf("rate-limited responses reported as hits: %v", c.hosts())
	}
	if !hasNote(c.notes, "stopped after") || !hasNote(c.notes, "429") {
		t.Errorf("notes %v", c.notes)
	}
	if n.Load() > 120 {
		t.Errorf("%d requests sent to a server that had stopped answering", n.Load())
	}
}

// 503 can be the server's normal answer for unknown hosts (a proxy with no
// backend for them). That is a baseline, not throttling.
func TestScanSteady503ForUnknownHosts(t *testing.T) {
	fastBackoff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOnly(r); {
		case h == "dev.corp.test":
			fmt.Fprint(w, "<title>Dev</title> dev tools")
		case net.ParseIP(h) != nil:
			fmt.Fprint(w, "default page")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, "<h1>503 Service Unavailable</h1> No server is available to handle this request.")
		}
	}))
	defer srv.Close()

	words := append(numbered("w", 40), "dev")
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v (errors %v)", got, c.errs)
	}
	if hasNote(c.notes, "rate limited") {
		t.Errorf("a steady 503 was treated as rate limiting: %v", c.notes)
	}
	if !hasNote(c.infos[0].Notes, "HTTP 503") {
		t.Errorf("no note about the 503 baseline: %v", c.infos[0].Notes)
	}
}

// A vhost whose backend is down answers 502 while everything else is
// fine: that is a finding, not throttling.
func TestScanVhostWithDeadBackend(t *testing.T) {
	fastBackoff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "api.corp.test" {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<title>502 Bad Gateway</title>")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: append(numbered("w", 20), "api"), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"api.corp.test"}) || c.hits[0].Status != 502 {
		t.Fatalf("hits %+v", c.hits)
	}
	if hasNote(c.notes, "rate limited") {
		t.Errorf("one failing vhost slowed the scan: %v", c.notes)
	}
}

// Same status and body as the default page, but its own cookie and
// software header.
func TestScanVhostThatDiffersOnlyInHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "billing.corp.test" {
			w.Header().Set("Set-Cookie", "BILLINGSESSID=abc; Path=/")
			w.Header().Set("X-Powered-By", "Express")
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<title>403 Forbidden</title> forbidden")
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"billing", "www", "mail"}, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"billing.corp.test"}) {
		t.Fatalf("hits %v", got)
	}
	if c.hits[0].Diff != "headers" {
		t.Errorf("diff = %q, want headers", c.hits[0].Diff)
	}
}

// tlsOnly accepts TLS and silently drops anything else, as HAProxy, IIS
// and Envoy do with plain HTTP on a TLS port.
type tlsOnly struct{ net.Listener }

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (l tlsOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		br := bufio.NewReader(c)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if b, err := br.Peek(1); err != nil || b[0] != 0x16 {
			c.Close()
			continue
		}
		c.SetReadDeadline(time.Time{})
		return peeked{c, br}, nil
	}
}

func TestScanSwitchesToHTTPSWhenPlainHTTPIsDropped(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t, "corp.test")}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	})}
	go srv.Serve(tls.NewListener(tlsOnly{inner}, cfg))
	defer srv.Close()

	tg := serverTarget(t, inner.Addr().String()) // scheme guessed from the port: http
	if tg.Scheme != "http" {
		t.Fatalf("setup: scheme %s", tg.Scheme)
	}
	c := run(t, Config{Words: []string{"dev", "www"}, Domains: []string{"corp.test"}}, tg)
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v, infos %+v", got, c.infos)
	}
	if c.infos[0].Target.Scheme != "https" {
		t.Errorf("target not switched: %+v", c.infos[0].Target)
	}
}

// The target stops answering in the middle of a scan.
func TestScanStopsWhenTargetDies(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 50 {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: numbered("w", 2000), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if !hasNote(c.notes, "stopped after") || !hasNote(c.notes, "stopped responding") {
		t.Errorf("notes %v", c.notes)
	}
	if n.Load() > 600 {
		t.Errorf("%d requests sent to a dead target", n.Load())
	}
}

// Full hostnames from -hosts are tried as they are, whatever domain the
// target reveals.
func TestScanHostsAreTriedVerbatim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "corp.test":
			fmt.Fprint(w, "<title>Corp</title> main site")
		case "intra.other.test":
			fmt.Fprint(w, "<title>Intra</title> intranet")
		default:
			http.Redirect(w, r, "http://corp.test/", http.StatusFound)
		}
	}))
	defer srv.Close()

	c := run(t, Config{Hosts: []string{"intra.other.test", "nothing.other.test"}, Discovery: true}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"corp.test", "intra.other.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, h := range c.hits {
		if h.Host == "intra.other.test" && h.Source != "hosts" {
			t.Errorf("source = %q", h.Source)
		}
	}
}

// Names a hit gives away (links, its environment twins) are scanned too.
func TestScanLearnsFromHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "portal.corp.test":
			fmt.Fprint(w, `<title>Portal</title> <a href="http://git.corp.test/">code</a> <a href="https://twitter.com/corp">news</a>`)
		case "git.corp.test":
			fmt.Fprint(w, "<title>Git</title> repositories")
		case "portal-uat.corp.test":
			fmt.Fprint(w, "<title>Portal UAT</title> acceptance")
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"portal", "www"}, Domains: []string{"corp.test"}, Discovery: true}, serverTarget(t, srv.URL))
	want := []string{"git.corp.test", "portal-uat.corp.test", "portal.corp.test"}
	if got := c.hosts(); !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	sources := map[string]string{}
	for _, h := range c.hits {
		sources[h.Host] = h.Source
	}
	if sources["git.corp.test"] != "page" || sources["portal-uat.corp.test"] != "permutation" {
		t.Errorf("sources %v", sources)
	}
}

// With a fixed SNI only the Host header changes between requests.
func TestScanFixedSNI(t *testing.T) {
	for _, sni := range []string{"front.test", SNINone} {
		var mu sync.Mutex
		seen := map[string]bool{}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[r.TLS.ServerName] = true
			mu.Unlock()
			if hostOnly(r) == "dev.corp.test" {
				fmt.Fprint(w, "<title>Dev</title> dev tools")
				return
			}
			fmt.Fprint(w, "default page")
		}))
		srv.StartTLS()

		c := run(t, Config{Words: []string{"dev", "www"}, Domains: []string{"corp.test"}, Options: Options{SNI: sni}}, serverTarget(t, srv.URL))
		srv.Close()
		if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
			t.Fatalf("sni %q: hits %v (errors %v)", sni, got, c.errs)
		}
		want := sni
		if sni == SNINone {
			want = ""
		}
		if len(seen) != 1 || !seen[want] {
			t.Errorf("sni %q: server saw SNIs %v", sni, seen)
		}
	}
}

// A hostname target is resolved once and pinned to that address.
func TestScanPinsHostnameTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.localhost" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := run(t, Config{Words: []string{"dev", "www"}}, serverTarget(t, "http://localhost:"+port))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.localhost"}) {
		t.Fatalf("hits %v, infos %+v", got, c.infos)
	}
	if ip := c.infos[0].Target.IP; ip != "127.0.0.1" {
		t.Errorf("pinned to %q, want 127.0.0.1", ip)
	}
}

// With no domain from redirects or certificates, an internal name linked
// from the default page gives the domain away.
func TestScanInfersDomainFromPageLinks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "portal.corp.test":
			fmt.Fprint(w, "<title>Portal</title> employee portal")
		case "dev.corp.test":
			fmt.Fprint(w, "<title>Dev</title> dev tools")
		default:
			fmt.Fprint(w, `<title>It works</title> <a href="http://portal.corp.test/">portal</a> <script src="https://cdn.jsdelivr.net/x.js"></script>`)
		}
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"dev", "www"}, Discovery: true}, serverTarget(t, srv.URL))
	if len(c.infos) != 1 || !slices.Equal(c.infos[0].Domains, []string{"corp.test"}) {
		t.Fatalf("domains %+v", c.infos)
	}
	if got, want := c.hosts(), []string{"dev.corp.test", "portal.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, f := range c.infos[0].Found {
		if strings.Contains(f.Name, "jsdelivr") {
			t.Errorf("third-party link kept as a candidate: %v", f)
		}
	}
}

// A wildcard whose backend is down answers 502 for every name below it,
// on an otherwise healthy server. That is one finding, not throttling.
func TestScanWildcardSubtreeAnswering502(t *testing.T) {
	fastBackoff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(hostOnly(r), ".dev.corp.test") {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<title>502 Bad Gateway</title>")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	words := numbered("w", 100)
	for i := range 60 {
		words = append(words, fmt.Sprintf("s%d.dev", i))
	}
	c := run(t, Config{Words: append(words, numbered("z", 100)...), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"*.dev.corp.test"}) || c.hits[0].Status != 502 {
		t.Fatalf("hits %+v, want the wildcard with status 502 (errors %v)", c.hits, c.errs)
	}
	if len(c.errs) != 0 || len(c.notes) != 0 {
		t.Errorf("a healthy server was treated as throttling: errors %v, notes %v", c.errs, c.notes)
	}
}

// drop closes the connection without an answer, like nginx "return 444".
func drop(w http.ResponseWriter) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		conn.Close()
	}
}

// The server refuses unrelated names but answers names under the domain.
// When it then starts refusing everything, that is a block, not a long
// run of unknown hosts.
func TestScanRefusalOfOtherNamesDoesNotHideABlock(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r)
		if n.Add(1) > 100 || !(strings.HasSuffix(h, ".corp.test") || net.ParseIP(h) != nil) {
			drop(w)
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: numbered("w", 2000), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if !hasNote(c.notes, "stopped after") {
		t.Errorf("the block went unnoticed: notes %v, %d errors", c.notes, len(c.errs))
	}
	if n.Load() > 700 {
		t.Errorf("%d requests sent after the target started refusing everything", n.Load())
	}
}

// Every unknown name is refused, so a block cannot be told from unknown
// names by the refusals alone: a host that did answer is checked now and
// then.
func TestScanChecksAKnownHostWhileNamesAreRefused(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r)
		switch {
		case n.Add(1) > 300:
			drop(w)
		case h == "dev.corp.test":
			fmt.Fprint(w, "<title>Dev</title> dev tools")
		case net.ParseIP(h) != nil:
			fmt.Fprint(w, "default page")
		default:
			drop(w)
		}
	}))
	defer srv.Close()

	words := append([]string{"dev"}, numbered("w", 3000)...)
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v", got)
	}
	if !hasNote(c.notes, "stopped after") {
		t.Errorf("the block went unnoticed: notes %v", c.notes)
	}
	if n.Load() > 1200 {
		t.Errorf("%d requests sent; the scan should have stopped soon after request 300", n.Load())
	}
}

// Guessed twins of many discovered names must not use up the room for
// names that hits give away.
func TestScanTwinsDoNotCrowdOutLearnedNames(t *testing.T) {
	sans := []string{"corp.test"}
	for i := range 40 {
		sans = append(sans, fmt.Sprintf("svc%d.corp.test", i))
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "portal.corp.test":
			fmt.Fprint(w, `<title>Portal</title> <a href="https://git.corp.test/">code</a>`)
		case "git.corp.test":
			fmt.Fprint(w, "<title>Git</title> repositories")
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testCert(t, sans...)}}
	srv.StartTLS()
	defer srv.Close()

	c := run(t, Config{Words: []string{"portal"}, Discovery: true, Options: Options{SNI: SNINone}}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"git.corp.test", "portal.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
}

// Vhosts that share the default body but each set their own cookie are
// separate findings, not one repeated page.
func TestScanHeaderOnlyVhostsAreNotClustered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if label, _, _ := strings.Cut(hostOnly(r), "."); strings.HasPrefix(label, "app") {
			w.Header().Set("Set-Cookie", strings.ToUpper(label)+"SESSID=1; Path=/")
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<title>403 Forbidden</title> forbidden")
	}))
	defer srv.Close()

	c := run(t, Config{Words: append(numbered("app", 8), "www"), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if len(c.hits) != 8 || len(c.notes) != 0 {
		t.Errorf("%d hits, notes %v; want 8 hits and no notes", len(c.hits), c.notes)
	}
}

// One 5xx answer while the baseline is built is waited out; it must not
// slow down the whole scan.
func TestScanStray5xxDuringSetup(t *testing.T) {
	fastBackoff(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	c := run(t, Config{Words: append(numbered("w", 50), "dev"), Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v", got)
	}
	if len(c.notes) != 0 || hasNote(c.infos[0].Baselines, "503") {
		t.Errorf("a stray 503 changed the scan: notes %v, baselines %v", c.notes, c.infos[0].Baselines)
	}
}
