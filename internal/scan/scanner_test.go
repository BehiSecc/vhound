package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BehiSecc/vhound/internal/target"
)

type collected struct {
	mu    sync.Mutex
	hits  []Result
	infos []TargetInfo
	notes []string
	errs  []string
}

func (c *collected) hooks() Hooks {
	return Hooks{
		Target: func(i TargetInfo) { c.mu.Lock(); c.infos = append(c.infos, i); c.mu.Unlock() },
		Hit:    func(r Result) { c.mu.Lock(); c.hits = append(c.hits, r); c.mu.Unlock() },
		Error: func(_ target.Target, h string, err error) {
			c.mu.Lock()
			c.errs = append(c.errs, h+": "+err.Error())
			c.mu.Unlock()
		},
		Done: func(_ target.Target, n []string) { c.mu.Lock(); c.notes = append(c.notes, n...); c.mu.Unlock() },
	}
}

func (c *collected) hosts() []string {
	var out []string
	for _, h := range c.hits {
		out = append(out, h.Host)
	}
	slices.Sort(out)
	return out
}

func serverTarget(t *testing.T, rawURL string) target.Target {
	t.Helper()
	ts, err := target.Parse(rawURL, nil)
	if err != nil || len(ts) != 1 {
		t.Fatalf("parse %s: %v", rawURL, err)
	}
	return ts[0]
}

func run(t *testing.T, cfg Config, tg target.Target) *collected {
	t.Helper()
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = 10
	}
	c := &collected{}
	var st Stats
	if err := Run(context.Background(), cfg, []target.Target{tg}, c.hooks(), &st); err != nil {
		t.Fatal(err)
	}
	return c
}

func hostOnly(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		return h
	}
	return r.Host
}

// parked is a catch-all that echoes the host and adds a random token.
func parked(w http.ResponseWriter, host string) {
	fmt.Fprintf(w, "<html><title>Welcome</title><body><h1>Welcome to %s</h1><p>This domain is parked. "+
		"Request id %x. Contact the administrator to configure a site for this name. "+
		"Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor.</p></body></html>", host, mrand.Uint64())
}

func TestScanFindsVhostsBehindDynamicCatchAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOnly(r); h {
		case "dev.corp.test":
			fmt.Fprint(w, "<html><title>Dev Portal</title><body>internal dev tools, build status, deploy queue</body></html>")
		case "admin.corp.test":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "api.corp.test":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"route not found"}`)
		default: // includes static.corp.test, www.corp.test, corp.test
			parked(w, h)
		}
	}))
	defer srv.Close()

	c := run(t, Config{
		Words:   []string{"dev", "admin", "api", "static", "www", "mail", "nothing"},
		Domains: []string{"corp.test"},
	}, serverTarget(t, srv.URL))

	want := []string{"admin.corp.test", "api.corp.test", "dev.corp.test"}
	if got := c.hosts(); !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v (errors %v)", got, want, c.errs)
	}
	for _, h := range c.hits {
		if h.Host == "admin.corp.test" && (h.Status != 302 || h.Location != "/login") {
			t.Errorf("admin hit = %+v", h)
		}
		if h.Host == "dev.corp.test" && h.Title != "Dev Portal" {
			t.Errorf("dev title = %q", h.Title)
		}
	}
}

func TestScanTinyDynamicCatchAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r)
		label, _, _ := strings.Cut(h, ".")
		if h == "billing.corp.test" {
			fmt.Fprint(w, `{"status":"ok","service":"billing","version":"2.4.1"}`)
			return
		}
		fmt.Fprintf(w, `{"error":"unknown tenant","tenant":"%s","rid":"%x"}`, label, mrand.Uint32())
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"billing", "dev", "shop", "a", "www"}, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"billing.corp.test"}) {
		t.Fatalf("hits %v", got)
	}
}

// A catch-all whose text contains candidate words ("site", "server") must
// not turn those candidates into hits.
func TestScanCatchAllMentioningCandidateWords(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r)
		if h == "dev.corp.test" || h == "dev" {
			fmt.Fprint(w, "<title>Dev</title> developer tools")
			return
		}
		fmt.Fprintf(w, "<html><title>Welcome</title><h1>Welcome to %s</h1><p>This site is not configured yet. "+
			"Request %x. Ask the administrator to add a server block for this name.</p></html>", h, mrand.Uint64())
	}))
	defer srv.Close()
	words := []string{"site", "administrator", "server", "welcome", "request", "dev"}

	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Errorf("with domain: hits %v", got)
	}
	c = run(t, Config{Words: words}, serverTarget(t, srv.URL)) // bare names
	if got := c.hosts(); !slices.Equal(got, []string{"dev"}) {
		t.Errorf("bare names: hits %v", got)
	}
}

func TestScanHTTPSUsesSNIAndDiscoversCertNames(t *testing.T) {
	var mu sync.Mutex
	mismatch := ""
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sni, h := r.TLS.ServerName, hostOnly(r)
		if sni != "" && sni != h {
			mu.Lock()
			mismatch = sni + " vs " + h
			mu.Unlock()
		}
		switch sni { // route on SNI only, like many TLS terminators
		case "secure.corp.test":
			fmt.Fprint(w, "<title>Secure</title> payroll exports and audit logs")
		case "portal.corp.test":
			fmt.Fprint(w, "<title>Portal</title> employee self service")
		default:
			parked(w, h)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testCert(t, "corp.test", "*.corp.test", "portal.corp.test")}}
	srv.StartTLS()
	defer srv.Close()

	c := run(t, Config{Words: []string{"secure", "www", "dev"}, Discovery: true}, serverTarget(t, srv.URL))
	if mismatch != "" {
		t.Errorf("SNI and Host differ: %s", mismatch)
	}
	if len(c.infos) != 1 || !slices.Equal(c.infos[0].Domains, []string{"corp.test"}) || !c.infos[0].AutoDomains {
		t.Fatalf("domains not inferred from certificate: %+v", c.infos)
	}
	want := []string{"portal.corp.test", "secure.corp.test"}
	if got := c.hosts(); !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, h := range c.hits {
		if h.Host == "portal.corp.test" && h.Source != "tls" {
			t.Errorf("portal source = %q, want tls", h.Source)
		}
	}
}

func TestScanFollowsDefaultRedirectToDomain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "corp.test":
			fmt.Fprint(w, "<title>Corp</title> welcome to corp, the main site")
		case "dev.corp.test":
			fmt.Fprint(w, "<title>Dev</title> developer sandbox")
		default:
			http.Redirect(w, r, "http://corp.test/", http.StatusFound)
		}
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"dev", "www", "mail"}, Discovery: true}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"corp.test", "dev.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, h := range c.hits {
		if h.Host == "corp.test" && h.Source != "redirect" {
			t.Errorf("corp.test source = %q", h.Source)
		}
	}
}

func TestScanHostPort(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host] = true
		mu.Unlock()
		fmt.Fprint(w, "same")
	}))
	defer srv.Close()
	tg := serverTarget(t, srv.URL)

	run(t, Config{Words: []string{"dev"}, Domains: []string{"corp.test"}}, tg)
	if !seen["dev.corp.test:"+strconv.Itoa(tg.Port)] {
		t.Errorf("Host header without -host-port lacks the target port: %v", seen)
	}
	run(t, Config{Words: []string{"dev"}, Domains: []string{"corp.test"}, Options: Options{HostPort: 80}}, tg)
	if !seen["dev.corp.test"] {
		t.Errorf("Host header with -host-port 80 should have no port: %v", seen)
	}
}

func TestScanSuppressesRepeatedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(hostOnly(r), "-wild") {
			fmt.Fprint(w, "<title>Wild</title> second catch-all for one naming pattern")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	var words []string
	for i := range 8 {
		words = append(words, fmt.Sprintf("w%d-wild", i))
	}
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if len(c.hits) != maxRepeat {
		t.Errorf("%d hits, want %d", len(c.hits), maxRepeat)
	}
	if len(c.notes) != 1 || !strings.Contains(c.notes[0], "hid 3 more hosts") {
		t.Errorf("notes %v", c.notes)
	}
}

func TestScanUnreachableTarget(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	c := run(t, Config{Words: []string{"dev"}, Domains: []string{"corp.test"}, Options: Options{Timeout: time.Second}}, serverTarget(t, "http://"+addr))
	if len(c.infos) != 1 || c.infos[0].Err == nil {
		t.Fatalf("want one unreachable target, got %+v", c.infos)
	}
}

// A static site that mentions its own domain must not report the apex or
// names it links to.
func TestScanStaticSiteMentioningDomain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, `<html><title>Corp</title><a href="https://www.corp.test/">home</a> mail webmaster@corp.test</html>`)
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"www", "dev", "mail"}, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.corp.test"}) {
		t.Fatalf("hits %v", got)
	}
}

// Real vhosts that share a stock redirect body but point elsewhere are all
// reported.
func TestScanSameBodyDifferentRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := hostOnly(r)
		if strings.HasPrefix(h, "app") {
			w.Header().Set("Location", "https://"+h+"/")
			w.WriteHeader(http.StatusMovedPermanently)
			fmt.Fprint(w, "<html><head><title>301 Moved Permanently</title></head><body><center><h1>301 Moved Permanently</h1></center><hr><center>nginx</center></body></html>")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	defer srv.Close()

	var words []string
	for i := range 10 {
		words = append(words, fmt.Sprintf("app%d", i))
	}
	c := run(t, Config{Words: words, Domains: []string{"corp.test"}}, serverTarget(t, srv.URL))
	if len(c.hits) != 10 || len(c.notes) != 0 {
		t.Errorf("%d hits, notes %v; want 10 hits and no notes", len(c.hits), c.notes)
	}
}

// A TLS port whose scheme was guessed as http is rescanned as https.
func TestScanSwitchesToHTTPS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev tools")
			return
		}
		fmt.Fprint(w, "default page")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // plain-HTTP probes log handshake errors
	srv.StartTLS()
	defer srv.Close()

	tg := serverTarget(t, strings.TrimPrefix(srv.URL, "https://")) // scheme guessed from port: http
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

// An SSO redirect to an identity provider is not the target's domain.
func TestScanIgnoresExternalRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://login.microsoftonline.com/common/oauth2/authorize", http.StatusFound)
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"dev"}, Discovery: true}, serverTarget(t, srv.URL))
	if len(c.infos) != 1 || len(c.infos[0].Domains) != 0 {
		t.Fatalf("infos %+v", c.infos)
	}
	for _, f := range c.infos[0].Found {
		if strings.Contains(f.Name, "microsoftonline") {
			t.Errorf("external name kept: %v", f)
		}
	}
}

func testCert(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestRetryDelay(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	for _, tt := range []struct {
		retryAfter, date string
		want             time.Duration
	}{
		{"", "", backoff},
		{"5", "", 5 * time.Second},
		{"0", "", backoff},
		{"-5", "", backoff},
		{"soon", "", backoff},
		{"9223372037", "", maxRetryAfter}, // overflowed to a negative delay
		{"99999999999999999999", "", maxRetryAfter},
		{date(3 * time.Second), date(0), 3 * time.Second},
		{date(time.Hour), date(0), maxRetryAfter},
		{date(-time.Minute), date(0), backoff},
		// The server's clock is an hour behind ours; its Date header wins.
		{date(-time.Hour + 4*time.Second), date(-time.Hour), 4 * time.Second},
		{date(2 * time.Second), "", 2 * time.Second}, // no Date: arrival time
	} {
		r := &Response{Header: http.Header{}, at: now}
		if tt.retryAfter != "" {
			r.Header.Set("Retry-After", tt.retryAfter)
		}
		if tt.date != "" {
			r.Header.Set("Date", tt.date)
		}
		if got := retryDelay(r); got != tt.want {
			t.Errorf("Retry-After %q, Date %q: got %v, want %v", tt.retryAfter, tt.date, got, tt.want)
		}
	}
}
