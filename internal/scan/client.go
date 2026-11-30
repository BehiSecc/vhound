package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/BehiSecc/vhound/internal/target"
)

// DefaultUserAgent is sent unless -H overrides it.
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

// SNINone as Options.SNI sends no SNI at all.
const SNINone = "none"

// maxHeaderBytes caps the response headers read, as browsers do, so a
// hostile target cannot make every response cost megabytes.
const maxHeaderBytes = 256 << 10

// Response is the part of an HTTP response vhound compares.
type Response struct {
	Status int
	Header http.Header
	Body   []byte            // at most Options.MaxBody bytes
	Size   int               // full body size when known (Content-Length), else len(Body)
	Cert   *x509.Certificate // leaf certificate on HTTPS

	at    time.Time // when the response arrived
	epoch int       // pacer epoch the request was sent in
}

// dialFunc dials a TCP address, possibly through a proxy.
type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

// DialError marks a failure to open a TCP connection to the target.
type DialError struct{ Err error }

func (e *DialError) Error() string { return e.Err.Error() }
func (e *DialError) Unwrap() error { return e.Err }

func newDialer(timeout time.Duration, proxyURL *url.URL) (dialFunc, error) {
	direct := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if proxyURL == nil {
		return func(ctx context.Context, addr string) (net.Conn, error) {
			return direct.DialContext(ctx, "tcp", addr)
		}, nil
	}
	switch proxyURL.Scheme {
	case "socks5", "socks5h":
		d, err := proxy.FromURL(proxyURL, direct)
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("socks proxy dialer does not support contexts")
		}
		return func(ctx context.Context, addr string) (net.Conn, error) {
			return cd.DialContext(ctx, "tcp", addr)
		}, nil
	case "http", "https":
		return func(ctx context.Context, addr string) (net.Conn, error) {
			return dialConnect(ctx, direct, proxyURL, addr)
		}, nil
	}
	return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
}

// dialConnect opens a tunnel to addr with an HTTP CONNECT request, so the
// proxy reaches the target IP no matter which Host header is sent inside.
func dialConnect(ctx context.Context, d *net.Dialer, p *url.URL, addr string) (net.Conn, error) {
	paddr := p.Host
	if p.Port() == "" {
		port := "8080"
		if p.Scheme == "https" {
			port = "443"
		}
		paddr = net.JoinHostPort(p.Hostname(), port)
	}
	conn, err := d.DialContext(ctx, "tcp", paddr)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	// Abort the handshake as soon as ctx ends, not only at the deadline.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if p.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: p.Hostname()})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy tls: %w", err)
		}
		conn = tc
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(d.Timeout))
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if u := p.User; u != nil {
		pass, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)) + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy: CONNECT %s: %s", addr, resp.Status)
	}
	if br.Buffered() > 0 {
		conn.Close()
		return nil, fmt.Errorf("proxy: unexpected data after CONNECT response")
	}
	if !stop() { // ctx ended and the conn is already closed
		return nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// tlsConfig accepts any certificate and old protocol versions: the scanner
// needs to talk to whatever the target runs, not to verify it.
func tlsConfig(sni string) *tls.Config {
	var suites []uint16
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	return &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // scanner must reach any server
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	}
}

// client sends requests for many virtual hosts to one target.
type client struct {
	t        target.Target
	opts     *Options
	dial     dialFunc
	gate     *gate
	pace     *pacer
	hc       *http.Client
	tr       *http.Transport
	maxBody  int64
	reqs     *atomic.Int64
	fixedSNI bool // HTTPS with one SNI for every request (Options.SNI)
}

func newClient(t target.Target, opts *Options, dial dialFunc, g *gate, reqs *atomic.Int64) *client {
	c := &client{t: t, opts: opts, dial: dial, gate: g, pace: &pacer{}, maxBody: opts.MaxBody, reqs: reqs}
	if c.maxBody <= 0 {
		c.maxBody = 1 << 20
	}
	https := t.Scheme == "https"
	c.fixedSNI = https && opts.SNI != ""
	dialTarget := func(ctx context.Context) (net.Conn, error) {
		conn, err := dial(ctx, t.Addr())
		if err != nil {
			return nil, &DialError{err}
		}
		return conn, nil
	}
	c.tr = &http.Transport{
		// Every connection goes to the target, whatever the URL host is.
		// For HTTPS the URL host is the vhost, so Go sets SNI to it.
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return dialTarget(ctx) },
		TLSClientConfig:        tlsConfig(""),
		TLSHandshakeTimeout:    opts.Timeout,
		ResponseHeaderTimeout:  opts.Timeout,
		MaxResponseHeaderBytes: maxHeaderBytes,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    64,
		IdleConnTimeout:        30 * time.Second,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
		// With one SNI per vhost a connection is never reused, so close it
		// instead of leaving hundreds idle on the target.
		DisableKeepAlives: https && !c.fixedSNI,
	}
	if c.fixedSNI {
		sni := opts.SNI
		if sni == SNINone {
			sni = ""
		}
		c.tr.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialTarget(ctx)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(conn, tlsConfig(sni))
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return tc, nil
		}
	}
	c.hc = &http.Client{
		Transport:     c.tr,
		Timeout:       opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

func (c *client) close() { c.tr.CloseIdleConnections() }

// hostHeader returns the Host header for vhost, adding the port when it is
// not the scheme default.
func (c *client) hostHeader(vhost string) string {
	port := c.opts.HostPort
	if port == 0 {
		port = c.t.Port
	}
	if strings.Contains(vhost, ":") { // IPv6 literal
		vhost = "[" + vhost + "]"
	}
	if port == target.DefaultPort(c.t.Scheme) {
		return vhost
	}
	return vhost + ":" + strconv.Itoa(port)
}

// Do requests the configured path once with Host (and SNI) set to vhost.
func (c *client) Do(ctx context.Context, vhost string) (*Response, error) {
	epoch, err := c.admit(ctx)
	if err != nil {
		return nil, err
	}
	defer c.gate.release()
	resp, err := c.do(ctx, vhost)
	if err != nil {
		return nil, err
	}
	resp.at, resp.epoch = time.Now(), epoch
	return resp, nil
}

// DoRetry is Do with one retry for failed requests.
func (c *client) DoRetry(ctx context.Context, vhost string) (*Response, error) {
	resp, err := c.Do(ctx, vhost)
	if err != nil && ctx.Err() == nil {
		resp, err = c.Do(ctx, vhost)
	}
	return resp, err
}

func (c *client) do(ctx context.Context, vhost string) (*Response, error) {
	host := c.hostHeader(vhost)
	var u string
	if c.t.Scheme == "https" && !c.fixedSNI {
		u = "https://" + host + c.opts.Path
	} else {
		// Plain HTTP and fixed-SNI HTTPS share one connection pool across
		// vhosts; only the Host header changes.
		u = c.t.Scheme + "://" + c.t.Addr() + c.opts.Path
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	c.reqs.Add(1)
	req.Header.Set("User-Agent", DefaultUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	for k, vs := range c.opts.Headers {
		req.Header[k] = vs
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, unwrapURLError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody))
	if err != nil {
		return nil, unwrapURLError(err)
	}
	size := len(body)
	if resp.ContentLength > int64(size) {
		size = int(resp.ContentLength)
	}
	out := &Response{Status: resp.StatusCode, Header: resp.Header, Body: body, Size: size}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		out.Cert = resp.TLS.PeerCertificates[0]
	}
	return out, nil
}

// unwrapURLError drops the "Get "https://...": " prefix, which repeats the
// vhost the caller already knows.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// gate bounds concurrent requests across all targets and holds the global
// request rate (-rate).
type gate struct {
	sem chan struct{}

	mu       sync.Mutex
	interval time.Duration // spacing for -rate; 0 = unlimited
	next     time.Time     // earliest start of the next request
}

func newGate(concurrency, rate int) *gate {
	if concurrency < 1 {
		concurrency = 1
	}
	g := &gate{sem: make(chan struct{}, concurrency)}
	if rate > 0 {
		g.interval = time.Second / time.Duration(rate)
	}
	return g
}

func (g *gate) acquire(ctx context.Context) error {
	select {
	case g.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gate) release() { <-g.sem }

// admit blocks until a request to the target may start: a concurrency slot
// is free, the global rate allows it, and the target's pacer is neither
// paused nor still spacing requests out. It returns the pacer epoch the
// request belongs to; the caller releases the slot.
//
// A start is only claimed at the moment the request can go out, and a
// waiting request holds no slot. So a throttled target does not keep slots
// from the others, and a pause or slow-down that begins while a request
// waits still applies to it.
//
// The requests of one target wait in line: only the one at the front
// watches the clock, and the next takes over once that one has started.
// If every waiting request woke up for every start, the cost would grow
// with their number.
func (c *client) admit(ctx context.Context) (int, error) {
	front := c.pace.line()
	select {
	case front <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	defer func() { <-front }()
	for {
		if err := c.gate.acquire(ctx); err != nil {
			return 0, err
		}
		epoch, wait, changed := claim(c.gate, c.pace)
		if wait <= 0 {
			return epoch, nil
		}
		c.gate.release()
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-changed: // the pacer's deadlines moved earlier
			t.Stop()
		case <-ctx.Done():
			t.Stop()
			return 0, ctx.Err()
		}
	}
}

// How many intervals a rate may fall behind and still catch up. The global
// rate is an average the user asked for, so a few late starts are made up
// for. A target's pacer keeps requests apart for the server's sake, so it
// never sends two closer together than it has to.
const (
	gateCatchUp  = 8
	pacerCatchUp = 1
)

// cadence returns when the request after one that was due at due, and
// starts now, may start. A request always starts a little after it was
// due; counting from when it was due keeps the average rate at the one
// asked for instead of letting that delay add up. Once more than catchUp
// intervals behind, the count starts afresh, so idle time is not made up
// for with a burst. Without an interval there is nothing to wait for.
func cadence(due, now time.Time, interval time.Duration, catchUp int) time.Time {
	if interval <= 0 {
		return time.Time{}
	}
	if due.Before(now.Add(-time.Duration(catchUp) * interval)) {
		due = now
	}
	return due.Add(interval)
}

// claim takes the next request start if both the global rate and the
// target's pacer allow one now. Otherwise it returns how long to wait, and
// a channel that is closed when the pacer's deadlines move earlier.
func claim(g *gate, p *pacer) (epoch int, wait time.Duration, changed <-chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	at := g.next
	if p.next.After(at) {
		at = p.next
	}
	if p.pausedUntil.After(at) {
		at = p.pausedUntil
	}
	if at.After(now) {
		if p.changed == nil {
			p.changed = make(chan struct{})
		}
		return 0, at.Sub(now), p.changed
	}
	g.next = cadence(g.next, now, g.interval, gateCatchUp)
	due := p.next
	if p.pausedUntil.After(due) {
		due = p.pausedUntil
	}
	p.next = cadence(due, now, p.interval, pacerCatchUp)
	p.last = now
	p.recent[p.starts%len(p.recent)] = now
	p.starts++
	return p.epoch, 0, nil
}

// Limits of the request spacing a pacer chooses when a target asks the
// scan to slow down. Variables so tests can shorten them.
var (
	// firstSlowInterval is used when the very first request is throttled,
	// so there is no rate to halve yet.
	firstSlowInterval = 50 * time.Millisecond
	maxSlowInterval   = 2 * time.Second
)

// One 429/5xx answer among concurrent requests can be jitter or a single
// broken host. The scan slows down once evidenceNeeded of them arrive
// within evidenceWindow.
const (
	evidenceNeeded = 3
	evidenceWindow = 5 * time.Second
)

// pacer slows requests to one target after it signals overload (429/5xx).
// It is separate from the global gate so that one rate-limited target does
// not hold back the others.
//
// Requests claim their start through client.admit, at the moment they go
// out. The epoch a request carries is therefore the one it was really sent
// in, and next and pausedUntil apply to every request not yet sent.
type pacer struct {
	mu          sync.Mutex
	interval    time.Duration // 0 = no extra pacing
	next        time.Time     // earliest start of the next request
	pausedUntil time.Time
	epoch       int           // bumped on every slow-down
	pending     bool          // the latest slow-downs are not confirmed yet
	saved       time.Duration // interval before the unconfirmed slow-downs
	savedPause  time.Time     // pausedUntil before the unconfirmed slow-downs
	evidence    int           // throttled answers in the current epoch
	evidenceAt  time.Time     // when the first of them arrived

	// changed is closed when next or pausedUntil move earlier, to wake the
	// requests waiting for them. Created on demand.
	changed chan struct{}

	// front is held by the one request that is waiting for the next
	// start; the others queue up to take it. Created on demand.
	front chan struct{}

	last   time.Time    // latest request start
	recent [8]time.Time // ring of request starts, to measure the rate
	starts int
}

// line returns the channel requests queue on for their turn at the front.
func (p *pacer) line() chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.front == nil {
		p.front = make(chan struct{}, 1)
	}
	return p.front
}

// throttled records a 429/5xx answer that arrived at the given time for a
// request sent in epoch. On strong evidence, or once enough such answers
// came close together, the target is taken to be throttling: every request
// waits for delay, and the rate is halved so that the requests released
// then do not arrive as one burst again (the first time from the rate the
// scan was really sending at, later from the paced rate). Answers to
// requests sent before the last slow-down are ignored, so one burst counts
// once. The slow-down is provisional until confirm or resume. It reports
// whether this call slowed the scan down.
func (p *pacer) throttled(at time.Time, delay time.Duration, epoch int, strong bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if epoch != p.epoch {
		return false
	}
	if p.evidence == 0 || at.Sub(p.evidenceAt) > evidenceWindow {
		p.evidence, p.evidenceAt = 0, at
	}
	p.evidence++
	if !strong && p.evidence < evidenceNeeded {
		return false
	}
	p.evidence = 0
	p.epoch++
	if !p.pending {
		p.pending, p.saved, p.savedPause = true, p.interval, p.pausedUntil
	}
	if until := at.Add(delay); until.After(p.pausedUntil) {
		p.pausedUntil = until
	}
	switch {
	case p.interval > 0:
		p.interval = min(p.interval*2, maxSlowInterval)
	case p.sendRate() > 0:
		p.interval = min(time.Duration(2*float64(time.Second)/p.sendRate()), maxSlowInterval)
	default:
		p.interval = firstSlowInterval
	}
	// Space the next request from the latest one with the new interval.
	if next := p.last.Add(p.interval); next.After(p.next) {
		p.next = next
	}
	return true
}

// confirm keeps the provisional slow-down: the answer went away after
// waiting, so the target was throttling. It returns the rate now in force.
func (p *pacer) confirm() (float64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pending || p.interval == 0 {
		return 0, false
	}
	p.pending = false
	return float64(time.Second) / float64(p.interval), true
}

// resume undoes the provisional slow-down: the answer turned out to be the
// steady one of that host or of the server, not throttling. The pause and
// the spacing it brought are lifted too, and waiting requests are woken.
func (p *pacer) resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.pending {
		return
	}
	p.pending, p.interval, p.pausedUntil = false, p.saved, p.savedPause
	p.next = time.Time{}
	if p.interval > 0 {
		p.next = p.last.Add(p.interval)
	}
	if p.changed != nil {
		close(p.changed)
		p.changed = nil
	}
}

// sendRate returns the recent rate of request starts per second, or 0 when
// too few were sent to tell. The caller holds p.mu.
func (p *pacer) sendRate() float64 {
	n := min(p.starts, len(p.recent))
	if n < 2 {
		return 0
	}
	oldest := p.recent[0]
	if p.starts > len(p.recent) {
		oldest = p.recent[p.starts%len(p.recent)]
	}
	span := p.last.Sub(oldest)
	if span <= 0 {
		return 0
	}
	return float64(n-1) / span.Seconds()
}
