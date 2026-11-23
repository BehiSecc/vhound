package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/BehiSecc/vhound/internal/target"
)

// DefaultUserAgent is sent unless -H overrides it.
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

// Response is the part of an HTTP response vhound compares.
type Response struct {
	Status int
	Header http.Header
	Body   []byte // at most Options.MaxBody bytes
	Size   int    // full body size when known (Content-Length), else len(Body)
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
	t       target.Target
	opts    *Options
	dial    dialFunc
	gate    *gate
	hc      *http.Client
	tr      *http.Transport
	maxBody int64
	reqs    *atomic.Int64
}

func newClient(t target.Target, opts *Options, dial dialFunc, g *gate, reqs *atomic.Int64) *client {
	c := &client{t: t, opts: opts, dial: dial, gate: g, maxBody: opts.MaxBody, reqs: reqs}
	if c.maxBody <= 0 {
		c.maxBody = 1 << 20
	}
	c.tr = &http.Transport{
		// Every connection goes to the target, whatever the URL host is.
		// For HTTPS the URL host is the vhost, so Go sets SNI to it.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dial(ctx, t.Addr())
			if err != nil {
				return nil, &DialError{err}
			}
			return conn, nil
		},
		TLSClientConfig:       tlsConfig(""),
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       30 * time.Second,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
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

// Do requests the configured path with Host (and SNI) set to vhost.
// Failed requests are retried once.
func (c *client) Do(ctx context.Context, vhost string) (*Response, error) {
	if err := c.gate.acquire(ctx); err != nil {
		return nil, err
	}
	defer c.gate.release()
	resp, err := c.do(ctx, vhost)
	if err != nil && ctx.Err() == nil {
		if werr := c.gate.wait(ctx); werr != nil {
			return nil, werr
		}
		resp, err = c.do(ctx, vhost)
	}
	return resp, err
}

func (c *client) do(ctx context.Context, vhost string) (*Response, error) {
	host := c.hostHeader(vhost)
	var u string
	if c.t.Scheme == "https" {
		u = "https://" + host + c.opts.Path
	} else {
		// Plain HTTP shares one connection pool across vhosts.
		u = "http://" + c.t.Addr() + c.opts.Path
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
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: body, Size: size}, nil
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

// gate bounds concurrent requests and paces them to a rate.
type gate struct {
	sem  chan struct{}
	tick *time.Ticker
}

func newGate(concurrency, rate int) *gate {
	if concurrency < 1 {
		concurrency = 1
	}
	g := &gate{sem: make(chan struct{}, concurrency)}
	if rate > 0 {
		g.tick = time.NewTicker(max(time.Second/time.Duration(rate), time.Microsecond))
	}
	return g
}

func (g *gate) acquire(ctx context.Context) error {
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := g.wait(ctx); err != nil {
		<-g.sem
		return err
	}
	return nil
}

func (g *gate) wait(ctx context.Context) error {
	if g.tick == nil {
		return nil
	}
	select {
	case <-g.tick.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gate) release() { <-g.sem }

func (g *gate) stop() {
	if g.tick != nil {
		g.tick.Stop()
	}
}
