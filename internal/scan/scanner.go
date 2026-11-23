// Package scan finds virtual hosts by comparing each candidate's response
// with responses for hostnames that cannot exist.
package scan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BehiSecc/vhound/internal/target"
	"github.com/BehiSecc/vhound/internal/wordlist"
)

const (
	probesPerGroup  = 3
	parallelTargets = 4
	parallelPings   = 128
	// maxRepeat is how many hits may share one response before the rest
	// are treated as another catch-all and suppressed.
	maxRepeat = 5
	// maxRetryAfter caps how long a 429/5xx retry waits.
	maxRetryAfter = 10 * time.Second
)

// Options control how requests are made.
type Options struct {
	Timeout  time.Duration
	Proxy    *url.URL
	Headers  http.Header
	Path     string
	HostPort int   // port sent in the Host header; 0 means the target port
	MaxBody  int64 // bytes of body read per response
}

// Config is a full scan configuration.
type Config struct {
	Options
	Words       []string
	Domains     []string // base domains; empty means infer per target
	Concurrency int
	Rate        int // requests per second, 0 = unlimited
	Discovery   bool
	FilterCodes map[int]bool
	FilterSizes map[int]bool
}

// Result is one discovered virtual host.
type Result struct {
	Host       string  `json:"host"`
	Target     string  `json:"target"`
	Status     int     `json:"status"`
	Length     int     `json:"length"`
	Words      int     `json:"words"`
	Lines      int     `json:"lines"`
	Title      string  `json:"title,omitempty"`
	Location   string  `json:"location,omitempty"`
	Server     string  `json:"server,omitempty"`
	Source     string  `json:"source"`
	Similarity float64 `json:"similarity"` // to the closest baseline page
	Hash       string  `json:"hash"`
}

// TargetInfo describes a target once its baseline is known.
type TargetInfo struct {
	Target      target.Target
	Err         error
	Domains     []string
	AutoDomains bool
	Found       []Found
	Candidates  int
	Baselines   []string // "default: 200 4.1KB", "*.corp.htb: 302 → …"
	Notes       []string
}

// Hooks receive scan events. They may be called concurrently.
type Hooks struct {
	Target func(TargetInfo)
	Hit    func(Result)
	Error  func(t target.Target, host string, err error)
	Done   func(t target.Target, notes []string)
}

// Stats are live counters, safe to read during a scan.
type Stats struct {
	Queued, Done, Requests, Hits, Errors, Filtered, Suppressed atomic.Int64
}

type scanner struct {
	cfg   Config
	dial  dialFunc
	gate  *gate
	hooks Hooks
	stats *Stats
}

// Run scans every target and returns when all are done or ctx is cancelled.
func Run(ctx context.Context, cfg Config, targets []target.Target, hooks Hooks, stats *Stats) error {
	if cfg.Path == "" {
		cfg.Path = "/"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	dial, err := newDialer(cfg.Timeout, cfg.Proxy)
	if err != nil {
		return err
	}
	g := newGate(cfg.Concurrency, cfg.Rate)
	defer g.stop()
	s := &scanner{cfg: cfg, dial: dial, gate: g, hooks: hooks, stats: stats}

	alive := s.pingAll(ctx, targets)
	sem := make(chan struct{}, parallelTargets)
	var wg sync.WaitGroup
loop:
	for _, t := range alive {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(t target.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanTarget(ctx, t)
		}(t)
	}
	wg.Wait()
	return nil
}

// pingAll checks TCP reachability of every target in parallel, reports the
// dead ones and returns the live ones in their original order.
func (s *scanner) pingAll(ctx context.Context, targets []target.Target) []target.Target {
	ok := make([]bool, len(targets))
	sem := make(chan struct{}, parallelPings)
	var wg sync.WaitGroup
	for i, t := range targets {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
			defer cancel()
			conn, err := s.dial(pctx, t.Addr())
			if err == nil {
				conn.Close()
				ok[i] = true
				return
			}
			if ctx.Err() == nil && s.hooks.Target != nil {
				s.hooks.Target(TargetInfo{Target: t, Err: fmt.Errorf("unreachable: %w", err)})
			}
		}()
	}
	wg.Wait()
	var out []target.Target
	for i, t := range targets {
		if ok[i] {
			out = append(out, t)
		}
	}
	return out
}

type candidate struct {
	name   string
	source string
}

func (s *scanner) scanTarget(ctx context.Context, t target.Target) {
	c := newClient(t, &s.cfg.Options, s.dial, s.gate, &s.stats.Requests)
	defer func() { c.close() }()
	var notes []string

	// What the server returns for its own address, and names it gives away.
	defProbes := s.probe(ctx, c, []string{t.Host, t.Host})
	if alt := otherScheme(t, defProbes); alt != "" {
		if t.Explicit {
			notes = append(notes, fmt.Sprintf("the port seems to speak %s; try %s://%s", alt, alt, t.Addr()))
		} else {
			c.close()
			t.Scheme = alt
			c = newClient(t, &s.cfg.Options, s.dial, s.gate, &s.stats.Requests)
			defProbes = s.probe(ctx, c, []string{t.Host, t.Host})
			notes = append(notes, "the port speaks "+alt+"; scanning it as "+alt)
		}
	}
	info := TargetInfo{Target: t, Notes: notes}

	var found []Found
	if s.cfg.Discovery {
		found = s.discover(ctx, c, t, defProbes)
	}

	domains := s.cfg.Domains
	switch {
	case len(domains) > 0:
	case !t.IsIP():
		domains = []string{t.Host}
	default:
		domains = inferDomains(found)
		info.AutoDomains = len(domains) > 0
	}

	groups := []*group{newGroup("default", defProbes, domains)}
	for _, d := range domains {
		ps := s.probe(ctx, c, randomHosts(probesPerGroup, "."+d))
		groups = append(groups, newGroup("*."+d, ps, domains))
		if s.cfg.Discovery {
			found = appendFound(found, redirectsFound(ps, t)...)
		}
	}
	unknown := s.probe(ctx, c, randomHosts(probesPerGroup, ".com"))
	groups = append(groups, newGroup("unknown", unknown, domains))
	if s.cfg.Discovery {
		found = appendFound(found, redirectsFound(unknown, t)...)
	}

	cands := s.candidates(t, found, domains)
	for _, cd := range cands {
		if wordlist.IsBare(cd.name) {
			groups = append(groups, newGroup("bare", s.probe(ctx, c, randomHosts(probesPerGroup, "")), domains))
			break
		}
	}
	if ctx.Err() != nil {
		return
	}

	bl := newBaseline(groups, domains)
	info.Domains, info.Found, info.Candidates = domains, found, len(cands)
	for _, g := range groups {
		info.Baselines = append(info.Baselines, g.name+": "+g.summary())
	}
	if len(domains) == 0 {
		info.Notes = append(info.Notes, "no base domain found: words are tried as bare hostnames (set -d)")
	}
	if bl.rejectErr != nil {
		info.Notes = append(info.Notes, "unknown hostnames are refused ("+shortErr(bl.rejectErr)+"); hosts refused the same way count as not found")
	}
	if s.hooks.Target != nil {
		s.hooks.Target(info)
	}

	s.stats.Queued.Add(int64(len(cands)))
	ts := &targetState{clusters: map[clusterKey]*cluster{}}
	jobs := make(chan candidate)
	var wg sync.WaitGroup
	for range min(max(s.cfg.Concurrency, 1), max(len(cands), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cd := range jobs {
				s.check(ctx, c, bl, ts, cd)
				s.stats.Done.Add(1)
			}
		}()
	}
feed:
	for _, cd := range cands {
		select {
		case jobs <- cd:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	if s.hooks.Done != nil {
		s.hooks.Done(t, ts.notes())
	}
}

// otherScheme returns "https" or "http" when the default probes show the
// port speaks the other protocol, or "" otherwise.
func otherScheme(t target.Target, ps []probe) string {
	for _, p := range ps {
		switch {
		case t.Scheme == "http" && p.resp != nil && p.resp.Status == http.StatusBadRequest:
			body := strings.ToLower(string(p.resp.Body))
			if strings.Contains(body, "plain http request was sent to https port") ||
				strings.Contains(body, "speaking plain http to an ssl-enabled server") ||
				strings.Contains(body, "client sent an http request to an https server") ||
				strings.Contains(body, "this combination of host and port requires tls") {
				return "https"
			}
		case t.Scheme == "https" && p.err != nil:
			msg := p.err.Error()
			if strings.Contains(msg, "server gave HTTP response to HTTPS client") ||
				strings.Contains(msg, "first record does not look like a TLS handshake") {
				return "http"
			}
		}
	}
	return ""
}

// probe requests each host once, in parallel.
func (s *scanner) probe(ctx context.Context, c *client, hosts []string) []probe {
	out := make([]probe, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.Do(ctx, h)
			out[i] = probe{host: h, resp: resp, err: err}
		}()
	}
	wg.Wait()
	return out
}

func (s *scanner) discover(ctx context.Context, c *client, t target.Target, def []probe) []Found {
	var found []Found
	found = appendFound(found, redirectsFound(def, t)...)
	if t.Scheme == "https" {
		snis := []string{""}
		if !t.IsIP() {
			snis = append(snis, t.Host)
		}
		snis = append(snis, s.cfg.Domains...)
		for _, sni := range snis[:min(len(snis), 4)] {
			names, err := certNames(ctx, s.dial, t.Addr(), sni)
			if err != nil {
				continue
			}
			for _, n := range names {
				found = appendFound(found, Found{Name: n, Source: "tls"})
			}
		}
	}
	// Reverse DNS would go to the local resolver and bypass the proxy.
	if t.IsIP() && s.cfg.Proxy == nil {
		for _, n := range lookupPTR(ctx, t.Host) {
			found = appendFound(found, Found{Name: n, Source: "ptr"})
		}
	}
	// The target's own address is the default probe, not a candidate.
	out := found[:0]
	for _, f := range found {
		if f.Name != t.Host {
			out = append(out, f)
		}
	}
	return out
}

// redirectsFound collects absolute redirect hosts from probes, skipping
// redirects back to the probed name itself.
func redirectsFound(ps []probe, t target.Target) []Found {
	var out []Found
	for _, p := range ps {
		if p.resp == nil {
			continue
		}
		h := strings.ToLower(locationHost(p.resp.Header.Get("Location")))
		if h != "" && h != p.host && h != t.Host {
			out = append(out, Found{Name: h, Source: "redirect"})
		}
	}
	return out
}

// appendFound adds cleaned, previously unseen names that belong to the
// target rather than to a third party.
func appendFound(dst []Found, fs ...Found) []Found {
	for _, f := range fs {
		f.Name = cleanName(f.Name)
		if f.Name == "" || external(f.Name) {
			continue
		}
		dup := false
		for _, d := range dst {
			if d.Name == f.Name {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, f)
		}
	}
	return dst
}

// candidates lists discovered names first, then wordlist names.
func (s *scanner) candidates(t target.Target, found []Found, domains []string) []candidate {
	var out []candidate
	seen := map[string]bool{t.Host: true}
	add := func(name, source string) {
		if seen[name] {
			return
		}
		if ip := net.ParseIP(name); ip != nil && ip.To4() == nil {
			return // IPv6 literals are not useful Host values
		}
		seen[name] = true
		out = append(out, candidate{name, source})
	}
	for _, f := range found {
		add(f.Name, f.Source)
	}
	for _, h := range wordlist.Expand(s.cfg.Words, domains) {
		add(h, "wordlist")
	}
	return out
}

// transient reports statuses that say "try later" rather than anything
// about the vhost.
func transient(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// retryDelay honors Retry-After (seconds) within [1s, maxRetryAfter].
func retryDelay(r *Response) time.Duration {
	d := time.Second
	if n, err := strconv.Atoi(strings.TrimSpace(r.Header.Get("Retry-After"))); err == nil && n > 0 {
		d = time.Duration(n) * time.Second
	}
	return min(d, maxRetryAfter)
}

func (s *scanner) check(ctx context.Context, c *client, bl *baseline, ts *targetState, cd candidate) {
	resp, err := c.Do(ctx, cd.name)
	if err == nil && transient(resp.Status) && !bl.hasStatus(resp.Status) {
		// Rate limited or overloaded: back off once before judging.
		timer := time.NewTimer(retryDelay(resp))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		resp, err = c.Do(ctx, cd.name)
		if err == nil && transient(resp.Status) && !bl.hasStatus(resp.Status) {
			ts.throttled.Add(1)
			err = &StatusError{Status: resp.Status}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if bl.rejectErr != nil && isRejection(err) {
			s.stats.Filtered.Add(1)
			return
		}
		s.stats.Errors.Add(1)
		if s.hooks.Error != nil {
			s.hooks.Error(c.t, cd.name, err)
		}
		return
	}

	fp := fingerprint(resp, maskSet(cd.name, bl.bases))
	if s.cfg.FilterCodes[fp.Status] || s.cfg.FilterSizes[fp.Length] {
		s.stats.Filtered.Add(1)
		return
	}
	matched, sim := bl.match(fp)
	if !matched && strings.Contains(cd.name, ".") {
		// The page may mention the candidate's name on its own (a link to
		// www.example.com on www.example.com); compare without masking it.
		matched, _ = bl.match(fingerprint(resp, maskSet("", bl.bases)))
	}
	if matched {
		s.stats.Filtered.Add(1)
		return
	}
	// Raw Location: vhosts that each redirect to themselves are distinct.
	if !ts.admit(clusterKey{fp.Status, strings.ToLower(fp.RawLocation), fp.Hash}, cd.name) {
		s.stats.Suppressed.Add(1)
		return
	}
	s.stats.Hits.Add(1)
	if s.hooks.Hit != nil {
		s.hooks.Hit(Result{
			Host:       cd.name,
			Target:     c.t.String(),
			Status:     fp.Status,
			Length:     fp.Length,
			Words:      fp.Words,
			Lines:      fp.Lines,
			Title:      fp.RawTitle,
			Location:   fp.RawLocation,
			Server:     fp.Server,
			Source:     cd.source,
			Similarity: float64(int(sim*1000)) / 1000,
			Hash:       fp.HashString(),
		})
	}
}

// StatusError is a 429/5xx response that persisted after a retry.
type StatusError struct{ Status int }

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d after a retry", e.Status) }

// targetState groups hits by response so a second catch-all (one the
// random probes did not trigger) cannot flood the output.
type targetState struct {
	mu        sync.Mutex
	clusters  map[clusterKey]*cluster
	throttled atomic.Int64
}

// clusterKey identifies "the same response": real vhosts that share a
// stock body (nginx's 301 page) but redirect to different places differ.
type clusterKey struct {
	status   int
	location string
	hash     uint64
}

type cluster struct {
	first string
	n     int
}

func (ts *targetState) admit(k clusterKey, host string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	cl := ts.clusters[k]
	if cl == nil {
		cl = &cluster{first: host}
		ts.clusters[k] = cl
	}
	cl.n++
	return cl.n <= maxRepeat
}

func (ts *targetState) notes() []string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var out []string
	for _, cl := range ts.clusters {
		if cl.n > maxRepeat {
			out = append(out, fmt.Sprintf("hid %d more hosts returning the same page as %s (likely a wildcard)", cl.n-maxRepeat, cl.first))
		}
	}
	if n := ts.throttled.Load(); n > 0 {
		out = append(out, fmt.Sprintf("%d hosts still got 429/5xx after a retry and were skipped; results may be incomplete (try -rate)", n))
	}
	return out
}
