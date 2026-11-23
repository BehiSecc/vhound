// Package scan finds virtual hosts by comparing each candidate's response
// with responses for hostnames that cannot exist.
package scan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	// maxRepeat is how many hits may share one response before the rest
	// are treated as another catch-all and suppressed.
	maxRepeat = 5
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

	sem := make(chan struct{}, parallelTargets)
	var wg sync.WaitGroup
loop:
	for _, t := range targets {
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

type candidate struct {
	name   string
	source string
}

func (s *scanner) scanTarget(ctx context.Context, t target.Target) {
	c := newClient(t, &s.cfg.Options, s.dial, s.gate, &s.stats.Requests)
	defer c.close()
	info := TargetInfo{Target: t}

	if err := c.ping(ctx); err != nil {
		if ctx.Err() == nil && s.hooks.Target != nil {
			info.Err = fmt.Errorf("unreachable: %w", err)
			s.hooks.Target(info)
		}
		return
	}

	// What the server returns for its own address, and names it gives away.
	defProbes := s.probe(ctx, c, []string{t.Host, t.Host})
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

	groups := []*group{newGroup("default", defProbes)}
	for _, d := range domains {
		ps := s.probe(ctx, c, randomHosts(probesPerGroup, "."+d))
		groups = append(groups, newGroup("*."+d, ps))
		if s.cfg.Discovery {
			found = appendFound(found, redirectsFound(ps, t)...)
		}
	}
	unknown := s.probe(ctx, c, randomHosts(probesPerGroup, ".com"))
	groups = append(groups, newGroup("unknown", unknown))
	if s.cfg.Discovery {
		found = appendFound(found, redirectsFound(unknown, t)...)
	}

	cands := s.candidates(t, found, domains)
	for _, cd := range cands {
		if wordlist.IsBare(cd.name) {
			groups = append(groups, newGroup("bare", s.probe(ctx, c, randomHosts(probesPerGroup, ""))))
			break
		}
	}
	if ctx.Err() != nil {
		return
	}

	bl := newBaseline(groups)
	info.Domains, info.Found, info.Candidates = domains, found, len(cands)
	for _, g := range groups {
		info.Baselines = append(info.Baselines, g.name+": "+g.summary())
	}
	if len(domains) == 0 {
		info.Notes = append(info.Notes, "no base domain found: words are tried as bare hostnames (set -d)")
	}
	if bl.rejectErr != nil {
		info.Notes = append(info.Notes, "unknown hostnames fail ("+shortErr(bl.rejectErr)+"); hosts that fail count as not found")
	}
	if s.hooks.Target != nil {
		s.hooks.Target(info)
	}

	s.stats.Queued.Add(int64(len(cands)))
	ts := &targetState{clusters: map[uint64]*cluster{}}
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

// probe requests each host once, in parallel.
func (s *scanner) probe(ctx context.Context, c *client, hosts []string) []probe {
	out := make([]probe, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i].host = h
			resp, err := c.Do(ctx, h)
			if err != nil {
				out[i].err = err
				return
			}
			out[i].fp = fingerprint(resp, h)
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
	if t.IsIP() {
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
		if p.fp == nil || p.fp.RawLocation == "" {
			continue
		}
		h := strings.ToLower(locationHost(p.fp.RawLocation))
		if h != "" && h != p.host && h != t.Host {
			out = append(out, Found{Name: h, Source: "redirect"})
		}
	}
	return out
}

// appendFound adds cleaned, previously unseen names.
func appendFound(dst []Found, fs ...Found) []Found {
	for _, f := range fs {
		f.Name = cleanName(f.Name)
		if f.Name == "" {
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

func (s *scanner) check(ctx context.Context, c *client, bl *baseline, ts *targetState, cd candidate) {
	resp, err := c.Do(ctx, cd.name)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if bl.rejectErr != nil {
			s.stats.Filtered.Add(1)
			return
		}
		s.stats.Errors.Add(1)
		if s.hooks.Error != nil {
			s.hooks.Error(c.t, cd.name, err)
		}
		return
	}
	fp := fingerprint(resp, cd.name)
	if s.cfg.FilterCodes[fp.Status] || s.cfg.FilterSizes[fp.Length] {
		s.stats.Filtered.Add(1)
		return
	}
	matched, sim := bl.match(fp)
	if matched {
		s.stats.Filtered.Add(1)
		return
	}
	if !ts.admit(fp.Hash, cd.name) {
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

// targetState groups hits by response so a second catch-all (one the
// random probes did not trigger) cannot flood the output.
type targetState struct {
	mu       sync.Mutex
	clusters map[uint64]*cluster
}

type cluster struct {
	first string
	n     int
}

func (ts *targetState) admit(h uint64, host string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	cl := ts.clusters[h]
	if cl == nil {
		cl = &cluster{first: host}
		ts.clusters[h] = cl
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
	return out
}
