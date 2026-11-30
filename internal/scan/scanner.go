// Package scan finds virtual hosts by comparing each candidate's response
// with responses for hostnames that cannot exist.
package scan

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BehiSecc/vhound/internal/target"
	"github.com/BehiSecc/vhound/internal/wordlist"
)

const (
	probesPerGroup  = 3 // random names per group when a scan starts
	confirmProbes   = 3 // fresh random siblings requested before a hit is reported
	parallelTargets = 4
	parallelPings   = 128
	// maxRepeat is how many hits may share one response before the rest
	// are treated as another catch-all and suppressed.
	maxRepeat = 5
	// maxRetryAfter caps how long one back-off waits.
	maxRetryAfter = 10 * time.Second
	// recoverTries is how often a host answering 429/5xx is asked again.
	recoverTries = 3
	// breakerLimit is how many requests in a row may fail unexpectedly
	// before the target's health is checked.
	breakerLimit = 30
	// giveUpLimit is how many hosts in a row may stay throttled through
	// every retry before the target is abandoned.
	giveUpLimit = 3
	// localRounds is how often a name must fail while an unrelated control
	// name succeeds before its 5xx answer is taken as its own. Throttling
	// fails requests by timing, not by name, and does not keep that up.
	localRounds = 4
	// canaryEvery is how many refused hosts pass between checks that a
	// host which did answer still does. A refusal looks the same whether
	// the name is unknown or the target started refusing everything.
	canaryEvery = 200
	// maxExtras bounds the names learned from hits, per target, and
	// maxTwins the environment twins guessed for known names. Separate, so
	// guesses cannot crowd out names the target actually gave away.
	maxExtras = 1000
	maxTwins  = 500
)

// Options control how requests are made.
type Options struct {
	Timeout  time.Duration
	Proxy    *url.URL
	Headers  http.Header
	Path     string
	HostPort int    // port sent in the Host header; 0 means the target port
	MaxBody  int64  // bytes of body read per response
	SNI      string // HTTPS: "" sends each candidate as SNI, SNINone none, else this name
}

// Config is a full scan configuration.
type Config struct {
	Options
	Words       []string // expanded with the base domains
	Hosts       []string // full hostnames, tried as they are
	Domains     []string // base domains; empty means infer per target
	Concurrency int
	Rate        int // requests per second, 0 = unlimited
	Discovery   bool
	FilterCodes map[int]bool
	FilterSizes map[int]bool
}

// Result is one discovered virtual host.
type Result struct {
	Host     string `json:"host"`
	Target   string `json:"target"`
	Status   int    `json:"status"`
	Length   int    `json:"length"`
	Words    int    `json:"words"`
	Lines    int    `json:"lines"`
	Title    string `json:"title,omitempty"`
	Location string `json:"location,omitempty"`
	Server   string `json:"server,omitempty"`
	// Source is where the name came from: wordlist, hosts, tls, ptr,
	// redirect, cookie, cors, page, permutation or wildcard.
	Source string `json:"source"`
	// Diff is how the response differs from the closest page for unknown
	// hosts: status, redirect, headers, title, body or refused.
	Diff       string  `json:"diff"`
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

// StatusError is a 429/5xx answer that would not go away.
type StatusError struct{ Status int }

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d after retries", e.Status) }

type scanner struct {
	cfg      Config
	list     *wordlist.List
	dial     dialFunc
	gate     *gate
	hooks    Hooks
	stats    *Stats
	resolved map[string]int // hostname -> number of addresses it has
}

// Run scans every target and returns when all are done or ctx is cancelled.
func Run(ctx context.Context, cfg Config, targets []target.Target, hooks Hooks, stats *Stats) error {
	if cfg.Path == "" {
		cfg.Path = "/"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	cfg.Domains = unique(cfg.Domains)
	dial, err := newDialer(cfg.Timeout, cfg.Proxy)
	if err != nil {
		return err
	}
	g := newGate(cfg.Concurrency, cfg.Rate)
	s := &scanner{cfg: cfg, dial: dial, gate: g, hooks: hooks, stats: stats, resolved: map[string]int{}}
	if len(cfg.Words) > 0 {
		s.list = wordlist.Compile(cfg.Words)
		s.cfg.Words = nil // the compiled list shares the strings; drop the slice
	}

	alive := s.pingAll(ctx, s.resolve(ctx, targets))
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

func unique(in []string) []string {
	var out []string
	for _, v := range in {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// resolve pins every hostname target to one address, so that all requests
// of a scan reach the same server even when the name has several. Behind
// a proxy the proxy resolves names, so nothing is pinned.
func (s *scanner) resolve(ctx context.Context, targets []target.Target) []target.Target {
	if s.cfg.Proxy != nil {
		return targets
	}
	type result struct {
		ip  string
		err error
	}
	cache := map[string]result{}
	var out []target.Target
	for _, t := range targets {
		if t.IsIP() {
			out = append(out, t)
			continue
		}
		r, ok := cache[t.Host]
		if !ok {
			rctx, cancel := context.WithTimeout(ctx, discoverTimeout)
			addrs, err := net.DefaultResolver.LookupIPAddr(rctx, t.Host)
			cancel()
			r.err = err
			for _, a := range addrs {
				if r.ip == "" || (a.IP.To4() != nil && net.ParseIP(r.ip).To4() == nil) {
					r.ip = a.IP.String() // first address, preferring IPv4
				}
			}
			if r.err == nil && r.ip == "" {
				r.err = fmt.Errorf("no addresses for %s", t.Host)
			}
			cache[t.Host] = r
			s.resolved[t.Host] = len(addrs)
		}
		if r.err != nil {
			if ctx.Err() == nil && s.hooks.Target != nil {
				s.hooks.Target(TargetInfo{Target: t, Err: fmt.Errorf("cannot resolve: %w", r.err)})
			}
			continue
		}
		t.IP = r.ip
		out = append(out, t)
	}
	return out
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

func (s *scanner) scanTarget(parent context.Context, t target.Target) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	c := newClient(t, &s.cfg.Options, s.dial, s.gate, &s.stats.Requests)
	defer func() { c.close() }()
	ts := newTargetState(cancel)
	var notes []string
	if n := s.resolved[t.Host]; n > 1 {
		notes = append(notes, fmt.Sprintf("%s has %d addresses; scanning %s only", t.Host, n, t.IP))
	}

	// What the target answers for the name it was given, and the names it
	// gives away.
	self := s.askSelf(ctx, c, ts, t)
	if alt := s.otherScheme(ctx, t, self); alt != "" {
		if t.Explicit {
			notes = append(notes, fmt.Sprintf("the port seems to speak %s; try %s://%s", alt, alt, net.JoinHostPort(t.Host, strconv.Itoa(t.Port))))
		} else {
			c.close()
			t.Scheme = alt
			c = newClient(t, &s.cfg.Options, s.dial, s.gate, &s.stats.Requests)
			self = s.askSelf(ctx, c, ts, t)
			notes = append(notes, "the port speaks "+alt+"; scanning it as "+alt)
		}
	}
	info := TargetInfo{Target: t, Notes: notes}

	var found []Found
	if s.cfg.Discovery {
		found = s.discover(ctx, t, self)
	}
	domains := s.cfg.Domains
	switch {
	case len(domains) > 0:
	case !t.IsIP():
		domains = []string{registrable(t.Host)}
	default:
		domains = inferDomains(found)
		info.AutoDomains = len(domains) > 0
	}
	found = keepOwn(found, domains)

	// The default group is what the server answers for its own address: a
	// request that names no vhost. For an IP target that is the probe
	// above. A hostname target names a real vhost, and its page is not
	// what unknown names get (other vhosts may share its redirect or login
	// page), so the address it was pinned to is asked instead.
	bl := newBaseline(domains)
	def, defHost := self, t.Host
	if !t.IsIP() {
		def, defHost = nil, t.IP
		if t.IP != "" {
			def = s.probes(ctx, c, ts, nil, keyDefault, []string{t.IP, t.IP})
			if s.cfg.Discovery {
				found = appendFound(found, redirectsFound(def, t)...)
			}
		}
	}
	if len(def) > 0 {
		bl.addGroup("default", keyDefault, true, def)
		bl.defaultHost = defHost
	}
	for _, d := range domains {
		ps := s.probes(ctx, c, ts, nil, d, randomSiblings(probesPerGroup, d))
		bl.addGroup("*."+d, d, true, ps)
		if s.cfg.Discovery {
			found = appendFound(found, redirectsFound(ps, t)...)
		}
	}
	if !slices.Contains(domains, keyUnknown) {
		ps := s.probes(ctx, c, ts, nil, keyUnknown, randomSiblings(probesPerGroup, keyUnknown))
		bl.addGroup("unknown", keyUnknown, true, ps)
		if s.cfg.Discovery {
			found = appendFound(found, redirectsFound(ps, t)...)
		}
	}
	bl.addGroup("bare", keyBare, true, s.probes(ctx, c, ts, nil, keyBare, randomSiblings(probesPerGroup, keyBare)))
	if ctx.Err() != nil {
		return
	}
	// The target answered for the name it was given: that name can serve
	// as the canary until a vhost is found.
	if slices.ContainsFunc(self, func(p probe) bool { return p.err == nil }) {
		ts.canary = t.Host
	}

	// Discovered and -hosts names come first and are remembered, so the
	// streamed wordlist names can be checked against them.
	var first []candidate
	ts.special[t.Host] = true
	for _, f := range found {
		first = ts.appendSpecial(first, f.Name, f.Source)
	}
	for _, h := range s.cfg.Hosts {
		first = ts.appendSpecial(first, h, "hosts")
	}
	gen := func(yield func(candidate) bool) {
		for _, cd := range first {
			if !yield(cd) {
				return
			}
		}
		if s.list == nil {
			return
		}
		for h := range s.list.Hosts(domains) {
			if !ts.special[h] && !yield(candidate{h, "wordlist"}) {
				return
			}
		}
	}
	total := 0
	for range gen {
		total++
	}
	if s.cfg.Discovery {
		for _, f := range found {
			for _, v := range permute(f.Name, domains) {
				ts.addExtra(v, "permutation")
			}
		}
	}

	info.Domains, info.Found, info.Candidates = domains, found, total
	info.Baselines = bl.summaries()
	if len(domains) == 0 && s.list != nil {
		info.Notes = append(info.Notes, "no base domain found: words are tried as bare hostnames (set -d)")
	}
	refusals := bl.refusals()
	if err := refusals["reject"]; err != nil {
		info.Notes = append(info.Notes, "unknown hostnames are refused ("+shortErr(err)+"); hosts refused the same way count as not found")
	}
	if refusals["timeout"] != nil {
		info.Notes = append(info.Notes, "unknown hostnames get no answer; hosts that time out count as not found (slow: consider a shorter -timeout)")
	}
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		if bl.hasStatus(status) {
			info.Notes = append(info.Notes, fmt.Sprintf("unknown hostnames get HTTP %d; if that is rate limiting rather than the server's normal answer, rerun with -rate", status))
		}
	}
	if s.hooks.Target != nil {
		s.hooks.Target(info)
	}

	// The first round is the candidate list. Later rounds are names
	// learned from hits: links, certificates and environment twins.
	var round iter.Seq[candidate] = gen
	for n := total; ; {
		if n > 0 {
			s.stats.Queued.Add(int64(n))
			ts.total.Add(int64(n))
			s.runRound(ctx, c, bl, ts, round, n)
		}
		next := ts.takeExtras()
		if len(next) == 0 || ctx.Err() != nil {
			break
		}
		round, n = slices.Values(next), len(next)
	}

	if s.hooks.Done != nil && parent.Err() == nil {
		s.hooks.Done(t, ts.finalNotes())
	}
}

// runRound checks every candidate of round with the configured concurrency.
func (s *scanner) runRound(ctx context.Context, c *client, bl *baseline, ts *targetState, round iter.Seq[candidate], n int) {
	jobs := make(chan candidate)
	var wg sync.WaitGroup
	for range min(max(s.cfg.Concurrency, 1), n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cd := range jobs {
				s.check(ctx, c, bl, ts, cd)
				ts.done.Add(1)
				s.stats.Done.Add(1)
			}
		}()
	}
feed:
	for cd := range round {
		select {
		case jobs <- cd:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
}

// otherScheme returns "https" or "http" when the port speaks the other
// protocol than the target's scheme, or "" otherwise.
func (s *scanner) otherScheme(ctx context.Context, t target.Target, def []probe) string {
	if len(def) == 0 {
		return ""
	}
	if t.Scheme == "https" {
		for _, p := range def {
			if p.err != nil && speaksPlainHTTP(p.err) {
				return "http"
			}
		}
		return ""
	}
	// Plain HTTP that got nothing but failures or "400 Bad Request" may be
	// talking to a TLS port. Servers word that error differently or just
	// drop the connection, so ask the port directly.
	for _, p := range def {
		if p.err == nil && p.resp.Status != http.StatusBadRequest {
			return ""
		}
	}
	if speaksTLS(ctx, s.dial, t.Addr()) {
		return "https"
	}
	return ""
}

// askSelf requests the target by the name it was given, twice. For an IP
// target that is a baseline probe like any other. A hostname is a real
// vhost: its answer is only looked at, and a 5xx from it says nothing
// about what unknown names get.
func (s *scanner) askSelf(ctx context.Context, c *client, ts *targetState, t target.Target) []probe {
	hosts := []string{t.Host, t.Host}
	if t.IsIP() {
		return s.probes(ctx, c, ts, nil, keyDefault, hosts)
	}
	out := make([]probe, 0, len(hosts))
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		resp, err := c.DoRetry(ctx, h)
		out = append(out, probe{host: h, resp: resp, err: err})
	}
	return out
}

// probes requests each host, one after another: a burst of requests at
// the start of a scan is what trips rate limits first. The hosts are
// random members of the group with this key. bl is nil while the baseline
// is still being built.
func (s *scanner) probes(ctx context.Context, c *client, ts *targetState, bl *baseline, key string, hosts []string) []probe {
	out := make([]probe, 0, len(hosts))
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		out = append(out, s.probeOne(ctx, c, ts, bl, key, h))
	}
	return out
}

// probeOne requests a random hostname. A 429/5xx answer is waited out and
// asked again. If it stays, it is either how such names are answered or
// the server is in trouble. While the baseline is built it is taken as
// the server's steady answer (except 429, which never is). During the
// scan a control request to an unrelated name decides: if that one is
// fine, this is how the group's names answer; if not, the server is
// throttling.
func (s *scanner) probeOne(ctx context.Context, c *client, ts *targetState, bl *baseline, key, host string) probe {
	resp, err := c.DoRetry(ctx, host)
	if err != nil {
		return probe{host: host, err: err}
	}
	known := func(status int) bool {
		if bl == nil {
			return ts.isSteady(keyDefault, status)
		}
		return ts.isSteady(key, status) || bl.knows(key, status)
	}
	// Siblings of a would-be hit below some parent: a 5xx here is most
	// likely how that whole subtree answers (a wildcard whose backend is
	// down). That can be told at once, without first waiting as if the
	// server were throttling.
	if bl != nil && transient(resp.Status) && !known(resp.Status) && !bl.isGlobal(key) && s.answersSo(ctx, c, bl, key, host) {
		ts.setSteady(key, resp.Status)
		return probe{host: host, resp: resp}
	}
	waited, mine := false, false
	for try := 0; try < 2 && transient(resp.Status) && !known(resp.Status); try++ {
		// Baseline probes go out one at a time, far slower than the scan
		// itself, so they say nothing about the rate the server tolerates:
		// they just wait and ask again.
		if bl != nil && c.pace.throttled(resp.at, retryDelay(resp), resp.epoch, false) {
			mine = true
		}
		waited = true
		if !sleepUntil(ctx, resp.at.Add(retryDelay(resp))) {
			return probe{host: host, err: ctx.Err()}
		}
		if resp, err = c.DoRetry(ctx, host); err != nil {
			return probe{host: host, err: err}
		}
	}
	switch {
	case !transient(resp.Status):
		if waited && bl != nil {
			s.slowed(c, ts)
		}
	case known(resp.Status):
		if mine {
			c.pace.resume()
		}
	case bl == nil:
		if resp.Status == http.StatusTooManyRequests {
			return probe{host: host, err: &StatusError{Status: resp.Status}}
		}
		ts.setSteady(keyDefault, resp.Status)
	case !bl.isGlobal(key) && s.answersSo(ctx, c, bl, key, host):
		// A subtree of its own (a wildcard with a dead backend, say) that
		// answers every name this way. The global groups never learn a
		// 5xx during the scan: for them it means throttling.
		ts.setSteady(key, resp.Status)
		if mine {
			c.pace.resume()
		}
	default:
		s.slowed(c, ts)
		return probe{host: host, err: &StatusError{Status: resp.Status}}
	}
	return probe{host: host, resp: resp}
}

// answersSo reports whether host steadily gets a 429/5xx answer while the
// rest of the server is fine: over several rounds, an unrelated control
// name must succeed every time and host must fail every time.
func (s *scanner) answersSo(ctx context.Context, c *client, bl *baseline, key, host string) bool {
	for range localRounds {
		if s.serverWide(ctx, c, bl, key) {
			return false
		}
		r, err := c.Do(ctx, host)
		if err != nil || !transient(r.Status) {
			return false
		}
	}
	return true
}

// serverWide asks for a name unrelated to key and reports whether it, too,
// gets a 429/5xx answer the target is not known for. That tells a server
// in trouble from a host, or a whole subtree, that simply answers so.
func (s *scanner) serverWide(ctx context.Context, c *client, bl *baseline, key string) bool {
	host, ckey := bl.control(key)
	r, err := c.Do(ctx, host)
	if err != nil {
		// Refused the way such names always are: the server is fine. Any
		// other failure is trouble.
		return !bl.refuses(ckey, err)
	}
	return transient(r.Status) && !bl.knows(ckey, r.Status)
}

// slowed keeps the slow-down that followed a 429/5xx answer, now that it
// is clear the target was throttling.
func (s *scanner) slowed(c *client, ts *targetState) {
	if rate, ok := c.pace.confirm(); ok {
		ts.mu.Lock()
		ts.slowedTo = rate
		ts.mu.Unlock()
	}
}

func (s *scanner) discover(ctx context.Context, t target.Target, self []probe) []Found {
	var found []Found
	for _, p := range self {
		if p.resp == nil {
			continue
		}
		strong, weak := harvest(p.resp)
		found = appendFound(found, strong...)
		found = appendFound(found, weak...)
	}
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
	return slices.DeleteFunc(found, func(f Found) bool { return f.Name == t.Host })
}

// keepOwn drops names that were only linked from a page unless they are
// under a base domain or an internal TLD: pages link to plenty of third
// parties.
func keepOwn(found []Found, domains []string) []Found {
	return slices.DeleteFunc(found, func(f Found) bool {
		return f.Source == "page" && !underAny(f.Name, domains) && !internalName(f.Name)
	})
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
		if !slices.ContainsFunc(dst, func(d Found) bool { return d.Name == f.Name }) {
			dst = append(dst, f)
		}
	}
	return dst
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

// backoff is how long a 429/5xx answer is waited out when the server does
// not say. A variable so tests can shorten it.
var backoff = time.Second

// retryDelay honors Retry-After, in seconds or as an HTTP date, up to
// maxRetryAfter.
func retryDelay(r *Response) time.Duration {
	d := backoff
	v := strings.TrimSpace(r.Header.Get("Retry-After"))
	if n, err := strconv.Atoi(v); err == nil || errors.Is(err, strconv.ErrRange) {
		if n > 0 {
			// Clamp before multiplying: a huge value must not wrap negative.
			d = time.Duration(min(n, int(maxRetryAfter/time.Second))) * time.Second
		}
	} else if t, err := http.ParseTime(v); err == nil {
		// Measure from the server's clock when it sends one.
		now := r.at
		if sd, err := http.ParseTime(r.Header.Get("Date")); err == nil {
			now = sd
		}
		if wait := t.Sub(now); wait > 0 {
			d = wait
		}
	}
	return min(d, maxRetryAfter)
}

// fetch requests host for a candidate. Failures the target is not known
// for are retried once; 429/5xx answers go through recover.
func (s *scanner) fetch(ctx context.Context, c *client, bl *baseline, ts *targetState, host string) (*Response, error) {
	key := siblingKey(host)
	resp, err := c.Do(ctx, host)
	if err != nil && ctx.Err() == nil && !bl.refuses(key, err) {
		resp, err = c.Do(ctx, host)
	}
	if err != nil {
		return nil, err
	}
	if transient(resp.Status) && !bl.knows(key, resp.Status) {
		mine := c.pace.throttled(resp.at, retryDelay(resp), resp.epoch, false)
		return s.recover(ctx, c, bl, ts, host, key, resp, mine)
	}
	return resp, nil
}

// sleepUntil waits until t and reports whether ctx is still alive.
func sleepUntil(ctx context.Context, t time.Time) bool {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// recover handles a 429/5xx answer that names like host do not normally
// get. It waits and asks again. If the answer went away, the server was
// throttling. If it stays, and keeps staying while an unrelated control
// name keeps succeeding, this host (or its whole subtree) really answers
// that way, and the answer is returned to be judged like any other.
// Otherwise the server is throttling: slow down and try again. One host
// recovers at a time, so a throttled burst does not become a burst of
// retries. mine says whether this answer already slowed the scan down.
func (s *scanner) recover(ctx context.Context, c *client, bl *baseline, ts *targetState, host, key string, resp *Response, mine bool) (*Response, error) {
	ts.recovering.Lock()
	defer ts.recovering.Unlock()
	for range recoverTries {
		if !sleepUntil(ctx, resp.at.Add(retryDelay(resp))) {
			return nil, ctx.Err()
		}
		again, err := c.Do(ctx, host)
		if err != nil {
			return nil, err
		}
		if !transient(again.Status) {
			s.slowed(c, ts)
			return again, nil
		}
		if bl.knows(key, again.Status) || s.answersSo(ctx, c, bl, key, host) {
			if mine {
				c.pace.resume()
			}
			return again, nil
		}
		if c.pace.throttled(again.at, retryDelay(again), again.epoch, true) {
			mine = true
		}
		resp = again
	}
	s.slowed(c, ts)
	return nil, &StatusError{Status: resp.Status}
}

func (s *scanner) check(ctx context.Context, c *client, bl *baseline, ts *targetState, cd candidate) {
	resp, err := s.fetch(ctx, c, bl, ts, cd.name)
	if err != nil {
		s.fail(ctx, c, bl, ts, cd.name, err)
		return
	}
	ts.failures.Store(0)
	ts.giveUps.Store(0)
	key := siblingKey(cd.name)
	fps, known := bl.judge(key, resp, cd.name)
	if known || s.filtered(fps[0]) {
		s.stats.Filtered.Add(1)
		return
	}
	resp, fp, ok := s.confirm(ctx, c, bl, ts, cd, key, resp, fps)
	if !ok {
		if ctx.Err() == nil {
			s.stats.Filtered.Add(1)
		}
		return
	}
	s.report(c, bl, ts, cd, key, resp, fp)
}

// filtered reports whether -fc or -fs hides a response.
func (s *scanner) filtered(fp *Fingerprint) bool {
	return s.cfg.FilterCodes[fp.Status] || s.cfg.FilterSizes[fp.Length]
}

// fail accounts for a candidate that could not be fetched.
func (s *scanner) fail(ctx context.Context, c *client, bl *baseline, ts *targetState, host string, err error) {
	if ctx.Err() != nil {
		return
	}
	if bl.refuses(siblingKey(host), err) {
		s.stats.Filtered.Add(1)
		if ts.refused.Add(1)%canaryEvery == 0 {
			s.checkAlive(ctx, c, ts)
		}
		return
	}
	s.stats.Errors.Add(1)
	if s.hooks.Error != nil {
		s.hooks.Error(c.t, host, err)
	}
	if errKind(err) == "status" {
		// Every retry of this host was throttled. A few hosts in a row
		// means the server is not letting the scan continue.
		ts.skipped.Add(1)
		if ts.giveUps.Add(1) >= giveUpLimit {
			ts.stop(err.Error() + " for " + strconv.Itoa(giveUpLimit) + " hosts in a row; blocked or rate limited?")
		}
		return
	}
	if ts.failures.Add(1) >= breakerLimit {
		s.checkAlive(ctx, c, ts)
	}
}

// checkAlive runs after a streak of unexpected failures, and now and then
// while hosts are being refused. If the target no longer accepts
// connections, or no longer answers a host that did answer, the rest of
// the scan would only collect errors or false "not found"s, so it stops.
func (s *scanner) checkAlive(ctx context.Context, c *client, ts *targetState) {
	if !ts.checking.TryLock() {
		return
	}
	defer ts.checking.Unlock()
	pctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	conn, err := s.dial(pctx, c.t.Addr())
	cancel()
	if err == nil {
		conn.Close()
		if canary := ts.canaryHost(); canary != "" {
			_, err = c.DoRetry(ctx, canary)
		}
	}
	if err == nil || ctx.Err() != nil {
		ts.failures.Store(0)
		return
	}
	ts.stop("the target stopped responding (" + shortErr(err) + "); blocked or down?")
}

// confirm decides whether a response that matched no known page for
// unknown hosts is a real vhost. It asks for fresh random siblings of the
// candidate: if they now get the same answer, the candidate is nothing
// special (the default page changed over time, the server started
// blocking, or the candidate's parent is a wildcard), and the baseline
// learns that answer. Otherwise the candidate is asked once more, to rule
// out a one-off answer, and reported. A parent seen for the first time is
// also checked for a catch-all of its own, which is reported once.
func (s *scanner) confirm(ctx context.Context, c *client, bl *baseline, ts *targetState, cd candidate, key string, resp *Response, fps []*Fingerprint) (*Response, *Fingerprint, bool) {
	g := bl.groupFor(key)
	g.refresh.Lock()
	defer g.refresh.Unlock()
	if bl.match(key, fps...) {
		return nil, nil, false // learned while this request waited
	}
	isNew := !g.global && bl.empty(g)
	fresh := s.freshProbes(ctx, c, bl, ts, g)
	if ctx.Err() != nil {
		return nil, nil, false
	}
	if isNew && len(fresh) > 0 {
		// First look at this parent. If it has a catch-all of its own, that
		// is a finding whether or not this candidate is part of it: the
		// candidate may be a real vhost below a wildcard.
		s.wildcard(ctx, c, bl, ts, g, fresh)
		if ctx.Err() != nil {
			return nil, nil, false
		}
	}
	if len(fresh) > 0 && bl.match(key, fps...) {
		return nil, nil, false
	}
	again, err := s.fetch(ctx, c, bl, ts, cd.name)
	if err != nil {
		return resp, fps[0], ctx.Err() == nil // it did answer differently once
	}
	fps, known := bl.judge(key, again, cd.name)
	if known {
		return nil, nil, false
	}
	return again, fps[0], true
}

// freshProbes requests new random members of g and adds them to it. The
// caller holds g.refresh.
func (s *scanner) freshProbes(ctx context.Context, c *client, bl *baseline, ts *targetState, g *group) []*Fingerprint {
	var fresh []*Fingerprint
	var errs []error
	for _, p := range s.probes(ctx, c, ts, bl, g.key, randomSiblings(confirmProbes, g.key)) {
		if p.err == nil {
			fresh = append(fresh, fingerprint(p.resp, maskSet(p.host, bl.bases)))
		} else if ctx.Err() == nil {
			errs = append(errs, p.err)
		}
	}
	if len(fresh) == 0 {
		if len(errs) > 0 {
			bl.noteErrors(g, errs)
		}
		return nil
	}
	for _, t := range bl.add(g, fresh) {
		if g.global {
			ts.note(fmt.Sprintf("%s hosts started returning %s during the scan (blocked or rate limited?); later results may be incomplete", g.name, t.summary()))
		}
	}
	return fresh
}

// wildcard runs when the first random siblings under a new parent got the
// same answer as a candidate. If that answer is unlike every known page,
// even after refreshing the closest global group to rule out a baseline
// that moved, the parent has its own catch-all. It is reported once, at
// the highest level that still answers that way: *.dev.example.com, not
// *.a.dev.example.com for every a.
func (s *scanner) wildcard(ctx context.Context, c *client, bl *baseline, ts *targetState, g *group, fresh []*Fingerprint) {
	if g.key == keyIP || bl.matchGlobal(fresh...) {
		return
	}
	if gg := bl.globalFor(g.key); gg != nil {
		gg.refresh.Lock()
		s.freshProbes(ctx, c, bl, ts, gg)
		gg.refresh.Unlock()
	}
	if ctx.Err() != nil || bl.matchGlobal(fresh...) {
		return
	}
	// Climb while random names one level up get the same page. Locks are
	// only ever taken from a group towards its parents.
	top := g
	for {
		_, parent, ok := strings.Cut(top.key, ".")
		if !ok || bl.isGlobal(parent) {
			break
		}
		pg := bl.groupFor(parent)
		pg.refresh.Lock()
		s.freshProbes(ctx, c, bl, ts, pg)
		pg.refresh.Unlock()
		if ctx.Err() != nil || !bl.groupMatches(pg, fresh...) {
			break
		}
		top = pg
	}
	if name := "*." + top.key; !s.filtered(fresh[0]) && ts.markHit(name) {
		s.emit(c, bl, ts, candidate{name, "wildcard"}, keyDefault, fresh[0])
	}
}

func (s *scanner) report(c *client, bl *baseline, ts *targetState, cd candidate, key string, resp *Response, fp *Fingerprint) {
	// fp may come from the confirming request, which can differ from the
	// first answer check filtered.
	if s.filtered(fp) {
		s.stats.Filtered.Add(1)
		return
	}
	if !ts.markHit(cd.name) {
		return
	}
	// Raw Location: vhosts that each redirect to themselves are distinct.
	// Headers: so are vhosts that differ from the default page only there.
	headers := fp.hNames + "\n" + fp.hValues + "\n" + fp.hCookies
	if !ts.admit(clusterKey{fp.Status, strings.ToLower(fp.RawLocation), headers, fp.Hash}, cd.name) {
		s.stats.Suppressed.Add(1)
		return
	}
	ts.setCanary(cd.name)
	s.emit(c, bl, ts, cd, key, fp)
	if s.cfg.Discovery {
		s.learn(bl, ts, cd.name, resp)
	}
}

func (s *scanner) emit(c *client, bl *baseline, ts *targetState, cd candidate, key string, fp *Fingerprint) {
	sim, diff := bl.closest(key, fp)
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
			Diff:       diff,
			Similarity: float64(int(sim*1000)) / 1000,
			Hash:       fp.HashString(),
		})
	}
}

// learn queues names a hit gives away: its certificate, redirect target,
// links and cookie domains, and the environment twins of its own name.
func (s *scanner) learn(bl *baseline, ts *targetState, name string, resp *Response) {
	if resp.Cert != nil {
		for _, n := range append([]string{resp.Cert.Subject.CommonName}, resp.Cert.DNSNames...) {
			ts.addExtra(n, "tls")
		}
	}
	strong, weak := harvest(resp)
	for _, f := range strong {
		ts.addExtra(f.Name, f.Source)
	}
	for _, f := range weak {
		if underAny(f.Name, bl.bases) || internalName(f.Name) {
			ts.addExtra(f.Name, f.Source)
		}
	}
	for _, v := range permute(name, bl.bases) {
		ts.addExtra(v, "permutation")
	}
}

// targetState is what one target's workers share.
type targetState struct {
	cancel context.CancelFunc

	total, done atomic.Int64
	failures    atomic.Int64 // unexpected failures in a row
	refused     atomic.Int64 // hosts refused the way unknown hosts are
	giveUps     atomic.Int64 // hosts in a row given up on after 429/5xx
	skipped     atomic.Int64 // hosts given up on after 429/5xx, in total
	recovering  sync.Mutex   // one host recovers from throttling at a time
	checking    sync.Mutex   // one health check at a time

	// special holds names that are not produced by the wordlist: the
	// target itself, discovered names and -hosts. Read-only once the scan
	// starts.
	special map[string]bool

	mu        sync.Mutex
	clusters  map[clusterKey]*cluster
	hits      map[string]bool
	canary    string // a host that answered: the latest hit, else the target itself
	extras    []candidate
	extraSeen map[string]bool
	learned   int             // names queued from what hits gave away
	twins     int             // environment twins queued
	steady    map[string]bool // 5xx statuses that are a group's normal answer
	notes     []string
	slowedTo  float64
	stopped   string
}

func newTargetState(cancel context.CancelFunc) *targetState {
	return &targetState{
		cancel:    cancel,
		special:   map[string]bool{},
		clusters:  map[clusterKey]*cluster{},
		hits:      map[string]bool{},
		extraSeen: map[string]bool{},
		steady:    map[string]bool{},
	}
}

// appendSpecial adds a discovered or -hosts name to the first candidates.
func (ts *targetState) appendSpecial(dst []candidate, name, source string) []candidate {
	if ts.special[name] {
		return dst
	}
	if ip := net.ParseIP(name); ip != nil && ip.To4() == nil {
		return dst // IPv6 literals are not useful Host values
	}
	ts.special[name] = true
	return append(dst, candidate{name, source})
}

// isSteady reports whether status is known to be the steady answer for
// names of the group with this key (keyDefault: for unknown names at
// large, learned while the baseline was built).
func (ts *targetState) isSteady(key string, status int) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.steady[key+" "+strconv.Itoa(status)]
}

func (ts *targetState) setSteady(key string, status int) {
	ts.mu.Lock()
	ts.steady[key+" "+strconv.Itoa(status)] = true
	ts.mu.Unlock()
}

// note records a one-off remark shown when the target is done.
func (ts *targetState) note(n string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if !slices.Contains(ts.notes, n) {
		ts.notes = append(ts.notes, n)
	}
}

// stop ends the scan of this target early.
func (ts *targetState) stop(reason string) {
	ts.mu.Lock()
	if ts.stopped == "" {
		ts.stopped = reason
	}
	ts.mu.Unlock()
	ts.cancel()
}

// markHit records that name is being reported and returns false when it
// already was.
func (ts *targetState) markHit(name string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.hits[name] {
		return false
	}
	ts.hits[name] = true
	return true
}

// addExtra queues a name learned during the scan for a later round.
func (ts *targetState) addExtra(name, source string) {
	name = cleanName(name)
	if name == "" || external(name) || ts.special[name] {
		return
	}
	if ip := net.ParseIP(name); ip != nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.hits[name] || ts.extraSeen[name] {
		return
	}
	count, limit := &ts.learned, maxExtras
	if source == "permutation" {
		count, limit = &ts.twins, maxTwins
	}
	if *count >= limit {
		return
	}
	*count++
	ts.extraSeen[name] = true
	ts.extras = append(ts.extras, candidate{name, source})
}

func (ts *targetState) setCanary(host string) {
	ts.mu.Lock()
	ts.canary = host
	ts.mu.Unlock()
}

func (ts *targetState) canaryHost() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.canary
}

func (ts *targetState) takeExtras() []candidate {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := ts.extras
	ts.extras = nil
	return out
}

// clusterKey identifies "the same response": real vhosts that share a
// stock body (nginx's 301 page) but redirect to different places differ.
type clusterKey struct {
	status   int
	location string
	headers  string
	hash     uint64
}

type cluster struct {
	first string
	n     int
}

// admit groups hits by response so that a catch-all the random probes did
// not trigger cannot flood the output.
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

func (ts *targetState) finalNotes() []string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := slices.Clone(ts.notes)
	for _, cl := range ts.clusters {
		if cl.n > maxRepeat {
			out = append(out, fmt.Sprintf("hid %d more hosts returning the same page as %s (likely a wildcard)", cl.n-maxRepeat, cl.first))
		}
	}
	if ts.slowedTo > 0 {
		out = append(out, fmt.Sprintf("the server rate limited the scan; slowed down to %s requests/s", strconv.FormatFloat(ts.slowedTo, 'g', 2, 64)))
	}
	if n := ts.skipped.Load(); n > 0 {
		out = append(out, fmt.Sprintf("%d hosts kept answering 429/5xx and were skipped; results may be incomplete (try -rate)", n))
	}
	if ts.stopped != "" {
		out = append(out, fmt.Sprintf("stopped after %d of %d hosts: %s", ts.done.Load(), ts.total.Load(), ts.stopped))
	}
	return out
}
