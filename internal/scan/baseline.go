package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
)

const (
	// minCoverage is the share of a template's stable shingles a page must
	// contain to count as that template.
	minCoverage = 0.9
	// extraFactor and extraShare bound how much content a page may have
	// beyond the stable part: up to 1.5x what varied between probes plus 2%
	// of the template, plus up to extraFixed shingles (one stray token) on
	// templates large enough that one token is noise.
	extraFactor = 1.5
	extraShare  = 0.02
	extraFixed  = 3
	// maxGroupProbes bounds how many probes a group remembers. The oldest
	// are dropped first, so a group follows a page that changes over time.
	maxGroupProbes = 16
)

// Keys of the groups that are not a DNS suffix.
const (
	keyDefault = "\x00default" // the target's own address as Host
	keyIP      = "\x00ip"      // IP literals as Host
	keyBare    = ""            // single-label names
	keyUnknown = "com"         // names under an unrelated domain
)

// probe is one baseline request.
type probe struct {
	host string
	resp *Response
	err  error
}

// template is what one kind of non-existent hostname returns: the content
// every probe shared plus how much varied between them.
type template struct {
	status    int
	locPath   string // Location without query
	location  string // full Location of the first probe
	locExact  bool   // every probe had the same full Location
	title     string
	sameTitle bool
	// Header signature of the first probe and whether all probes share it.
	names, values, cookies             string
	sameNames, sameValues, sameCookies bool

	core   []uint64 // shingles present in every probe, sorted
	maxVar int      // most shingles a probe had outside core
	hashes map[uint64]bool
	probes []*Fingerprint
}

func templateKey(fp *Fingerprint) string { return fmt.Sprintf("%d %s", fp.Status, fp.LocPath) }

// Aspects in which a response can differ from a template, far to near.
var diffRank = map[string]int{"status": 1, "redirect": 2, "headers": 3, "title": 4, "body": 5}

// differs returns "" when c is this template's page, or the first aspect
// in which it differs: status, redirect, headers, title or body.
func (t *template) differs(c *Fingerprint) string {
	switch {
	case c.Status != t.status:
		return "status"
	case c.LocPath != t.locPath || t.locExact && c.Location != t.location:
		return "redirect"
	case t.sameNames && c.hNames != t.names,
		t.sameValues && c.hValues != t.values,
		t.sameCookies && c.hCookies != t.cookies:
		return "headers"
	case t.hashes[c.Hash]:
		return ""
	case t.sameTitle && c.Title != t.title:
		return "title"
	}
	inter := intersectCount(c.shingles, t.core)
	coverage := 1.0
	if len(t.core) > 0 {
		coverage = float64(inter) / float64(len(t.core))
	}
	extra := len(c.shingles) - inter
	fixed := math.Min(extraFixed, float64(len(t.core))/10)
	allowed := extraFactor*float64(t.maxVar) + extraShare*float64(len(t.core)) + fixed
	if coverage >= minCoverage && float64(extra) <= allowed {
		return ""
	}
	return "body"
}

// buildTemplates groups probes by status and redirect path.
func buildTemplates(fps []*Fingerprint) []*template {
	var out []*template
	byKey := map[string]*template{}
	for _, fp := range fps {
		key := templateKey(fp)
		t := byKey[key]
		if t == nil {
			t = &template{
				status: fp.Status, locPath: fp.LocPath, location: fp.Location, locExact: true,
				title: fp.Title, sameTitle: true,
				names: fp.hNames, values: fp.hValues, cookies: fp.hCookies,
				sameNames: true, sameValues: true, sameCookies: true,
				hashes: map[uint64]bool{},
			}
			byKey[key] = t
			out = append(out, t)
		}
		t.probes = append(t.probes, fp)
		t.hashes[fp.Hash] = true
		t.sameTitle = t.sameTitle && fp.Title == t.title
		t.locExact = t.locExact && fp.Location == t.location
		t.sameNames = t.sameNames && fp.hNames == t.names
		t.sameValues = t.sameValues && fp.hValues == t.values
		t.sameCookies = t.sameCookies && fp.hCookies == t.cookies
	}
	for _, t := range out {
		t.core = t.probes[0].shingles
		for _, p := range t.probes[1:] {
			t.core = intersect(t.core, p.shingles)
		}
		for _, p := range t.probes {
			t.maxVar = max(t.maxVar, len(p.shingles)-len(t.core))
		}
	}
	return out
}

// group holds the probes for one kind of hostname that should not exist,
// e.g. random names under *.example.com.
type group struct {
	name   string
	key    string
	global bool // applies to every candidate, not only to siblings

	// refresh serializes the network round trips that add probes.
	refresh sync.Mutex

	// The rest is guarded by baseline.mu.
	fps       []*Fingerprint
	errs      []error
	templates []*template
	known     map[string]bool // template keys seen so far
	// refusal is how the target fails for this group's names when it does
	// not answer them over HTTP at all: "reject" (closed, reset, TLS
	// alert) or "timeout". Empty when the group gets HTTP answers.
	refusal string
}

func (g *group) matches(c *Fingerprint) bool {
	for _, t := range g.templates {
		if t.differs(c) == "" {
			return true
		}
	}
	return false
}

// summary describes the group's response in a few words.
func (g *group) summary() string {
	if len(g.templates) == 0 {
		if len(g.errs) > 0 {
			return "error (" + shortErr(g.errs[0]) + ")"
		}
		return "no response"
	}
	var parts []string
	for _, t := range g.templates {
		parts = append(parts, t.summary())
	}
	return strings.Join(parts, " / ")
}

func (t *template) summary() string {
	p := t.probes[0]
	s := fmt.Sprint(p.Status)
	if p.Location != "" {
		s += " → " + strings.ReplaceAll(p.Location, hostToken, "<host>")
	} else {
		s += " " + FormatSize(p.Length)
	}
	if len(t.probes) > 1 && (t.maxVar > 0 || !t.locExact) {
		s += " (dynamic)"
	}
	return s
}

// baseline is everything known about how one target answers hostnames
// that do not exist. It keeps learning during the scan.
type baseline struct {
	mu      sync.RWMutex
	globals []*group
	byKey   map[string]*group
	bases   []string
	// defaultHost is the Host value the default group was built with: the
	// target's address. Empty when there is no default group.
	defaultHost string
}

func newBaseline(bases []string) *baseline {
	return &baseline{byKey: map[string]*group{}, bases: bases}
}

// judge fingerprints r as the answer to a request for host and reports
// whether it looks like a page for hostnames that do not exist. The host
// is masked first. Only when that matches nothing, and the name is dotted,
// is the response fingerprinted again without masking it, because a page
// can mention the name on its own (a link to www.example.com on
// www.example.com). Nearly every candidate matches at once, so the second
// fingerprint is rarely computed. It returns the fingerprints it computed,
// the masked one first.
func (b *baseline) judge(key string, r *Response, host string) ([]*Fingerprint, bool) {
	fps := []*Fingerprint{fingerprint(r, maskSet(host, b.bases))}
	if b.match(key, fps[0]) {
		return fps, true
	}
	if strings.Contains(host, ".") {
		fps = append(fps, fingerprint(r, maskSet("", b.bases)))
		if b.match(key, fps[1]) {
			return fps, true
		}
	}
	return fps, false
}

// control returns a hostname unrelated to key, and its own key: a request
// for it shows whether the server as a whole is in trouble. It is a random
// name under an unrelated domain, or, when key is that group itself, the
// target's own address.
func (b *baseline) control(key string) (host, ckey string) {
	switch {
	case key != keyUnknown:
		return randomSiblings(1, keyUnknown)[0], keyUnknown
	case b.defaultHost != "":
		return b.defaultHost, keyDefault
	}
	return randomSiblings(1, keyBare)[0], keyBare
}

// addGroup registers a group built from setup probes.
func (b *baseline) addGroup(name, key string, global bool, ps []probe) *group {
	g := &group{name: name, key: key, global: global, known: map[string]bool{}}
	for _, p := range ps {
		if p.err != nil {
			g.errs = append(g.errs, p.err)
		} else {
			g.fps = append(g.fps, fingerprint(p.resp, maskSet(p.host, b.bases)))
		}
	}
	g.templates = buildTemplates(g.fps)
	for _, t := range g.templates {
		g.known[templateKey(t.probes[0])] = true
	}
	g.refusal = refusalKind(g)
	b.mu.Lock()
	b.byKey[key] = g
	if global {
		b.globals = append(b.globals, g)
	}
	b.mu.Unlock()
	return g
}

// groupFor returns the group that holds siblings of key, creating an
// empty one that applies only to those siblings when the key is new.
func (b *baseline) groupFor(key string) *group {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := b.byKey[key]
	if g == nil {
		g = &group{name: groupName(key), key: key, known: map[string]bool{}}
		b.byKey[key] = g
	}
	return g
}

// globalFor returns the global group closest to key: the base domain it
// falls under, else the unrelated-domain group.
func (b *baseline) globalFor(key string) *group {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.closestGlobal(key)
}

// closestGlobal is globalFor for callers that hold b.mu.
func (b *baseline) closestGlobal(key string) *group {
	var best *group
	for _, g := range b.globals {
		if g.key == keyDefault || g.key == keyBare {
			continue
		}
		under := key == g.key || strings.HasSuffix(key, "."+g.key)
		if under && (best == nil || len(g.key) > len(best.key)) {
			best = g
		}
	}
	if best == nil {
		best = b.byKey[keyUnknown]
	}
	return best
}

func (b *baseline) empty(g *group) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(g.fps) == 0
}

// add records fresh probes in g and returns the templates whose status
// and redirect path the group had not shown before.
func (b *baseline) add(g *group, fps []*Fingerprint) []*template {
	b.mu.Lock()
	defer b.mu.Unlock()
	g.fps = append(g.fps, fps...)
	if n := len(g.fps) - maxGroupProbes; n > 0 {
		g.fps = append([]*Fingerprint(nil), g.fps[n:]...)
	}
	g.templates = buildTemplates(g.fps)
	var fresh []*template
	for _, t := range g.templates {
		if k := templateKey(t.probes[0]); !g.known[k] {
			g.known[k] = true
			fresh = append(fresh, t)
		}
	}
	return fresh
}

// applicable returns the groups a candidate with this key is compared
// with: every global group, the group of its own siblings, and those of
// its parents, because a wildcard such as *.dev.example.com also answers
// for a.b.dev.example.com. The caller holds b.mu.
func (b *baseline) applicable(key string) []*group {
	groups := b.globals[:len(b.globals):len(b.globals)]
	for k := key; ; {
		if g := b.byKey[k]; g != nil && !g.global {
			groups = append(groups, g)
		}
		i := strings.IndexByte(k, '.')
		if i < 0 {
			return groups
		}
		k = k[i+1:]
	}
}

// match reports whether any of the fingerprints of one response looks like
// a page for hostnames that do not exist.
func (b *baseline) match(key string, fps ...*Fingerprint) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, g := range b.applicable(key) {
		if slices.ContainsFunc(fps, g.matches) {
			return true
		}
	}
	return false
}

// groupMatches reports whether g knows any of the fingerprints.
func (b *baseline) groupMatches(g *group, fps ...*Fingerprint) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.ContainsFunc(fps, g.matches)
}

// isGlobal reports whether key belongs to a global group.
func (b *baseline) isGlobal(key string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	g := b.byKey[key]
	return g != nil && g.global
}

// matchGlobal is match without any sibling group.
func (b *baseline) matchGlobal(fps ...*Fingerprint) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, fp := range fps {
		for _, g := range b.globals {
			if g.matches(fp) {
				return true
			}
		}
	}
	return false
}

// hasStatus reports whether unknown hostnames in general are known to get
// this status.
func (b *baseline) hasStatus(status int) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.ContainsFunc(b.globals, func(g *group) bool { return g.hasStatus(status) })
}

// knows reports whether unknown hostnames like those of key are known to
// get this status: in general, or under one of its parents.
func (b *baseline) knows(key string, status int) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.ContainsFunc(b.applicable(key), func(g *group) bool { return g.hasStatus(status) })
}

func (g *group) hasStatus(status int) bool {
	return slices.ContainsFunc(g.templates, func(t *template) bool { return t.status == status })
}

// closest describes how c relates to the nearest baseline page: the
// highest similarity to any probe, and the aspect in which it differs
// from the template it resembles most.
func (b *baseline) closest(key string, c *Fingerprint) (float64, string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	best, diff := 0.0, "refused"
	for _, g := range b.applicable(key) {
		for _, t := range g.templates {
			if d := t.differs(c); diffRank[d] > diffRank[diff] {
				diff = d
			}
			for _, p := range t.probes {
				best = math.Max(best, similarity(c, p))
			}
		}
	}
	return best, diff
}

// summaries lists what each global group returns, for display.
func (b *baseline) summaries() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	for _, g := range b.globals {
		out = append(out, g.name+": "+g.summary())
	}
	return out
}

// refusalKind returns how the target refuses g's names, when every probe
// of g failed the same way and none got an HTTP answer.
func refusalKind(g *group) string {
	if len(g.fps) > 0 || len(g.errs) == 0 {
		return ""
	}
	kind := errKind(g.errs[0])
	for _, err := range g.errs[1:] {
		if errKind(err) != kind {
			return ""
		}
	}
	if kind != "reject" && kind != "timeout" {
		return ""
	}
	return kind
}

// noteErrors records that the probes for g failed with these errors, so
// that names of g failing the same way count as not found.
func (b *baseline) noteErrors(g *group, errs []error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	g.errs = append(g.errs, errs...)
	g.refusal = refusalKind(g)
}

// refusals describes the global groups whose names the target refuses,
// for display: kind -> an example error.
func (b *baseline) refusals() map[string]error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := map[string]error{}
	for _, g := range b.globals {
		if g.key != keyDefault && g.refusal != "" && out[g.refusal] == nil {
			out[g.refusal] = g.errs[0]
		}
	}
	return out
}

// refuses reports whether err is how this target answers unknown names
// like those of key. The verdict comes from the names closest to key: its
// own siblings when they were probed, else the nearest global group. A
// name under a domain the server answers over HTTP is therefore not
// "refused" just because unrelated names are.
func (b *baseline) refuses(key string, err error) bool {
	kind := errKind(err)
	if kind != "reject" && kind != "timeout" {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	g := b.byKey[key]
	if g == nil || len(g.fps) == 0 && g.refusal == "" {
		if key == keyIP {
			g = b.byKey[keyDefault]
		} else {
			g = b.closestGlobal(key)
		}
	}
	return g != nil && g.refusal == kind
}

// errKind classifies a request failure: "dial" (no TCP connection),
// "timeout", "status" (429/5xx that would not go away) or "reject" (the
// server closed, reset or refused the exchange).
func errKind(err error) string {
	var de *DialError
	var se *StatusError
	var ne net.Error
	switch {
	case errors.As(err, &de):
		return "dial"
	case errors.As(err, &se):
		return "status"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "reject"
}

// siblingKey returns the key of the group whose random members are the
// siblings of name: the parent domain, or a class for names without one.
func siblingKey(name string) string {
	if net.ParseIP(name) != nil {
		return keyIP
	}
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return keyBare
}

func groupName(key string) string {
	switch key {
	case keyDefault:
		return "default"
	case keyIP:
		return "ip"
	case keyBare:
		return "bare"
	}
	return "*." + key
}

// randomSiblings returns n random hostnames of the group with this key.
func randomSiblings(n int, key string) []string {
	switch key {
	case keyIP:
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("10.%d.%d.%d", 1+rand.IntN(254), rand.IntN(256), 1+rand.IntN(254))
		}
		return out
	case keyBare:
		return randomHosts(n, "")
	}
	return randomHosts(n, "."+key)
}

// intersect returns the common elements of two sorted slices.
func intersect(a, b []uint64) []uint64 {
	var out []uint64
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			out = append(out, a[i])
			i++
			j++
		case a[i] < b[j]:
			i++
		default:
			j++
		}
	}
	return out
}

func intersectCount(a, b []uint64) int {
	n, i, j := 0, 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			n++
			i++
			j++
		case a[i] < b[j]:
			i++
		default:
			j++
		}
	}
	return n
}

const randChars = "abcdefghijklmnopqrstuvwxyz0123456789"

// randomHosts returns n random names ending in suffix, e.g. "k3x9…" + ".example.com".
func randomHosts(n int, suffix string) []string {
	out := make([]string, n)
	for i := range out {
		b := make([]byte, 12)
		b[0] = randChars[rand.IntN(26)]
		for j := 1; j < len(b); j++ {
			b[j] = randChars[rand.IntN(len(randChars))]
		}
		out[i] = string(b) + suffix
	}
	return out
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 60 {
		s = s[i+2:]
	}
	return s
}
