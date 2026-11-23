package scan

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
)

const (
	// minCoverage is the share of a template's stable shingles a page must
	// contain to count as that template.
	minCoverage = 0.9
	// extraFactor and extraShare bound how much content a page may have
	// beyond the stable part: up to 1.5x what varied between probes plus 2%
	// of the template, plus a few shingles for one stray token.
	extraFactor = 1.5
	extraShare  = 0.02
	extraFixed  = 3
)

// probe is one baseline request.
type probe struct {
	host string
	fp   *Fingerprint
	err  error
}

// template is what one kind of non-existent hostname returns: the content
// every probe shared plus how much varied between them.
type template struct {
	status    int
	location  string
	title     string
	sameTitle bool
	core      []uint64 // shingles present in every probe, sorted
	maxVar    int      // most shingles a probe had outside core
	hashes    map[uint64]bool
	probes    []*Fingerprint
}

func (t *template) match(c *Fingerprint) bool {
	if c.Status != t.status || c.Location != t.location {
		return false
	}
	if t.hashes[c.Hash] {
		return true
	}
	if t.sameTitle && c.Title != t.title {
		return false
	}
	inter := intersectCount(c.shingles, t.core)
	coverage := 1.0
	if len(t.core) > 0 {
		coverage = float64(inter) / float64(len(t.core))
	}
	extra := len(c.shingles) - inter
	allowed := extraFactor*float64(t.maxVar) + extraShare*float64(len(t.core)) + extraFixed
	return coverage >= minCoverage && float64(extra) <= allowed
}

// group holds the probes for one kind of hostname that should not exist,
// e.g. random names under *.example.com.
type group struct {
	name      string
	templates []*template
	errs      []error
}

func newGroup(name string, ps []probe) *group {
	g := &group{name: name}
	byKey := map[string]*template{}
	for _, p := range ps {
		if p.err != nil {
			g.errs = append(g.errs, p.err)
			continue
		}
		key := fmt.Sprintf("%d %s", p.fp.Status, p.fp.Location)
		t := byKey[key]
		if t == nil {
			t = &template{status: p.fp.Status, location: p.fp.Location, title: p.fp.Title, sameTitle: true, hashes: map[uint64]bool{}}
			byKey[key] = t
			g.templates = append(g.templates, t)
		}
		t.probes = append(t.probes, p.fp)
		t.hashes[p.fp.Hash] = true
		if p.fp.Title != t.title {
			t.sameTitle = false
		}
	}
	for _, t := range g.templates {
		t.core = t.probes[0].shingles
		for _, p := range t.probes[1:] {
			t.core = intersect(t.core, p.shingles)
		}
		for _, p := range t.probes {
			t.maxVar = max(t.maxVar, len(p.shingles)-len(t.core))
		}
	}
	return g
}

func (g *group) match(c *Fingerprint) bool {
	for _, t := range g.templates {
		if t.match(c) {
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
		p := t.probes[0]
		s := fmt.Sprint(p.Status)
		if p.Location != "" {
			s += " → " + strings.ReplaceAll(p.Location, hostToken, "<host>")
		} else {
			s += " " + FormatSize(p.Length)
		}
		if len(t.probes) > 1 && t.maxVar > 0 {
			s += " (dynamic)"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " / ")
}

// baseline is every group collected for one target.
type baseline struct {
	groups []*group
	// rejectErr is set when random hostnames fail outright (for example a
	// TLS alert for unknown SNI); candidates that fail are then not-found.
	rejectErr error
}

func newBaseline(groups []*group) *baseline {
	b := &baseline{groups: groups}
	for _, g := range groups {
		if g.name != "default" && len(g.templates) == 0 && len(g.errs) > 0 {
			b.rejectErr = g.errs[0]
			break
		}
	}
	return b
}

// match reports whether c looks like a baseline page. It also returns the
// highest similarity to any probe, for reporting.
func (b *baseline) match(c *Fingerprint) (bool, float64) {
	best := 0.0
	for _, g := range b.groups {
		if g.match(c) {
			return true, 1
		}
		for _, t := range g.templates {
			for _, p := range t.probes {
				best = math.Max(best, similarity(c, p))
			}
		}
	}
	return false, best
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
