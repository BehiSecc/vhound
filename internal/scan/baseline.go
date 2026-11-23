package scan

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
)

// maxThreshold is the similarity above which a page counts as the same page
// when the baseline probes were identical to each other.
const maxThreshold = 0.98

// probe is one baseline request.
type probe struct {
	host string
	fp   *Fingerprint
	err  error
}

// group holds responses for one kind of hostname that should not exist,
// e.g. random names under *.example.com, plus how much they vary.
type group struct {
	name      string
	probes    []*Fingerprint
	errs      []error
	selfSim   float64 // lowest similarity between two probes
	threshold float64
	sameTitle bool
	minWords  int
	maxWords  int
}

func newGroup(name string, ps []probe) *group {
	g := &group{name: name, selfSim: 1, threshold: maxThreshold}
	for _, p := range ps {
		if p.err != nil {
			g.errs = append(g.errs, p.err)
		} else {
			g.probes = append(g.probes, p.fp)
		}
	}
	g.calibrate()
	return g
}

// calibrate derives the match threshold from how much the probes differ
// from each other: pages with random tokens get a looser threshold.
func (g *group) calibrate() {
	if len(g.probes) == 0 {
		return
	}
	first := g.probes[0]
	g.sameTitle = true
	g.minWords, g.maxWords = first.Words, first.Words
	pairs := 0
	for i, a := range g.probes {
		if a.Title != first.Title {
			g.sameTitle = false
		}
		g.minWords = min(g.minWords, a.Words)
		g.maxWords = max(g.maxWords, a.Words)
		for _, b := range g.probes[i+1:] {
			if a.Status == b.Status && a.Location == b.Location {
				g.selfSim = math.Min(g.selfSim, similarity(a, b))
				pairs++
			}
		}
	}
	if pairs > 0 {
		t := g.selfSim - math.Max(0.02, (1-g.selfSim)/2)
		g.threshold = math.Max(0, math.Min(maxThreshold, t))
	}
}

// match reports whether c looks like one of the group's probes. It also
// returns the highest similarity seen.
func (g *group) match(c *Fingerprint) (bool, float64) {
	best := 0.0
	slack := max(3, g.maxWords-g.minWords, g.maxWords/20)
	for _, p := range g.probes {
		s := similarity(c, p)
		best = math.Max(best, s)
		if c.Status != p.Status || c.Location != p.Location {
			continue
		}
		if c.Hash == p.Hash {
			return true, 1
		}
		if g.sameTitle && c.Title != p.Title {
			continue
		}
		if c.Words < g.minWords-slack || c.Words > g.maxWords+slack {
			continue
		}
		if s >= g.threshold {
			return true, s
		}
	}
	return false, best
}

// summary describes the group's response in a few words.
func (g *group) summary() string {
	if len(g.probes) == 0 {
		if len(g.errs) > 0 {
			return "error (" + shortErr(g.errs[0]) + ")"
		}
		return "no response"
	}
	p := g.probes[0]
	s := fmt.Sprint(p.Status)
	if p.Location != "" {
		s += " → " + strings.ReplaceAll(p.Location, hostToken, "<host>")
	} else {
		s += " " + FormatSize(p.Length)
	}
	if g.selfSim < 1 {
		s += fmt.Sprintf(" (dynamic, %.0f%% alike)", g.selfSim*100)
	}
	return s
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
		if g.name != "default" && len(g.probes) == 0 && len(g.errs) > 0 {
			b.rejectErr = g.errs[0]
			break
		}
	}
	return b
}

func (b *baseline) match(c *Fingerprint) (bool, float64) {
	best := 0.0
	for _, g := range b.groups {
		m, s := g.match(c)
		if m {
			return true, s
		}
		best = math.Max(best, s)
	}
	return false, best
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
