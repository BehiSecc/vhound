// Package wordlist loads candidate words and turns them into hostnames.
package wordlist

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"iter"
	"net"
	"os"
	"slices"
	"strings"
)

//go:embed default.txt
var builtin string

// Builtin returns the embedded default wordlist.
func Builtin() []string {
	words, _ := Read(strings.NewReader(builtin))
	return words
}

// Load reads a wordlist file; "" means the built-in list and "-" means stdin.
func Load(path string, stdin io.Reader) ([]string, error) {
	switch path {
	case "":
		return Builtin(), nil
	case "-":
		return Read(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	words, err := Read(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return words, nil
}

// Read parses one word per line, skipping blanks and # comments.
func Read(r io.Reader) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		w := strings.ToLower(strings.TrimSpace(sc.Text()))
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out, sc.Err()
}

type kind uint8

const (
	kindWord     kind = iota // gets the domain appended: dev -> dev.example.com
	kindTemplate             // contains %s, which the domain replaces
	kindVerbatim             // an IP or "localhost", used as-is
)

type entry struct {
	text string
	kind kind
	tmpl bool // a word that was written as "word.%s"
}

// List is a wordlist prepared for expansion into hostnames. Entries that
// expand to the same name ("admin" and "admin.%s") are merged, so a scan
// can stream hostnames without remembering which ones it already produced.
type List struct {
	entries []entry
}

// Compile prepares words (as returned by Read) for expansion.
func Compile(words []string) *List {
	l := &List{entries: make([]entry, 0, len(words))}
	// Only "x.%s" can repeat a plain word. Index the plain words only when
	// such templates exist, so huge plain lists cost no extra memory.
	var plain map[string]bool
	for _, w := range words {
		if isSuffixTemplate(w) {
			plain = map[string]bool{}
			break
		}
	}
	if plain != nil {
		for _, w := range words {
			if !strings.Contains(w, "%s") {
				plain[w] = true
			}
		}
	}
	for _, w := range words {
		w = strings.Trim(w, ".")
		switch {
		case w == "":
		case verbatim(w):
			l.entries = append(l.entries, entry{text: w, kind: kindVerbatim})
		case isSuffixTemplate(w):
			if base := strings.TrimSuffix(w, ".%s"); !plain[base] {
				plain[base] = true
				l.entries = append(l.entries, entry{text: base, kind: kindWord, tmpl: true})
			}
		case strings.Contains(w, "%s"):
			l.entries = append(l.entries, entry{text: w, kind: kindTemplate})
		default:
			l.entries = append(l.entries, entry{text: w, kind: kindWord})
		}
	}
	return l
}

// isSuffixTemplate reports whether w has the form "word.%s".
func isSuffixTemplate(w string) bool {
	return strings.HasSuffix(w, ".%s") && strings.Count(w, "%s") == 1 && len(w) > 3
}

// Len returns the number of entries.
func (l *List) Len() int { return len(l.entries) }

// Hosts yields the hostnames to try for the given base domains, each name
// once. With domains, each domain comes first, then "dev" becomes
// "dev.example.com" and "%s" is replaced by the domain. Without domains,
// words are used as-is and %s entries are dropped. IPs, "localhost" and
// words that already are names under one of the domains are kept verbatim.
// Invalid hostnames are skipped.
func (l *List) Hosts(domains []string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if len(domains) == 0 {
			for _, e := range l.entries {
				if e.kind != kindTemplate && !e.tmpl && ValidHost(e.text) && !yield(e.text) {
					return
				}
			}
			return
		}
		// A domain listed below another one (dev.example.com next to
		// example.com) can be reached from both: "a.dev" under the outer
		// is "a" under the inner. Only names in such overlaps have to be
		// remembered; with unrelated domains nothing is.
		var inner []string
		for _, d := range domains {
			if slices.ContainsFunc(domains, func(o string) bool { return strings.HasSuffix(d, "."+o) }) {
				inner = append(inner, d)
			}
		}
		var seen map[string]bool
		if len(inner) > 0 {
			seen = map[string]bool{}
		}
		emit := func(h string) bool {
			if !ValidHost(h) {
				return true
			}
			if seen != nil && under(h, inner) {
				if seen[h] {
					return true
				}
				seen[h] = true
			}
			return yield(h)
		}
		for i, d := range domains {
			if !emit(d) {
				return
			}
			// Words that are full names under d are used as-is; remember
			// them so that "www" does not repeat "www.<d>".
			suffix := "." + d
			var asIs map[string]bool
			for _, e := range l.entries {
				if e.kind == kindWord && strings.HasSuffix(e.text, suffix) {
					if asIs == nil {
						asIs = map[string]bool{}
					}
					asIs[e.text] = true
				}
			}
			for _, e := range l.entries {
				var h string
				switch {
				case e.kind == kindVerbatim:
					if i > 0 {
						continue // once is enough
					}
					h = e.text
				case e.kind == kindTemplate:
					h = strings.Trim(strings.ReplaceAll(e.text, "%s", d), ".")
				case strings.HasSuffix(e.text, suffix):
					h = e.text
				case strings.Contains(e.text, ".") && under(e.text, domains):
					continue // a full name of another listed domain: used as-is there
				default:
					h = e.text + suffix
					if asIs[h] {
						continue
					}
				}
				if h != d && !emit(h) {
					return
				}
			}
		}
	}
}

// under reports whether name is one of the domains or below one.
func under(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// Expand returns everything Hosts yields for a small list of words.
func Expand(words, domains []string) []string {
	return slices.Collect(Compile(words).Hosts(domains))
}

func verbatim(w string) bool {
	return w == "localhost" || net.ParseIP(w) != nil
}

// ValidHost reports whether h can be sent as a Host header name.
func ValidHost(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// NormalizeDomain cleans a user-supplied base domain such as
// "https://*.Example.com/" into "example.com".
func NormalizeDomain(d string) (string, error) {
	orig := d
	d = strings.ToLower(strings.TrimSpace(d))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		d = h
	}
	d = strings.Trim(strings.TrimPrefix(d, "*."), ".")
	if !ValidHost(d) {
		return "", fmt.Errorf("invalid domain %q", orig)
	}
	return d, nil
}
