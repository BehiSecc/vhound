// Package wordlist loads candidate words and turns them into hostnames.
package wordlist

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"net"
	"os"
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

// Expand builds hostnames from words. With base domains, "dev" becomes
// "dev.example.com" and "%s" is replaced by the domain; each domain itself
// is included first. Without domains, words are used as-is and %s entries
// are dropped. IPs, "localhost" and names already under a domain are kept
// verbatim. Invalid hostnames are skipped.
func Expand(words, domains []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.Trim(h, ".")
		if !seen[h] && ValidHost(h) {
			seen[h] = true
			out = append(out, h)
		}
	}
	if len(domains) == 0 {
		for _, w := range words {
			if !strings.Contains(w, "%s") {
				add(w)
			}
		}
		return out
	}
	for _, d := range domains {
		add(d)
		for _, w := range words {
			switch {
			case strings.Contains(w, "%s"):
				add(strings.ReplaceAll(w, "%s", d))
			case verbatim(w) || w == d || strings.HasSuffix(w, "."+d):
				add(w)
			default:
				add(w + "." + d)
			}
		}
	}
	return out
}

func verbatim(w string) bool {
	return w == "localhost" || net.ParseIP(w) != nil
}

// IsBare reports whether h is a single-label name such as "intranet" or
// "localhost".
func IsBare(h string) bool {
	return !strings.Contains(h, ".") && net.ParseIP(h) == nil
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
