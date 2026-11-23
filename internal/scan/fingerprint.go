package scan

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"html"
	"net"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Placeholders that replace the requested hostname and its first label
// before comparing pages, so catch-alls that echo the Host header still
// look identical.
const (
	hostToken  = "vhoundhost"
	labelToken = "vhoundlabel"
)

const (
	shingleSize = 3     // words per shingle
	maxTokens   = 50000 // words considered for similarity
	titleScan   = 64 << 10
)

// Fingerprint summarizes a response for comparison.
type Fingerprint struct {
	Status   int
	Length   int
	Words    int
	Lines    int
	Title    string // normalized, for comparison
	Location string // normalized, for comparison
	Hash     uint64 // of the normalized body

	RawTitle    string
	RawLocation string
	Server      string

	shingles []uint64 // sorted, unique
}

func fingerprint(r *Response, vhost string) *Fingerprint {
	norm := normalize(r.Body, vhost)
	fp := &Fingerprint{
		Status:      r.Status,
		Length:      len(r.Body),
		Words:       len(bytes.Fields(r.Body)),
		Lines:       countLines(r.Body),
		Hash:        hash64(norm),
		RawTitle:    extractTitle(r.Body),
		RawLocation: r.Header.Get("Location"),
		Server:      r.Header.Get("Server"),
		shingles:    shingles(norm),
	}
	fp.Title = string(normalize([]byte(fp.RawTitle), vhost))
	fp.Location = string(normalize([]byte(fp.RawLocation), vhost))
	return fp
}

// HashString returns the body hash as hex.
func (f *Fingerprint) HashString() string { return fmt.Sprintf("%016x", f.Hash) }

// normalize lowercases b and masks every occurrence of vhost and of its
// first label (as a whole word).
func normalize(b []byte, vhost string) []byte {
	out := bytes.ToLower(b)
	v := strings.ToLower(vhost)
	if v == "" {
		return out
	}
	out = bytes.ReplaceAll(out, []byte(v), []byte(hostToken))
	if i := strings.IndexByte(v, '.'); i > 0 && net.ParseIP(v) == nil {
		out = replaceWord(out, v[:i], labelToken)
	}
	return out
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c >= utf8.RuneSelf
}

// replaceWord replaces word where it is not part of a longer word.
func replaceWord(b []byte, word, repl string) []byte {
	w := []byte(word)
	var out []byte
	last, i := 0, 0
	for i < len(b) {
		j := bytes.Index(b[i:], w)
		if j < 0 {
			break
		}
		j += i
		end := j + len(w)
		if (j == 0 || !isWordByte(b[j-1])) && (end == len(b) || !isWordByte(b[end])) {
			out = append(out, b[last:j]...)
			out = append(out, repl...)
			last = end
			i = end
		} else {
			i = j + 1
		}
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return bytes.Count(b, []byte{'\n'}) + 1
}

func hash64(b []byte) uint64 {
	h := fnv.New64a()
	h.Write(b)
	return h.Sum64()
}

// shingles hashes every run of shingleSize consecutive words.
func shingles(b []byte) []uint64 {
	const offset, prime = 14695981039346656037, 1099511628211
	var toks []uint64
	h, in := uint64(offset), false
	for i := 0; i <= len(b) && len(toks) < maxTokens; i++ {
		if i < len(b) && (b[i] >= 'a' && b[i] <= 'z' || b[i] >= '0' && b[i] <= '9' || b[i] >= utf8.RuneSelf) {
			h = (h ^ uint64(b[i])) * prime
			in = true
			continue
		}
		if in {
			toks = append(toks, h)
			h, in = offset, false
		}
	}
	if len(toks) == 0 {
		return nil
	}
	k := min(shingleSize, len(toks))
	out := make([]uint64, 0, len(toks)-k+1)
	for i := 0; i+k <= len(toks); i++ {
		s := uint64(offset)
		for _, t := range toks[i : i+k] {
			s = (s ^ t) * prime
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// similarity is the Jaccard index of two pages' shingle sets, 0..1.
func similarity(a, b *Fingerprint) float64 {
	if a.Hash == b.Hash {
		return 1
	}
	x, y := a.shingles, b.shingles
	if len(x) == 0 && len(y) == 0 {
		return 1
	}
	if len(x) == 0 || len(y) == 0 {
		return 0
	}
	i, j, inter := 0, 0, 0
	for i < len(x) && j < len(y) {
		switch {
		case x[i] == y[j]:
			inter++
			i++
			j++
		case x[i] < y[j]:
			i++
		default:
			j++
		}
	}
	return float64(inter) / float64(len(x)+len(y)-inter)
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body []byte) string {
	if len(body) > titleScan {
		body = body[:titleScan]
	}
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
	if utf8.RuneCountInString(t) > 100 {
		t = string([]rune(t)[:100]) + "…"
	}
	return t
}

// FormatSize renders a byte count as 0B, 512B, 4.1KB, 2.0MB.
func FormatSize(n int) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%dB", n)
	case n < 1000*1000:
		return fmt.Sprintf("%.1fKB", float64(n)/1000)
	}
	return fmt.Sprintf("%.1fMB", float64(n)/1000/1000)
}
