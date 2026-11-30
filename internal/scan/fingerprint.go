package scan

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// hostToken replaces the requested hostname before pages are compared, so
// catch-alls that echo the Host header still look identical.
const hostToken = "vhoundhost"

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
	LocPath  string // Location without query or fragment
	Hash     uint64 // of the normalized body

	RawTitle    string
	RawLocation string
	Server      string

	// Header signature. Each part is compared only when the baseline
	// probes agree on it.
	hNames   string // sorted header names, minus volatile ones
	hValues  string // values of the headers that identify software or realm
	hCookies string // sorted cookie names

	shingles []uint64 // sorted, unique
}

// identityHeaders are compared by value: they name the software behind a
// vhost or its auth realm.
var identityHeaders = []string{"Server", "X-Powered-By", "Www-Authenticate", "Content-Type"}

// volatileHeaders come and go between requests for reasons unrelated to
// the vhost (caching, compression, connection reuse, tracing, throttling),
// so their presence is not compared.
var volatileHeaders = map[string]bool{
	"date": true, "content-length": true, "connection": true, "keep-alive": true,
	"transfer-encoding": true, "content-encoding": true, "vary": true, "etag": true,
	"last-modified": true, "expires": true, "age": true, "accept-ranges": true,
	"set-cookie": true, "location": true, "retry-after": true, "server-timing": true,
	"report-to": true, "nel": true, "reporting-endpoints": true, "traceparent": true,
	"tracestate": true, "request-id": true, "via": true, "alt-svc": true,
	"x-served-by": true, "x-timer": true, "x-varnish": true, "x-runtime": true,
	"x-response-time": true, "x-github-request-id": true, "x-vcap-request-id": true,
}

var volatilePrefixes = []string{
	"x-amz", "cf-", "x-ratelimit", "x-rate-limit", "ratelimit", "x-b3-", "x-akamai",
	"akamai-", "x-fastly", "x-edge", "x-envoy", "x-cache", "x-trace", "x-request",
	"x-correlation", "x-datadog", "x-cdn",
}

func volatileHeader(name string) bool {
	if volatileHeaders[name] {
		return true
	}
	for _, p := range volatilePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// headerSignature summarizes response headers: which are present, the
// values of the identity headers, and the names of cookies being set.
func headerSignature(h http.Header, masks []string) (names, values, cookies string) {
	var ns []string
	for k := range h {
		if lk := strings.ToLower(k); !volatileHeader(lk) {
			ns = append(ns, lk)
		}
	}
	slices.Sort(ns)
	var vs []string
	for _, k := range identityHeaders {
		v := h.Get(k)
		if k == "Content-Type" {
			v, _, _ = strings.Cut(v, ";")
		}
		vs = append(vs, strings.TrimSpace(string(normalize([]byte(v), masks))))
	}
	var cs []string
	for _, c := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		cs = append(cs, strings.ToLower(strings.TrimSpace(name)))
	}
	slices.Sort(cs)
	return strings.Join(ns, ","), strings.Join(vs, "\n"), strings.Join(slices.Compact(cs), ",")
}

// fingerprint summarizes r after masking every name in masks (see maskSet).
func fingerprint(r *Response, masks []string) *Fingerprint {
	norm := normalize(r.Body, masks)
	fp := &Fingerprint{
		Status:      r.Status,
		Length:      r.Size,
		Words:       len(bytes.Fields(r.Body)),
		Lines:       countLines(r.Body),
		Hash:        hash64(norm),
		RawTitle:    sanitize(extractTitle(r.Body)),
		RawLocation: sanitize(r.Header.Get("Location")),
		Server:      Truncate(sanitize(r.Header.Get("Server")), 100),
		shingles:    shingles(norm),
	}
	if fp.Length < len(r.Body) {
		fp.Length = len(r.Body)
	}
	fp.hNames, fp.hValues, fp.hCookies = headerSignature(r.Header, masks)
	fp.Title = string(normalize([]byte(fp.RawTitle), masks))
	fp.Location = string(normalize([]byte(fp.RawLocation), masks))
	fp.LocPath = fp.Location
	if i := strings.IndexAny(fp.LocPath, "?#"); i >= 0 {
		fp.LocPath = fp.LocPath[:i]
	}
	return fp
}

// HashString returns the body hash as hex.
func (f *Fingerprint) HashString() string { return fmt.Sprintf("%016x", f.Hash) }

// maskSet returns the names to mask for a request to host on a target with
// the given base domains, longest first so "a.corp.htb" is masked before
// "corp.htb". Base domains are masked in every response, probes included,
// so a page that mentions the domain compares equal whichever name was
// requested.
//
// Only dotted names are masked: a bare name such as "site" also occurs as
// an ordinary word, and masking it would make a catch-all page look
// different from the baseline. Pages that echo bare names are still
// caught, because the random probes echo random names and the template
// treats that as normal variation.
func maskSet(host string, bases []string) []string {
	var out []string
	for _, n := range append([]string{host}, bases...) {
		n = strings.ToLower(n)
		if strings.Contains(n, ".") && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// normalize lowercases b and replaces every mask with hostToken.
func normalize(b []byte, masks []string) []byte {
	out := bytes.ToLower(b)
	for _, m := range masks {
		out = bytes.ReplaceAll(out, []byte(m), []byte(hostToken))
	}
	return out
}

// sanitize drops control and bidi characters from server-supplied text so
// a hostile title or header cannot rewrite the user's terminal.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0,
			r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, s)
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
	return Truncate(strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " "), 100)
}

// Truncate shortens s to at most n runes, marking a cut with "…".
func Truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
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
