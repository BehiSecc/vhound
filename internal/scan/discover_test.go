package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

func TestPermute(t *testing.T) {
	bases := []string{"corp.htb"}
	got := permute("portal-prod.corp.htb", bases)
	for _, want := range []string{"portal-dev.corp.htb", "portal-staging.corp.htb", "portal-uat.corp.htb", "portal.corp.htb"} {
		if !slices.Contains(got, want) {
			t.Errorf("swap: %s missing from %v", want, got)
		}
	}
	if slices.Contains(got, "portal-prod.corp.htb") {
		t.Error("swap returned the name itself")
	}

	got = permute("portal.corp.htb", bases)
	for _, want := range []string{"portal-dev.corp.htb", "dev-portal.corp.htb", "staging.portal.corp.htb"} {
		if !slices.Contains(got, want) {
			t.Errorf("add: %s missing from %v", want, got)
		}
	}

	// Only the leftmost label changes; deeper labels are kept.
	if got := permute("api.dev.corp.htb", bases); !slices.Contains(got, "api-test.dev.corp.htb") {
		t.Errorf("nested: %v", got)
	}
	if got := permute("corp.htb", bases); got != nil {
		t.Errorf("apex was permuted: %v", got)
	}
	if got := permute("www.other.org", bases); got != nil {
		t.Errorf("foreign name was permuted: %v", got)
	}
}

func TestHarvest(t *testing.T) {
	r := resp(200, `<a href="http://git.corp.htb/x">a</a> <script src="//cdn.corp.htb/a.js"></script>
		<img src='https://Static.Example.com/i.png'> // comment.with.dots is not a URL`)
	r.Header.Add("Set-Cookie", "sid=1; Domain=.corp.htb; Path=/")
	r.Header.Set("Access-Control-Allow-Origin", "https://app.corp.htb")
	r.Header.Set("Content-Security-Policy", "default-src 'self' https://api.corp.htb *.assets.corp.htb; img-src data:")

	strong, weak := harvest(r)
	if len(strong) != 2 || strong[0] != (Found{".corp.htb", "cookie"}) || strong[1] != (Found{"app.corp.htb", "cors"}) {
		t.Errorf("strong = %v", strong)
	}
	var names []string
	for _, f := range weak {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	want := []string{"api.corp.htb", "assets.corp.htb", "cdn.corp.htb", "git.corp.htb", "static.example.com"}
	if !slices.Equal(names, want) {
		t.Errorf("weak = %v, want %v", names, want)
	}
}

func TestInternalName(t *testing.T) {
	for name, want := range map[string]bool{
		"portal.corp.htb": true, "dc01.corp.local": true, "www.example.com": false,
		"foo.github.io": false, "localhost": false,
	} {
		if got := internalName(name); got != want {
			t.Errorf("internalName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestInferDomains(t *testing.T) {
	got := inferDomains([]Found{
		{"static.example.com", "page"}, // linked third party: ignored
		{"portal.corp.htb", "page"},    // internal TLD: the target's own
		{"shop.acme.co.uk", "cookie"},  // cookie domain describes the site
		{"login.microsoftonline.com", "redirect"},
		{"host-1-2-3-4.isp.net", "ptr"},
	})
	if want := []string{"acme.co.uk", "corp.htb"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com": "example.com", "a.b.example.co.uk": "example.co.uk",
		"portal.corp.htb": "corp.htb", "intranet": "intranet",
	} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSiblingKey(t *testing.T) {
	for in, want := range map[string]string{
		"api.dev.corp.htb": "dev.corp.htb", "dev.corp.htb": "corp.htb", "corp.htb": "htb",
		"intranet": keyBare, "127.0.0.1": keyIP,
	} {
		if got := siblingKey(in); got != want {
			t.Errorf("siblingKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestErrKind(t *testing.T) {
	for want, err := range map[string]error{
		"dial":    &DialError{errors.New("connection refused")},
		"status":  &StatusError{Status: 429},
		"timeout": fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
		"reject":  errors.New("EOF"),
	} {
		if got := errKind(err); got != want {
			t.Errorf("errKind(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestHeaderSignature(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("Date", "now")
	h.Set("X-Request-Id", "abc")
	h.Set("CF-Ray", "123")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Add("Set-Cookie", "B=2; Path=/")
	h.Add("Set-Cookie", "a=1")
	names, values, cookies := headerSignature(h, nil)
	if names != "content-type,server" {
		t.Errorf("names = %q", names)
	}
	if values != "nginx\n\n\ntext/html" {
		t.Errorf("values = %q", values)
	}
	if cookies != "a,b" {
		t.Errorf("cookies = %q", cookies)
	}
}
