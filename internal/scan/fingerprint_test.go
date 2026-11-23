package scan

import (
	"fmt"
	"net/http"
	"testing"
)

func fp(status int, body, vhost string) *Fingerprint {
	return fingerprint(&Response{Status: status, Header: http.Header{}, Body: []byte(body)}, vhost)
}

func TestNormalizeMasksHost(t *testing.T) {
	got := string(normalize([]byte("Welcome to DEV.corp.htb! Tenant dev not found"), "dev.corp.htb"))
	if want := "welcome to vhoundhost! tenant dev not found"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// Bare names are ordinary words too and are left alone.
	got = string(normalize([]byte("This site is not configured"), "site"))
	if want := "this site is not configured"; got != want {
		t.Errorf("bare name: got %q, want %q", got, want)
	}
}

func TestReflectedHostIsSamePage(t *testing.T) {
	a := fp(200, "<h1>No site configured for abc123.corp.htb</h1>", "abc123.corp.htb")
	b := fp(200, "<h1>No site configured for dev.corp.htb</h1>", "dev.corp.htb")
	if a.Hash != b.Hash {
		t.Fatalf("hashes differ after normalization")
	}
}

func TestSimilarity(t *testing.T) {
	page := "<html><body><h1>Shop</h1><p>Buy shoes, shirts and hats at great prices every day of the week.</p>%s</body></html>"
	a := fp(200, fmt.Sprintf(page, "token 1a2b3c"), "x.test")
	b := fp(200, fmt.Sprintf(page, "token 9z8y7x"), "x.test")
	c := fp(200, "<html><body>Jenkins dashboard: 12 jobs, 3 failing builds, queue empty</body></html>", "x.test")
	if s := similarity(a, b); s < 0.7 || s >= 1 {
		t.Errorf("near-identical pages: similarity %.2f", s)
	}
	if s := similarity(a, c); s > 0.2 {
		t.Errorf("different pages: similarity %.2f", s)
	}
	if s := similarity(a, a); s != 1 {
		t.Errorf("self similarity %.2f", s)
	}
}

func TestTemplateTinyDynamicPage(t *testing.T) {
	// Two of seven words change per request: the echoed label and an id.
	tiny := `{"error":"unknown tenant","tenant":"%s","rid":"%s"}`
	g := newGroup("t", []probe{
		{fp: fp(200, fmt.Sprintf(tiny, "k3x9q2", "a81f"), "k3x9q2.x")},
		{fp: fp(200, fmt.Sprintf(tiny, "p0z7m1", "77c0"), "p0z7m1.x")},
		{fp: fp(200, fmt.Sprintf(tiny, "w5n8b4", "e3d9"), "w5n8b4.x")},
	})
	if !g.match(fp(200, fmt.Sprintf(tiny, "dev", "0b5e"), "dev.x")) {
		t.Error("catch-all response was not matched")
	}
	if g.match(fp(200, `{"status":"ok","service":"billing","version":"2.4.1"}`, "billing.x")) {
		t.Error("distinct response was matched")
	}
	if g.match(fp(404, fmt.Sprintf(tiny, "dev", "0b5e"), "dev.x")) {
		t.Error("different status was matched")
	}
}

func TestTemplateStaticPage(t *testing.T) {
	body := repeat("welcome to the default server page ", 40)
	page := "<html><title>Default</title><body>" + body + "</body></html>"
	g := newGroup("t", []probe{{fp: fp(200, page, "a.x")}, {fp: fp(200, page, "b.x")}})
	if !g.match(fp(200, page+"<!-- 1700000000 -->", "c.x")) {
		t.Error("default page with one extra token was not matched")
	}
	if g.match(fp(200, "<html><title>Staging</title><body>"+body+"</body></html>", "staging.x")) {
		t.Error("page with a different title was matched")
	}
	if g.match(fp(200, "<html><title>Default</title><body>"+body+repeat("internal build artifacts and release notes ", 10)+"</body></html>", "dev.x")) {
		t.Error("default template with a lot more content was matched")
	}
}

func TestExtractTitle(t *testing.T) {
	got := extractTitle([]byte("<html><head><TITLE lang=en>\n  Dev &amp; Ops\n</TITLE>"))
	if got != "Dev & Ops" {
		t.Errorf("got %q", got)
	}
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}
