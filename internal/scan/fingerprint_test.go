package scan

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func resp(status int, body string) *Response {
	return &Response{Status: status, Header: http.Header{}, Body: []byte(body), Size: len(body)}
}

func redirect(status int, loc string) *Response {
	r := resp(status, "")
	r.Header.Set("Location", loc)
	return r
}

func fp(status int, body, vhost string) *Fingerprint {
	return fingerprint(resp(status, body), maskSet(vhost, nil))
}

// grp builds a group from probes: host -> response.
func grp(bases []string, ps ...probe) *group { return newBaseline(bases).addGroup("t", "t", true, ps) }

func TestNormalizeMasksHost(t *testing.T) {
	got := string(normalize([]byte("Welcome to DEV.corp.htb! Tenant dev not found"), maskSet("dev.corp.htb", nil)))
	if want := "welcome to vhoundhost! tenant dev not found"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// Bare names are ordinary words too and are left alone.
	got = string(normalize([]byte("This site is not configured"), maskSet("site", nil)))
	if want := "this site is not configured"; got != want {
		t.Errorf("bare name: got %q, want %q", got, want)
	}
}

func TestMaskSetLongestFirst(t *testing.T) {
	got := maskSet("a.corp.htb", []string{"corp.htb", "a.corp.htb", "other.org"})
	if strings.Join(got, ",") != "a.corp.htb,other.org,corp.htb" {
		t.Errorf("got %v", got)
	}
}

func TestReflectedHostIsSamePage(t *testing.T) {
	a := fp(200, "<h1>No site configured for abc123.corp.htb</h1>", "abc123.corp.htb")
	b := fp(200, "<h1>No site configured for dev.corp.htb</h1>", "dev.corp.htb")
	if a.Hash != b.Hash {
		t.Fatalf("hashes differ after normalization")
	}
}

// A page that mentions the base domain must look the same for the apex as
// for random subdomains.
func TestApexOnPageMentioningDomain(t *testing.T) {
	bases := []string{"corp.htb"}
	page := "<p>Welcome to %s. Contact webmaster@corp.htb.</p>"
	g := grp(bases,
		probe{host: "k3x9q2.corp.htb", resp: resp(200, fmt.Sprintf(page, "k3x9q2.corp.htb"))},
		probe{host: "p0z7m1.corp.htb", resp: resp(200, fmt.Sprintf(page, "p0z7m1.corp.htb"))},
	)
	apex := fingerprint(resp(200, fmt.Sprintf(page, "corp.htb")), maskSet("corp.htb", bases))
	if !g.matches(apex) {
		t.Error("apex on a catch-all mentioning the domain was not matched")
	}
	static := "<p>Coming soon. Contact webmaster@corp.htb.</p>"
	g = grp(bases, probe{host: "k3x9q2.corp.htb", resp: resp(200, static)}, probe{host: "p0z7m1.corp.htb", resp: resp(200, static)})
	if !g.matches(fingerprint(resp(200, static), maskSet("corp.htb", bases))) {
		t.Error("apex on a static page mentioning the domain was not matched")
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
}

func TestTemplateTinyDynamicPage(t *testing.T) {
	// Two of seven words change per request: the echoed label and an id.
	tiny := `{"error":"unknown tenant","tenant":"%s","rid":"%s"}`
	g := grp(nil,
		probe{host: "k3x9q2.x", resp: resp(200, fmt.Sprintf(tiny, "k3x9q2", "a81f"))},
		probe{host: "p0z7m1.x", resp: resp(200, fmt.Sprintf(tiny, "p0z7m1", "77c0"))},
		probe{host: "w5n8b4.x", resp: resp(200, fmt.Sprintf(tiny, "w5n8b4", "e3d9"))},
	)
	if !g.matches(fp(200, fmt.Sprintf(tiny, "dev", "0b5e"), "dev.x")) {
		t.Error("catch-all response was not matched")
	}
	if g.matches(fp(200, `{"status":"ok","service":"billing","version":"2.4.1"}`, "billing.x")) {
		t.Error("distinct response was matched")
	}
	if g.matches(fp(404, fmt.Sprintf(tiny, "dev", "0b5e"), "dev.x")) {
		t.Error("different status was matched")
	}
}

func TestTemplateStaticPage(t *testing.T) {
	body := strings.Repeat("welcome to the default server page ", 40)
	page := "<html><title>Default</title><body>" + body + "</body></html>"
	g := grp(nil, probe{host: "a.x", resp: resp(200, page)}, probe{host: "b.x", resp: resp(200, page)})
	if !g.matches(fp(200, page+"<!-- 1700000000 -->", "c.x")) {
		t.Error("default page with one extra token was not matched")
	}
	if g.matches(fp(200, "<html><title>Staging</title><body>"+body+"</body></html>", "staging.x")) {
		t.Error("page with a different title was matched")
	}
	if g.matches(fp(200, "<html><title>Default</title><body>"+body+strings.Repeat("internal build artifacts and release notes ", 10)+"</body></html>", "dev.x")) {
		t.Error("default template with a lot more content was matched")
	}
}

// Small real responses must not hide behind an empty baseline body.
func TestTemplateEmptyBaseline(t *testing.T) {
	g := grp(nil, probe{host: "a.x", resp: resp(404, "")}, probe{host: "b.x", resp: resp(404, "")})
	if g.matches(fp(404, `{"error":"not found"}`, "api.x")) {
		t.Error("JSON 404 matched an empty 404 baseline")
	}
	g = grp(nil, probe{host: "a.x", resp: resp(200, "")}, probe{host: "b.x", resp: resp(200, "")})
	if g.matches(fp(200, "OK ready", "health.x")) {
		t.Error("short body matched an empty 200 baseline")
	}
	if !g.matches(fp(200, "", "c.x")) {
		t.Error("empty body did not match an empty baseline")
	}
}

// A per-request token in the redirect query must not make every
// candidate look unique.
func TestTemplateRedirectWithToken(t *testing.T) {
	g := grp(nil,
		probe{host: "a.x", resp: redirect(302, "/login?state=8f3a1")},
		probe{host: "b.x", resp: redirect(302, "/login?state=c91d0")},
		probe{host: "c.x", resp: redirect(302, "/login?state=77ab2")},
	)
	if !g.matches(fingerprint(redirect(302, "/login?state=0e5f9"), nil)) {
		t.Error("redirect with a fresh state token was not matched")
	}
	if g.matches(fingerprint(redirect(302, "/portal/"), nil)) {
		t.Error("redirect to another path was matched")
	}
	exact := grp(nil, probe{host: "a.x", resp: redirect(302, "/login?next=/")}, probe{host: "b.x", resp: redirect(302, "/login?next=/")})
	if exact.matches(fingerprint(redirect(302, "/login?next=/admin"), nil)) {
		t.Error("stable query differs but was matched")
	}
}

func TestSanitize(t *testing.T) {
	f := fingerprint(resp(200, "<title>&#27;[2Jowned\u202e</title>"), nil)
	if f.RawTitle != "[2Jowned" {
		t.Errorf("title %q still has control characters", f.RawTitle)
	}
}

func TestServerIsTruncated(t *testing.T) {
	r := resp(200, "")
	r.Header.Set("Server", strings.Repeat("é", 500))
	if got := fingerprint(r, nil).Server; got != strings.Repeat("é", 100)+"…" {
		t.Errorf("server kept %d runes", utf8.RuneCountInString(got))
	}
}

func TestLengthUsesContentLength(t *testing.T) {
	r := resp(200, "partial")
	r.Size = 5 << 20
	if f := fingerprint(r, nil); f.Length != 5<<20 {
		t.Errorf("length %d, want full size", f.Length)
	}
}

func TestExtractTitle(t *testing.T) {
	got := extractTitle([]byte("<html><head><TITLE lang=en>\n  Dev &amp; Ops\n</TITLE>"))
	if got != "Dev & Ops" {
		t.Errorf("got %q", got)
	}
}
