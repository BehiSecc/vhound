package scan

import (
	"fmt"
	"net/http"
	"testing"
)

func fp(status int, body, vhost string) *Fingerprint {
	return fingerprint(&Response{Status: status, Header: http.Header{}, Body: []byte(body)}, vhost)
}

func TestNormalizeMasksHostAndLabel(t *testing.T) {
	got := string(normalize([]byte("Welcome to DEV.corp.htb! Tenant dev not found; dev-tools stays"), "dev.corp.htb"))
	want := "welcome to vhoundhost! tenant vhoundlabel not found; dev-tools stays"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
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

func TestGroupCalibration(t *testing.T) {
	tiny := `{"error":"unknown tenant","rid":"%s"}`
	g := newGroup("t", []probe{
		{fp: fp(200, fmt.Sprintf(tiny, "a81f"), "r1.x")},
		{fp: fp(200, fmt.Sprintf(tiny, "77c0"), "r2.x")},
		{fp: fp(200, fmt.Sprintf(tiny, "e3d9"), "r3.x")},
	})
	if g.threshold >= g.selfSim {
		t.Fatalf("threshold %.2f not below self similarity %.2f", g.threshold, g.selfSim)
	}
	if m, _ := g.match(fp(200, fmt.Sprintf(tiny, "0b5e"), "dev.x")); !m {
		t.Error("dynamic catch-all response was not matched")
	}
	if m, _ := g.match(fp(200, `{"status":"ok","service":"billing","version":"2.4.1"}`, "billing.x")); m {
		t.Error("distinct response was matched")
	}
	if m, _ := g.match(fp(404, fmt.Sprintf(tiny, "0b5e"), "dev.x")); m {
		t.Error("different status was matched")
	}
}

func TestStaticGroupIsStrict(t *testing.T) {
	page := "<html><title>Default</title><body>" + repeat("welcome to the default server page ", 40) + "</body></html>"
	g := newGroup("t", []probe{{fp: fp(200, page, "a.x")}, {fp: fp(200, page, "b.x")}})
	if g.threshold != maxThreshold {
		t.Fatalf("threshold %.2f, want %.2f", g.threshold, maxThreshold)
	}
	// Same template with a different title is a different site.
	other := fp(200, "<html><title>Staging</title><body>"+repeat("welcome to the default server page ", 40)+"</body></html>", "staging.x")
	if m, _ := g.match(other); m {
		t.Error("page with a different title was matched")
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
