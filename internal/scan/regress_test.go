package scan

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The target is named by hostname, and another vhost answers exactly like
// it (the same redirect to a login page) while unknown names get a 404.
// The target's own page is a real vhost's page, not what unknown names
// get, so it must not hide its lookalikes.
func TestScanHostnameTargetDoesNotHideLookalikes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "localhost", "admin.localhost":
			http.Redirect(w, r, "/login", http.StatusFound)
		default: // the server's own address and every unknown name
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := run(t, Config{Words: []string{"admin", "www", "mail"}}, serverTarget(t, "http://localhost:"+port))
	if got := c.hosts(); !slices.Equal(got, []string{"admin.localhost"}) {
		t.Fatalf("hits %v, want admin.localhost (baselines %v)", got, c.infos[0].Baselines)
	}
}

// A wildcard has one real vhost with its own page below it, and that one
// is met first. The wildcard still has to be reported.
func TestScanWildcardReportedAfterARealVhostBelowIt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOnly(r); {
		case h == "api.dev.corp.test":
			fmt.Fprint(w, "<title>API</title> reference and changelog")
		case strings.HasSuffix(h, ".dev.corp.test"):
			fmt.Fprint(w, "<title>Dev</title> dev tools")
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	defer srv.Close()

	c := run(t, Config{
		Words:       []string{"api.dev", "x.dev", "y.dev", "z.dev", "www"},
		Domains:     []string{"corp.test"},
		Concurrency: 1,
	}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"*.dev.corp.test", "api.dev.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
}

// A hit redirects to another vhost that no wordlist entry names.
func TestScanFollowsRedirectsOfHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOnly(r) {
		case "portal.corp.test":
			// Like nginx: the target is only in the header, not in the body.
			w.Header().Set("Location", "http://sso.corp.test/login?next=portal")
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, "<html><head><title>302 Found</title></head><body><h1>302 Found</h1></body></html>")
		case "sso.corp.test":
			fmt.Fprint(w, "<title>Sign in</title> single sign-on")
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	defer srv.Close()

	c := run(t, Config{Words: []string{"portal", "www"}, Domains: []string{"corp.test"}, Discovery: true}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"portal.corp.test", "sso.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	for _, h := range c.hits {
		if h.Host == "sso.corp.test" && h.Source != "redirect" {
			t.Errorf("sso source = %q, want redirect", h.Source)
		}
	}
}
