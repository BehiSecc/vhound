package scan

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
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

// -fc and -fs hold for wildcards too: *.apps answers 404 and -fc 404 is set.
func TestScanFiltersApplyToWildcards(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOnly(r); {
		case h == "api.apps.corp.test":
			fmt.Fprint(w, "<title>API</title> reference and changelog")
		case strings.HasSuffix(h, ".apps.corp.test"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<title>No app</title> no such app")
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	defer srv.Close()

	c := run(t, Config{
		Words:       []string{"api.apps", "www"},
		Domains:     []string{"corp.test"},
		Concurrency: 1,
		FilterCodes: map[int]bool{404: true},
	}, serverTarget(t, srv.URL))
	if got, want := c.hosts(), []string{"api.apps.corp.test"}; !slices.Equal(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
}

// -fs judges the answer that is reported: here the confirming request,
// which is longer than the first answer.
func TestScanFiltersApplyToConfirmedAnswer(t *testing.T) {
	var devHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) != "dev.corp.test" {
			fmt.Fprint(w, "default page")
			return
		}
		if devHits.Add(1) == 1 {
			fmt.Fprint(w, "<title>Dev</title> dev")
			return
		}
		fmt.Fprint(w, "<title>Dev</title> dev tools")
	}))
	defer srv.Close()

	long := len("<title>Dev</title> dev tools")
	c := run(t, Config{
		Words:       []string{"dev", "www"},
		Domains:     []string{"corp.test"},
		Concurrency: 1,
		FilterSizes: map[int]bool{long: true},
	}, serverTarget(t, srv.URL))
	if devHits.Load() < 2 {
		t.Fatalf("dev.corp.test was requested %d times, want a confirming request", devHits.Load())
	}
	if got := c.hosts(); len(got) != 0 {
		t.Fatalf("hits %v, want none: the reported answer is %d bytes, filtered by -fs", got, long)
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

// The target is named by hostname and its own site is down (503). That is
// one vhost's answer, not the server's steady answer for unknown names, so
// a stray 503 on a baseline probe must still be waited out instead of
// becoming part of the baseline.
func TestScanHostnameTargetThatIsDownDoesNotTaintTheBaseline(t *testing.T) {
	fastBackoff(t)
	var unknown atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOnly(r); {
		case h == "localhost":
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, "<title>503</title> upstream is down")
		case h == "dev.localhost":
			fmt.Fprint(w, "<title>Dev</title> dev tools")
		case unknown.Add(1) == 3:
			w.WriteHeader(http.StatusServiceUnavailable) // one stray answer
		default:
			fmt.Fprint(w, "default page")
		}
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := run(t, Config{Words: []string{"dev", "www"}}, serverTarget(t, "http://localhost:"+port))
	if got := c.hosts(); !slices.Equal(got, []string{"dev.localhost"}) {
		t.Fatalf("hits %v", got)
	}
	if hasNote(c.infos[0].Baselines, "503") {
		t.Errorf("a stray 503 became part of the baseline: %v", c.infos[0].Baselines)
	}
}
