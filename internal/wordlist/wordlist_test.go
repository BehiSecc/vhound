package wordlist

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	got, err := Read(strings.NewReader("  Dev \n\n# comment\ndev\nadmin.%s\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"dev", "admin.%s"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExpandWithDomains(t *testing.T) {
	words := []string{"dev", "admin.%s", "%s", "www.corp.htb", "localhost", "127.0.0.1", "bad word", "x.other.org"}
	got := Expand(words, []string{"corp.htb"})
	want := []string{"corp.htb", "dev.corp.htb", "admin.corp.htb", "www.corp.htb", "localhost", "127.0.0.1", "x.other.org.corp.htb"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func TestExpandMultipleDomains(t *testing.T) {
	got := Expand([]string{"dev", "localhost"}, []string{"a.com", "b.com"})
	want := []string{"a.com", "dev.a.com", "localhost", "b.com", "dev.b.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExpandWithoutDomains(t *testing.T) {
	got := Expand([]string{"intranet", "admin.%s", "dev.corp.htb"}, nil)
	if want := []string{"intranet", "dev.corp.htb"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Lists in VHostScan's format name the same host twice ("admin" and
// "admin.%s"), and may mix in full names. Each hostname is yielded once.
func TestHostsNeverRepeat(t *testing.T) {
	words := []string{"admin", "admin.%s", "dev.%s", "dev", "api.%s", "www", "www.corp.htb", "%s", "%s-old"}
	got := Expand(words, []string{"corp.htb"})
	want := []string{"corp.htb", "admin.corp.htb", "dev.corp.htb", "api.corp.htb", "www.corp.htb", "corp.htb-old"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	// Without a domain, words that only exist as "word.%s" are not used.
	if got := Expand(words, nil); !reflect.DeepEqual(got, []string{"admin", "dev", "www", "www.corp.htb"}) {
		t.Errorf("bare: got %v", got)
	}
}

// One base domain below another: every name is still yielded once, and a
// full name of one domain is not glued onto the other.
func TestHostsWithNestedDomains(t *testing.T) {
	words := []string{"dev", "a", "a.dev", "www.corp.lab", "x.dev.corp.lab", "localhost"}
	for _, domains := range [][]string{{"corp.lab", "dev.corp.lab"}, {"dev.corp.lab", "corp.lab"}} {
		got := Expand(words, domains)
		sorted := slices.Clone(got)
		slices.Sort(sorted)
		// "dev" and "a.dev" under the inner domain are distinct, valid names.
		want := []string{"a.corp.lab", "a.dev.corp.lab", "a.dev.dev.corp.lab", "corp.lab", "dev.corp.lab",
			"dev.dev.corp.lab", "localhost", "www.corp.lab", "x.dev.corp.lab"}
		if !slices.Equal(sorted, want) {
			t.Errorf("domains %v:\ngot  %v\nwant %v", domains, sorted, want)
		}
	}
}

func TestHostsStopsEarly(t *testing.T) {
	n := 0
	for range Compile([]string{"a", "b", "c"}).Hosts([]string{"x.test"}) {
		if n++; n == 2 {
			break
		}
	}
	if n != 2 {
		t.Errorf("iterated %d times", n)
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Example.com":                "example.com",
		"https://*.example.com/path": "example.com",
		"example.com:8443":           "example.com",
		".corp.htb.":                 "corp.htb",
	} {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeDomain("bad domain"); err == nil {
		t.Error("NormalizeDomain accepted a space")
	}
}

func TestBuiltin(t *testing.T) {
	words := Builtin()
	if len(words) < 500 {
		t.Fatalf("built-in list has %d words", len(words))
	}
	for _, w := range words {
		if !ValidHost(w) {
			t.Errorf("built-in word %q is not a valid host", w)
		}
	}
}
