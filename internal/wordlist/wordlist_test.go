package wordlist

import (
	"reflect"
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
