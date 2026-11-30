package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BehiSecc/vhound/internal/scan"
)

func testEnv(stdin string) (env, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return env{stdin: strings.NewReader(stdin), stdinPiped: stdin != "", stdout: &out, stderr: &errb}, &out, &errb
}

func TestParseArgsInterleaved(t *testing.T) {
	o, err := parseArgs([]string{"10.0.0.5", "-d", "corp.htb", "10.0.0.6:8080", "-v", "-H", "X-A: 1", "-H", "X-B: 2"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(o.targets, listFlag{"10.0.0.5", "10.0.0.6:8080"}) || !o.verbose || len(o.headers) != 2 {
		t.Errorf("parsed %+v", o)
	}
	if d := o.domains.split(); !slices.Equal(d, []string{"corp.htb"}) {
		t.Errorf("domains %v", d)
	}
}

func TestBuildConfigErrors(t *testing.T) {
	for _, args := range [][]string{
		{"10.0.0.5", "-H", "Host: x"},
		{"10.0.0.5", "-H", "novalue"},
		{"10.0.0.5", "-x", "ftp://proxy:21"},
		{"10.0.0.5", "-fc", "abc"},
		{"10.0.0.5", "-p", "0"},
		{"10.0.0.5", "-c", "0"},
		{"10.0.0.5", "-d", "bad domain"},
		{"-l", "-", "-w", "-"},
		{"10.0.0.5", "-hosts", "-", "-w", "-"},
		{"10.0.0.5", "-hosts", "/nonexistent/hosts.txt"},
		{"10.0.0.5", "-sni", "bad name"},
		{"-d", "corp.htb"},
	} {
		o, err := parseArgs(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		e, _, _ := testEnv("")
		if _, _, err := buildConfig(o, e); err == nil {
			t.Errorf("buildConfig(%v) succeeded, want error", args)
		}
	}
}

// -hosts supplies full names and replaces the built-in words, unless -w
// asks for words too.
func TestHostsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts.txt")
	os.WriteFile(file, []byte("App.Example.com\nhttps://intra.corp.htb/login\nnot a host\n# comment\n"), 0o644)

	o, _ := parseArgs([]string{"10.0.0.5", "-hosts", file, "-sni", "none"}, io.Discard)
	e, _, errb := testEnv("")
	cfg, _, err := buildConfig(o, e)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Hosts, []string{"app.example.com", "intra.corp.htb"}) || cfg.Words != nil {
		t.Errorf("hosts %v, %d words", cfg.Hosts, len(cfg.Words))
	}
	if cfg.SNI != scan.SNINone {
		t.Errorf("sni %q", cfg.SNI)
	}
	if !strings.Contains(errb.String(), "skipped 1 invalid") {
		t.Errorf("no warning about the invalid line: %q", errb)
	}

	words := filepath.Join(t.TempDir(), "w.txt")
	os.WriteFile(words, []byte("dev\n"), 0o644)
	o, _ = parseArgs([]string{"10.0.0.5", "-hosts", file, "-w", words, "-sni", "Front.Example.com"}, io.Discard)
	e, _, _ = testEnv("")
	if cfg, _, err = buildConfig(o, e); err != nil || len(cfg.Words) != 1 || len(cfg.Hosts) != 2 || cfg.SNI != "front.example.com" {
		t.Errorf("with -w: %d words, %d hosts, sni %q, err %v", len(cfg.Words), len(cfg.Hosts), cfg.SNI, err)
	}
}

func TestTargetsFromStdin(t *testing.T) {
	o, _ := parseArgs([]string{"-d", "corp.htb", "-p", "8080"}, io.Discard)
	e, _, _ := testEnv("10.0.0.5\n# comment\n10.0.0.6\n")
	_, targets, err := buildConfig(o, e)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[1].String() != "http://10.0.0.6:8080" {
		t.Errorf("targets %v", targets)
	}
}

func TestRunJSONAndOutputFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, _ := net.SplitHostPort(r.Host)
		if h == "dev.corp.test" {
			fmt.Fprint(w, "<title>Dev</title> dev site")
			return
		}
		fmt.Fprint(w, "<title>Default</title> nothing here")
	}))
	defer srv.Close()

	dir := t.TempDir()
	words := filepath.Join(dir, "words.txt")
	os.WriteFile(words, []byte("dev\nwww\nmail\n"), 0o644)
	outFile := filepath.Join(dir, "hits.jsonl")

	e, out, errb := testEnv("")
	code := run(context.Background(), []string{srv.URL, "-d", "corp.test", "-w", words, "-json", "-o", outFile, "-no-discovery"}, e)
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, errb)
	}
	var r scan.Result
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &r); err != nil {
		t.Fatalf("stdout is not one JSON line: %q", out)
	}
	if r.Host != "dev.corp.test" || r.Status != 200 || r.Title != "Dev" {
		t.Errorf("result %+v", r)
	}
	saved, _ := os.ReadFile(outFile)
	if !bytes.Equal(saved, out.Bytes()) {
		t.Errorf("-o file differs from stdout:\n%s\nvs\n%s", saved, out)
	}
	if !strings.Contains(errb.String(), "1 vhost") {
		t.Errorf("summary missing from stderr:\n%s", errb)
	}
}

func TestRunUnreachableExitsNonZero(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	e, _, errb := testEnv("")
	if code := run(context.Background(), []string{"http://" + addr, "-d", "corp.test", "-timeout", "1s"}, e); code != 1 {
		t.Errorf("exit %d, want 1; stderr:\n%s", code, errb)
	}
	if !strings.Contains(errb.String(), "unreachable") {
		t.Errorf("stderr lacks unreachable note:\n%s", errb)
	}
}

func TestFormatHit(t *testing.T) {
	got := formatHit(scan.Result{Host: "admin.corp.htb", Status: 302, Length: 0, Location: "/login", Target: "http://10.0.0.5:80", Source: "tls"}, false)
	want := "admin.corp.htb                  302  0B       → /login  http://10.0.0.5:80  [tls]"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	got = formatHit(scan.Result{Host: "billing.corp.htb", Status: 403, Length: 153, Title: "403 Forbidden", Target: "http://10.0.0.5:80", Source: "wordlist", Diff: "headers"}, false)
	if !strings.HasSuffix(got, "http://10.0.0.5:80  (headers differ)") {
		t.Errorf("header-only hit: %q", got)
	}
	long := "https://idp.example/sso?req=" + strings.Repeat("x", 5000)
	got = formatHit(scan.Result{Host: "sso.corp.htb", Status: 302, Location: long, Target: "http://10.0.0.5:80", Source: "wordlist"}, false)
	if !strings.Contains(got, "→ "+long[:200]+"…  http://10.0.0.5:80") {
		t.Errorf("long redirect not shortened: %d bytes", len(got))
	}
}
