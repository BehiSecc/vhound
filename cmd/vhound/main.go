// Command vhound finds virtual hosts on web servers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/BehiSecc/vhound/internal/scan"
	"github.com/BehiSecc/vhound/internal/target"
	"github.com/BehiSecc/vhound/internal/wordlist"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // a second Ctrl-C now exits immediately
	}()
	os.Exit(run(ctx, os.Args[1:], env{
		stdin:      os.Stdin,
		stdinPiped: !isTerminal(os.Stdin),
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		stdoutTTY:  isTerminal(os.Stdout),
		stderrTTY:  isTerminal(os.Stderr),
	}))
}

type env struct {
	stdin                io.Reader
	stdinPiped           bool
	stdout, stderr       io.Writer
	stdoutTTY, stderrTTY bool
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// split flattens comma-separated values.
func (l listFlag) split() []string {
	var out []string
	for _, v := range l {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

type options struct {
	targets, domains, headers                  listFlag
	list, wordlist, ports, path, proxy, output string
	hosts, sni                                 string
	filterCodes, filterSizes                   string
	hostPort, concurrency, rate                int
	timeout                                    time.Duration
	noDiscovery, json, quiet, verbose, version bool
}

func parseArgs(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("vhound", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	str := func(p *string, def string, names ...string) {
		for _, n := range names {
			fs.StringVar(p, n, def, "")
		}
	}
	list := func(p *listFlag, names ...string) {
		for _, n := range names {
			fs.Var(p, n, "")
		}
	}
	boolean := func(p *bool, names ...string) {
		for _, n := range names {
			fs.BoolVar(p, n, false, "")
		}
	}
	list(&o.targets, "t", "target")
	list(&o.domains, "d", "domain")
	list(&o.headers, "H", "header")
	str(&o.list, "", "l", "list")
	str(&o.wordlist, "", "w", "wordlist")
	str(&o.hosts, "", "hosts")
	str(&o.sni, "", "sni")
	str(&o.ports, "", "p", "ports")
	str(&o.path, "/", "path")
	str(&o.proxy, "", "x", "proxy")
	str(&o.output, "", "o", "output")
	str(&o.filterCodes, "", "fc")
	str(&o.filterSizes, "", "fs")
	fs.IntVar(&o.hostPort, "host-port", 0, "")
	fs.IntVar(&o.concurrency, "c", 40, "")
	fs.IntVar(&o.rate, "rate", 0, "")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "")
	boolean(&o.noDiscovery, "no-discovery")
	boolean(&o.json, "json")
	boolean(&o.quiet, "q", "silent")
	boolean(&o.verbose, "v", "verbose")
	boolean(&o.version, "version")

	// Allow targets between flags: vhound 10.0.0.5 -d corp.htb
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				io.WriteString(stderr, usage)
			}
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		o.targets = append(o.targets, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return o, nil
}

const usage = `vhound finds virtual hosts on web servers. It sends candidate Host headers
(and TLS SNI) to a server and reports the names that answer differently from
hostnames that cannot exist, so catch-all and wildcard setups stay quiet.

Usage:
  vhound [flags] <target>...

Targets:
  10.10.10.5   10.10.10.5:8443   https://10.10.10.5   10.0.0.0/24   10.0.0.1-20
  Without a port, 80 (http) and 443 (https) are scanned. Targets may also be
  given with -t, read from -l, or piped on stdin.

Examples:
  vhound 10.10.10.5 -d corp.htb
  vhound https://203.0.113.7 -d example.com -w subdomains.txt
  vhound 198.51.100.0/24 -hosts known-subdomains.txt -p 443
  cat ips.txt | vhound -d example.com -p 80,8080,8443 -json -o hits.jsonl

Input:
  -d, -domain DOMAIN   base domain: words become <word>.<domain> (repeatable, comma list)
                       default: the target's hostname, or domains found on the target
  -w, -wordlist FILE   words, one per line; %s is replaced by the domain; - for stdin
                       (default: built-in list of common vhost names)
  -hosts FILE          full hostnames, tried as they are on every target; - for stdin
                       (without -w, only these and names found on the target are tried)
  -l, -list FILE       targets, one per line; - for stdin
  -p, -ports LIST      ports for targets without one, e.g. 80,443,8000-8010

Request:
  -path PATH           request path (default /)
  -H, -header "K: V"   extra header, repeatable (overrides User-Agent and Accept)
  -host-port PORT      port to put in the Host header, e.g. when scanning through
                       a tunnel on another local port (default: target port)
  -sni NAME            HTTPS: send this SNI with every request and vary only the Host
                       header; "none" sends no SNI (default: each candidate as SNI)
  -x, -proxy URL       http://, https:// or socks5:// proxy (CONNECT is used)
  -c N                 concurrent requests (default 40)
  -rate N              max requests per second (default unlimited)
  -timeout DURATION    per-request timeout (default 10s)

Filter:
  -fc CODES            never report these status codes, e.g. 400,404
  -fs SIZES            never report these body sizes in bytes
  -no-discovery        skip names from reverse DNS, certificates, redirects, cookies
                       and links, and guessed twins of found names (portal-dev, ...)

Output:
  -json                JSON lines on stdout
  -o, -output FILE     also write results to FILE
  -q, -silent          results only: no progress, target info or summary
  -v, -verbose         show request errors and baseline responses
  -version             print version
`

func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 && !e.stdinPiped {
		io.WriteString(e.stderr, usage)
		return 2
	}
	o, err := parseArgs(args, e.stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(e.stderr, "vhound: %v\nRun 'vhound -h' for usage.\n", err)
		return 2
	}
	if o.version {
		fmt.Fprintln(e.stdout, "vhound", buildVersion())
		return 0
	}
	cfg, targets, err := buildConfig(o, e)
	if err != nil {
		fmt.Fprintf(e.stderr, "vhound: %v\n", err)
		return 2
	}

	var out io.Writer
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			fmt.Fprintf(e.stderr, "vhound: %v\n", err)
			return 1
		}
		defer f.Close()
		out = f
	}

	var stats scan.Stats
	p := newPrinter(e, o, out, &stats, len(targets))
	p.startProgress()
	err = scan.Run(ctx, cfg, targets, p.hooks(), &stats)
	p.stopProgress()
	if err != nil {
		fmt.Fprintf(e.stderr, "vhound: %v\n", err)
		return 1
	}
	p.summary(ctx.Err() != nil)
	switch {
	case p.writeErr != nil:
		fmt.Fprintf(e.stderr, "vhound: writing results: %v\n", p.writeErr)
		return 1
	case ctx.Err() != nil:
		return 130
	case p.reachable == 0:
		return 1
	}
	return 0
}

func buildConfig(o *options, e env) (scan.Config, []target.Target, error) {
	var cfg scan.Config
	stdinUsers := 0
	for _, f := range []string{o.list, o.wordlist, o.hosts} {
		if f == "-" {
			stdinUsers++
		}
	}
	if stdinUsers > 1 {
		return cfg, nil, errors.New("only one of -l, -w and -hosts can read stdin")
	}

	var ports []int
	if o.ports != "" {
		var err error
		if ports, err = target.ParsePorts(o.ports); err != nil {
			return cfg, nil, err
		}
	}

	specs := o.targets.split()
	if o.list != "" {
		lines, err := readLines(o.list, e.stdin)
		if err != nil {
			return cfg, nil, err
		}
		specs = append(specs, lines...)
	} else if len(specs) == 0 && e.stdinPiped && stdinUsers == 0 {
		lines, err := readLines("-", e.stdin)
		if err != nil {
			return cfg, nil, err
		}
		specs = lines
	}
	if len(specs) == 0 {
		return cfg, nil, errors.New("no targets (run 'vhound -h' for usage)")
	}
	targets, err := target.ParseAll(specs, ports)
	if err != nil {
		return cfg, nil, err
	}
	if len(targets) == 0 {
		return cfg, nil, errors.New("no targets")
	}

	// A list of full hostnames replaces the built-in words unless -w asks
	// for words as well.
	if o.hosts == "" || o.wordlist != "" {
		if cfg.Words, err = wordlist.Load(o.wordlist, e.stdin); err != nil {
			return cfg, nil, err
		}
		if len(cfg.Words) == 0 {
			return cfg, nil, errors.New("wordlist is empty")
		}
	}
	if o.hosts != "" {
		lines, err := readLines(o.hosts, e.stdin)
		if err != nil {
			return cfg, nil, err
		}
		invalid := 0
		for _, l := range lines {
			if h, err := wordlist.NormalizeDomain(l); err == nil {
				cfg.Hosts = append(cfg.Hosts, h)
			} else {
				invalid++
			}
		}
		if invalid > 0 {
			fmt.Fprintf(e.stderr, "vhound: skipped %d invalid hostnames in %s\n", invalid, o.hosts)
		}
		if len(cfg.Hosts) == 0 {
			return cfg, nil, fmt.Errorf("no hostnames in %s", o.hosts)
		}
	}
	if o.sni != "" && o.sni != scan.SNINone {
		if cfg.SNI, err = wordlist.NormalizeDomain(o.sni); err != nil {
			return cfg, nil, fmt.Errorf("invalid -sni %q", o.sni)
		}
	} else {
		cfg.SNI = o.sni
	}
	for _, d := range o.domains.split() {
		nd, err := wordlist.NormalizeDomain(d)
		if err != nil {
			return cfg, nil, err
		}
		cfg.Domains = append(cfg.Domains, nd)
	}

	cfg.Headers = http.Header{}
	for _, h := range o.headers {
		k, v, ok := strings.Cut(h, ":")
		k = strings.TrimSpace(k)
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return cfg, nil, fmt.Errorf("invalid header %q (want \"Name: value\")", h)
		}
		if strings.EqualFold(k, "Host") {
			return cfg, nil, errors.New("-H Host is not allowed: vhound sets the Host header for each candidate")
		}
		k = http.CanonicalHeaderKey(k)
		cfg.Headers[k] = append(cfg.Headers[k], strings.TrimSpace(v))
	}

	if o.proxy != "" {
		raw := o.proxy
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return cfg, nil, fmt.Errorf("invalid proxy %q", o.proxy)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return cfg, nil, fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
		}
		cfg.Proxy = u
	}

	cfg.Path = o.path
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	if o.hostPort < 0 || o.hostPort > 65535 {
		return cfg, nil, fmt.Errorf("invalid -host-port %d", o.hostPort)
	}
	if o.concurrency < 1 {
		return cfg, nil, errors.New("-c must be at least 1")
	}
	if o.rate < 0 {
		return cfg, nil, errors.New("-rate cannot be negative")
	}
	if o.timeout <= 0 {
		return cfg, nil, errors.New("-timeout must be positive")
	}
	if cfg.FilterCodes, err = intSet(o.filterCodes, "-fc"); err != nil {
		return cfg, nil, err
	}
	if cfg.FilterSizes, err = intSet(o.filterSizes, "-fs"); err != nil {
		return cfg, nil, err
	}
	cfg.HostPort = o.hostPort
	cfg.Concurrency = o.concurrency
	cfg.Rate = o.rate
	cfg.Timeout = o.timeout
	cfg.Discovery = !o.noDiscovery
	return cfg, targets, nil
}

func intSet(s, name string) (map[int]bool, error) {
	out := map[int]bool{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid %s value %q", name, p)
		}
		out[n] = true
	}
	return out, nil
}

func readLines(path string, stdin io.Reader) ([]string, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, nil
}

func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
