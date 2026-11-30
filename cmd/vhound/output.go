package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/BehiSecc/vhound/internal/scan"
	"github.com/BehiSecc/vhound/internal/target"
)

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	cyan   = "\033[36m"
)

// printer writes results to stdout (and -o) and everything else to stderr.
type printer struct {
	mu       sync.Mutex
	stdout   io.Writer
	stderr   io.Writer
	file     io.Writer
	json     bool
	color    bool // stdout
	ecolor   bool // stderr
	quiet    bool
	verbose  bool
	progress bool
	stats    *scan.Stats
	start    time.Time
	total    int // targets
	drawn    bool
	stopCh   chan struct{}
	wg       sync.WaitGroup

	reachable   int
	unreachable int
	writeErr    error
}

func newPrinter(e env, o *options, file io.Writer, stats *scan.Stats, targets int) *printer {
	noColor := os.Getenv("NO_COLOR") != ""
	return &printer{
		stdout:   e.stdout,
		stderr:   e.stderr,
		file:     file,
		json:     o.json,
		color:    e.stdoutTTY && !noColor && !o.json,
		ecolor:   e.stderrTTY && !noColor,
		quiet:    o.quiet,
		verbose:  o.verbose,
		progress: e.stderrTTY && !o.quiet,
		stats:    stats,
		start:    time.Now(),
		total:    targets,
	}
}

func (p *printer) hooks() scan.Hooks {
	return scan.Hooks{Target: p.target, Hit: p.hit, Error: p.reqErr, Done: p.done}
}

func paint(on bool, code, s string) string {
	if !on || s == "" {
		return s
	}
	return code + s + reset
}

func statusColor(code int) string {
	switch {
	case code >= 500:
		return red
	case code >= 400:
		return yellow
	case code >= 300:
		return cyan
	}
	return green
}

// info writes a stderr line, keeping the progress line intact.
func (p *printer) info(format string, a ...any) {
	if p.quiet {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	fmt.Fprintf(p.stderr, format+"\n", a...)
}

func (p *printer) target(i scan.TargetInfo) {
	p.mu.Lock()
	if i.Err != nil {
		p.unreachable++
	} else {
		p.reachable++
	}
	p.mu.Unlock()

	c := p.ecolor
	if i.Err != nil {
		// Big ranges have many dead hosts; only list them when asked or few.
		if p.verbose || p.total <= 16 {
			p.info("%s %s  %s", paint(c, red, "✗"), i.Target, paint(c, dim, i.Err.Error()))
		}
		return
	}
	var b strings.Builder
	head := paint(c, bold, i.Target.String())
	if i.Target.IP != "" {
		head += paint(c, dim, " ("+i.Target.IP+")")
	}
	if len(i.Domains) > 0 {
		d := strings.Join(i.Domains, ", ")
		if i.AutoDomains {
			d += " (auto)"
		}
		head += "  " + d
	}
	fmt.Fprintf(&b, "%s %s  %s", paint(c, cyan, "»"), head, paint(c, dim, fmt.Sprintf("· %d hosts", i.Candidates)))
	if len(i.Found) > 0 {
		var names []string
		for _, f := range i.Found {
			names = append(names, f.Name+paint(c, dim, " ("+f.Source+")"))
		}
		fmt.Fprintf(&b, "\n  %s %s", paint(c, dim, "found   "), strings.Join(names, ", "))
	}
	if p.verbose {
		fmt.Fprintf(&b, "\n  %s %s", paint(c, dim, "baseline"), strings.Join(i.Baselines, paint(c, dim, " · ")))
	}
	for _, n := range i.Notes {
		fmt.Fprintf(&b, "\n  %s %s", paint(c, yellow, "note    "), n)
	}
	p.info("%s", b.String())
}

func (p *printer) hit(r scan.Result) {
	var line, plain string
	if p.json {
		data, _ := json.Marshal(r)
		line, plain = string(data), string(data)
	} else {
		line, plain = formatHit(r, p.color), formatHit(r, false)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	if _, err := fmt.Fprintln(p.stdout, line); err != nil && p.writeErr == nil {
		p.writeErr = err
	}
	if p.file != nil {
		if _, err := fmt.Fprintln(p.file, plain); err != nil && p.writeErr == nil {
			p.writeErr = err
		}
	}
}

func formatHit(r scan.Result, c bool) string {
	host := r.Host
	if pad := 30 - len(host); pad > 0 {
		host += strings.Repeat(" ", pad)
	}
	detail := r.Title
	if r.Location != "" {
		// JSON keeps the full URL; one long redirect should not flood a line.
		detail = "→ " + scan.Truncate(r.Location, 200)
	}
	if detail != "" {
		detail = "  " + detail
	}
	s := fmt.Sprintf("%s  %s  %-7s%s  %s",
		paint(c, bold, host),
		paint(c, statusColor(r.Status), fmt.Sprint(r.Status)),
		scan.FormatSize(r.Length),
		detail,
		paint(c, dim, r.Target))
	if r.Source != "wordlist" {
		s += "  " + paint(c, dim, "["+r.Source+"]")
	}
	if r.Diff == "headers" {
		// Status, size and title equal the default page; say what differs.
		s += "  " + paint(c, dim, "(headers differ)")
	}
	return s
}

func (p *printer) reqErr(t target.Target, host string, err error) {
	if p.verbose {
		p.info("  %s %s %s  %s", paint(p.ecolor, red, "!"), host, paint(p.ecolor, dim, t.String()), err)
	}
}

func (p *printer) done(_ target.Target, notes []string) {
	for _, n := range notes {
		p.info("  %s %s", paint(p.ecolor, yellow, "note    "), n)
	}
}

func (p *printer) startProgress() {
	if !p.progress {
		return
	}
	p.stopCh = make(chan struct{})
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case <-t.C:
				p.mu.Lock()
				p.draw()
				p.mu.Unlock()
			}
		}
	}()
}

func (p *printer) stopProgress() {
	if p.stopCh == nil {
		return
	}
	close(p.stopCh)
	p.wg.Wait()
	p.mu.Lock()
	p.clear()
	p.mu.Unlock()
}

// draw and clear must be called with p.mu held.
func (p *printer) draw() {
	s := p.stats
	el := time.Since(p.start).Seconds()
	rate := 0.0
	if el > 0 {
		rate = float64(s.Requests.Load()) / el
	}
	fmt.Fprintf(p.stderr, "\r\033[K%s", paint(p.ecolor, dim, fmt.Sprintf("  %d/%d hosts · %.0f req/s · %d found · %d errors",
		s.Done.Load(), s.Queued.Load(), rate, s.Hits.Load(), s.Errors.Load())))
	p.drawn = true
}

func (p *printer) clear() {
	if p.drawn {
		fmt.Fprint(p.stderr, "\r\033[K")
		p.drawn = false
	}
}

func (p *printer) summary(interrupted bool) {
	if p.quiet {
		return
	}
	s := p.stats
	c := p.ecolor
	hits := s.Hits.Load()
	mark := paint(c, green, "✓")
	switch {
	case interrupted:
		mark = paint(c, yellow, "■ interrupted ·")
	case p.reachable == 0:
		mark = paint(c, red, "✗")
	}
	targets := fmt.Sprintf("%d target", p.reachable)
	if p.reachable != 1 {
		targets += "s"
	}
	line := fmt.Sprintf("%s %d vhost%s · %s · %d requests in %s", mark, hits, plural(hits), targets,
		s.Requests.Load(), time.Since(p.start).Round(100*time.Millisecond))
	if p.unreachable > 0 {
		line += fmt.Sprintf(" · %d unreachable", p.unreachable)
	}
	if n := s.Errors.Load(); n > 0 {
		line += fmt.Sprintf(" · %d errors", n)
		if !p.verbose {
			line += " (-v to show)"
		}
	}
	p.info("%s", line)
}

func plural(n int64) string {
	if n == 1 {
		return ""
	}
	return "s"
}
