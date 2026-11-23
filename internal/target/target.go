// Package target parses scan targets: IPs, hostnames, host:port pairs,
// URLs, CIDR blocks and IP ranges.
package target

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Target is one server endpoint to scan.
type Target struct {
	Scheme   string // "http" or "https"
	Host     string // IP or hostname as given
	Port     int
	Explicit bool   // scheme was given by the user, not guessed from the port
	IP       string // address a hostname was pinned to; empty for IP targets
}

// Addr returns the address to dial: the pinned IP when there is one, so
// every request of a scan reaches the same server.
func (t Target) Addr() string {
	host := t.Host
	if t.IP != "" {
		host = t.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(t.Port))
}

// String returns the target as a URL without path, e.g. https://10.0.0.5:443.
func (t Target) String() string {
	return t.Scheme + "://" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// IsIP reports whether the target host is an IP address.
func (t Target) IsIP() bool { return net.ParseIP(t.Host) != nil }

// DefaultPorts are scanned when neither the target nor -p names a port.
var DefaultPorts = []int{80, 443}

// maxHosts caps CIDR and range expansion.
const maxHosts = 1 << 16

var tlsPorts = map[int]bool{443: true, 4443: true, 8443: true, 9443: true, 10443: true}

// SchemeForPort guesses the scheme for a port without an explicit scheme.
func SchemeForPort(port int) string {
	if tlsPorts[port] {
		return "https"
	}
	return "http"
}

// DefaultPort returns the standard port for a scheme.
func DefaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// ParseAll expands every spec and removes duplicates, keeping order.
// ports applies to specs that carry no port of their own; nil means defaults.
func ParseAll(specs []string, ports []int) ([]Target, error) {
	var out []Target
	seen := map[string]bool{}
	for _, spec := range specs {
		ts, err := Parse(spec, ports)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			if !seen[t.String()] {
				seen[t.String()] = true
				out = append(out, t)
			}
		}
		if len(out) > maxHosts*4 {
			return nil, fmt.Errorf("too many targets (over %d)", maxHosts*4)
		}
	}
	return out, nil
}

// Parse expands one target spec.
func Parse(spec string, ports []int) ([]Target, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	scheme := ""
	hostPart := spec
	if strings.Contains(spec, "://") {
		u, err := url.Parse(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q: %v", spec, err)
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("invalid target %q: scheme must be http or https", spec)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("invalid target %q: missing host", spec)
		}
		hostPart = u.Host
	} else if before, _, ok := strings.Cut(hostPart, "/"); ok {
		// "example.com/path" is a host with a path; "10.0.0.0/24" is a CIDR.
		h := before
		if hh, _, err := net.SplitHostPort(before); err == nil {
			h = hh
		}
		if _, err := netip.ParseAddr(h); err != nil {
			hostPart = before
		}
	}

	host, port, err := splitHostPort(hostPart)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %v", spec, err)
	}
	hosts, err := expandHosts(host)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %v", spec, err)
	}

	var plist []int
	switch {
	case port > 0:
		plist = []int{port}
	case len(ports) > 0:
		plist = ports
	case scheme != "":
		plist = []int{DefaultPort(scheme)}
	default:
		plist = DefaultPorts
	}

	out := make([]Target, 0, len(hosts)*len(plist))
	for _, h := range hosts {
		for _, p := range plist {
			s := scheme
			if s == "" {
				s = SchemeForPort(p)
			}
			out = append(out, Target{Scheme: s, Host: h, Port: p, Explicit: scheme != ""})
		}
	}
	return out, nil
}

// ParsePorts parses "80,443,8000-8010".
func ParsePorts(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	add := func(p int) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		if !isRange {
			add(a)
			continue
		}
		b, err := parsePort(hi)
		if err != nil {
			return nil, err
		}
		if b < a {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		for p := a; p <= b; p++ {
			add(p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports in %q", s)
	}
	return out, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

// splitHostPort separates an optional port, accepting bare IPv6 addresses.
func splitHostPort(s string) (string, int, error) {
	switch {
	case strings.HasPrefix(s, "["):
		if strings.Contains(s, "]:") {
			h, p, err := net.SplitHostPort(s)
			if err != nil {
				return "", 0, err
			}
			port, err := parsePort(p)
			return h, port, err
		}
		return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), 0, nil
	case strings.Count(s, ":") > 1: // bare IPv6, possibly CIDR
		return s, 0, nil
	case strings.Contains(s, ":"):
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, err
		}
		port, err := parsePort(p)
		return h, port, err
	}
	return s, 0, nil
}

func expandHosts(h string) ([]string, error) {
	if h == "" {
		return nil, fmt.Errorf("missing host")
	}
	if strings.Contains(h, "/") {
		return expandCIDR(h)
	}
	if before, after, ok := strings.Cut(h, "-"); ok {
		if start, err := netip.ParseAddr(before); err == nil {
			return expandRange(start, after)
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return []string{a.Unmap().String()}, nil
	}
	if strings.ContainsAny(h, " \t/\\?#@") {
		return nil, fmt.Errorf("invalid host %q", h)
	}
	return []string{strings.ToLower(strings.TrimSuffix(h, "."))}, nil
}

func expandCIDR(s string) ([]string, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil, err
	}
	p = p.Masked()
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits > 16 {
		return nil, fmt.Errorf("CIDR %s is larger than /%d", s, p.Addr().BitLen()-16)
	}
	n := 1 << hostBits
	out := make([]string, 0, n)
	a := p.Addr()
	for i := 0; i < n; i++ {
		// Skip IPv4 network and broadcast addresses for blocks larger than /31.
		skip := a.Is4() && hostBits >= 2 && (i == 0 || i == n-1)
		if !skip {
			out = append(out, a.String())
		}
		a = a.Next()
	}
	return out, nil
}

func expandRange(start netip.Addr, endSpec string) ([]string, error) {
	end, err := netip.ParseAddr(endSpec)
	if err != nil {
		// Short form: 10.0.0.1-50 replaces the last octet.
		n, aerr := strconv.Atoi(endSpec)
		if aerr != nil || !start.Is4() || n < 0 || n > 255 {
			return nil, fmt.Errorf("invalid range end %q", endSpec)
		}
		b := start.As4()
		b[3] = byte(n)
		end = netip.AddrFrom4(b)
	}
	if start.BitLen() != end.BitLen() || end.Less(start) {
		return nil, fmt.Errorf("invalid range %s-%s", start, end)
	}
	var out []string
	for a := start; ; a = a.Next() {
		out = append(out, a.String())
		if len(out) > maxHosts {
			return nil, fmt.Errorf("range %s-%s has more than %d addresses", start, end, maxHosts)
		}
		if a == end {
			break
		}
	}
	return out, nil
}
