package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/BehiSecc/vhound/internal/wordlist"
)

// Found is a hostname learned from the target itself.
type Found struct {
	Name string `json:"name"`
	// Source is where the name came from: ptr, tls, redirect, cookie, cors
	// or page.
	Source string `json:"source"`
}

const (
	discoverTimeout = 5 * time.Second
	maxAutoDomains  = 5
	harvestScan     = 256 << 10 // bytes of a body searched for hostnames
	maxHarvest      = 200       // names taken from one response
)

// lookupPTR returns reverse-DNS names for an IP.
func lookupPTR(ctx context.Context, ip string) []string {
	ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
	defer cancel()
	names, _ := net.DefaultResolver.LookupAddr(ctx, ip)
	return names
}

// certNames returns the CN and SANs of the certificate served for sni.
func certNames(ctx context.Context, dial dialFunc, addr, sni string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
	defer cancel()
	conn, err := dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(conn, tlsConfig(sni))
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, nil
	}
	return append([]string{certs[0].Subject.CommonName}, certs[0].DNSNames...), nil
}

// speaksTLS reports whether the port completes a TLS handshake or at least
// answers one with a TLS alert (as servers that insist on a known SNI do).
func speaksTLS(ctx context.Context, dial dialFunc, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
	defer cancel()
	conn, err := dial(ctx, addr)
	if err != nil {
		return false
	}
	tc := tls.Client(conn, tlsConfig(""))
	defer tc.Close()
	err = tc.HandshakeContext(ctx)
	if err == nil {
		return true
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "remote error"
}

// speaksPlainHTTP reports whether an HTTPS request failed because the
// server answered in plain HTTP.
func speaksPlainHTTP(err error) bool {
	var rh tls.RecordHeaderError
	return errors.As(err, &rh) || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

// locationHost returns the hostname of an absolute redirect target.
func locationHost(loc string) string {
	u, err := url.Parse(strings.TrimSpace(loc))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

// cleanName lowercases a discovered name and drops the wildcard prefix.
// It returns "" for names that cannot be a vhost.
func cleanName(n string) string {
	n = strings.TrimPrefix(strings.Trim(strings.ToLower(strings.TrimSpace(n)), "."), "*.")
	if !wordlist.ValidHost(n) {
		return ""
	}
	return n
}

// junkDomain reports names from default certificates that say nothing
// about the target.
func junkDomain(d string) bool {
	return d == "localhost" || d == "localdomain" || strings.HasSuffix(d, ".localdomain") ||
		d == "example.com" || d == "example.org" || d == "invalid"
}

// thirdParty are identity providers, CDNs and SaaS hosts that targets
// redirect to or share certificates with. They are never the target's own
// domain, so they are neither candidates nor base domains.
var thirdParty = map[string]bool{
	"microsoftonline.com": true, "microsoft.com": true, "live.com": true, "office.com": true,
	"office365.com": true, "windows.net": true, "azurewebsites.net": true, "azureedge.net": true,
	"google.com": true, "googleapis.com": true, "gstatic.com": true, "googleusercontent.com": true,
	"okta.com": true, "oktapreview.com": true, "auth0.com": true, "onelogin.com": true,
	"duosecurity.com": true, "pingone.com": true, "pingidentity.com": true, "amazoncognito.com": true,
	"amazonaws.com": true, "cloudfront.net": true, "cloudflare.com": true, "cloudflaressl.com": true,
	"cloudflareaccess.com": true, "akamai.net": true, "akamaihd.net": true, "akamaiedge.net": true,
	"fastly.net": true, "github.com": true, "gitlab.com": true, "facebook.com": true, "apple.com": true,
	"salesforce.com": true, "force.com": true, "zendesk.com": true, "atlassian.net": true,
	"shopify.com": true, "myshopify.com": true, "herokuapp.com": true, "wpengine.com": true,
	"letsencrypt.org": true,
}

// external reports whether a discovered name belongs to a third party.
func external(name string) bool {
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && thirdParty[d]
}

// registrable returns the registrable domain of host (example.com for
// www.example.com), or host itself when it has none.
func registrable(host string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// internalName reports whether name is under a TLD that is not on the
// public suffix list, such as .htb, .local or .corp. Such a name in a page
// can only be the target's own.
func internalName(name string) bool {
	suffix, icann := publicsuffix.PublicSuffix(name)
	return !icann && !strings.Contains(suffix, ".") && strings.Contains(name, ".")
}

// underAny reports whether name is one of the domains or below one.
func underAny(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// urlHostRe finds hostnames in absolute URLs, and in protocol-relative
// ones when they directly follow a quote or similar, so that a "//" code
// comment is not read as a URL.
var urlHostRe = regexp.MustCompile(`(?i)(?:https?:|["'(=])//([a-z0-9][a-z0-9_.-]*\.[a-z][a-z0-9-]+)`)

// harvest returns hostnames a response gives away. Strong names come from
// places that describe the site itself (where it redirects to, cookie
// domains, allowed origins); weak ones are any URL in the body or in
// policy headers, which often point at third parties.
func harvest(r *Response) (strong, weak []Found) {
	if h := locationHost(r.Header.Get("Location")); h != "" {
		strong = append(strong, Found{Name: h, Source: "redirect"})
	}
	for _, c := range r.Header.Values("Set-Cookie") {
		for _, attr := range strings.Split(c, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(attr), "=")
			if strings.EqualFold(k, "domain") {
				strong = append(strong, Found{Name: v, Source: "cookie"})
			}
		}
	}
	if h := locationHost(r.Header.Get("Access-Control-Allow-Origin")); h != "" {
		strong = append(strong, Found{Name: h, Source: "cors"})
	}

	seen := map[string]bool{}
	add := func(name string) {
		name = strings.ToLower(name)
		if len(weak) < maxHarvest && !seen[name] {
			seen[name] = true
			weak = append(weak, Found{Name: name, Source: "page"})
		}
	}
	for _, k := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, v := range r.Header.Values(k) {
			for _, tok := range strings.FieldsFunc(v, func(c rune) bool { return c == ' ' || c == ';' || c == ',' }) {
				if i := strings.Index(tok, "://"); i >= 0 {
					tok = tok[i+3:]
				}
				if i := strings.IndexAny(tok, "/:"); i >= 0 {
					tok = tok[:i]
				}
				if strings.Contains(tok, ".") {
					add(strings.TrimPrefix(tok, "*."))
				}
			}
		}
	}
	for _, k := range []string{"Link", "Refresh", "Content-Location"} {
		for _, v := range r.Header.Values(k) {
			for _, m := range urlHostRe.FindAllStringSubmatch(v, -1) {
				add(m[1])
			}
		}
	}
	body := r.Body
	if len(body) > harvestScan {
		body = body[:harvestScan]
	}
	for _, m := range urlHostRe.FindAllSubmatch(body, -1) {
		add(string(m[1]))
	}
	return strong, weak
}

// inferDomains picks base domains from discovered names when the user gave
// none: the registrable domain of names that describe the target itself.
// Names merely linked from a page count only under an internal TLD.
func inferDomains(found []Found) []string {
	var out []string
	seen := map[string]bool{}
	for _, src := range []string{"redirect", "cookie", "cors", "tls", "page"} {
		for _, f := range found {
			if f.Source != src || net.ParseIP(f.Name) != nil || !strings.Contains(f.Name, ".") {
				continue
			}
			if src == "page" && !internalName(f.Name) {
				continue
			}
			d, err := publicsuffix.EffectiveTLDPlusOne(f.Name)
			if err != nil || junkDomain(d) || thirdParty[d] || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) > maxAutoDomains {
		out = out[:maxAutoDomains]
	}
	return out
}

// Environment names used to guess the siblings of a known vhost.
var (
	envTokens = map[string]bool{
		"dev": true, "development": true, "test": true, "testing": true, "qa": true, "uat": true,
		"stage": true, "staging": true, "stg": true, "preprod": true, "pre": true, "prod": true,
		"production": true, "prd": true, "beta": true, "demo": true, "sandbox": true, "int": true,
		"old": true, "new": true, "internal": true, "live": true,
	}
	envSwaps = []string{"dev", "test", "qa", "uat", "stage", "staging", "stg", "preprod", "prod",
		"beta", "demo", "sandbox", "int", "old", "new", "internal"}
	envAdds = []string{"dev", "test", "staging", "stage", "uat", "qa", "preprod", "prod", "beta",
		"demo", "old", "new"}
)

// permute guesses the environment twins of a known vhost under one of the
// base domains: portal-prod.example.com gives portal-dev, portal-staging,
// portal…; portal.example.com gives portal-dev, dev-portal, dev.portal….
// Only the leftmost label changes.
func permute(name string, bases []string) []string {
	base := ""
	for _, b := range bases {
		if strings.HasSuffix(name, "."+b) && len(b) > len(base) {
			base = b
		}
	}
	if base == "" {
		return nil
	}
	left := strings.TrimSuffix(name, "."+base)
	label, rest, _ := strings.Cut(left, ".")
	if rest != "" {
		rest = "." + rest
	}
	parts := strings.Split(label, "-")
	var labels []string
	hasEnv := false
	for i, p := range parts {
		if !envTokens[p] {
			continue
		}
		hasEnv = true
		for _, e := range envSwaps {
			if e != p {
				q := slices.Clone(parts)
				q[i] = e
				labels = append(labels, strings.Join(q, "-"))
			}
		}
		if len(parts) > 1 { // portal-prod -> portal
			labels = append(labels, strings.Join(slices.Delete(slices.Clone(parts), i, i+1), "-"))
		}
	}
	if !hasEnv {
		for _, e := range envAdds {
			labels = append(labels, label+"-"+e, e+"-"+label, e+"."+label)
		}
	}
	var out []string
	seen := map[string]bool{name: true}
	for _, l := range labels {
		h := l + rest + "." + base
		if !seen[h] && wordlist.ValidHost(h) {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
