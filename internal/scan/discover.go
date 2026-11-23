package scan

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/BehiSecc/vhound/internal/wordlist"
)

// Found is a hostname learned from the target itself.
type Found struct {
	Name   string `json:"name"`
	Source string `json:"source"` // ptr, tls or redirect
}

const (
	discoverTimeout = 5 * time.Second
	maxAutoDomains  = 5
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

// inferDomains picks base domains from discovered names when the user gave
// none: the registrable domain of each redirect or certificate name.
func inferDomains(found []Found) []string {
	var out []string
	seen := map[string]bool{}
	for _, src := range []string{"redirect", "tls"} {
		for _, f := range found {
			if f.Source != src || net.ParseIP(f.Name) != nil || !strings.Contains(f.Name, ".") {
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
