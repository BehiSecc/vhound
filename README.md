# vhound

vhound finds virtual hosts on web servers. It sends candidate names as the Host header (and as TLS SNI on HTTPS) to a server and reports the names that answer differently from hostnames that cannot exist. Catch-all pages, wildcard vhosts, pages that echo the Host header and pages with random tokens stay quiet.

It is a modern replacement for [VHostScan](https://github.com/codingo/VHostScan): concurrent, a single static binary, and accurate on servers where VHostScan reports every word in the list.

## Installation

```sh
go install github.com/BehiSecc/vhound/cmd/vhound@latest
```

Or from a checkout: `go build -o vhound ./cmd/vhound`.

## Usage

```sh
vhound 10.10.10.5 -d corp.htb
```

```text
✗ https://10.10.10.5:443  unreachable: dial tcp 10.10.10.5:443: connect: connection refused
» http://10.10.10.5:80  corp.htb  · 3531 hosts
  found    corp.htb (redirect)
corp.htb                        200  12.4KB   Corp  http://10.10.10.5:80  [redirect]
dev.corp.htb                    200  3.1KB    Dev Portal  http://10.10.10.5:80
admin.corp.htb                  302  154B     → /login  http://10.10.10.5:80
api.corp.htb                    404  27B      http://10.10.10.5:80
✓ 4 vhosts · 1 target · 3542 requests in 1.4s · 1 unreachable
```

Results go to stdout; target info, progress and the summary go to stderr, so piping works as expected.

```sh
# No -d: vhound takes the domain from redirects and the TLS certificate.
vhound 10.10.10.5

# HTTPS on a custom port, your own wordlist, JSON lines to a file.
vhound https://203.0.113.7:8443 -d example.com -w subdomains.txt -json -o hits.jsonl

# Many targets and ports from stdin.
cat ips.txt | vhound -d example.com -p 80,443,8080,8443 -q

# Through Burp, HuntProxy or a SOCKS pivot.
vhound 10.10.10.5 -d corp.htb -x http://127.0.0.1:8080
vhound 172.16.1.20 -d corp.local -x socks5://127.0.0.1:1080

# Through an SSH port forward: connect to localhost:8000, send Host without the port.
vhound 127.0.0.1:8000 -d corp.local -host-port 80
```

Targets can be an IP, hostname, `host:port`, URL, CIDR (`10.0.0.0/24`) or range (`10.0.0.1-20`). Without a port, both 80 (http) and 443 (https) are scanned; ports 443, 4443, 8443, 9443 and 10443 default to HTTPS, everything else to HTTP.

## How it works

1. **Baseline.** For each target, vhound requests the server's own address and three random names under each base domain, plus random unrelated and single-label names. Each kind of name becomes a template: the content all its probes share, plus how much changed between them.
2. **Discovery.** Reverse DNS, certificate names (CN and SANs) and redirect targets are added as candidates. With no `-d`, their registrable domains become the base domains.
3. **Scan.** Words become `<word>.<domain>` (`%s` entries are substituted, so VHostScan lists work). Before comparing, the requested hostname is masked in the body, title and `Location`. A candidate is reported only if it differs from every template in status, redirect target, title, or content.
4. **Wildcards.** If more than five hits return the same page, vhound treats it as another catch-all, stops printing it and says how many it hid.

On HTTPS, each request carries the candidate as SNI, so vhosts that are routed by SNI are found too. If the server rejects unknown names during the TLS handshake, failures count as "not found" instead of errors.

A few more details:
- **Rate limits:** 429, 502, 503 and 504 responses are retried once after `Retry-After`. They are never reported as vhosts; the target's summary says how many were skipped.
- **Wrong scheme:** if a port's scheme was guessed and the port speaks the other protocol, vhound switches scheme on its own.
- **Proxy:** with `-x`, reverse DNS is skipped so the target IP is not leaked to the local resolver.
- **Third parties:** redirects to identity providers and CDNs, such as `login.microsoftonline.com`, never become base domains.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-d`, `-domain` | target hostname or discovered | Base domain; repeatable or comma-separated |
| `-w`, `-wordlist` | built-in (3,500+ names) | Wordlist file, `-` for stdin |
| `-t`, `-target` / `-l`, `-list` | | Targets as flags or from a file (`-` for stdin) |
| `-p`, `-ports` | `80,443` | Ports for targets without one, e.g. `80,8000-8010` |
| `-path` | `/` | Request path |
| `-H`, `-header` | | Extra header, repeatable; overrides User-Agent and Accept |
| `-host-port` | target port | Port written into the Host header |
| `-x`, `-proxy` | | `http://`, `https://` or `socks5://` proxy |
| `-c` | `40` | Concurrent requests |
| `-rate` | unlimited | Max requests per second |
| `-timeout` | `10s` | Per-request timeout |
| `-fc` / `-fs` | | Never report these status codes / body sizes |
| `-no-discovery` | | Skip PTR, certificate and redirect discovery |
| `-json` | | JSON lines on stdout |
| `-o`, `-output` | | Also write results to a file |
| `-q`, `-silent` | | Results only |
| `-v`, `-verbose` | | Show request errors and baseline responses |

JSON fields: `host`, `target`, `status`, `length`, `words`, `lines`, `title`, `location`, `server`, `source` (`wordlist`, `tls`, `ptr`, `redirect`), `similarity` (to the closest baseline page, 0–1) and `hash` (of the masked body; equal hashes mean the same page).

The exit status is 0 when the scan ran, 1 when no target was reachable or output failed, 2 for usage errors and 130 when interrupted.

## Coming from VHostScan

| VHostScan | vhound |
| --- | --- |
| `-t 10.0.0.5 -p 8080` | `10.0.0.5:8080` |
| `-b example.com` | `-d example.com` |
| `--ssl` | `https://10.0.0.5` or port 443/8443 |
| `-r 80` (real port) | `-host-port 80` |
| `--ignore-http-codes 404` | `-fc 404` (rarely needed) |
| `--ignore-content-length N` | `-fs N` |
| `--unique-depth`, `--fuzzy-logic` | automatic baselines |
| `--prefix` / `--suffix` | put them in the wordlist or use `%s` entries |
| `--waf` | `-H "X-Forwarded-For: 127.0.0.1"` |
| `--user-agent` / `--random-agent` | `-H "User-Agent: ..."` |
| `--rate-limit 1` (seconds between requests) | `-rate 1` (requests per second) |
| `-oJ file` / `-oN file` | `-json -o file` / `-o file` |
| `--no-lookups` | `-no-discovery` |
