# vhound

vhound finds virtual hosts on web servers. It sends candidate names as the Host header (and as TLS SNI on HTTPS) to a server and reports the names that answer differently from hostnames that cannot exist. Catch-all pages, wildcard vhosts, pages that echo the Host header and pages with random tokens or timestamps stay quiet.

It is a modern replacement for [VHostScan](https://github.com/codingo/VHostScan): concurrent, a single static binary, and accurate on servers where VHostScan reports every word in the list.

## Installation

```sh
go install github.com/BehiSecc/vhound/cmd/vhound@latest
```

Or from a checkout: `go build -o vhound ./cmd/vhound`. Building needs Go 1.26 or newer; older toolchains download it on their own.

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
*.apps.corp.htb                 200  812B     App Gateway  http://10.10.10.5:80  [wildcard]
git-dev.corp.htb                200  2.0KB    Gitea  http://10.10.10.5:80  [permutation]
✓ 6 vhosts · 1 target · 3613 requests in 1.6s · 1 unreachable
```

Results go to stdout; target info, progress and the summary go to stderr, so piping works as expected.

```sh
# No -d: vhound takes the domain from redirects, cookies and the TLS certificate.
vhound 10.10.10.5

# HTTPS on a custom port, your own wordlist, JSON lines to a file.
vhound https://203.0.113.7:8443 -d example.com -w subdomains.txt -json -o hits.jsonl

# Which of these IPs serves which of the subdomains you already know?
vhound 198.51.100.0/24 -hosts known-subdomains.txt -p 443

# Many targets and ports from stdin.
cat ips.txt | vhound -d example.com -p 80,443,8080,8443 -q

# Through Burp, HuntProxy or a SOCKS pivot.
vhound 10.10.10.5 -d corp.htb -x http://127.0.0.1:8080
vhound 172.16.1.20 -d corp.local -x socks5://127.0.0.1:1080

# Through an SSH port forward: connect to localhost:8000, send Host without the port.
vhound 127.0.0.1:8000 -d corp.local -host-port 80

# The front end routes by SNI, the backend by Host: keep the SNI, vary the Host.
vhound https://203.0.113.7 -d example.com -sni www.example.com
```

Targets can be an IP, hostname, `host:port`, URL, CIDR (`10.0.0.0/24`) or range (`10.0.0.1-20`). Without a port, both 80 (http) and 443 (https) are scanned. Without a scheme, ports 443, 4443, 8443, 9443 and 10443 start as HTTPS and everything else as HTTP; if the port turns out to speak the other protocol, vhound switches. A hostname is resolved once and the scan stays on that address.

## How it works

1. **Baseline.** For each target, vhound requests the server's own address and three random names under each base domain, plus random unrelated and single-label names. Each kind of name becomes a template: the content all its probes share, plus how much changed between them. A target given by name is a real vhost, so its own page is not part of the baseline: other vhosts that answer just like it are still reported.
2. **Discovery.** Names from reverse DNS, the certificate, redirects, cookie domains, allowed origins and links in the page are added as candidates. With no `-d`, the registrable domains of the names that describe the target itself become the base domains.
3. **Scan.** Words become `<word>.<domain>` (`%s` entries are substituted, so VHostScan lists work); `-hosts` names are tried as they are. Before comparing, the requested hostname and the base domains are masked. A candidate stands out if it differs from every template in status, redirect target, headers, title or content.
4. **Confirm.** Before a hit is printed, vhound requests three fresh random siblings of it (`<random>.dev.example.com` for `api.dev.example.com`) and the candidate once more. If the siblings now get the same answer, nothing is reported and the baseline learns that answer. This is what keeps timestamps, a server that starts blocking, and wildcards from flooding the output. A parent with its own catch-all is reported once, as `*.dev.example.com`, also when a real vhost below it was found first.
5. **Follow up.** Each hit can give away more names: its certificate, where it redirects to, links, cookie domains, and its environment twins (`portal-dev`, `portal-staging` for `portal-prod`). Those are scanned too.

On HTTPS, each request carries the candidate as SNI, so vhosts that are routed by SNI are found too. If the server refuses unknown names outright (a TLS alert, a closed connection), hosts refused the same way count as "not found" instead of errors.

### When the target pushes back

- **Rate limits.** A 429, 502, 503 or 504 answer is waited out (`Retry-After` is honoured) and the host is asked again, so no host is skipped because of it. If several such answers come close together, vhound halves its request rate for that target until they stop, and says so. `-rate` sets a ceiling from the start.
- **Not rate limits.** If unknown hosts always get a 503 (a proxy with no backend for them), that is the baseline. If one host, or a whole wildcard subtree, keeps answering 502 while an unrelated name keeps answering normally, that host or `*.subtree` is reported.
- **Blocked or down.** The scan of a target stops, and says how far it got, when three hosts in a row stay throttled through every retry, or when a host that did answer (the latest hit, or the target's own address) no longer does. That check runs after 30 failed requests in a row and every 200 hosts the server refuses.
- **Proxy.** With `-x`, DNS lookups are skipped so nothing about the target reaches the local resolver.
- **Third parties.** Identity providers and CDNs, such as `login.microsoftonline.com`, never become base domains or candidates.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-d`, `-domain` | registrable domain of the target, or discovered | Base domain; repeatable or comma-separated |
| `-w`, `-wordlist` | built-in (3,500+ names) | Wordlist file, `-` for stdin |
| `-hosts` | | File of full hostnames, tried as they are; without `-w` the built-in words are not used |
| `-t`, `-target` / `-l`, `-list` | | Targets as flags or from a file (`-` for stdin) |
| `-p`, `-ports` | `80,443` | Ports for targets without one, e.g. `80,8000-8010` |
| `-path` | `/` | Request path |
| `-H`, `-header` | | Extra header, repeatable; overrides User-Agent and Accept |
| `-host-port` | target port | Port written into the Host header |
| `-sni` | each candidate | HTTPS: send this SNI with every request; `none` sends no SNI |
| `-x`, `-proxy` | | `http://`, `https://` or `socks5://` proxy |
| `-c` | `40` | Concurrent requests |
| `-rate` | unlimited | Max requests per second |
| `-timeout` | `10s` | Per-request timeout |
| `-fc` / `-fs` | | Never report these status codes / body sizes |
| `-no-discovery` | | Use only the wordlist and `-hosts`: no discovered names, no follow-up |
| `-json` | | JSON lines on stdout |
| `-o`, `-output` | | Also write results to a file |
| `-q`, `-silent` | | Results only |
| `-v`, `-verbose` | | Show request errors and baseline responses |

JSON fields:

| Field | Meaning |
| --- | --- |
| `host`, `target` | The vhost and the server it was found on |
| `status`, `length`, `words`, `lines`, `title`, `location`, `server` | The response |
| `source` | Where the name came from: `wordlist`, `hosts`, `tls`, `ptr`, `redirect`, `cookie`, `cors`, `page`, `permutation` or `wildcard` |
| `diff` | What differs from the closest page for unknown hosts: `status`, `redirect`, `headers`, `title`, `body`, or `refused` when unknown hosts get no answer |
| `similarity` | Content similarity to the closest baseline page, 0–1 |
| `hash` | Hash of the masked body; equal hashes mean the same page |

The exit status is 0 when the scan ran, 1 when no target was reachable or output failed, 2 for usage errors and 130 when interrupted.

## Limits

- **One path.** Only `-path` (default `/`) is requested. Two vhosts that answer it identically, headers included, cannot be told apart.
- **HTTPS speed.** With the candidate as SNI every name needs its own TLS handshake. `-sni` reuses connections and is much faster, but only finds vhosts that are routed by the Host header.
- **Large wordlists.** The list is held in memory, about 160 MB per million words.
- **Slowing down is one-way.** Once a target has made vhound slow down, the scan of that target does not speed up again.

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

## License

MIT. See [LICENSE](LICENSE).
