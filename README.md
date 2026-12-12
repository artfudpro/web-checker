# web-checker

Website security posture checker for bug hunters and site owners.
One command fetches a URL and reports its security headers (with a
simple grade), cookie flags, TLS certificate, redirect chain, tech
hints, and well-known files.

Standard library only — nothing to install.

## Usage

```bash
python3 web_checker.py check https://example.com
python3 web_checker.py check https://example.com --json
python3 web_checker.py check example.com          # https:// assumed
```

```text
URL:            https://example.com
Status:         200
Response time:  184 ms
Tech hints:     server=cloudflare

Security headers (grade C):
  [OK  ] strict-transport-security = max-age=63072000
  [MISS] content-security-policy
         Controls which resources may load; mitigates XSS.
  ...

Cookies:
  session: Secure, HttpOnly, SameSite=Lax

TLS:
  Protocol: TLSv1.3
  Issuer:   Let's Encrypt
  Expires:  2027-03-01 (79 days left)

Well-known files:
  /robots.txt: exists (HTTP 200)
  /sitemap.xml: not found (HTTP 404)
```

## What each check means

| Check | Why it matters |
| --- | --- |
| **Strict-Transport-Security** | Forces HTTPS; prevents downgrade attacks |
| **Content-Security-Policy** | Controls which resources may load; mitigates XSS |
| **X-Frame-Options / frame-ancestors** | Prevents clickjacking via framing |
| **X-Content-Type-Options: nosniff** | Stops MIME-type sniffing |
| **Referrer-Policy** | Limits URL data leaked to other sites |
| **Permissions-Policy** | Restricts camera/mic/geolocation etc. |
| **Cookie flags** | `Secure` (HTTPS only), `HttpOnly` (no JS access), `SameSite` (CSRF defense) |
| **TLS certificate** | Issuer, expiry, days left — catch expiring certs early |
| **Redirect chain** | See http→https and canonical-host redirects |
| **/robots.txt, /sitemap.xml** | Recon basics; also reveals disallowed paths worth reviewing |

The grade (A–F) is simply the fraction of the six security headers
present. It is a posture snapshot, not a security audit.

## Responsible use

Only check sites you own or are authorized to test — for example an
in-scope bug bounty program. This tool makes a handful of plain GET
requests (the page, `/robots.txt`, `/sitemap.xml`); it does not scan,
fuzz, brute-force, or exploit anything. Respect program scope and
rate limits, and report findings through the proper channel.

## Honest limits

- Headers are graded for **presence**, not correctness — a weak CSP
  still counts as present (the value is printed so you can judge).
- Only the first response's headers and the final URL after
  redirects are graded; subresources are not fetched.
- Tech hints come from `Server` / `X-Powered-By` headers only, which
  can be spoofed or stripped.
- TLS details come from a single handshake; cipher-suite strength
  and chain issues are out of scope (use a dedicated TLS scanner
  for that).

## Tests

```bash
python3 -m unittest -v
```

Grading logic is pure functions (no network); one fixture test runs
against a local `http.server` on 127.0.0.1.

## 🇮🇩 Bahasa Indonesia

Tools cek postur keamanan website buat bug hunter dan pemilik situs:
security header + grade, flag cookie, sertifikat TLS, redirect chain,
dan file robots.txt/sitemap.xml — satu perintah, tanpa install apa
pun (Python standar). Hanya untuk target yang kamu miliki atau punya
izin untuk dites, misalnya program bug bounty yang in-scope.

## Requirements

Python 3.10+.

## License

MIT — see [LICENSE](LICENSE).
