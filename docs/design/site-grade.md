# Website security grade and attack surface

Status: first slice.

## Why

The website checks listed 36 modules of facts, plus a header score that only
counted which headers were present. Nobody could tell at a glance whether a
site was well protected, or what to change first. The grade answers both: one
letter, and a list of findings worst first, each with what it risks and how to
fix it.

## What it reads

Only what any visitor can observe. Nothing is attacked, so any site can be
graded:

- the page load (headers, cookies, insecure resources on the page)
- a real TLS handshake, the same check findings scans use (`tls::tls_section`)
- SPF and DMARC, the same check findings scans use (`exposure::email_section`)
- DNS (CAA, DNSSEC), `/.well-known/security.txt`
- Shodan InternetDB for the address (open ports, linked CVEs)
- the software versions the page shows, looked up in OSV.dev and NVD (the
  findings scan's CVE check, `cve::cve_section`)
- light probes (`site_probes.rs`), none of which sends an attack payload:
  - one TLS 1.0 and one TLS 1.1 ClientHello, read until the server's first
    reply, then closed
  - the page requested with an `Origin` header for a made-up site and for
    `null`, reading only the CORS response headers
  - `<script>.map` for up to three of the site's own scripts
  - DNS lookups for DKIM (18 common selectors), MTA-STS, TLS-RPT and BIMI

## Checks

| Id | Severity | When |
|---|---|---|
| `no-https` | high, and the grade is F | The page isn't served over HTTPS |
| `cert-expired`, `cert-wrong-name`, `cert-untrusted` | high, and the grade is F | Browsers reject the certificate |
| `cert-expiring`, `cert-not-yet-valid` | medium | |
| `old-tls` | high | The best TLS version the server agrees is 1.0 or 1.1 |
| `legacy-tls-accepted` | medium | The server still accepts TLS 1.0 or 1.1, even if it prefers newer |
| `hsts-missing` / `hsts-short` | medium / low | No HSTS, or `max-age` under six months |
| `mixed-content` | medium | `http://` resources on an HTTPS page |
| `csp-missing` / `csp-weak` | medium / low | No CSP (report-only doesn't count), or one that doesn't stop injected scripts: `*`, `https:`, `data:`, `'unsafe-eval'`, or `'unsafe-inline'` without a nonce or hash. A nonce or hash with `'strict-dynamic'` is strong |
| `clickjacking` | medium | Neither `frame-ancestors` nor `X-Frame-Options: DENY/SAMEORIGIN` |
| `nosniff-missing` | low | |
| `referrer-leaky` | low | `unsafe-url` |
| `cookie-not-secure` | medium | A cookie without `Secure` on an HTTPS site |
| `cookie-not-httponly` | low | A session-like cookie (by name) without `HttpOnly` |
| `login-form-http` / `login-form-get` | high | A password form posts to `http://`, or uses GET |
| `login-form-no-csrf-field` | info | A POST password form with no token-like field (a lead: apps often use headers instead) |
| `cors-reflects-credentials` / `cors-reflects` | high / low | The made-up origin or `null` is echoed back, with or without credentials |
| `source-maps` | low | A first-party script's `.map` is served |
| `mta-sts-missing` / `dkim-not-found` | low / info | Only for domains with MX records |
| `<cve finding ids>` | from the CVE check | A version the page shows has published CVEs; a possible match |
| `coop-missing` | info | No Cross-Origin-Opener-Policy |
| `dmarc-*`, `spf-*` | from the email check | See [coverage.md](coverage.md) |
| `version-disclosure` | low | `Server`, `X-Powered-By` or `X-AspNet-Version` shows a version number |
| `risky-ports` | high | Shodan saw a database or remote-admin port open (MySQL, Redis, RDP, …) |
| `host-cves` | medium | Shodan links CVEs to the address. A possible match by version, never confirmed |
| `referrer-policy-missing`, `permissions-policy-missing`, `security-txt-missing`, `caa-missing` | info | Good practice; costs no points |

## Scoring

The Android audit's, so the grades read the same: high −20, medium −8, low −3,
info 0. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F. No HTTPS, or a
certificate browsers reject, makes it an F whatever else is right.

- A check that couldn't run (handshake timeout, DNS failure, Shodan down) is
  listed under "not checked" and counts neither way.
- A page that answers 4xx or 5xx isn't graded, because its headers are an
  error page's, often a bot wall's. The scanner identifies itself honestly
  (`Verdyx-Recon`), so sites that block bots stay ungraded rather than being
  graded on a page a visitor never sees.
- If the page can't load because its certificate is rejected, the grade comes
  from the handshake alone (F), with the page checks listed as not checked.

Every grade carries the label "Passive check of what the site shows any
visitor. Not a penetration test."

## Calibration

On 2026-12-10: GitHub, BBC and rs0n.io A; Cloudflare, Wikipedia and
securityheaders.com B; Google and example.com C; neverssl.com (HTTP only) F;
expired.badssl.com and wrong.host.badssl.com F. PayPal and Xfinity answered
403 to the scanner and weren't graded.

## Attack surface (`attack_surface.rs`)

The tester's view of the same observations, in `attackSurface`: how much there
is to test and where to start. **A higher score means more surface, not a less
secure site.** It is only produced for a page that loaded (2xx/3xx).

Leads, each with what was seen, what to test on a site you're authorized to
test, and the OWASP Web Security Testing Guide chapter to read:

| Category (cap) | Leads (points) |
|---|---|
| Application (50) | sign-in and sign-up (15), file upload (10), GraphQL / API endpoints (10 / 6), redirect parameters (6), JavaScript app shell (6), session cookies or JWTs (3–6), SSO/OAuth (5), password reset (4), payment routes (4), admin routes (4), MFA wording (3), other query parameters (1 each, up to 8) |
| Infrastructure (30) | non-web ports Shodan saw (4 each, up to 15; not counted behind a CDN, and never Cloudflare's proxy ports), names in certificate logs (2 / 6 / 10), cloud storage referenced (6) |
| Exposure (30) | CORS trusting any origin with cookies (15), versions with CVEs (6 each, up to 15), error details in the page (10), source maps (8), internal hostnames or valid private IPv4 addresses (5), no CSP that stops XSS (4), versions in headers (3), developer comments (3) |

Low < 25, Medium < 50, High < 75, otherwise Critical. Routes count only as
whole path segments on the site itself, so `/authors` isn't `/auth`.

Calibration on 2026-12-10: verdyx.dev 15 (Low), rs0n.io 15 (Low),
Wikipedia 4 (Low), kibisports.com 38 (Medium), GitHub 45 (Medium).

Deliberately left out: sending attack payloads (a WAF block test, XSS or
GraphQL introspection probes) to sites nobody has proved they own.

## Not in this slice

- Grades on Assets and over time (a trend per domain), and grade-change alerts.
- HTTP→HTTPS redirect checking when the submitted address is already HTTPS.
- Non-443 ports for the TLS handshake.
- Weighting by what the site does (a login page with no CSP matters more).
- More sensitive-path probes (`/.git/config`, `/actuator/env`, backups): they
  belong to the findings scan, on verified domains only.
- Certificate key size and signature algorithm.
- Active probes (WAF block test, GraphQL introspection, open-redirect check)
  for domains verified in Assets.
