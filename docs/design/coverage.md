# Coverage: email spoofing, exposed files and TLS certificates

Status: the first two slices of wider scanner coverage.

## Why

A findings scan looked for two things: subdomain takeovers and keys in
public JavaScript. The blueprint's second quarter asks for DNS, TLS and
service intelligence. These two checks were picked because they're common
real issues, Verdyx can show proof of each, a retest can confirm the fix,
and neither needs anything intrusive. Known-vulnerable software versions are
covered separately, in [cve-enrichment.md](cve-enrichment.md).

## Email spoofing (every scan)

Two TXT lookups over DNS-over-HTTPS: the domain itself (SPF) and
`_dmarc.<domain>` (DMARC). Nothing is sent to the site.

| Issue | Severity | When |
|---|---|---|
| `dmarc-missing` | medium | No DMARC record |
| `dmarc-invalid` | medium | Several DMARC records, or no valid `p=` |
| `dmarc-none` | low | `p=none`: failing email is still delivered |
| `spf-allow-all` | high | SPF ends in `+all` or a bare `all` |
| `spf-multiple` | low | More than one SPF record, which is an SPF error |
| `spf-missing` | low | No SPF record |

`p=quarantine`, `p=reject`, `-all` and `~all` are fine. The fingerprint is
`email:<domain>:<issue>`, so moving from no DMARC to `p=none` resolves one
finding and opens a milder one, which is what happened.

## Exposed files (verified domains only)

Two HTTPS GETs on the scanned host: `/.git/HEAD` and `/.env`. They look for
things the owner wouldn't want read, so they only run when the owner has
verified the domain in Assets. That keeps them inside proven scope, as the
blueprint asks. On other domains the check is recorded as not run, so a
report never treats it as clean.

Only real files count, so a "not found" page served with 200 doesn't:

- `.git/HEAD` must be a ref (`ref: refs/…`) or a 40-character commit hash.
- `.env` must not be HTML and must have at least two `NAME=value` lines with
  upper-case names. Only the names are kept; **values are never stored.**

`.env` is critical (it usually holds secrets); `.git` is high (the source
and its history can usually be downloaded). Redirects are followed only
within the same domain over HTTPS, through the public-only resolver.

## TLS certificates (every scan)

Certificate transparency logs say what was issued for a name; they don't say
what the site serves. This check opens a TLS connection to the scanned host
on port 443, through the public-only resolver, completes the handshake and
closes it. No HTTP request is sent, so it's no more than the first step of
any visit.

| Issue | Severity | When |
|---|---|---|
| `cert-expired` | high | The served certificate's end date has passed |
| `cert-wrong-name` | high | None of its DNS names (SAN) cover the host |
| `cert-untrusted` | high | It doesn't chain to a root browsers trust: self-signed, a private CA, or a missing intermediate |
| `cert-expiring` | medium | It expires within 14 days |
| `cert-not-yet-valid` | medium | Its start date is in the future |

- **Each problem is reported once.** The chain is checked as of a moment
  inside the leaf certificate's own validity. So an expired certificate is
  reported as expired, not also as untrusted. The name is checked from the
  certificate's names, so a wrong name doesn't hide a trust problem either.
- **The trust store** is the Mozilla root list (`webpki-roots`). Verdyx
  doesn't fetch missing intermediates the way some browsers do, so a server
  that leaves one out is reported as untrusted. Some browsers fill the gap
  themselves, but many API clients, apps and older devices don't.
- **Fingerprints** are `tls:<host>:<issue>`. Renewing a certificate that was
  expiring resolves its finding at the next scan or retest. A certificate
  that lapses opens `cert-expired`, and `cert-expiring` resolves.
- **No connection, no verdict.** If the host has no HTTPS on 443, or the
  handshake fails or times out (10 s), the check is recorded as not run.
- **The section** keeps the certificate's subject, issuer, names, dates and
  the TLS version agreed. The findings' evidence carries the issuer, the end
  date and the names.

It was checked live against example.com (no issues) and badssl.com's
expired, wrong-name, self-signed and untrusted-root hosts. Each came back
with exactly the one expected issue
(`cargo test -- --ignored live_tls_check`).

## How they fit

Each adds a section to the scan's report (`email`, `files`, `tls`) with `available`
and `issues`. From there they work like the existing checks:

- Each issue becomes a finding (`email_spoofing`, `exposed_file`,
  `tls_certificate`) with evidence and a retest.
- A check that couldn't run is listed in the scan's `incomplete`, so scan
  comparisons skip it and reports say it isn't an all-clear.
- Alerts, monitoring, reports and email pick them up with no changes of their
  own.

## Not in these slices

Old protocol versions (TLS 1.0 and 1.1) and weak ciphers, which need a
client that still speaks them; certificates on subdomains other than the
scanned host; DKIM (it needs the selector, which DNS doesn't list); and more
exposed paths. CVE matching from service banners and script versions has its
own design, in [cve-enrichment.md](cve-enrichment.md).
