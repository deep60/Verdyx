# Coverage: email spoofing and exposed files

Status: first slice of wider scanner coverage.

## Why

A findings scan looked for two things: subdomain takeovers and keys in
public JavaScript. The blueprint's second quarter asks for DNS, TLS and
service intelligence. These two checks were picked because they're common
real issues, Verdyx can show proof of each, a retest can confirm the fix,
and neither needs anything intrusive.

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

## How they fit

Both add a section to the scan's report (`email`, `files`) with `available`
and `issues`. From there they work like the existing checks:

- Each issue becomes a finding (`email_spoofing`, `exposed_file`) with
  evidence and a retest.
- A check that couldn't run is listed in the scan's `incomplete`, so scan
  comparisons skip it and reports say it isn't an all-clear.
- Alerts, monitoring, reports and email pick them up with no changes of their
  own.

## Not in this slice

TLS certificate checks (expired, expiring, wrong name), DKIM (it needs the
selector, which DNS doesn't list), more exposed paths, and CVE matching from
service banners. The blueprint warns against reporting fingerprints as
confirmed vulnerabilities, so banner-based CVEs need their own design.
