# Findings: track an issue from detection to verified fix

Status: first slice, in progress.

## Why

Today a scan shows results and the user leaves. Nothing remembers the issue,
so nobody can tell whether it was fixed. A finding is the record that stays:
what was found, the evidence, who did what, and whether Verdyx has checked
that it's gone.

## The first slice

Only the two recon results that are real, specific security issues:

| Kind | From | Severity |
|---|---|---|
| `subdomain_takeover` | A CNAME pointing at an unclaimed service | High if likely, medium if it needs a check |
| `exposed_key` | A secret pattern in first-party JavaScript | By key type: high for tokens and private keys, low for Google API keys, info for Firebase URLs |
| `email_spoofing` | Missing or weak SPF and DMARC records | Low to high by issue; see [coverage.md](coverage.md) |
| `exposed_file` | A downloadable `.git/HEAD` or `.env`, on verified domains only | Critical for `.env`, high for `.git` |
| `tls_certificate` | The served certificate is expired, expiring, for the wrong name, untrusted or not yet valid | High, or medium for expiring and not yet valid; see [coverage.md](coverage.md) |
| `vulnerable_component` | A software version the site shows (headers, generator tag, script URLs) with published CVEs. Only ever a possible match (`version-match` or `banner-match`), never confirmed | The worst CVE rating, capped at medium unless a CVE is known exploited; see [cve-enrichment.md](cve-enrichment.md) |

Other recon output (subdomain lists, archived URLs, endpoints) is
information, not an issue, and doesn't become a finding.

## States

| State | Set by | Meaning |
|---|---|---|
| `new` | Verdyx | Just detected |
| `confirmed` | A person | Someone checked and it's real |
| `fixed` | A person | Someone says it's fixed. **Not verified.** |
| `resolved` | **Verdyx only** | A retest found it gone |
| `false_positive` | A person, with a reason | The detection was wrong |
| `accepted_risk` | A team owner or admin, with a reason | Known and accepted |
| `reopened` | Verdyx or a person | It came back, or the fix didn't work |

Rules:

- **Nobody can set `resolved` by hand.** Only a retest that no longer sees the
  issue can.
- A retest that still sees the issue moves `fixed` to `reopened`.
- A new scan that sees a `resolved` issue again reopens it.
- **A failed check never counts as fixed.** If DNS or the page can't be
  reached, the retest is recorded as inconclusive and the state doesn't move.
- A scan that doesn't mention an old finding changes nothing. Only a retest
  can show something is gone.

Every change is a row in `finding_events` with who (or Verdyx), when, the old
and new state, the note, and the evidence for retests.

## Ownership

A finding belongs to a person or to a team, like scans and live hunts.

- Personal findings: only their owner sees them.
- Team findings: every member sees them; viewers can't change them; only
  owners and admins can accept a risk.
- The same issue is one finding per owner (`fingerprint` is unique per owner),
  so scanning twice doesn't make duplicates.
- Deleting an account deletes its personal findings.

## API

- `POST /findings/scan {"url", "teamId"?}` runs recon and records findings.
- `GET /findings?status=&teamId=` lists them.
- `GET /findings/{id}` returns one, with its history.
- `PATCH /findings/{id} {"status", "note"?}` changes the state.
- `POST /findings/{id}/retest` checks again (at most once a minute per finding).

## Not in this slice

- Passive versus active permissions. Domain ownership verification is now in
  [Assets](assets.md), and findings on a verified domain are marked as the
  owner's. Findings still use the same public, read-only checks recon runs
  for anyone.
- Scheduled scans, change alerts, tickets (GitHub, Jira, Slack), SARIF.
- Findings from file, URL and email scans.
