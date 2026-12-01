# Assets: the domains you've proved are yours

Status: first slice, in progress.

## Why

Findings, monitoring and alerts only make sense for things you own. Today
anyone can scan any site with the public, read-only checks, which is right
for bug bounty work. But Verdyx can't tell a company's own domains from a
target it's looking at. Before Verdyx runs anything on a schedule, sends
alerts, or does more than read public data, it needs proof that the domain
belongs to the person or team asking.

An **asset** is a domain in your inventory, with that proof.

## What this slice does

- **Add a domain** to your inventory, or a team's. Verdyx stores the
  registrable domain (`www.shop.example.co.uk` becomes `example.co.uk`), so
  one proof covers its subdomains.
- **Prove you control it**, one of two ways:

  | Method | What you publish | Checked with |
  |---|---|---|
  | DNS | A TXT record at `_verdyx-challenge.<domain>` with `verdyx-site-verification=<token>` | DNS over HTTPS |
  | HTTP | A file at `https://<domain>/.well-known/verdyx-verification.txt` containing the token | HTTPS GET, public addresses only, redirects only within the domain |

  The token is random and different for each asset, so one team's proof
  can't be reused by someone else.
- **Keep checking.** Once a day Verdyx checks again with the method that
  verified it.
- **Findings show ownership.** A finding on a verified domain is marked
  verified, so a team can tell its own issues from a target's.

## States

| State | Meaning |
|---|---|
| `pending` | Added, not yet verified |
| `verified` | Proof found. `verifiedAt` is the last time it was confirmed |
| `lapsed` | Was verified, but the proof is gone, or it couldn't be confirmed for 30 days |

Rules:

- **A check that couldn't run is inconclusive and changes nothing.** A DNS
  error, a timeout, or a server error never removes a verification, and never
  grants one.
- Only a definite answer moves the state: the TXT record or file is there
  (verified), or the DNS answer has no such record, or the file is missing
  (lapsed, if it was verified).
- If the daily check stays inconclusive for 30 days, the asset lapses. Proof
  that can't be confirmed isn't proof.
- A lapsed asset can be verified again at any time with the same token.

## Ownership and roles

Like findings: an asset belongs to a person or a team.

- Team members can add and verify; viewers can only read.
- Only team owners and admins can remove an asset.
- The same domain can be in more than one inventory (a company team and a
  consultant, say). Each has its own token and its own proof.
- At most 100 assets per person or team.
- Verifying by hand is limited to once every 30 seconds per asset.
- Deleting an account deletes its personal assets.

## API

- `GET /assets?teamId=` lists them, with the DNS record and file to publish.
- `POST /assets {"domain", "teamId"?}` adds one, or returns it if it's
  already there.
- `POST /assets/{id}/verify` checks both methods now.
- `DELETE /assets/{id}` removes it.

## Not in this slice

- **What verification unlocks.** Scheduled monitoring and alerts (the next
  step) will only run on verified assets. Active checks (anything beyond
  reading public data) will need a verified asset and an explicit opt-in.
- Assets that aren't domains: IP ranges, cloud accounts, repositories.
- Scan history per asset.
