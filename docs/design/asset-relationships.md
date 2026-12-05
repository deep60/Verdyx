# Asset relationships

Status: first slice built (blueprint Q2, "Asset relationships"). The
Evidence Graph (Q3) builds on it later.

## Why

A findings scan already learns how a domain is put together: its
subdomains, where each one points, which providers host it, which outside
scripts its page loads, who sends its mail, which CA signs its certificate
and which software versions it shows. Today Verdyx reads all of that, makes
findings from it, and then forgets it.

Keeping it answers three questions that findings alone can't:

1. **What is this domain made of?** An asset map per domain.
2. **What changed?** "Your site now loads a script from a host it never
   used before" or "a subdomain moved to a new hosting provider" is often
   the first sign of a compromise or a forgotten service, before any
   finding exists.
3. **What depends on this?** When a provider has an incident or a CA is
   distrusted, which of your hosts are affected (blast radius).

## Goals

- Record entities and relationships from every findings scan (manual, CI
  and monitoring), per owner, in Postgres.
- One canonical entity per thing: an IP address, host, or provider is one
  row however many scans see it ("don't create duplicate assets every time
  an IP or DNS record changes").
- Know when each relationship was first and last seen, which check saw it,
  and how sure Verdyx is.
- Alert on new third parties through the existing alert rules.
- Show the map in the console, with "what depends on this" for any provider.

## Non-goals

- No graph database. The blueprint says to start in Postgres, and the
  graphs here are small (hundreds of edges per domain).
- No new network lookups. This slice uses only what the scan already
  gathers. (See "IP owners" below.)
- No Evidence Graph: findings, evidence and relationships stay separate
  tables. Findings are linked to hosts at read time, by the host in the
  finding's `asset`.
- No drawn force-directed graph in the console. Grouped lists read better
  at this size and work on a phone.

## Anti-goals

- **A missing check never removes anything.** If the subdomain list was cut
  short or the JavaScript check failed, relationships from that check are
  neither ended nor reported as gone. The same rule findings and scan
  history follow.
- **No alert on a first scan.** The first scan of a domain is the baseline.
- **No alert on things that went away.** Gone isn't "fixed" or
  "dangerous". The map shows them as ended.
- **No guessing presented as fact.** Every edge has a confidence and the
  check that saw it.

## What gets recorded

Entities, keyed by `(owner, kind, key)`, `key` lower case:

| Kind | Key | Example |
|---|---|---|
| `domain` | registrable domain | `example.com` |
| `host` | host name | `shop.example.com` |
| `ip` | address | `203.0.113.7` |
| `provider` | Verdyx's provider id | `aws-cloudfront`, `google-workspace` |
| `external_host` | a host outside the domain | `cdn.jsdelivr.net` |
| `ca` | certificate issuer organization | `Let's Encrypt` |
| `software` | the CVE check's software key | `nginx` |

Relationships, from the report sections that exist today:

| Type | From → to | Report section | Confidence |
|---|---|---|---|
| `has_subdomain` | domain → host | `subdomains.items` (certificate logs) | high |
| `resolves_to` | host → ip | `subdomains.items[].ips` (DNS) | high |
| `aliases` | host → external_host or host | `subdomains.items[].cname` (DNS) | high |
| `hosted_on` | host → provider | CNAME suffix, takeover service | high for a CNAME suffix match |
| `loads_script_from` | host → external_host or host | `javascript.scriptHosts` (new: every host the page loads a script from) | high |
| `sends_mail_via` | domain → provider or external_host | `email.spf` includes | high for a known include, else medium |
| `certificate_from` | host → ca | `tls.certificate.issuerOrganization`, else `issuer` | high |
| `runs` | host → software | `cve.software` (version in `evidence`) | medium (from a banner) |

Providers come from a fixed table in the code: CNAME suffixes
(`cloudfront.net` → AWS CloudFront, `herokudns.com` → Heroku, …), SPF
includes (`_spf.google.com` → Google Workspace, `spf.protection.outlook.com`
→ Microsoft 365, `sendgrid.net` → SendGrid, …) and the takeover check's
services. Anything not in the table stays an `external_host`, which is
still useful and still alerts when new.

Each relationship row has: `owner_id`, `root_domain`, `source_id`, `type`,
`target_id`, `confidence`, `source` (the check), `evidence` (small JSON: the
CNAME, the SPF include, the script URL, the version), `first_scan_id`,
`last_scan_id`, `first_seen`, `last_seen` and `ended_at`. It's unique on
`(owner, root_domain, source, type, target)`.

## How a scan updates it

After `run_scan` records findings, in the same request:

1. Extract entities and relationships from the report (a pure function,
   fully unit tested).
2. Upsert entities, then relationships: new rows get `first_*`, existing
   ones get `last_*` updated and `ended_at` cleared if they came back.
3. For each check that **completed** in this scan (and, for subdomains, was
   not truncated), end the relationships from that check that this scan
   didn't see: `ended_at = now`.
4. Add to the scan's changes: `newThirdParties`, the providers and
   external hosts this root domain has never had an edge to before, with
   the relationship that introduced them. Only `hosted_on`,
   `loads_script_from` and `sends_mail_via` count; the domain's own hosts
   never do. A check with no earlier relationships for this domain is a
   baseline, so a domain scanned before this shipped, or a check that
   failed on the first scan, doesn't alert on everything at once.

Limits per scan: the report is already capped (subdomains, 50 script
hosts); on top of that at most 2,000 relationships are written. A scan that
hits the cap ends nothing, since what it left out wasn't really unseen.

Only a definite DNS answer (`live`, `no-address`, `nxdomain`) covers a
host's DNS relationships: a name that wasn't resolved this time keeps what
it pointed at. The CVE check's software detection covers its host even when
a vulnerability lookup failed, since detection still ran.

## Alerts

- A new alert rule, `newThirdParties` (on by default), next to new
  subdomains, new issues and reopened.
- Monitoring adds new third parties to the alert, the email and the
  `monitor.changed` webhook payload.
- CNAME targets alone (`d123.cloudfront.net`) don't alert: they change per
  distribution. The provider they name does, through `hosted_on`.
- Not on the first scan of a domain; not for an ended relationship.

## API

- `GET /assets/map?domain=&teamId=`: entities and relationships for one
  root domain: current ones, plus ones ended in the last 30 days (marked).
  Each host carries its open findings count.
- `GET /assets/dependents?entity=&teamId=`: everything that depends on an
  entity, across all the owner's domains (blast radius: "which hosts use
  Heroku?").

Both are reads with the usual scope rules: personal, or a team you belong
to. API keys need the `read` scope.

## Console

Assets → a domain → **Map**, in groups:

```text
example.com                                    last scan 2 h ago
Hosts (12)
  shop.example.com   → Shopify          203.0.113.7    2 issues
  old.example.com    → Heroku (ended 3 days ago)
Third parties
  Hosting   AWS CloudFront (4 hosts), Shopify (1), Heroku (1)
  Scripts   cdn.jsdelivr.net, www.googletagmanager.com   new
  Mail      Google Workspace, SendGrid
  CA        Let's Encrypt (11), DigiCert (1)
Software    nginx 1.18.0 (2 hosts)
```

Clicking a provider shows what depends on it, across every domain.

## Decisions (my calls)

- **IP owners: later.** Knowing that `203.0.113.7` belongs to AWS needs a
  lookup per address (RDAP or an ASN table). It's worth having, but it adds
  latency, rate limits or a data file to keep current. CNAME suffixes
  already name the provider for most hosted services. Revisit with a
  bundled IP-to-ASN table.
- **Findings link at read time**, by host, not as stored edges. It avoids a
  second copy that could drift.
- **New third parties alert by default**, through the existing rules, so
  one switch turns them off.
- **Relationships are per root domain**, entities per owner. One IP shared
  by two of your domains is one entity with two edges, so blast radius
  works across domains.

## Checked against real sites

Extraction was run on live reports: mozilla.org gave 658 relationships
(235 subdomains, Fastly, Netlify, CloudFront and Heroku from CNAMEs, three
mail senders); shopify.com named Google Workspace, Zendesk and SendGrid from
SPF. That run showed CAs read better by organization ("Google Trust
Services") than by the intermediate's name ("WE1"), so the TLS check now
also reports `issuerOrganization`.

## Not in this slice

IP owner lookups, technology fingerprinting beyond the CVE check, the
Evidence Graph, exporting the map, and alerts on removed relationships.
