# Reports: one domain's security picture, to keep or to share

Status: first slice.

## Why

Findings, scan history and monitoring record everything about a domain, but
only inside the console. The people a security engineer answers to (a
manager, a client, an auditor) need it outside Verdyx, and a pentester or
consultant needs a write-up at the end of an engagement. The blueprint puts
reports in the resolution workflow (scope, discovery, findings, report,
retest) and asks for Markdown, PDF and JSON exports.

## What a report is

One domain, for one owner (you or a team), over a period (30, 90 or 365 days;
the API takes 1 to 365):

- **Headline:** one sentence. "3 unresolved issues on example.com, 1 of them
  high or critical." With none unresolved, it names the date of the checks
  that ran, or, if the last scan didn't finish a check, says it's not an
  all-clear.
- **Summary:** unresolved issues by severity, found / verified fixed /
  reopened in the period, the median days from detection to a verified fix,
  the oldest unresolved issue, and how many scans ran.
- **What it covers:** the checks Verdyx runs (subdomain takeovers, keys in
  public JavaScript) and what it doesn't test. Every report says this, so
  nobody reads it as a full assessment.
- **Scans:** each scan in the period: complete or not (and which checks
  didn't finish), issues seen, new, reopened, live subdomains.
- **Issues:** unresolved first, worst first. Each has severity, status,
  confidence, what's affected, first and last seen, the last retest, the
  evidence (keys stay masked), how to fix it, and its history with who did
  what ("Verdyx" or the person's username).

## Rules

- **Never a false all-clear.** "Fixed" counts as unresolved: someone said it's
  fixed, but only a retest proves it. A domain with no issues and an
  unfinished last scan is reported as not an all-clear.
- **Only your own data.** Personal reports cover your personal findings; team
  reports need membership (viewers included, as they can read findings).
- **Text from the scanned site is escaped** in every format: Markdown markup,
  HTML, and CSV cells that a spreadsheet would run as a formula. The printable
  page has no scripts and a CSP that allows none.
- **Downloads are logged** (`report.downloaded`, with domain and format).

## Formats

| Format | For |
|---|---|
| Printable page (`html`) | Sharing with people outside Verdyx; the browser saves it as PDF |
| Markdown (`md`) | Tickets, wikis, pentest write-ups |
| CSV | One row per issue, for spreadsheets |
| JSON | Everything, for other tools (`verdyx-report/1`) |

PDF comes from the browser's print dialog rather than a PDF library on the
server: no new dependency, and the page is the same one people preview.

## Approaches considered

1. **A report per domain, built on request from existing tables (chosen).**
   No new storage; always current; the same data feeds every format.
2. Saved report snapshots. Useful for "what did we send the client in March",
   but needs storage, retention and sharing rules. Later, if asked for.
3. Server-side PDF. A heavy dependency for what the browser's print does well.

## Not in this slice

Saved or scheduled reports, a share link that works without signing in,
reports across all domains, SARIF (it describes code locations; Verdyx's
findings today are about domains), and custom branding.
