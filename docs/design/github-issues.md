# GitHub Issues: findings where developers work

Status: first slice of the GitHub integration (blueprint Q2, scored "Build").
The second slice, an exposure scan in CI, follows separately.

## Why

Developers don't want another dashboard. The blueprint asks for findings
with "a precise location, a real fix, and a way to verify the fix", in the
tools teams already use. Verdyx already finds issues, explains the fix and
retests. This puts each issue in a GitHub repository as an issue, and
closes it when a retest proves the fix. It also covers most of "assign": a
team assigns, labels and schedules the issue in GitHub as usual.

## Approaches considered

- **Findings as GitHub Issues (chosen).** One connection, one repository,
  issues opened and closed by Verdyx. No code access needed.
- **Exposure scan in CI.** Run a findings scan from the GitHub Action after a
  deploy and fail on new high findings. Cheaper, but a gate rather than a
  workflow; it comes next.
- **Repository secret scanning** and **domain discovery from repositories**.
  Both need read access to code (a GitHub App). Secret scanning overlaps
  GitHub's own free feature; discovery belongs with asset relationships.
  Postponed.

## How it works

**Connecting.** A person (for their own findings) or a team owner or admin
(for the team's) saves:

- `repo`: `owner/name`.
- A **fine-grained personal access token** limited to that one repository
  with *Issues: Read and write*. Nothing else is needed or asked for.
- `minSeverity`: the lowest severity that gets an issue. Default `high`, so
  connecting doesn't flood a repository with low findings.
- `enabled`.

Saving checks the token against the repository (`GET /repos/{repo}`) and
that issues are turned on. The token is sealed with AES-256-GCM, like SIEM
and storage credentials, and never returned. One connection per owner.

**Syncing.** A worker runs every minute and, per enabled connection,
reconciles each finding with its issue:

| Finding | Issue | Verdyx does |
|---|---|---|
| `new`, `confirmed` or `reopened`, at or above `minSeverity` | none | Opens an issue |
| `resolved` (a retest proved it gone) | open | Comments with the retest, closes it as completed |
| `false_positive` or `accepted_risk` | open | Comments with who closed it and why, closes it as not planned |
| `reopened`, `new` or `confirmed` | closed by Verdyx | Comments, reopens it |
| `fixed` (someone says so; no retest yet) | open | Nothing: only a retest closes it |

- It works from current state, not from events, so a missed run or a
  GitHub outage is caught up on the next run, and running twice does
  nothing new.
- At most **10 new issues and 20 changes in all per connection per run**.
  A first sync of a busy owner spreads over a few minutes instead of a
  burst, and stays under GitHub's limits on creating content.
- Raising `minSeverity` later doesn't close existing issues; lowering it
  opens issues for findings now in scope.
- A disconnected or deleted connection leaves issues as they are.

**Errors.** The last error is shown on the connection. A token GitHub
refuses (401), or a repository it can't see (403 or 404), turns the
connection off with that error, so Verdyx doesn't keep retrying a dead
token; saving it again turns it back on. Other failures are retried on the
next run.

**The issue.** Title `[Verdyx] <finding title>`. The body holds severity,
confidence, asset, what Verdyx saw, how to fix it (the same text as
reports), a link to the finding in Verdyx, and a note that Verdyx closes the
issue when a retest confirms the fix. Anything that came from a scanned
site (evidence, names) is put in code spans, so it can't @mention people,
add links or break the formatting. No labels are set: creating labels needs
more than Issues access.

## Data

- `github_connections`: owner, team, repo, sealed token, min severity,
  enabled, last sync time and last error.
- `finding_issues`: finding, repo, issue number and URL, whether Verdyx last
  left it open or closed. Deleted with the finding.

## API

- `GET /integrations/github?teamId=`: the connection (without its token)
  and whether the caller can change it.
- `PUT /integrations/github`: create or change it; the token is required
  only when creating or changing the repository.
- `DELETE /integrations/github?teamId=`.

Changes are audited (`github.connected`, `github.changed`,
`github.disconnected`).

## Not in this slice

GitHub Enterprise Server hosts, a GitHub App instead of a token, labels and
assignees, syncing back from GitHub (closing an issue there doesn't change
the finding; a retest does), and the CI scan.
