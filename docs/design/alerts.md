# Alerts: an inbox for monitoring, and rules for what counts

Status: first slice (5a), in progress.

## Why

Monitoring (see [monitoring.md](monitoring.md)) sent its alerts only as a
`monitor.changed` webhook. Someone without a webhook heard nothing, and
there was no way to say "only tell me about high and critical issues".

## What an alert is

One row in `alerts` per monitoring run that found something worth a look,
after the rules are applied:

- **Where:** the owner (a person or a team), the asset and its domain, and the
  scan run.
- **What:** the new live subdomains, and the issues, each with its title,
  severity and why it's here (`new` or `reopened`).
- **What couldn't be compared** (`notCompared`), because a check didn't
  finish.
- **The highest severity** among its issues, for sorting and the badge.
- **Read or not.** A team's alerts are one shared inbox: when one person marks
  an alert read, it's read for the team. Who read it, and when, is kept.

The most recent 500 alerts per owner are kept.

## Rules

One set per owner. Without one, the defaults apply: everything alerts.

- **Which changes:** new live subdomains, new issues, reopened issues, and
  new third parties (a provider or outside host the domain never used
  before; see [asset-relationships.md](asset-relationships.md)). Each can be
  turned off.
- **Minimum severity** for issues: `info` (everything), `low`, `medium`,
  `high` or `critical`. New subdomains have no severity, so this doesn't
  apply to them.

The rules filter what goes in the inbox **and** what's sent to webhooks. A
run whose changes are all filtered out makes no alert and sends nothing.
For a team, only owners and admins can change the rules. Anyone on the team
can read the inbox and mark alerts read.

## How issues are matched to the run

- **New issues** are the comparison's `newFindings` (seen now, not in the run
  before), looked up by fingerprint to get their title and severity.
- **Reopened issues** are findings this run saw that it moved back to
  `reopened` from `fixed` or `resolved`.

## API

- `GET /alerts?teamId=&unread=true`: alerts, newest first, with the unread
  count.
- `POST /alerts/{id}/read`; `POST /alerts/read-all` with `{ "teamId" }`.
- `GET /alerts/rules?teamId=`; `PUT /alerts/rules` with `teamId`,
  `newSubdomains`, `newIssues`, `reopened`, `minSeverity`,
  `newThirdParties`.

The `monitor.changed` webhook gains `alertId` and `findings` (the issues with
their severity). `newFindings` and `reopened` only count what passed the
rules.

## Not in this slice

- Email, digests and quiet hours: see [alert-email.md](alert-email.md).
- Per-person read state within a team.
- Per-domain rules.
