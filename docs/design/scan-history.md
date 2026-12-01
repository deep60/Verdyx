# Scan history: every findings scan, kept and compared

Status: first slice, in progress.

## Why

A findings scan updated findings and was then forgotten. Nobody could answer
"when did we last scan this domain, did every check finish, and what changed
since last time?" Scheduled monitoring and change alerts (the next step) need
exactly that: a record of each run, and a comparison with the one before.

## What a scan run records

One row in `scan_runs` per `POST /findings/scan`:

- **Who and what:** the owner (a person or a team), who started it, the URL
  and its registrable domain.
- **The scanner version** (`verdyx-recon/3.0`), so results from different
  versions of the checks aren't compared as if they were the same.
- **Whether it was complete.** `complete`, or `incomplete` with the checks
  that didn't finish (`subdomains`, `javascript`).
- **The counts:** issues detected, new, already tracked, reopened;
  subdomains found and live.
- **What it saw:** the live subdomains and the fingerprints of the issues
  detected, so the next run can be compared with it.
- When it started and how long it took.

Each finding remembers the run that first found it and the last run that saw
it.

## Comparing a run with the one before

The previous run is the last one by the same owner for the same domain.
The comparison lists:

- new live subdomains, and live subdomains no longer seen;
- new issues, and issues this run didn't see.

**A comparison is only made when both runs could see the thing compared.**
If either run's subdomain check didn't finish, or the subdomain list was cut
short, subdomain changes aren't reported. If either run couldn't read the
JavaScript, keys no longer seen aren't reported. A missing check is never
reported as "gone".

"Not seen in this run" isn't "fixed": it changes no finding. Only a retest
resolves a finding (see `findings.md`).

## Retention

The last 100 runs per owner and domain are kept. Deleting an account
deletes its personal runs; a team's stay with the team.

## API

- `POST /findings/scan` now also returns `scanId`, `status` and `changes`.
- `GET /findings/scans?teamId=&domain=` lists runs, newest first.
- `GET /findings/scans/{id}` returns one run, with its comparison with the
  run before.

## Not in this slice

- Scans on a schedule and alerts on changes (step 4). They'll use this
  comparison.
- History for file, URL and email scans, which have their own records.
