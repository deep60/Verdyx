# Exposure scans in CI

Status: second slice of the GitHub integration. The first is
[github-issues.md](github-issues.md).

## Why

The blueprint's developer workflow is "PR or deploy → Verdyx analysis →
findings and evidence → advisory or blocking policy → fix → retest", with
"no blocking legitimate releases without a good reason". Verdyx's GitHub
Action only scanned files and URLs for malware. Now it can also run a
findings scan of a live site after a deploy and gate on what's new.

## What was built

- **`verdyx exposure <url>...`** in the JavaScript CLI: starts
  `POST /findings/scan`, reads the run with `GET /findings/scans/{id}`, and
  prints each finding with its severity and whether it's new, reopened or
  already known.
- **The gate** (`blockingFindings` in the SDK): a finding blocks when it's
  at or above `--fail-on` (default `high`) **and** this scan found it for
  the first time or reopened it. Known issues are listed but don't block, so
  an old finding doesn't fail every build; `--all` blocks on every
  unresolved one. Exit codes: 0, 1 (an error), 2 (something blocks).
- **Never a false clean.** A run with checks that couldn't run is printed as
  `INCOMPLETE` with the checks named; the Action adds a warning. It doesn't
  fail the job by itself, since a slow site shouldn't block a release, but
  it's never shown as clean.
- **The Action** takes `sites`, `findings-fail-on` and `findings-all`, adds
  an error annotation per blocking issue and a warning per incomplete scan,
  writes the job summary, and sets `findings-blocking`,
  `findings-incomplete` and `exposure-results`. Files, URLs and sites can be
  used together; the step fails if either part does.
- **API keys:** `POST /findings/scan` now needs only the `scan` scope (it
  needed `write`). Team keys still can't use findings.

## Decisions

- **No SARIF.** GitHub code scanning expects a file and line for each
  result. A domain finding has neither, so SARIF results would appear
  against no file or a made-up one. Annotations and the job summary carry
  the same information honestly. Revisit with repository scanning, where
  file locations exist.
- **Findings are recorded.** A CI scan is a normal findings scan, so its
  findings show in the console, alerts, reports and GitHub issues. That's
  what makes "new" meaningful from one build to the next.

## Not in this slice

SARIF, pull-request comments, team keys for findings scans, the Python
CLI, and scanning preview deployments per pull request.
