# Verdyx scan (GitHub Action)

Scans build artifacts, downloaded files and URLs with [Verdyx](https://verdyx.dev) and fails the job on a malicious verdict. Each flagged file gets an annotation, and the job summary gets a table with links to the full reports.

It can also run an **exposure scan** of your sites after a deploy, and fail the job when the scan finds a new serious issue (see [Exposure scans](#exposure-scans)).

```yaml
- uses: deep60/Verdyx/action@main
  with:
    api-key: ${{ secrets.VERDYX_API_KEY }}
    paths: |
      dist/**/*.exe
      dist/**/*.dll
    urls: https://downloads.example.com/latest
```

Pin it to a commit SHA rather than `@main` for anything that matters.

## Setup

1. Create an API key on your profile page at verdyx.dev (**API keys** tab), with the `read` and `scan` scopes.
2. Add it to the repository as a secret named `VERDYX_API_KEY` (**Settings → Secrets and variables → Actions**).

Without a key, scans are anonymous and more tightly rate limited. The runner needs Node.js 18 or later; GitHub-hosted runners have it.

## Inputs

| Input | Default | |
|---|---|---|
| `paths` | | Files, one per line. Globs work: `*`, `?`, `[abc]`, and `**` for any depth. Directories are skipped; use `dir/**` |
| `urls` | | URLs, one per line |
| `api-key` | | From a secret |
| `fail-on` | `malicious` | Fail when a verdict is at least `malicious`, `suspicious`, or `never` to only report |
| `timeout` | `300` | Seconds to wait for each scan |
| `sites` | | Sites for an exposure scan, one URL per line. Needs `api-key` |
| `findings-fail-on` | `high` | For `sites`: fail on a new or reopened issue at least `critical`, `high`, `medium`, `low` or `info`, or `never` |
| `findings-all` | `false` | For `sites`: count every unresolved issue, not only new and reopened ones |
| `team` | | Save the scans and findings to this team (organization id) |
| `api-url` | `https://api.verdyx.dev` | |

## Outputs

| Output | |
|---|---|
| `verdict` | The worst verdict across all targets: `malicious`, `suspicious`, `clean` or `unknown` |
| `flagged` | How many targets reached `fail-on` |
| `results` | Path to a JSON file with every result |
| `findings-blocking` | For `sites`: how many issues reached `findings-fail-on` |
| `findings-incomplete` | For `sites`: how many scans had a check that couldn't run |
| `exposure-results` | For `sites`: path to a JSON file with every exposure scan |

## Examples

Report without failing, and act on the result yourself:

```yaml
- id: verdyx
  uses: deep60/Verdyx/action@main
  with:
    api-key: ${{ secrets.VERDYX_API_KEY }}
    paths: release/*.zip
    fail-on: never
- if: steps.verdyx.outputs.verdict != 'clean'
  env:
    VERDICT: ${{ steps.verdyx.outputs.verdict }}
  run: echo "Verdyx says $VERDICT; holding the release"
```

Check what a pull request adds to the repository:

```yaml
on: pull_request
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: deep60/Verdyx/action@main
        with:
          api-key: ${{ secrets.VERDYX_API_KEY }}
          paths: |
            **/*.exe
            **/*.dll
            **/*.jar
```

Secrets aren't available to pull requests from forks, so those scans run anonymously.

## Exposure scans

After a deploy, check the live site for what changed: subdomain takeovers, keys exposed in its JavaScript, SPF and DMARC gaps, the TLS certificate, published CVEs for the software versions it shows, and, on domains verified in Assets, downloadable `.git` or `.env` files.

```yaml
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./deploy.sh
      - uses: deep60/Verdyx/action@main
        with:
          api-key: ${{ secrets.VERDYX_API_KEY }}
          sites: https://example.com
          findings-fail-on: high
```

- **Only new problems fail the job.** The step fails when the scan finds a new or reopened issue at or above `findings-fail-on`. Issues Verdyx already knew about are listed in the summary but don't fail every build; set `findings-all: true` to fail on any unresolved one.
- **Each blocking issue gets an annotation**, and the job summary lists every issue with a link to Verdyx, where it has its evidence, fix and retest.
- **Nothing is read as clean by mistake.** If a check couldn't run (a timeout, say), the step adds a warning naming it and the summary says issues there may be missing.
- The findings are recorded in Verdyx like any other scan, so alerts, reports and [GitHub issues](../docs/integrations/github.md) pick them up.
- It needs a personal API key with the `read` and `scan` scopes; team keys can't run exposure scans yet. Use `team` to save the findings to a team you're a member of.
- Scan only sites you're allowed to test.
