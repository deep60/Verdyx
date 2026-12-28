# Cortex XSOAR

Scan files, emails and links from playbooks and the War Room, and feed Verdyx verdicts into XSOAR's own scores.

> The integration is tested against XSOAR's published Python library, but it hasn't been run in a live XSOAR tenant yet. Try it on a test instance first, and [tell us](https://github.com/deep60/Verdyx/issues) if anything is off. It isn't in the XSOAR Marketplace; you upload it yourself.

Needs XSOAR 6.5 or later.

## 1. Create an API key

In Verdyx, open your team's page and create an API key with the **read** and **scan** scopes. A team key saves scans to the team and can't change the account.

## 2. Add the integration

1. Download [integration-Verdyx.yml](https://github.com/deep60/Verdyx/raw/main/integrations/packages/integration-Verdyx.yml).
2. In XSOAR, open the integrations settings and use **Upload Integration** to choose the file. The menu's place depends on your XSOAR version.
3. Find **Verdyx**, select **Add instance**, paste the key into **API key** and select **Test**. It should say *Success*.

XSOAR's engine or server must be able to reach `https://api.verdyx.dev`.

## 3. Commands

| Command | What it does | Uses scan quota |
|---|---|---|
| `!file file=<sha256>` | Says whether the file was already scanned, with a score | No |
| `!url url=<link>` | Says whether the link was already scanned, with a score | No |
| `!verdyx-file-scan entry_id=<entry>` | Uploads a War Room file and waits for the verdict | Yes |
| `!verdyx-url-scan url=<link>` | Scans a link and waits for the verdict | Yes |
| `!verdyx-scan-get scan_id=<id>` | Gets a scan's status, verdict and engine results | No |

To scan an email, upload it as an `.eml` file: its attachments are scanned and its links looked up.

`!file` and `!url` find only scans your key may open: your team's for a team key, and yours, your teams' and bounty scans for a personal one. They never upload anything. `!url` takes several links separated by commas; a comma inside a link is fine, unless `http` follows it. Verdyx stores only SHA-256, so an MD5 or SHA-1 comes back unknown.

## Scores

| Verdyx verdict | XSOAR score |
|---|---|
| malicious | 3 (Bad) |
| suspicious | 2 (Suspicious) |
| clean | 1 (Good) |
| no verdict, scan failed, or never scanned | 0 (Unknown) |

**Source reliability** starts at *C - Fairly reliable*, so a clean result from Verdyx doesn't outweigh a stronger source. Raise it in the instance settings if you trust it more.

## In a playbook

Results are under `Verdyx.Scan`: `Verdict`, `Status`, `ID`, `ReportURL`, the vote counts and more. The ID is there from the moment a scan starts. If a scan outlasts `timeout_in_seconds` (15 minutes by default) it keeps running, and `verdyx-scan-get` reads it later.

A scan verdict is one input. Have a person approve steps such as blocking or isolating until you've seen how it does on your own files.
