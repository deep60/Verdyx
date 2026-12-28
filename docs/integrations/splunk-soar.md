# Splunk SOAR

Scan files, emails and links from Splunk SOAR playbooks and act on the verdict. To send Verdyx events to Splunk itself, see [Splunk](splunk.md).

> Splunk doesn't publish the modules apps run on, so this app is tested against stand-ins for them. It hasn't been installed in a live Splunk SOAR yet. Try it on a test instance first, and [tell us](https://github.com/deep60/Verdyx/issues) if anything is off. It isn't on Splunkbase; you install it yourself.

Needs Splunk SOAR 6.3 or later.

## 1. Create an API key

In Verdyx, open your team's page and create an API key with the **read** and **scan** scopes. A team key saves scans to the team and can't change the account.

## 2. Install the app

1. Download [verdyx-splunk-soar.tgz](https://github.com/deep60/Verdyx/raw/main/integrations/packages/verdyx-splunk-soar.tgz).
2. In Splunk SOAR, open **Apps** from the Home menu, select **Install App** and choose the file.
3. Find **Verdyx** under the unconfigured apps, configure a new asset, and paste the key into its settings.
4. Select **Test Connectivity**. It should say *Test Connectivity Passed*.

Splunk SOAR must be able to reach `https://api.verdyx.dev`.

## 3. Actions

| Action | What it does | Uses scan quota |
|---|---|---|
| **file reputation** | Says whether a file was already scanned, by SHA-256 | No |
| **url reputation** | Says whether a link was already scanned | No |
| **detonate file** | Uploads a vault file or `.eml` email and waits for the verdict | Yes |
| **detonate url** | Scans a link and waits for the verdict | Yes |
| **get report** | Gets a scan's status, verdict and engine results | No |

The reputation actions find only scans your key may open: your team's for a team key, and yours, your teams' and bounty scans for a personal one. They never upload anything.

## In a playbook

- The verdict is at `action_result.summary.verdict`: `malicious`, `suspicious`, `clean` or `unknown`. **Unknown means there's no verdict, not that it's safe.**
- `action_result.data.*.report_url` opens the report. `malicious_votes`, `total_votes` and `engines` show how it was reached.
- A reputation action that finds nothing succeeds with `action_result.summary.found` false.
- A scan that fails, or outlasts `wait_time` (10 minutes by default), fails the action. The scan ID stays in the summary, so **get report** can read a slow one later.

A scan verdict is one input. Have a person approve steps such as blocking or isolating until you've seen how it does on your own files.
