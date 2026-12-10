# Slack

Verdyx posts a short message to a Slack channel when something bad turns up,
and only then, so the channel stays worth reading.

## What posts

| Event | Posts when |
|---|---|
| A scan finishes | The verdict is malicious, or an Android or iOS app's security audit grades it **D** or **F** |
| A scan's verdict changes | It changed to malicious (for example, when the sandbox report arrives) |
| A live hunt matches | Always |
| A monitored domain changes | Always |
| The **Test** button | Always: a plain "Test message from Verdyx" |

Clean results never post. Plain webhooks, Splunk and Sentinel still get every
event they subscribe to; this rule applies only to Slack and Teams.

Each message has the file name or URL, the verdict and confidence, how many
engines ran, the app's grade when there is one, the first 12 characters of the
SHA-256, and a **View report** button. It never carries file contents, keys
found in the file, or other evidence. Scanned URLs are shown defanged
(`hxxps://evil[.]example[.]com/login`), so nobody clicks one from the
channel by accident. The same goes for a domain name inside a file name, such
as `micros0ft-login[.]com` or `invoice[.]zip`; ordinary names like
`invoice.exe` are left as they are.

A sample:

> **Malicious: invoice.exe**
> Verdict: Malicious · Confidence: 93% · Engines: 9 · SHA-256: 3f9a0c1d2e4b
> [View report]

## 1. In Slack: create the link

1. Go to **api.slack.com/apps → Create New App → From scratch**. Name it
   `Verdyx` and pick your workspace.
2. Open **Incoming Webhooks** and turn it on.
3. Choose **Add New Webhook to Workspace**, pick the channel (for example
   `#security-alerts`) and allow it.
4. Copy the link. It starts with `https://hooks.slack.com/services/`.

Anyone with this link can post to the channel, so treat it like a password.

## 2. In Verdyx: add the destination

On your profile page, open the **API and webhooks** tab, choose **Slack** and
paste the link.

- **For: Just me** posts bad results from your own scans, hunts and monitored
  domains.
- **For: your team** posts them for everyone in the team. Only the team's
  owners and admins see this choice, and only they can change, test or delete
  a team channel. Everyone in the team sees it in the list, marked **Team**,
  with its delivery log. A team channel keeps working when the person who
  added it leaves the team.

If you add the same link both for yourself and for your team, the channel gets
each alert twice.

Press **Test**. A "Test message from Verdyx" should appear in the channel.

## The link stays hidden

Verdyx stores the link encrypted and shows it only as
`https://hooks.slack.com/services/…`, in the list, the API and the delivery
log. To change the channel, paste a new link.

## When it stops working

The delivery log says why:

| Message | What to do |
|---|---|
| `Slack refused the link: it was revoked or the channel was deleted` | The app was removed, the webhook was revoked or the channel was deleted. Create a new link and paste it in. |
| `rate-limited; will retry` | Slack asked Verdyx to slow down. The message is retried automatically. |

Failed messages are retried on the destination's retry schedule.
