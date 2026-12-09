# Microsoft Teams

Verdyx posts a card to a Teams channel when something bad turns up, and only
then. What posts, what a message holds, and who can add a team channel are the
same as for [Slack](slack.md#what-posts).

## Workflows, not connectors

Microsoft has retired Office 365 connectors, including the old **Incoming
Webhook** connector. New setups use a **Workflows** link, which takes an
Adaptive Card. Verdyx sends the same card to old connector links
(`….webhook.office.com`) while Microsoft still accepts them, but set up new
channels with Workflows.

## 1. In Teams: create the link

1. In the channel, open **…** (More options) → **Workflows**.
2. Choose the template **Post to a channel when a webhook request is
   received**.
3. Name it `Verdyx`, check the team and channel, and choose **Add workflow**.
4. Copy the link it shows. It is on a host ending in `logic.azure.com` or
   `powerplatform.com`.

Anyone with this link can post to the channel, so treat it like a password.

## 2. In Verdyx: add the destination

On your profile page, open the **API and webhooks** tab, choose **Microsoft
Teams** and paste the link.

- **For: Just me** posts bad results from your own scans, hunts and monitored
  domains.
- **For: your team** posts them for everyone in the team. Only the team's
  owners and admins can add, change, test or delete a team channel.

Press **Test**. A "Test message from Verdyx" card should appear in the
channel. It may take a few seconds, because Workflows queue the message first.

Verdyx stores the link encrypted and shows only its start, for example
`https://prod-12.westus.logic.azure.com/workflows/…`.

## When it stops working

| Message | What to do |
|---|---|
| `Teams refused the link: the workflow was turned off or deleted` | Open the channel's Workflows, turn the workflow back on, or create a new one and paste its link in. |
| `rate-limited; will retry` | Teams asked Verdyx to slow down. The message is retried automatically. |

If the test is accepted but no card appears, check the workflow's run history
in Power Automate. A workflow whose owner left the organization stops running
until someone else takes it over.
