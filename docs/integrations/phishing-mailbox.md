# Phishing mailbox

Give your people one address to forward suspicious emails to. Verdyx scans
each one, saves it to your team, and tells the person who reported it what it
found.

## Turning it on

An owner or admin opens **Teams → your team → Phishing mailbox** and turns on
**Take reports by email**. The team gets an address such as
`report+acme-7k3pq9xw@verdyx.dev`. Add it to your address book as "Report
phishing" so people can find it.

**Who can report:** anyone with an address in a domain the team has proven
(**Sign-in** tab), and team members, from their verified address. Mail from
any other address bounces. A sender whose address isn't proven (see [The
reply](#the-reply)) is still scanned, but marked and not answered.

**Ask people to forward as an attachment** (Outlook: **More → Forward as
attachment**; Gmail: select the message, then **⋮ → Forward as attachment**).
Verdyx then scans the original email, with its real sender and headers. A
normal forward works too, but Verdyx only sees the copied text, links and
attachments.

**New address** replaces the address at once, if it ends up somewhere it
shouldn't. Mail to the old one bounces.

## What happens to a report

- It's a team scan like any other: it's in the team's scan list, it goes to
  the team's [webhooks](../api/webhooks.md), [Slack](slack.md),
  [Teams](teams.md), [Splunk](splunk.md) and [Sentinel](sentinel.md), and it
  counts towards the team's monthly scans.
- **Phishing mailbox** lists the last 25 reports, with who sent each one.
  Every team member can see this list. The team's audit log names them too.
- Reports can't be shared by public link, because the email usually shows who
  reported it.
- The scan belongs to whoever turned the mailbox on, so their own webhooks get
  it too. If they leave the team, their reports pass to an owner.
- The reporter's address is deleted with the scan. The audit log keeps its
  entry until it expires.

## The reply

When the scan finishes, the reporter gets a short email: malicious,
suspicious, nothing harmful found, or no clear verdict. It never says an email
is safe. Team members also get a link to the scan.

Verdyx only answers when the reporter's mail provider proves the address is
theirs (DMARC passes, or DKIM or SPF passes for their domain), so nobody can
use Verdyx to send mail to someone else. Out-of-office notes and bounces are
never answered. Turn replies off with **Answer the reporter with the verdict**.

## Limits

| | |
|---|---|
| Largest email | 25 MB |
| Reports per person | 30 an hour |
| Reports per team | 200 an hour |

Over the hourly limits, the sending mail server is asked to try again later.
Once the team's monthly scans are used up, reports bounce.

## API

| Request | Who | |
|---|---|---|
| `GET /api/v1/orgs/{id}/mailbox` | any member | the address, settings and last 25 reports |
| `PUT /api/v1/orgs/{id}/mailbox` | owners, admins | `{"enabled": true, "replies": true}`; either may be left out |
| `POST /api/v1/orgs/{id}/mailbox/rotate` | owners, admins | a new address |

To run your own mailbox instead, see [Email scanning](email.md).

## Setting it up on the server

This is for whoever runs Verdyx. Mail arrives through a Cloudflare Email
Worker: see [deploy/email-worker](../../deploy/email-worker/README.md).
