# Hosted phishing mailbox: design

## Intent

A company's people forward suspicious emails to an address Verdyx runs for
their team. Each one becomes a team scan, so it reaches the team's alerts and
SIEM like any other scan, and the reporter hears back with the verdict. Today
a team has to run its own mail worker and API key to get this.

**Goals:** no setup beyond one switch; the original email is what's scanned;
the reporter gets an answer.
**Non-goals:** a triage queue, reading a company's whole mail flow, custom
domains for the address, Outlook or Gmail buttons.
**Anti-goals:** Verdyx must never send mail to someone who didn't write to
it, call a reported email safe, or show a reporter's address outside the team.

## Approaches

1. **One Verdyx-run address with a per-team tag, received by a Cloudflare
   Email Worker (picked).** The zone's DNS and mail are already there, and it
   checks SPF, DKIM and DMARC before the Worker runs.
2. Receive SMTP on the VM: a public mail server to run and patch.
3. Poll an IMAP inbox: stored credentials, delay, and no sender checks we
   can rely on.

**Changed from the approved sketch:** the address is
`report+acme-7k3pq9xw@verdyx.dev`, not `acme-7k3p@report.verdyx.dev`.
Cloudflare supports catch-all rules only on the apex domain, so addresses on
a subdomain would each need their own routing rule (200 at most). Plus
addressing needs one rule. The code is 8 characters, since a team's name is
guessable.

## Design

**Address.** `report+<name>-<code>@verdyx.dev`. Owners and admins turn it on
or off, choose whether replies are sent, and rotate it; the old address stops
at once. Every member can see the address and the reports.

**Intake.** The Worker posts the raw message to
`POST /api/v1/mailbox/inbound` with a shared key and the envelope addresses
in headers. The gateway:

1. checks the key before reading the body;
2. finds the team by the tag;
3. takes the one `From` address, and accepts it only if it's in one of the
   team's proven domains or is a verified member's address;
4. drops repeats of a message (mail servers retry);
5. holds back floods: 30 reports an hour per sender, 200 per team;
6. checks the team's monthly scans;
7. scans the forwarded original when exactly one message is attached,
   otherwise the whole email.

An unknown address and an unaccepted sender get the same refusal, so
addresses can't be probed. Permanent refusals bounce; anything temporary makes
the sending server try again.

**Who the scan belongs to.** The team, submitted by whoever turned the
mailbox on, or an owner if they've left or lost the role.

**Reply.** Sent once, when the scan finishes, only if:

- replies are on and the server can send mail;
- the sender is proven: Cloudflare's own `Authentication-Results` (the first
  one in the message, from `mx.cloudflare.net`) says DMARC passed, or DKIM or
  SPF passed for the sender's domain;
- the message isn't automatic (`Auto-Submitted`, `Precedence: bulk`, an empty
  envelope sender).

A clean result says nothing harmful was *found*, and never that the email is
safe. Members get a link to the scan; others can't open team scans, so they
don't.

**Privacy.** The reporter's address is kept with the report, is deleted with
the scan, and is shown to the team only. These scans can't be shared by link,
since the email's own headers name the reporter. When the person they're saved
under leaves the team, a trigger passes them to an owner.

**Left to the builder:** wording, table shape, UI layout.
