# Slack and Teams alerts — design

## Why

Companies evaluating Verdyx expect alerts in the chat tool they already watch. Today, results reach people through the dashboard, a signed webhook, Splunk or Sentinel. A security team without its own webhook receiver or SIEM has to keep checking the site.

Success looks like this: a team pastes one link from Slack or Teams into Verdyx. From then on, a short, readable message appears in their channel whenever something bad turns up, and only then.

## Goals

- Add two new destination types, **Slack** and **Microsoft Teams**, next to Webhook, Splunk and Sentinel.
- **Post only bad news** (the user's choice):
  - a scan finishes with a malicious verdict;
  - a finished scan's verdict changes from clean to malicious (for example, when a sandbox report arrives);
  - an Android or iOS app's security audit grades it **D or F**;
  - a live hunt matches (always);
  - a monitored domain changes (always);
  - the destination's Test button is pressed (always).
- Each message says what was found, how sure Verdyx is, and links to the full report.
- **Team channels** (the user's choice): a team owner or admin adds a Slack or Teams link for the team. It then posts bad results from every member's scans, hunts and monitored domains in that team, not only the person who set it up. A person can still add a personal Slack or Teams link for their own scans.

## Non-goals

- Slack apps, OAuth installs, slash commands, or buttons that act inside Verdyx. Posting goes one way, through the incoming link.
- Per-destination filters (choosing a different minimum grade, or "all scans"). The rule above is fixed.
- Changing what plain webhooks, Splunk or Sentinel receive. They still get every event they subscribe to.
- Email or SMS alerts.
- Team-owned plain webhooks, Splunk or Sentinel. Only Slack and Teams can be team destinations for now; the column allows adding the others later.

## Anti-goals

- **A noisy channel.** If clean results post, people mute the channel and the feature has failed.
- **Leaking through chat:**
  - Messages never contain embedded keys, file contents or evidence strings. They carry a name, a hash, a verdict and a link.
  - The Slack or Teams link is a bearer secret and is never shown back in full.

## Constraints

- Build on the existing destinations system:
  - the `webhooks` table with its `kind`, `config` and `credential` columns;
  - the outbox in `webhook_deliveries`;
  - the delivery worker in `api-gateway/src/services/webhook_delivery.rs`;
  - the kind rules in `services/siem.rs`;
  - the form in `frontend/client/src/lib/destinations.ts`.
- **Teams:** Microsoft has retired Office 365 "Incoming Webhook" connectors. New setups use a **Workflows** link (the "Post to a channel when a webhook request is received" template), which takes an Adaptive Card. Legacy `*.webhook.office.com` links are accepted while they still work, using the same card body.
- **Allowed hosts:**
  - Slack: `https://hooks.slack.com/services/…` (and `hooks.slack-gov.com`).
  - Teams: hosts ending in `.logic.azure.com`, `.powerplatform.com` or `.webhook.office.com`.
  - Every other host is refused, so these types can't be used to reach arbitrary URLs. The existing private-address checks still apply.
- No new dependencies.

## Approaches considered

1. **New destination kinds in the gateway (chosen).** This reuses the queue, retries, delivery log and settings page. The "bad news only" rule applies to these two kinds only.
2. **A Slack/Teams channel in `notification-service`.** Ruled out: that service predates destinations and isn't wired to them, so it would duplicate the queue and settings.
3. **Docs only:** point a plain webhook at Slack's or Teams' own workflow builders. Ruled out: there's no filtering, and every user would have to build their own messages.

The user handed the choice of approach to me; I chose approach 1.

## The design

### Kinds and storage

- **Kinds:** `slack` and `teams` join `siem::is_kind` and the `webhooks_kind_check` constraint (new migration).
- **Settings:** neither kind has settings beyond the link; `config` is `{}`.
- **The link is the secret:**
  - The full link is sealed into `credential`, the same way Splunk tokens are sealed.
  - The `url` column keeps a display form: scheme and host plus a masked path, such as `https://hooks.slack.com/services/T0…/…`.
  - The API and UI show only the display form.
  - Editing a destination without a new link keeps the sealed one.
  - These kinds never use a signing secret or custom headers.

### Team destinations

- **New column:** `webhooks.organization_id UUID NULL REFERENCES organizations(id) ON DELETE CASCADE`, added in the same migration as the kinds.
  - Null means a personal destination, as today.
  - Set means a team destination. `user_id` stays as the person who created it, for the record.
  - A check constraint allows `organization_id` only when `kind` is `slack` or `teams`.
- **Creating:** the create request takes an optional `teamId`. Only an `owner` or `admin` of that organization (`organization_members.role`) may create, edit, delete or test a team destination. Anyone else gets 403.
- **Seeing:** every member of the team sees its team destinations in the list, with the masked link and the delivery log, marked "Team". Viewers and members can't change them.
- **Matching:** `ENQUEUE_SQL` keeps its three parameters. The team comes from the event's own `teamId` (`$3->>'teamId'`), which every event already carries. A destination matches when either:
  - it is personal (`organization_id IS NULL`) and `user_id = $1`, as today; or
  - it is a team destination whose `organization_id` equals the event's `teamId`.

  A team destination never receives its creator's personal, non-team scans.
- **Duplicates:** each destination gets at most one message per event. If someone adds the same link both personally and for the team, that channel gets two. The form warns about this when you add a personal Slack or Teams link while you're in a team.
- **Leaving the team:** a team destination belongs to the team. It keeps working when its creator leaves, and it is deleted with the organization.

### Which events post

A single pure function decides, in `shared` or the gateway: `should_post(kind, event, data) -> bool`. It is true for every event on other kinds. For `slack` and `teams`:

| Event | Posts when |
|---|---|
| `analysis.completed` | `isMalicious` is true, or `auditGrade` is `D` or `F` |
| `analysis.updated` | `isMalicious` is true and `wasMalicious` is false |
| `livehunt.match` | always |
| `monitor.changed` | always |
| `webhook.test` | always |

- **Where it's applied:** when the event is queued, so filtered events leave no row in the delivery log. `ENQUEUE_SQL` gains the same condition in SQL, kept in step with `should_post` by a test that runs both over the same cases.
- **New event fields** (in `analysis-engine/src/queue/webhooks.rs::analysis_data` and its callers):
  - `auditGrade`: the A–F grade from the Android or iOS audit when the upload is an app; null otherwise.
  - `wasMalicious`: the verdict stored before this update, for `analysis.updated`. For `analysis.completed` it is null.
  - These fields also reach plain webhooks, Splunk and Sentinel as extra data. That is harmless and documented.
- **Subscriptions:** a new Slack or Teams destination defaults to subscribing to every event (`*`). The rule above does the filtering. Users can still untick events.

### The messages

Built by pure functions, `slack_message(envelope) -> Value` and `teams_card(envelope) -> Value`, next to `splunk_event` and `sentinel_record`. They work from the same envelope, including `reportUrl`.

**Content by event:**
- **Malicious scan.** Title: "Malicious: <target>". Lines: the verdict and confidence as a percentage, the number of engines, and the short SHA-256. Ends with a "View report" link.
- **App graded D or F.** Title: "<target>: security grade D". Same lines, plus "Security audit", and the link.
- **Verdict changed.** Title: "Now malicious: <target>", plus a line explaining that a later report (such as the sandbox) changed the verdict.
- **Live hunt match.** Title: "Live hunt '<huntName>' matched <target>". The rule names (at most 5, then "+N more"), and the link.
- **Domain monitor.** Title: "<domain> changed". Counts of new subdomains, new findings and reopened findings, the top severity, and a link to the asset page.
- **Test.** "Test message from Verdyx. Alerts for this channel are set up."

**Format:**
- Slack: a Block Kit body (`text` fallback plus `blocks`).
- Teams: `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":<Adaptive Card 1.4>}]}`.

**Safety:**
- Text from uploads (file names, hunt names, domains) is plain text:
  - Slack: `&`, `<` and `>` are escaped, and user text never goes in `mrkdwn` links.
  - Teams: user text goes only in `TextBlock` values.
- Every field is cut to a fixed length (target 120 characters, hunt name 80).

### Sending

`siem::request` gains the two kinds:
- A plain JSON POST to the sealed link, with no extra headers.
- Success:
  - Slack: 200 and body `ok`.
  - Teams: any 2xx (Workflows returns 202).
- **Hints for failures**, shown in the delivery log (`siem::hint`):
  - Slack 403/404 ("the link was revoked or the channel was deleted");
  - Teams 401/403/404 ("the workflow was turned off or deleted");
  - 429 ("rate-limited; will retry").
- Retries use the existing schedule.

### The Test button

For Slack and Teams, the Test button sends `webhook.test`, and the server ignores any sample payload for these kinds. The channel receives only the plain test message, never a realistic fake alert. Webhook, Splunk and Sentinel tests are unchanged. (This was my call after the builder check found that the button sends a malicious-looking `analysis.completed` sample.)

### Frontend

`DESTINATIONS` gains `slack` and `teams`:
- Each has a label, URL help text explaining where to create the link, `credentialLabel: null`, no extra fields, and docs links.
- The link entered in the URL box is sent to the server as the link. The server seals it and returns the display form.
- The form says once: "Posts only malicious results, D or F app grades, live hunt matches and domain changes."
- When the user belongs to a team where they're an owner or admin, the add form offers "For: Just me / <team name>". Team destinations show a "Team" badge in the list.
- Tests extend `destinations.test.ts`.

### Docs

`docs/integrations/slack.md` and `docs/integrations/teams.md`:
- how to create the link;
- what posts and when;
- a sample message;
- what to do when it stops.

## Left to the builder

- The exact Block Kit and Adaptive Card layout, within the content above.
- Where `should_post` lives (`shared::webhooks` is preferred, so the engine and the gateway agree).
- How `wasMalicious` is read in the sandbox-update path (the stored verdict before `store_analysis_results`).
- Migration naming and the masked display form.
- For Slack and Teams, the gateway reads the link from the sealed field, never the masked `url` column. This applies to sending, URL checks and updates.
- Domain-monitor messages link to `/dashboard#alerts`, which is the existing alert view.
- A missing `wasMalicious` counts as false.
