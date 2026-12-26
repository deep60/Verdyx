# Webhooks

Verdyx sends an HTTP `POST` to your URL when something happens to your scans: a scan finishes, its verdict changes, or one of your live hunts matches a new upload. Use webhooks to feed a SIEM, a chat channel or your own automation.

## Set one up

On your profile page, open the **API and webhooks** tab. Or use the API:

```http
POST /api/v1/webhooks
{ "url": "https://hooks.example.com/verdyx", "events": ["analysis.completed", "livehunt.match"] }
```

The response includes `secret` (`whsec_…`). Keep it somewhere safe; it's how you check that a delivery really came from Verdyx.

| Field | |
|---|---|
| `url` | `https://` or `http://`, on the public internet. Private, loopback, link-local and cloud-metadata addresses are refused. That covers IP addresses written in any notation, and names that resolve to such addresses, which are checked again each time a delivery connects. Credentials in the URL aren't allowed; use `headers` |
| `events` | One or more of the events below, or `"*"` for all scan, hunt and monitor events. At most 20. `"*"` doesn't include `audit.event`: ask for it by name |
| `team_id` | Optional. The destination belongs to that team: see [Team destinations](#team-destinations) |
| `headers` | Optional extra headers, for example `{"Authorization": "Bearer …"}`. String values only, at most 10. `Host`, `Content-Type`, `Content-Length`, `User-Agent` and `X-Verdyx-*` can't be set |

The **Test** button, or `POST /api/v1/webhooks/{id}/test {"event_type": "webhook.test"}`, sends a signed test delivery straight away and returns what your endpoint answered.

## Splunk and Microsoft Sentinel

A webhook can send straight into a SIEM instead of to your own URL. Set `kind`:

| `kind` | Sends to | Needs |
|---|---|---|
| `webhook` | Your URL, signed (the default) | `url` |
| `splunk` | Splunk's HTTP Event Collector, one Splunk event per Verdyx event | `url` (the HEC address), `credential` (the HEC token); optional `config.index`, `config.sourcetype` |
| `sentinel` | A Sentinel custom table through the Logs Ingestion API | `url` (the data collection endpoint), `credential` (the Entra app's client secret), `config.tenantId`, `config.clientId`, `config.dcrImmutableId`; optional `config.streamName` |
| `slack` | A Slack channel, only bad news | `url` (the incoming-webhook link, `https://hooks.slack.com/services/…`); optional `team_id` |
| `teams` | A Microsoft Teams channel through a Workflows link, only bad news | `url` (the workflow link); optional `team_id` |

`credential` is stored encrypted and never returned: responses carry
`has_credential` instead. To replace it, send a new one with
`PUT /api/v1/webhooks/{id}`. Events, retries and the delivery log are the
same as for webhooks. Setup guides: [Splunk](../integrations/splunk.md),
[Microsoft Sentinel](../integrations/sentinel.md).

## Team destinations

Any destination can belong to a team: send `team_id` when creating it
(`organization_id` in responses). Only the team's owners and admins may
create, change, test or delete one.

- It gets the scan events of everyone in the team, and `audit.event` for the
  team's audit log if you ask for it.
- Webhook, Splunk and Sentinel team destinations, and their deliveries, are
  seen only by the team's owners and admins, since they can carry the audit
  log. Every member can see a team's Slack and Teams channels.
- When the person who added a webhook, Splunk or Sentinel team destination
  leaves the team, is removed, loses admin rights or deletes their account,
  it's switched off, so the team's data stops going where they chose. The
  team's owners and admins still see it and can switch it back on. Slack and
  Teams channels keep working.

## Streaming the audit log

Subscribe to `audit.event` to get each entry of the audit log as it's
recorded, one delivery per entry. Webhook, Splunk and Sentinel only; Slack and
Teams can't have it.

- A personal destination gets what your own audit page shows: what you did,
  and what happened to your account (failed sign-ins, reset requests, role
  changes made to you), with the IP address and browser.
- A team destination gets what the team's audit page shows: everything
  recorded for the team, without IP addresses or browsers. Sign-ins aren't
  tied to a team, so they reach personal destinations only.
- `data` is one entry exactly as `GET /api/v1/users/me/audit` or
  `GET /api/v1/orgs/{id}/audit` returns it:

```json
{
  "id": "6f1d…",
  "event": "audit.event",
  "createdAt": "2026-12-16T10:00:00Z",
  "data": {
    "id": 81234,
    "occurredAt": "2026-12-16T10:00:00Z",
    "action": "team.member.role_changed",
    "actor": { "id": "…", "username": "ana" },
    "via": "session",
    "apiKeyId": null,
    "teamId": "…",
    "subject": { "id": "…", "username": "ben" },
    "targetType": null,
    "targetId": null,
    "details": { "from": "member", "to": "admin" }
  }
}
```

There's no back-fill: past entries are in the CSV export
(`?format=csv` on either audit endpoint).

## Slack and Microsoft Teams

`slack` and `teams` post a readable message instead of JSON, and only for bad
news: a malicious scan, an app graded D or F, a verdict that changed to
malicious, a live hunt match, a monitored domain's change, and the Test
button. Setup guides: [Slack](../integrations/slack.md),
[Microsoft Teams](../integrations/teams.md).

- The link is the secret. It's stored encrypted; `url` in responses holds only
  its start, such as `https://hooks.slack.com/services/…`. Send a new `url`
  with `PUT` to change it. There is no `secret` and no custom `headers`.
- With `team_id`, the channel belongs to that team and gets bad news from
  everyone's scans in it (see [Team destinations](#team-destinations)).
  Every member can list it and read its deliveries.
- The Test button sends `webhook.test` to these kinds whatever `event_type`
  says, so a live channel never gets a realistic fake alert.

## Events

| Event | When | `data` |
|---|---|---|
| `analysis.completed` | A scan you submitted finished | `submissionId`, `status`, `type` (`file`, `url` or `email`), `target` (file name or URL), `sha256`, `isMalicious`, `confidence`, `engineResults` (how many engine results), `teamId`, `auditGrade` (the Android or iOS security audit's grade, `A`–`F`, or null), `family` (see [Malware family](#malware-family)), `wasMalicious` (null), `reportUrl` |
| `analysis.updated` | A finished scan's verdict changed, for example when a sandbox report arrives later | The same as `analysis.completed`, with `wasMalicious` set to the verdict before the change |
| `livehunt.match` | One of your live hunts matched a new upload | `huntId`, `huntName`, `teamId`, `submissionId`, `rules` (the rule names that matched), `target`, `sha256`, `reportUrl` |
| `audit.event` | An entry was added to your audit log, or your team's. Only by name, and not for Slack or Teams | One audit entry; see [Streaming the audit log](#streaming-the-audit-log) |
| `webhook.test` | Only from the Test button | What the test request sent |

Events go to the person who caused them: the uploader for `analysis.*`, the hunt's owner for `livehunt.match`. Team destinations also get every event whose `teamId` is their team. Anonymous scans send nothing. For the full engine-by-engine result, call `GET /api/v1/submissions/{submissionId}/consensus` and `/analyses` with an API key.

### Malware family

`family` names the malware family of a malicious scan, or is null:

```json
{ "name": "Formbook", "source": "known_sample", "confidence": null }
{ "name": "agenttesla", "source": "model", "confidence": 0.94 }
```

- `known_sample`: a curated list names the family: MalwareBazaar for a
  file's hash, or a URL feed's listing. This wins when both are available.
- `model`: the Windows program model's family guess for a file it flagged. It
  only names a family when it is confident: `confidence` is the calibrated
  chance the name is right, and names are shown only where at least 90% of them
  were right on held-out data. Family names follow EMBER2024's labels (usually
  lower case).

A family never changes the verdict. Splunk receives it in the event; Sentinel
has it in the `Data` column.

## What a delivery looks like

```http
POST /verdyx HTTP/1.1
Content-Type: application/json
User-Agent: Verdyx-Webhooks/1.0 (+https://verdyx.dev)
X-Verdyx-Event: analysis.completed
X-Verdyx-Delivery: 5b0c8f1e-…
X-Verdyx-Timestamp: 1764072000
X-Verdyx-Signature: t=1764072000,v1=3f9a…

{
  "id": "5b0c8f1e-…",
  "event": "analysis.completed",
  "createdAt": "2026-11-25T12:00:00Z",
  "data": {
    "submissionId": "9d2e…",
    "type": "file",
    "target": "invoice.exe",
    "sha256": "e3b0…",
    "isMalicious": true,
    "confidence": 0.75,
    "engineResults": 9,
    "teamId": null,
    "status": "completed",
    "reportUrl": "https://verdyx.dev/analysis/9d2e…"
  }
}
```

- **Delivery id:** `id`, which is also in `X-Verdyx-Delivery`, is the same on every retry of a delivery. Use it to ignore duplicates.
- **Order:** deliveries may arrive out of order. Use `createdAt` if order matters.

## Checking the signature

`X-Verdyx-Signature` is `t=<unix seconds>,v1=<hex>`, where `<hex>` is the HMAC-SHA256 of `<t>.<raw body>` keyed with your webhook's secret. To check it:
1. Compute the HMAC over the **raw** request body, before any JSON parsing.
2. Compare it in constant time.
3. Reject timestamps more than 5 minutes old, so a captured delivery can't be replayed.

**Node.js:**

```js
import crypto from "node:crypto";

function verify(rawBody, header, secret, toleranceSeconds = 300) {
  const parts = Object.fromEntries(header.split(",").map((p) => p.split("=")));
  const t = Number(parts.t);
  if (!t || Math.abs(Date.now() / 1000 - t) > toleranceSeconds) return false;
  const expected = crypto.createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex");
  const given = Buffer.from(parts.v1 ?? "", "hex");
  const want = Buffer.from(expected, "hex");
  return given.length === want.length && crypto.timingSafeEqual(given, want);
}
```

**Python:**

```python
import hashlib, hmac, time

def verify(raw_body: bytes, header: str, secret: str, tolerance: int = 300) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    t = int(parts.get("t", "0"))
    if abs(time.time() - t) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{t}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))
```

## Retries

- **Success:** any `2xx` answer within 10 seconds. Anything else is retried, including redirects, which aren't followed.
- **Attempts:** up to the webhook's `retry_max_attempts`, 3 by default, at most 10.
- **Wait between attempts:** starts at `retry_interval_seconds` (60 by default) and doubles each time (`exponential_backoff`), up to 6 hours.
- **Turned-off webhooks:** deliveries to a turned-off webhook fail without being sent.
- **Delivery log:** `GET /api/v1/webhooks/{id}/deliveries` shows each delivery with its status (`pending`, `sending`, `retrying`, `success` or `failed`), the HTTP status, the first 1,000 characters of your response, and the error. Finished deliveries are kept for 30 days.

Answer quickly and do the work afterwards. A slow endpoint times out and gets the same delivery again.
