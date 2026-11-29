# Status page and SLA

- **[verdyx.dev/status](https://verdyx.dev/status)** shows whether each part of Verdyx is working now, 90 days of daily uptime, and incidents.
- **[verdyx.dev/sla](https://verdyx.dev/sla)** is the service level agreement for the Enterprise plan: 99.9% monthly uptime for the API and scanning, measured by the same checks.

## How it's measured

The gateway checks every minute (`backend/api-gateway/src/services/status.rs`):

| Component | Checked by |
|---|---|
| API | The gateway's own database and Redis |
| File and URL scanning | `GET $ANALYSIS_ENGINE_URL/health` |
| Scan submissions and reports | `GET $SUBMISSION_SERVICE_URL/health` |
| Sign-in and accounts | `GET $USER_SERVICE_URL/health` |
| Alerts, email and webhooks | `GET $NOTIFICATION_SERVICE_URL/health` |

- **Down:** two failed checks in a row. Both count as down, and a lone failure doesn't count.
- **Missing checks count as down.** A minute with no check means the gateway wasn't running, so the API was down too. Production runs two gateway replicas, and both check, but a component's check is recorded only if neither recorded one in the last 45 seconds, so there is still one check a minute, and a deploy, which replaces the replicas one at a time, misses none (see [zero-downtime deploys](deployment/zero-downtime-deploys.md)).
- **Storage:** each check is added to that day's totals in `status_daily`, so 90 days for five components is 450 rows.
- **Uptime** for a day or a month = up checks ÷ the larger of checks made and checks expected (one a minute).
- **Hidden components:** a component whose URL isn't set is never checked and doesn't appear on the page.
- **Turning it off:** `STATUS_CHECKS=off`.

The page is served by Cloudflare Pages, so if the API doesn't answer it still loads and says "We can't reach Verdyx right now".

## Incidents

Verdyx administrators post them from **verdyx.dev/admin → Status page**:

- **Impact:** minor (shows as degraded), major (outage) or maintenance.
- **Affected systems:** any of the components above. None means all of Verdyx.
- **Status:** investigating, identified or monitoring. Maintenance can also be **scheduled** for a time in the future, in UTC; it shows under "Scheduled maintenance" until it starts.
- **Updates:** each update sets the status and adds a message. Resolved records when the incident ended, and a later update reopens it.
- **On the page:** open incidents and resolved ones from the last 14 days. The admin console shows the last 90 days.
- **Audit log:** posting and updating are recorded as `status.incident_posted` and `status.incident_updated`.

What to post, and when, is in [operations/incident-response.md](./operations/incident-response.md).

## API

**`GET /api/v1/status`**: no sign-in needed, cached for 30 seconds.

```json
{
  "status": "operational | degraded | partial_outage | major_outage | maintenance",
  "updatedAt": "2026-11-28T12:00:00Z",
  "components": [
    {
      "id": "api",
      "name": "API",
      "status": "operational | degraded | outage | maintenance | unknown",
      "since": "2026-11-28T10:00:00Z",
      "uptime90": 99.98,
      "uptimeMonth": 100,
      "days": [{ "date": "2026-08-31", "uptime": null }, { "date": "2026-11-28", "uptime": 100 }]
    }
  ],
  "incidents": { "active": [], "scheduled": [], "recent": [] },
  "sla": { "target": 99.9 }
}
```

- `days` always has 90 entries. `uptime` is `null` before checking began.
- `unknown` means the component hasn't been checked for 5 minutes.
- The headline `status` is the worst of the components and active incidents. The API being down, or a major incident, is a major outage.

**Administrators only** (a Verdyx administrator session, as for plans):

```bash
# List incidents (last 90 days) and the component ids
curl -s https://api.verdyx.dev/api/v1/admin/status/incidents -H "Authorization: Bearer $SESSION"

# Post one
curl -s -X POST https://api.verdyx.dev/api/v1/admin/status/incidents \
  -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  -d '{"title":"Scans are slow","impact":"minor","status":"investigating","components":["scanning"],"message":"We are looking into it."}'

# Update it (resolved ends it)
curl -s -X POST https://api.verdyx.dev/api/v1/admin/status/incidents/$ID/updates \
  -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  -d '{"status":"resolved","message":"Scan times are back to normal."}'
```

Scheduled maintenance: `"impact":"maintenance","status":"scheduled","startsAt":"2026-11-30T02:00:00Z"`.

## The SLA's numbers

They're in `frontend/client/src/components/sla-content.tsx`:

- uptime target
- credit tiers
- support response times
- support address (support@verdyx.dev)

The uptime target must equal `SLA_TARGET` in `status.rs`, and a test checks that. Bump `SLA_UPDATED` whenever the wording changes.
