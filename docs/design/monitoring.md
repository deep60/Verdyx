# Monitoring: scheduled scans of verified domains

Status: first slice, in progress.

## Why

Findings, assets and scan history only help if someone remembers to scan.
Monitoring runs the findings scan on a schedule for domains you've proved you
own, and tells you when something new turns up: a subdomain that wasn't live
before, an issue that wasn't there, or one you'd fixed that came back.

## Who can be monitored

Only **verified** assets (see [assets.md](assets.md)). Scanning a domain once
on request is open to anyone. Scanning it on a schedule isn't, because that
would mean repeatedly probing other people's infrastructure.

If a monitored asset stops being verified (`lapsed`), monitoring **pauses**.
It stays switched on and says why it's paused. When the domain is verified
again, scans resume and nothing has to be set up again.

## Turning it on

`PUT /assets/{id}/monitor` with `{ "enabled": true, "intervalHours": 24 }`.

- `intervalHours` is `24` (daily) or `168` (weekly).
- Anyone on the team except viewers can turn it on or off, the same rule as
  adding and verifying assets.
- At most 20 monitored domains per owner (a person or a team).
- The first scan runs within a few minutes. It's the baseline, so it never
  alerts.
- The person who turns monitoring on is recorded. Scheduled runs are made in
  their name, and alerts go to their webhooks. If they leave the team,
  monitoring switches off and says why.

## What a scheduled run does

Exactly what `POST /findings/scan` does, on `https://<domain>/`: a scan run
is recorded, findings are updated, and the run is compared with the one
before (see [scan-history.md](scan-history.md)).

## When it alerts

Only on things that need a look:

- **New live subdomains**
- **New issues**
- **Reopened issues** (a resolved issue seen again)

It never alerts on "no longer live" or "not seen this time". Those aren't
problems, and "not seen" isn't "fixed". Parts of the comparison that couldn't
be made because a check didn't finish aren't alerted on either. They're named
in the alert's `notCompared`.

## How it alerts

Every alert is saved in the owner's alerts inbox and filtered by their alert
rules first (see [alerts.md](alerts.md)). The webhook below carries only what
passed.

A `monitor.changed` webhook event to the webhooks of the person who turned
monitoring on (subscribed to `monitor.changed` or `*`):

```json
{
  "assetId": "…", "domain": "example.com", "teamId": null,
  "scanId": "…", "status": "complete",
  "newSubdomains": ["new.example.com"],
  "newFindings": ["takeover:new.example.com"],
  "reopened": 0,
  "notCompared": [],
  "newThirdParties": [
    { "kind": "external_host", "name": "cdn.example.net", "label": "cdn.example.net",
      "type": "loads_script_from", "via": "www.example.com" }
  ],
  "url": "https://verdyx.dev/dashboard#findings"
}
```

Every scheduled run is also in the audit log (`monitoring.scanned`, and
`monitoring.changed` when it alerted).

## Failures

If a run fails (the site can't be reached, or the scan is refused), the error
is shown on the asset and the run is tried again an hour later, up to three
times. After that it waits for the next regular slot.

## Scheduling

A background job looks for due assets every five minutes and takes up to
three at a time. It reserves each asset before scanning, so two gateways never
scan the same domain at once.

## Not in this slice

- Email alerts. The gateway doesn't send email yet. Webhooks (including Slack
  and the other destinations) carry the alert for now.
- Alert rules: severity filters, quiet hours, digests.
- Plan-based limits on how many domains can be monitored.
