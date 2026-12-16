# Audit log streaming — design

## Why

A company's security team wants Verdyx's audit log (sign-ins, role changes,
key changes, SSO changes, deletions) in its own monitoring tool, next to
everything else it watches. Procurement checklists ask for it. Verdyx already
records the log and already delivers scan events to Splunk, Sentinel and
webhooks; audit events don't go there yet, and teams can't own a Splunk,
Sentinel or webhook destination at all.

## Goals

- A new event, `audit.event`, that a webhook, Splunk or Sentinel destination
  can subscribe to. One delivery per audit event, sent within seconds.
- A **personal** destination gets the events its owner sees on their own
  audit page: what they did and what happened to their account
  (`actor_id = owner OR subject_user_id = owner`), with IP address and
  browser.
- A **team** destination gets the events the team's audit page shows
  (`organization_id = team`), without IP address or browser.
- Teams can own webhook, Splunk and Sentinel destinations, not only Slack
  and Teams. A team destination of those kinds also gets the team's scan
  events, as Slack and Teams team channels do now, without the bad-news-only
  rule.
- The payload is the same JSON object as one entry of `GET /users/me/audit`
  or `GET /orgs/{id}/audit`.

## Non-goals

- No new event kinds in the audit log itself, and no change to what it
  records. (Sign-ins have no team, so they appear in personal streams only,
  as on the audit pages today.)
- No back-fill of past events. The CSV export covers history.
- No pull connector or marketplace app.

## Anti-goals (a failure even if it works)

- A destination subscribed to `*` starts receiving audit events. `*` keeps
  meaning "every scan, hunt and monitor event"; audit events must be chosen
  by name.
- Slack or Teams ever receive an audit event.
- An ordinary team member reads the team's audit log through a destination
  or its delivery log. Team webhook, Splunk and Sentinel destinations, and
  their deliveries, are visible only to the team's owners and admins.
- An IP address or browser string reaches a team destination.
- Recording an audit event fails, or slows, the request that caused it.

## Approaches

- **A. Queue a delivery when the event is recorded (chosen).** `Event::record`
  inserts the event, then queues one delivery per matching destination.
  Real time; reuses delivery retries, signing and the Splunk and Sentinel
  formats. Cost: one extra small query per audit event.
- B. A background job every minute reads new events and queues them. Needs a
  bookmark table and adds up to a minute of delay.
- C. No push; customers poll the audit API. Costs nothing, but they build
  the polling, and Verdyx's Splunk and Sentinel setups are push.

The user chose A.

## Design

- `shared::webhooks`: `AUDIT_EVENT = "audit.event"`, listed in `EVENTS`.
  Creating or updating a Slack or Teams destination with it is refused.
- `services/audit.rs`:
  - `record` inserts with `RETURNING id, occurred_at`.
  - It then looks up matching destinations: active, subscribed to
    `audit.event` by name, not Slack or Teams, and personal-and-matching or
    team-and-matching as above. No match (the usual case) ends there.
  - Otherwise it looks up the actor's and subject's usernames and queues a
    delivery per destination, with the payload built by the same function
    the audit API uses (moved from `handlers/audit.rs`), personal or team.
  - Errors are logged, never returned.
- `Event::record` is the only production writer of `audit_events` (the
  direct insert in `handlers/plans.rs` is test setup), so every event
  streams.
- `handlers/webhook.rs`: a team may own any kind (owners and admins create
  it, as now). Team destinations of kinds other than Slack and Teams are
  listed, read and have their deliveries read only by owners and admins.
- Frontend (`webhooks-manager.tsx`): the "For" choice shows for every kind;
  an "Audit log" event checkbox for webhook, Splunk and Sentinel, off by
  default and not implied by "All events".
- Docs: `docs/api/webhooks.md` (event, payload, team destinations),
  `splunk.md`, `sentinel.md`, the action table in `services/audit.rs`.

## Left to the builder

The Test button's sample for `audit.event`; exact copy on the page; index
choice if the destination lookup needs one.
