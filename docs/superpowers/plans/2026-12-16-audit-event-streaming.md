# Audit Log Streaming Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver each audit event, as it is recorded, to the webhook, Splunk and Sentinel destinations subscribed to `audit.event`, personal or team.

**Architecture:** `Event::record` inserts the event, looks up matching destinations, and queues one `webhook_deliveries` row per match with the same JSON the audit API returns. The existing delivery worker sends, signs and retries. Teams may now own webhook, Splunk and Sentinel destinations, visible only to owners and admins.

**Tech Stack:** Rust (axum, sqlx) in `backend/api-gateway` and `backend/shared`; React/TS (vitest) in `frontend`.

**Spec:** `docs/superpowers/specs/2026-12-16-audit-event-streaming-design.md`

## Global Constraints

- Event name: `audit.event`. `*` never matches it; it must be listed by name.
- Slack and Teams (`slack`, `teams`) never get `audit.event`: refused at create/update, and excluded in the match SQL.
- Personal match: `w.organization_id IS NULL AND w.user_id IN (actor_id, subject_user_id)`. Team match: `w.organization_id = event.organization_id`.
- Personal payloads carry `ip` and `userAgent`; team payloads never do.
- Recording never fails or errors the request: every failure is logged with `tracing::error!`.
- Team destinations of kinds other than Slack and Teams: seen, changed, tested, deleted, and their deliveries read only by team owners and admins.
- No Claude attribution in commits or the PR.
- DB tests skip without `API_GATEWAY_DATABASE_URL` (pattern: `handlers/activity.rs` `activity_against_a_database`).

## Review Focus

1. A destination subscribed to `*` must get no audit events — Task 3 DB test asserts it.
2. A Slack row inserted with `audit.event` directly in the DB (bypassing the API) still gets none — Task 3 DB test.
3. An ordinary team member listing destinations must not see a team Splunk destination, nor read its deliveries — Task 4 `can_view` tests and the `VISIBLE_SQL` change.
4. An event with no actor and no team (e.g. `scan.expired` via system) matches nothing and doesn't error — Task 3 DB test.
5. A team destination's payload has no `ip`/`userAgent` keys at all (not null) — Task 2 test.

---

### Task 1: The `audit.event` event

**Files:**
- Modify: `backend/shared/src/webhooks.rs`
- Modify: `backend/api-gateway/src/handlers/webhook.rs` (create and update validation)

**Interfaces:**
- Produces: `shared::webhooks::AUDIT_EVENT: &str = "audit.event"`; `EVENTS` grows to 6 with `(AUDIT_EVENT, "Your audit log, or your team's (owners and admins)")`; `pub fn chat_events_ok(events: &[String]) -> bool` (false when the list contains `AUDIT_EVENT`).

- [ ] **Step 1: Failing tests** in `shared/src/webhooks.rs` tests:

```rust
#[test]
fn audit_events_are_known_but_not_for_chat() {
    assert!(is_known_event("audit.event"));
    assert!(!chat_events_ok(&["audit.event".into()]));
    assert!(chat_events_ok(&["*".into(), "livehunt.match".into()]));
    assert!(!should_post("slack", AUDIT_EVENT, &serde_json::json!({})));
}
```

- [ ] **Step 2:** `cargo test -p shared audit_events_are_known` → FAIL (not defined).
- [ ] **Step 3:** Implement the constant, the `EVENTS` entry, `chat_events_ok`. In `create_webhook` and `update_webhook`, when the kind is chat and `!chat_events_ok(events)`, return `bad("Slack and Teams can't receive the audit log")`.
- [ ] **Step 4:** `cargo test -p shared` and `cargo test -p api-gateway webhook` → PASS.
- [ ] **Step 5:** Commit `feat(webhooks): an audit.event event, refused for Slack and Teams`.

### Task 2: One payload builder for the audit API and the stream

**Files:**
- Modify: `backend/api-gateway/src/services/audit.rs`, `backend/api-gateway/src/handlers/audit.rs`

**Interfaces:**
- Produces in `services::audit`: `pub struct AuditRow` (the fields of today's `handlers::audit::Row`, same names and types) and `pub fn event_json(r: &AuditRow, personal: bool) -> serde_json::Value` (today's `to_json`, moved unchanged). `handlers/audit.rs` uses both; its CSV code reads the same struct.

- [ ] **Step 1: Failing test** in `services/audit.rs`:

```rust
#[test]
fn team_payloads_leave_out_ip_and_browser() {
    let row = AuditRow { /* id 7, action "auth.login", ip Some("203.0.113.9"), user_agent Some("ua"), rest None/empty */ };
    let personal = event_json(&row, true);
    assert_eq!(personal["ip"], "203.0.113.9");
    assert_eq!(personal["userAgent"], "ua");
    let team = event_json(&row, false);
    assert!(team.get("ip").is_none() && team.get("userAgent").is_none());
    assert_eq!(team["action"], "auth.login");
    assert_eq!(team["id"], 7);
}
```

- [ ] **Step 2:** `cargo test -p api-gateway team_payloads_leave_out` → FAIL (not defined).
- [ ] **Step 3:** Move `Row` → `AuditRow` and `to_json` → `event_json`; update `handlers/audit.rs` callers.
- [ ] **Step 4:** `cargo test -p api-gateway audit` → PASS.
- [ ] **Step 5:** Commit `refactor(audit): share the event JSON between the API and the stream`.

### Task 3: Queue deliveries when an event is recorded

**Files:**
- Modify: `backend/api-gateway/src/services/audit.rs`

**Interfaces:**
- Consumes: `AUDIT_EVENT` (Task 1), `AuditRow`, `event_json` (Task 2).
- Produces: `pub const AUDIT_DESTINATIONS_SQL: &str` (params `$1 actor`, `$2 subject`, `$3 team`; returns `(id UUID, organization_id UUID NULL)`); `async fn queue_deliveries(pool, row: &AuditRow) -> Result<u64, sqlx::Error>`. `record` keeps its signature.

- [ ] **Step 1: Failing DB test** `audit_events_stream_to_subscribed_destinations` (skips without the DB URL). Setup: users alice, bob; team T with alice as owner. Webhooks:
  - `p_alice` personal, kind `webhook`, events `{audit.event}`
  - `p_bob` personal, `{audit.event}`
  - `all_alice` personal, `{*}`
  - `t_splunk` team T, kind `splunk`, `{audit.event}`
  - `t_slack` team T, kind `slack`, `{audit.event}` (inserted directly)
  - `off_alice` personal, `{audit.event}`, `is_active = false`

  Record, inside `REQUEST_META.scope` with ip `203.0.113.9`:
  1. `Event::by_user(alice, "auth.login")`
  2. `Event::by_user(alice, "team.renamed").team(T)`
  3. `Event::system("scan.expired")`

  Assert, from the deliveries with event_type `audit.event`:
  - `p_alice`: 2 rows, payload `ip` = `203.0.113.9`.
  - `t_splunk`: 1 row (`team.renamed`), no `ip` key.
  - `p_bob`, `all_alice`, `t_slack`, `off_alice`: 0 rows.
  - Every row is `status = 'pending'`.
- [ ] **Step 2:** Run with the DB URL if available, otherwise confirm it compiles and fails to build for the missing items: `cargo test -p api-gateway audit_events_stream` → FAIL.
- [ ] **Step 3:** Implement:
  - `record`: `INSERT … RETURNING id, occurred_at`, then `queue_deliveries`; log errors, never return them.
  - `AUDIT_DESTINATIONS_SQL`: active, `'audit.event' = ANY(w.events)` (not `*`), `w.kind NOT IN ('slack','teams')`, plus the personal or team match from Global Constraints.
  - `queue_deliveries`: no rows → return 0 before any other query. Otherwise look up the actor and subject usernames, build `AuditRow`, and insert `(gen_random_uuid(), w.id, 'audit.event', event_json(row, w.organization_id IS NULL), 'pending', 1, NOW())` per destination.
- [ ] **Step 4:** `cargo test -p api-gateway` (whole crate), `cargo clippy -p api-gateway -- -D warnings`, `cargo fmt --check` → PASS / clean.
- [ ] **Step 5:** Commit `feat(audit): stream audit events to subscribed destinations`.

### Task 4: Teams own webhook, Splunk and Sentinel destinations

**Files:**
- Modify: `backend/api-gateway/src/handlers/webhook.rs`

**Interfaces:**
- Produces: `can_view(w, user, team_role)`: for a team destination, Slack/Teams need any role; other kinds need `owner` or `admin`. `VISIBLE_SQL` lists team destinations of other kinds only for owners and admins.

- [ ] **Step 1: Failing tests** (unit):

```rust
#[test]
fn team_siem_destinations_are_for_owners_and_admins() {
    let splunk = team_webhook("splunk");
    let slack = team_webhook("slack");
    assert!(can_view(&splunk, someone, Some("admin")));
    assert!(!can_view(&splunk, someone, Some("member")));
    assert!(can_view(&slack, someone, Some("member")));
}
```

  Change the existing expectation that refuses a non-chat team destination (search for "only Slack and Teams can be team destinations") to expect acceptance.
- [ ] **Step 2:** `cargo test -p api-gateway team_siem_destinations` → FAIL.
- [ ] **Step 3:** Drop the chat-only refusal in `create_webhook`. Make `can_view` kind-aware. Change `VISIBLE_SQL` to:

```sql
(organization_id IS NULL AND user_id = $1)
OR organization_id IN (SELECT organization_id FROM organization_members WHERE user_id = $1
                       AND (webhooks.kind IN ('slack','teams') OR role IN ('owner','admin')))
```

- [ ] **Step 4:** `cargo test -p api-gateway webhook`, clippy, fmt → PASS / clean.
- [ ] **Step 5:** Commit `feat(webhooks): teams can own webhook, Splunk and Sentinel destinations`.

### Task 5: The page

**Files:**
- Modify: `frontend/client/src/lib/destinations.ts`, `frontend/client/src/components/webhooks-manager.tsx`
- Test: `frontend/tests/destinations.test.ts` (or the existing destinations test), `frontend/tests/webhooks-manager.test.tsx`

**Interfaces:**
- Produces: `export const AUDIT_EVENT = { id: "audit.event", label: "audit.event", desc: "Your audit log, or your team's: sign-ins, role and key changes, deletions" }`; `export function eventsFor(kind: DestinationKind): {id,label,desc}[]` (the 4 current events, plus `AUDIT_EVENT` unless chat); `export function teamHelp(kind, teamId): string`.

- [ ] **Step 1: Failing tests:**
  - `eventsFor("splunk")` includes `audit.event`; `eventsFor("slack")` doesn't.
  - `teamHelp("splunk", "t1")` = `"Sends the team's audit log (if chosen) and everyone's scan results in this team."`.
  - Rendering the manager with an admin team shows the "For" select for the default kind (webhook).
- [ ] **Step 2:** `npx vitest run tests/destinations.test.ts tests/webhooks-manager.test.tsx` → FAIL.
- [ ] **Step 3:** Move `DEFAULT_EVENTS` to `destinations.ts`; render `eventsFor(kind)`. Show "For" for every kind when `manageable.length > 0`; send `teamId` for every kind. Switching to a chat kind drops `audit.event` from the selection.
- [ ] **Step 4:** `npx vitest run` and `npx tsc --noEmit -p .` → all pass.
- [ ] **Step 5:** Commit `feat(webhooks): choose the audit log and a team for any destination`.

### Task 6: Docs

**Files:** `docs/api/webhooks.md` (event row, payload example, team destinations of every kind, who sees them), `docs/integrations/splunk.md` and `sentinel.md` (a short "Audit log" section), the doc table at the top of `services/audit.rs` (one line saying events stream as `audit.event`).

- [ ] **Step 1:** Write them. Check `grep -n "Slack and Teams only" docs/api/webhooks.md` returns nothing.
- [ ] **Step 2:** Commit `docs: stream the audit log to Splunk, Sentinel and webhooks`.

## Closing checks

- `cargo test -p shared -p api-gateway`, clippy `-D warnings`, `cargo fmt --check` on both → pass.
- `cd frontend && npx vitest run && npx tsc --noEmit -p .` → pass.
