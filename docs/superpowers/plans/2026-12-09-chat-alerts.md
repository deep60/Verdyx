# Slack and Teams Alerts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Slack and Microsoft Teams as destination types. They post only bad news, and each can belong to a person or to a whole team.

**Architecture:**
- The two kinds join the existing destinations system: the `webhooks` table, the `webhook_deliveries` outbox, the delivery worker and `services/siem.rs`.
- A shared rule, `should_post`, and the matching SQL in `ENQUEUE_SQL` decide which events these kinds receive, and which destinations a team's events reach.
- Pure functions build the Slack Block Kit body and the Teams Adaptive Card from the existing event envelope.

**Tech Stack:** Rust (axum, sqlx, reqwest, serde_json), PostgreSQL migrations, React + TypeScript (vitest).

**Spec:** `docs/superpowers/specs/2026-12-09-chat-alerts-design.md`

## Global Constraints

- **Kind names:** `slack` and `teams`. Labels: "Slack" and "Microsoft Teams".
- **Allowed link hosts:**
  - Slack: `hooks.slack.com` and `hooks.slack-gov.com`, `https` only, with a path starting `/services/`.
  - Teams: hosts ending in `.logic.azure.com`, `.powerplatform.com` or `.webhook.office.com`, `https` only.
- **The link is secret:**
  - It is sealed into `credential` with `siem::CredentialKey::seal`.
  - The `url` column holds only the display form `https://<host>/<first path segment>/…`, for example `https://hooks.slack.com/services/…`.
  - The full link never appears in API responses, logs, delivery-log errors or the UI.
- **What posts** (for `slack` and `teams` only):
  - `analysis.completed` when `isMalicious` is true, or `auditGrade` is `"D"` or `"F"`;
  - `analysis.updated` when `isMalicious` is true and `wasMalicious` is not true;
  - `livehunt.match`, `monitor.changed` and `webhook.test` always.
  - All other kinds receive every event they subscribe to, unchanged.
- **Team destinations:**
  - Only `slack` and `teams` can have `organization_id`.
  - Only a team's `owner` or `admin` may create, edit, delete or test one.
  - Every member may list it and read its deliveries.
- **Text limits:** target 120 characters, hunt name 80, domain 253. At most 5 rule names, then "+N more".
- **Slack text:** `&`, `<` and `>` are escaped in all user text.
- **Teams body:** `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":<card>}]}` with card `"version": "1.4"`.
- **Message contents:** no file contents, keys or evidence. Only target, short SHA-256 (first 12 hex characters), verdict, confidence as a whole percent, engine count, grade, hunt and rule names, domain counts, and the report link.
- No new dependencies. No Claude attribution in commits or the PR.
- Bash commands must not contain the words secret, token, password or credential (a hook rejects them). Use the Edit tool or script files for code that contains them.

## Review Focus

1. **Error text leaking the link.** A failed send's error message (`reqwest` errors and `describe`) can include the request URL. For these kinds the delivery log must show the display form, never the link. The test is in Task 4.
2. **A team member who isn't owner or admin** calling update, delete or test on a team destination must get 403, not success. The test is in Task 4.
3. **A sandbox update that keeps a malicious verdict** must not post again: `wasMalicious` true means no post. The test is in Task 1.
4. **Hostile names** must render as plain text, not as a Slack link or mention: a file named `<https://evil|click> <!channel>`, or a hunt named the same. The test is in Task 3.
5. **A team destination must not get its creator's personal scans.** An event whose `teamId` is null, uploaded by the creator, must not queue for the team destination. The test is in Task 1.

---

### Task 1: Kinds, team column, and which events post

**Files:**
- Create: `backend/api-gateway/migrations/20261212000000_chat_destinations.sql`
- Modify: `backend/shared/src/webhooks.rs`
- Test: `backend/shared/src/webhooks.rs` (unit), `backend/api-gateway/src/services/webhook_delivery.rs` (DB test next to `the_outbox_cycle_against_a_database`)

**Interfaces:**
- Produces:
  - `pub const KIND_SLACK: &str = "slack"`, `pub const KIND_TEAMS: &str = "teams"` and `pub fn is_chat_kind(kind: &str) -> bool`, in `shared::webhooks`.
  - `pub fn should_post(kind: &str, event: &str, data: &serde_json::Value) -> bool`, in `shared::webhooks`.
  - `ENQUEUE_SQL` keeps its parameters `$1` user, `$2` event and `$3` data.
  - Column `webhooks.organization_id UUID NULL`.

- [ ] **Step 1: Write the failing unit tests** in `shared::webhooks::tests`:

```rust
#[test]
fn chat_kinds_post_only_bad_news() {
    use serde_json::json;
    for kind in ["slack", "teams"] {
        assert!(should_post(kind, "analysis.completed", &json!({"isMalicious": true})));
        assert!(should_post(kind, "analysis.completed", &json!({"isMalicious": false, "auditGrade": "D"})));
        assert!(should_post(kind, "analysis.completed", &json!({"isMalicious": false, "auditGrade": "F"})));
        assert!(!should_post(kind, "analysis.completed", &json!({"isMalicious": false, "auditGrade": "C"})));
        assert!(!should_post(kind, "analysis.completed", &json!({"isMalicious": false})));
        assert!(should_post(kind, "analysis.updated", &json!({"isMalicious": true, "wasMalicious": false})));
        assert!(should_post(kind, "analysis.updated", &json!({"isMalicious": true})));
        assert!(!should_post(kind, "analysis.updated", &json!({"isMalicious": true, "wasMalicious": true})));
        assert!(!should_post(kind, "analysis.updated", &json!({"isMalicious": false, "wasMalicious": true})));
        for always in ["livehunt.match", "monitor.changed", "webhook.test"] {
            assert!(should_post(kind, always, &json!({})));
        }
    }
    for other in ["webhook", "splunk", "sentinel", ""] {
        assert!(should_post(other, "analysis.completed", &json!({"isMalicious": false})));
    }
}
```

- [ ] **Step 2: Run it and watch it fail.**
  Run: `cd backend && cargo test -p shared chat_kinds_post_only_bad_news`
  Expected: compile error, `should_post` not found.

- [ ] **Step 3: Implement** `KIND_SLACK`, `KIND_TEAMS`, `is_chat_kind` and `should_post` in `backend/shared/src/webhooks.rs`, following the table in Global Constraints. A missing or non-boolean `isMalicious` reads as false, and so does a missing `wasMalicious`.

- [ ] **Step 4: Write the migration** `20261212000000_chat_destinations.sql`:
  - Drop and re-add `webhooks_kind_check` with `kind IN ('webhook','splunk','sentinel','slack','teams')`.
  - `ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE`.
  - Constraint `webhooks_team_kind_check CHECK (organization_id IS NULL OR kind IN ('slack','teams'))`, added only if missing (same `DO $$` pattern as the SIEM migration).
  - `CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(organization_id) WHERE organization_id IS NOT NULL`.

- [ ] **Step 5: Rewrite `ENQUEUE_SQL`** so its `WHERE` clause is:

```sql
WHERE COALESCE(w.is_active, TRUE)
  AND ($2 = ANY(w.events) OR '*' = ANY(w.events))
  AND (
        (w.organization_id IS NULL AND w.user_id = $1)
     OR (w.organization_id IS NOT NULL
         AND w.organization_id::text = NULLIF($3->>'teamId', ''))
  )
  AND (
        w.kind NOT IN ('slack', 'teams')
     OR $2 IN ('livehunt.match', 'monitor.changed', 'webhook.test')
     OR ($2 = 'analysis.completed'
         AND (COALESCE(($3->>'isMalicious')::boolean, FALSE) OR $3->>'auditGrade' IN ('D', 'F')))
     OR ($2 = 'analysis.updated'
         AND COALESCE(($3->>'isMalicious')::boolean, FALSE)
         AND NOT COALESCE(($3->>'wasMalicious')::boolean, FALSE))
  )
```

  Update the doc comment above it to say how team destinations match.

- [ ] **Step 6: Write the DB test** `chat_and_team_destinations_against_a_database` in `webhook_delivery.rs`.
  - Skip it when `API_GATEWAY_DATABASE_URL` is unset, like its neighbour.
  - Insert an organization, a personal Slack destination for alice, a team Slack destination created by alice for the org, a plain webhook for alice, and a team Teams destination for the org created by bob.
  - Assert the rows queued by:
    - a clean `analysis.completed` from alice with `teamId: null` → only alice's plain webhook (Review Focus 5);
    - a malicious `analysis.completed` from carol with `teamId: <org>` → both team destinations, and nothing of alice's personal ones;
    - an `analysis.updated` with `isMalicious: true, wasMalicious: true` from alice, team null → only the plain webhook (Review Focus 3);
    - a `livehunt.match` from alice with team null → alice's personal Slack and her plain webhook.
  - Also run `should_post` over each case and assert it agrees with the SQL for every chat row.
  - Clean up the rows it inserted.

- [ ] **Step 7: Run the tests.**
  Run: `cd backend && cargo test -p shared && cargo test -p api-gateway chat_and_team_destinations`
  Expected: the unit tests pass. The DB test prints "skipping" locally (no database; Docker is not started locally) and runs wherever `API_GATEWAY_DATABASE_URL` is set.

- [ ] **Step 8: Make CI run the DB tests.**
  - Today no workflow sets `API_GATEWAY_DATABASE_URL`, so the outbox DB tests never run and the matching SQL would go untested.
  - In the Rust CI workflow's "Test (unit + integration)" job:
    - add a `services: postgres:16` container (user, database and password `verdyx_test`, health check `pg_isready`, port 5432);
    - set `API_GATEWAY_DATABASE_URL: postgres://verdyx_test:verdyx_test@localhost:5432/verdyx_test` on that job's test step.
  - Edit the workflow with the Edit tool (it contains blocked words).
  - Expected: on the PR, the job log shows `chat_and_team_destinations_against_a_database ... ok`, not "skipping".

- [ ] **Step 9: Commit.**
  `git add backend/shared/src/webhooks.rs backend/api-gateway/migrations/20261212000000_chat_destinations.sql backend/api-gateway/src/services/webhook_delivery.rs .github/workflows/<rust ci file>`
  `git commit -m "feat(alerts): slack and teams kinds, team destinations, bad-news filter"`

### Task 2: Grade and previous verdict in scan events

**Files:**
- Modify: `backend/analysis-engine/src/queue/webhooks.rs`, `backend/analysis-engine/src/queue/consumer.rs` (the two `analysis_data` calls, near lines 575 and 719)
- Test: `backend/analysis-engine/src/queue/webhooks.rs`

**Interfaces:**
- Consumes: nothing new.
- Produces:
  - `analysis_data(...)` gains two parameters at the end: `audit_grade: Option<char>` and `was_malicious: Option<bool>`.
  - They are written as `"auditGrade"` (a one-letter string or null) and `"wasMalicious"` (bool or null).
  - `pub fn audit_grade(result: &AnalysisResult) -> Option<char>`, in `queue/webhooks.rs`.

- [ ] **Step 1: Write the failing tests.**
  - `analysis_data_carries_grade_and_previous_verdict`: `analysis_data(..., Some('D'), Some(false))` → `v["auditGrade"] == "D"` and `v["wasMalicious"] == false`. With `None, None` → both null.
  - `audit_grade_reads_the_app_audit`: build an `AnalysisResult` whose APK-analyzer or iOS-analyzer detection carries an audit with grade `'F'` (use the same fixture helpers `ipa_tests::ipa_audit_never_changes_the_verdict` uses) → `Some('F')`. With no audit → `None`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cd backend && cargo test -p analysis-engine --lib queue::webhooks`
  Expected: compile errors (wrong argument count; `audit_grade` missing).

- [ ] **Step 3: Implement.**
  - `audit_grade` finds the detection whose engine name is the APK analyzer's or `"iOS App Analyzer"`, and reads its audit's `grade`. It uses the same metadata key the frontend's `findAuditAnalysis` reads.
  - The completed path passes `audit_grade(&analysis_result)` and `None`.
  - The sandbox-update path reads the stored verdict before `store_analysis_results`, using the same submission's existing `is_malicious` column, and passes it as `was_malicious` along with `audit_grade(&result)`.
  - Update the existing `analysis_data_shape` test call.

- [ ] **Step 4: Run them and watch them pass.**
  Run: `cd backend && cargo test -p analysis-engine --lib`
  Expected: all pass.

- [ ] **Step 5: Commit.**
  `git add backend/analysis-engine/src/queue/webhooks.rs backend/analysis-engine/src/queue/consumer.rs`
  `git commit -m "feat(alerts): send the app grade and the previous verdict with scan events"`

### Task 3: Slack and Teams messages and sending

**Files:**
- Create: `backend/api-gateway/src/services/chat.rs` (message builders, link rules, display form)
- Modify: `backend/api-gateway/src/services/mod.rs`, `backend/api-gateway/src/services/siem.rs` (`is_kind`, `validate`, `request`, `hint`)
- Test: `backend/api-gateway/src/services/chat.rs`

**Interfaces:**
- Consumes: `shared::webhooks::{KIND_SLACK, KIND_TEAMS, is_chat_kind}` (Task 1).
- Produces, in `services::chat`:
  - `pub fn check_link(kind: &str, link: &str) -> Result<url::Url, String>`: the host and path rules from Global Constraints, plus `webhook_delivery::check_url`.
  - `pub fn display_link(link: &url::Url) -> String`: for example `https://hooks.slack.com/services/…`.
  - `pub fn slack_message(envelope: &Value) -> Value`
  - `pub fn teams_card(envelope: &Value) -> Value`
  - `pub fn title(envelope: &Value) -> String`: the shared title text used by both.
- `siem::is_kind` accepts `slack` and `teams`. `siem::validate` returns `Ok(json!({}))` for them after `check_link`.
- `siem::request` for these kinds POSTs the chosen body to the link passed in `credential`, ignoring `url`.

- [ ] **Step 1: Write the failing tests** in `chat.rs`:
  - `links_are_checked_per_kind`:
    - Slack accepts `https://hooks.slack.com/services/T1/B2/x`.
    - Slack refuses `http://hooks.slack.com/services/…`, `https://hooks.slack.com.evil.io/services/x` and `https://example.com/services/x`.
    - Teams accepts `https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x`, `https://x.environment.api.powerplatform.com/powerautomate/…` and `https://acme.webhook.office.com/webhookb2/…`.
    - Teams refuses `https://logic.azure.com.evil.io/x`.
  - `display_hides_the_path`: `display_link` of the Slack link above is exactly `https://hooks.slack.com/services/…`. The Teams one ends in `/workflows/…` and contains no `sig=`.
  - `titles_per_event`, each with the envelope shape that `webhook_delivery::envelope` produces:
    - malicious `analysis.completed` with target `invoice.exe` → title `Malicious: invoice.exe`;
    - clean with grade `D` and target `notes.ipa` → `notes.ipa: security grade D`;
    - `analysis.updated` → starts with `Now malicious: `;
    - `livehunt.match` with huntName `emotet` → `Live hunt 'emotet' matched <target>`;
    - `monitor.changed` with domain `example.com` → `example.com changed`;
    - `webhook.test` → `Test message from Verdyx`.
  - `slack_escapes_user_text` (Review Focus 4): target `<https://evil|click> <!channel> & co`. No string anywhere in `slack_message` output contains `<https://evil` or `<!channel>`, and the title text contains `&lt;https://evil|click&gt; &lt;!channel&gt; &amp; co`.
  - `long_fields_are_cut`: a 500-character target appears at most 120 characters long (an ellipsis counts in that). Twelve rules show 5 names, then `+7 more`.
  - `slack_body_shape`: it has a `text` string equal to the title, and a `blocks` array. Its last block holds a button or link with the `reportUrl`.
  - `teams_body_shape`:
    - `v["type"] == "message"`;
    - `v["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"`;
    - `content["version"] == "1.4"`;
    - an `Action.OpenUrl` with the `reportUrl`;
    - user text appears only inside `TextBlock` `text` values.
  - `no_evidence_in_messages`: an envelope whose data also has `findings: [{"evidence": "AKIA…"}]` produces output whose serialized form contains no `AKIA`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cd backend && cargo test -p api-gateway --lib services::chat`
  Expected: compile errors (module missing).

- [ ] **Step 3: Implement `services/chat.rs`.**
  - Message content follows the spec's "The messages" section.
  - Confidence shows as a whole percent of `confidence × 100`, the SHA-256 as its first 12 characters, the engine count from `engineResults`, and grade lines only when `auditGrade` is set.
  - Monitor messages link to `<web_url>/dashboard#alerts`.

- [ ] **Step 4: Extend `siem.rs`.**
  - `is_kind`; `validate` calls `chat::check_link`.
  - `request` handles `KIND_SLACK` and `KIND_TEAMS` by POSTing `slack_message` or `teams_card` to `chat::check_link(kind, credential)?`.
  - `hint`:
    - `(slack, 403 | 404)` → `"Slack refused the link: it was revoked or the channel was deleted"`;
    - `(teams, 401 | 403 | 404)` → `"Teams refused the link: the workflow was turned off or deleted"`;
    - `(slack | teams, 429)` → `"rate-limited; will retry"`.
  - Add a test case for each hint to the existing `hint` tests.
  - Slack success counts only for a 2xx status, as `finish` already does.

- [ ] **Step 5: Run them and watch them pass.**
  Run: `cd backend && cargo test -p api-gateway --lib services::`
  Expected: all pass.

- [ ] **Step 6: Commit.**
  `git add backend/api-gateway/src/services/chat.rs backend/api-gateway/src/services/mod.rs backend/api-gateway/src/services/siem.rs`
  `git commit -m "feat(alerts): Slack and Teams message formats and sending"`

### Task 4: Destinations API: sealed links, team ownership, test button

**Files:**
- Modify: `backend/api-gateway/src/handlers/webhook.rs`, `backend/api-gateway/src/services/webhook_delivery.rs` (`send`, `process`, `describe` call sites)
- Test: `backend/api-gateway/src/handlers/webhook.rs`, `backend/api-gateway/src/services/webhook_delivery.rs`

**Interfaces:**
- Consumes: `chat::{check_link, display_link}` (Task 3) and `organization::member_role(pool, org, user) -> Result<Option<String>, sqlx::Error>` (existing).
- Produces:
  - `RegisterWebhookRequest.team_id: Option<Uuid>`, with serde rename `teamId` so it matches the frontend.
  - `Webhook.organization_id: Option<Uuid>`, serialized as `organizationId`.
  - `fn can_manage(webhook: &Webhook, user: Uuid, team_role: Option<&str>) -> bool`: true when `organization_id` is None and `user_id == user`, or when the team role is `owner` or `admin`.
  - `fn can_view(webhook: &Webhook, user: Uuid, team_role: Option<&str>) -> bool`: also true for any team role.

- [ ] **Step 1: Write the failing tests.**
  - `team_destinations_need_owner_or_admin` (Review Focus 2), a pure test on `can_manage` and `can_view`. For a team destination:
    - roles `owner` and `admin` manage;
    - `member` and `viewer` view only;
    - None neither.
    - For a personal destination: only its user manages and views.
  - `chat_link_is_sealed_and_shown_masked`: the pure helper `fn store_link(kind, link, key) -> Result<(String, String), String>` returns `(display, sealed)`. `display` equals `display_link`, and `key.open(&sealed)` returns the link.
  - `chat_errors_never_show_the_link` (Review Focus 1), in `webhook_delivery.rs`:
    - Build a `Target` of kind `slack` whose sealed link is `https://hooks.slack.com/services/T1/B2/abcdef` with an unreachable port.
    - Make `send` point it at `127.0.0.1:9`; tests may use the existing `allow_private` client.
    - Assert `attempt.error` doesn't contain `abcdef`, and does contain `hooks.slack.com/services/…`.
  - `chat_test_sends_the_plain_test_message`: a pure helper `fn test_event(kind: &str, requested: &str) -> &str` returns `webhook.test` for `slack` and `teams`, and `requested` otherwise.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cd backend && cargo test -p api-gateway --lib webhook`
  Expected: compile errors.

- [ ] **Step 3: Implement.**
  - **`create_webhook`:**
    - for chat kinds, `store_link` → `url` gets the display form and `credential` the sealed link; `secret` and `headers` are null;
    - a `team_id` given with a non-chat kind → 400 "only Slack and Teams can be team destinations";
    - a `team_id` the caller isn't owner or admin of → 403;
    - the response never holds the link.
  - **`update_webhook`:**
    - a new `url` for a chat kind is checked and sealed again; with no `url`, the sealed link is kept;
    - it skips `check_url(current.url)` for chat kinds;
    - it uses `can_manage`.
  - **`list_webhooks`:** returns the caller's personal destinations plus team destinations of every team they belong to (`organization_id IN (SELECT organization_id FROM organization_members WHERE user_id = $1)`). The total counts the same set.
  - **`get_webhook` and `get_webhook_deliveries`:** use `can_view`. **`delete_webhook`:** uses `can_manage`.
  - **`test_webhook`:**
    - uses `can_manage`;
    - for chat kinds the event is `test_event(...)`, and `sample_payload` is replaced by `{}`;
    - the target's link comes from the unsealed credential.
  - **`webhook_delivery::send`:** for chat kinds, skip `check_url(&target.url)`; `siem::request` gets the unsealed link. Any error text is passed through a `redact(text, link, display)` helper that replaces the link (and its path) with the display form.
  - **`process`:** builds the `Target` the same way.

- [ ] **Step 4: Run them and watch them pass.**
  Run: `cd backend && cargo test -p api-gateway --lib && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: all pass and clippy is clean.

- [ ] **Step 5: Commit.**
  `git add backend/api-gateway/src/handlers/webhook.rs backend/api-gateway/src/services/webhook_delivery.rs`
  `git commit -m "feat(alerts): sealed chat links, team destinations, plain test message"`

### Task 5: Destinations form

**Files:**
- Modify: `frontend/client/src/lib/destinations.ts`, `frontend/client/src/components/webhooks-manager.tsx`
- Test: `frontend/client/src/lib/destinations.test.ts`, `frontend/tests/webhooks-manager.test.tsx`

**Interfaces:**
- Consumes: the API from Task 4 (`teamId` on create; `organizationId` on list items), and `TeamSummary` from `lib/teams.ts` via `useQuery({ queryKey: ["/api/orgs"] })`.
- Produces:
  - `DestinationKind` gains `"slack" | "teams"`, with `DESTINATION_KINDS` in that order after `sentinel`.
  - `kindOf` recognizes both.
  - `DestinationDraft.teamId: string | null`.
  - `createBody` sends `teamId` when it isn't null.
  - `export const CHAT_NOTE = "Posts only malicious results, D or F app grades, live hunt matches and domain changes."`
  - `export function isChatKind(k: DestinationKind): boolean`.

- [ ] **Step 1: Write the failing tests.**
  - In `destinations.test.ts`:
    - `kindOf("slack") === "slack"` and `kindOf("teams") === "teams"`;
    - `missing` for a Slack draft with only a URL and events → null (no credential asked);
    - `createBody` with `teamId: "t1"` includes `teamId: "t1"`; with null it omits it;
    - `createBody` for Slack has no `credential` key.
  - In `webhooks-manager.test.tsx`:
    - with `/api/orgs` returning one team where the role is `admin`, choosing Slack shows a "For" select with "Just me" and the team name;
    - with only `member` roles, it doesn't show;
    - a listed destination with `organizationId` shows a "Team" badge;
    - Test on a Slack destination posts `event_type: "webhook.test"` with no `sample_payload`;
    - the Slack form shows `CHAT_NOTE`.

- [ ] **Step 2: Run them and watch them fail.**
  Run: `cd frontend && npx vitest run client/src/lib/destinations.test.ts tests/webhooks-manager.test.tsx`
  Expected: failures on the new cases.

- [ ] **Step 3: Implement.**
  - **Slack spec:**
    - label "Slack", urlLabel "Webhook link", placeholder `https://hooks.slack.com/services/…`;
    - help: "In Slack, create an app with Incoming Webhooks turned on, add it to the channel, and paste the link here.";
    - docs `${DOCS}/slack.md`.
  - **Teams spec:**
    - label "Microsoft Teams", urlLabel "Workflow link", placeholder `https://….logic.azure.com/workflows/…`;
    - help: "In the channel, add the Workflows template 'Post to a channel when a webhook request is received' and paste its link here.";
    - docs `${DOCS}/teams.md`.
  - Both have `credentialLabel: null`, and both default their events to `["*"]`.
  - When a personal chat link is added while the user is in a team, show the duplicate warning: "If you also add this link for your team, the channel will get each alert twice."

- [ ] **Step 4: Run them and watch them pass.**
  Run: `cd frontend && npx vitest run && npx tsc --noEmit -p . && npx eslint client/src/lib/destinations.ts client/src/components/webhooks-manager.tsx`
  Expected: all pass; no new lint errors.

- [ ] **Step 5: Commit.**
  `git add frontend/client/src/lib/destinations.ts frontend/client/src/lib/destinations.test.ts frontend/client/src/components/webhooks-manager.tsx frontend/tests/webhooks-manager.test.tsx`
  `git commit -m "feat(alerts): Slack and Teams in the destinations form"`

### Task 6: Docs

**Files:**
- Create: `docs/integrations/slack.md`, `docs/integrations/teams.md`
- Modify: the integrations list in `docs/integrations/` and the README, if either lists Splunk and Sentinel (check with `grep -rln "sentinel.md" docs README.md`).

- [ ] **Step 1: Write both pages.**
  - Setup steps (the same text as the form help, expanded).
  - Personal or team, and who can add a team channel.
  - The table of what posts.
  - A sample message as text.
  - Why the link is shown masked.
  - What the delivery-log hints mean.
  - For Teams: retired Office 365 connectors versus Workflows.

- [ ] **Step 2: Check the links.**
  Run: `grep -rn "slack.md\|teams.md" frontend/client/src/lib/destinations.ts docs`
  Expected: every link resolves to a file that exists.

- [ ] **Step 3: Commit.**
  `git add docs/integrations/slack.md docs/integrations/teams.md` (plus any list file changed)
  `git commit -m "docs: Slack and Teams alerts"`

### Task 7: Whole-branch check

- [ ] **Step 1:**
  Run: `cd backend && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p shared -p api-gateway && cargo test -p analysis-engine --lib`
  Expected: all clean and passing.

- [ ] **Step 2:**
  Run: `cd frontend && npx vitest run && npx tsc --noEmit -p .`
  Expected: pass.

- [ ] **Step 3:** On the PR, confirm the Rust CI test job ran `chat_and_team_destinations_against_a_database` and `the_outbox_cycle_against_a_database` (not skipped). Locally they skip, because Docker isn't started here.
