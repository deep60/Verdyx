# Analyst Feedback Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Signed-in users report wrong verdicts. The site owner confirms or rejects each report. Confirmed reports become weighted training examples for the Windows program (PE) model and the URL model.

**Architecture:**
- The API gateway owns reports. That covers the table, the report and review endpoints, the export, the email and deletion.
- At confirm time, the gateway asks the analysis engine for two things:
  - the PE feature vector, which the engine computes by loading the stored file and calling the ML service's new `/v1/pe/features`;
  - outside evidence (MalwareBazaar, Safe Browsing).
- URL scans start storing their redirect chain, so link examples can be rebuilt from the scan.
- On the owner's Mac, the trainers read the exported gzipped JSON Lines files. Feedback goes into training with weight 5. The newest 20% is held out and scores a "Past mistakes" section.

**Tech Stack:** Rust (axum, sqlx, reqwest) in `backend/api-gateway` and `backend/analysis-engine`; Python 3 (LightGBM 4.7, numpy) in `ml/`; React/TS (react-query, vitest) in `frontend/`.

**Spec:** `docs/superpowers/specs/2026-12-15-analyst-feedback-design.md`

## Global Constraints

- **Only the site owner decides.** Confirm and reject need `claims.org_id.is_none() && (claims.role == "admin" || claims.is_admin)`. Moderators are refused, even though the `/admin` nest lets them in.
- **Report contents:** `shouldBe` is `"malicious"` or `"safe"`. The reason is trimmed and is 10–1,000 characters (count `chars()`, not bytes).
- **Rate limits:** at most 20 open reports per account, and one report per scan per account.
- **Who can report:** guest scans (`submitter_id` nil) can't be reported. Team API keys can't report; sessions only.
- **No file or page is ever stored in a report.** PE examples keep the feature vector. Link examples keep `url`, `final_url` and up to 20 redirects.
- **The training opt-out:**
  - `users.train_on_files` and `organizations.train_on_files` default TRUE. The UI shows the inverse: "Don't use our files to improve the models".
  - The value is copied onto `submissions.may_train` at scan time. Existing scans and guest scans get FALSE.
- **Deletion:** deleting a scan, an account or a team deletes its reports and examples.
- **Training:**
  - Feedback weight is 5.0.
  - Feedback never enters valid, calib or test.
  - The newest `floor(0.2 * n)` confirmed examples, by `confirmed_at`, are held out for "Past mistakes" and don't count toward the gate.
  - URL feedback whose registered domain is in valid, calib or test is dropped and counted.
- **Commits:** no Claude attribution lines in commits or the PR.
- **New migration:** `backend/api-gateway/migrations/20261219000000_verdict_reports.sql`. It must sort after `20261218000000_chat_destinations.sql`.

## Review Focus

1. **A report on a URL scan whose redirect chain was never stored** (scans made before Task 3). The example is the submitted URL with `final_url` from metadata if present, otherwise none. It's still an example, not an error. *Test in Task 5:* `link_route_without_a_chain_uses_the_submitted_url`.
2. **The analysis engine or ML service is down at confirm time.** The decision must not be half-applied: the report stays `open`, the answer is 502, and no email is sent. *Test in Task 5:* `confirm_keeps_the_report_open_when_features_fail`.
3. **A NaN in a PE vector.** EMBER features can be NaN. JSON has no NaN, so it is sent as `null` and read back as NaN. *Tests:* Task 4 `test_pe_features_send_nan_as_null`; Task 7 `test_null_in_a_vector_reads_back_as_nan`.
4. **An export line from an older feature layout** (the model was retrained with new features). The PE trainer skips it and counts it, and doesn't crash on a length mismatch. *Test in Task 7:* `test_a_vector_from_another_featureset_is_skipped`.
5. **A reporter whose email is missing or whose send fails.** The decision still commits, and the failure is logged. *Test in Task 5:* `decision_email_is_none_without_an_address`.

---

### Task 1: Schema, the training opt-out, and copying it onto scans

**Files:**
- Create: `backend/api-gateway/migrations/20261219000000_verdict_reports.sql`
- Create: `backend/api-gateway/src/services/feedback.rs` (register in `services/mod.rs`)
- Modify: `backend/api-gateway/src/handlers/privacy.rs`, `backend/api-gateway/src/handlers/submission.rs` (two scan-creation sites near lines 1116 and 1403, plus the row struct near line 1227), `backend/api-gateway/src/services/storage_scan.rs` (near line 257)

**Interfaces:**
- Produces:
  - `feedback::may_train(pool: &PgPool, submitter: Uuid, team: Option<Uuid>) -> bool`. It mirrors `privacy::may_upload_file`, but reads `train_on_files`. A nil submitter, an unknown account or team, or a DB error all give false.
  - Table `verdict_reports`, with these columns:
    - `id UUID PK DEFAULT gen_random_uuid()`
    - `submission_id UUID NOT NULL REFERENCES submissions(id) ON DELETE CASCADE`
    - `reporter_id UUID NOT NULL`
    - `scan_owner_id UUID NOT NULL`
    - `organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE`
    - `should_be TEXT NOT NULL CHECK (should_be IN ('malicious','safe'))`
    - `reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 1000)`
    - `status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','confirmed','rejected'))`
    - `example_kind TEXT CHECK (example_kind IN ('pe','url','none'))`
    - `example JSONB`
    - `example_note TEXT`
    - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
    - `decided_at TIMESTAMPTZ`
    - `decided_by UUID`
    - `UNIQUE (submission_id, reporter_id)`
    - indexes on `(status, created_at)` and `(reporter_id) WHERE status = 'open'`.
  - Columns `users.train_on_files`, `organizations.train_on_files` (BOOLEAN NOT NULL DEFAULT TRUE) and `submissions.may_train` (BOOLEAN NOT NULL DEFAULT FALSE). The migration header explains each one, in the style of `20261129000000_private_by_default.sql`.
  - `GET /users/me/privacy` gains `"trainOnFiles"` (mine and per team).
  - `PUT /users/me/privacy` and `PUT /orgs/{id}/privacy` accept either key or both. A body with neither answers 400 "send shareFilesWithVirusTotal or trainOnFiles: true or false".
  - Audit events: `account.training_changed` and `team.training_changed`.

- [ ] **Step 1: Write the failing test.** Add `training_follows_the_account_or_the_team` to the DB test module in `privacy.rs`. It skips without `API_GATEWAY_DATABASE_URL`, like `uploads_follow_the_account_or_the_team`, and asserts:
  - TRUE by default for the account and the team;
  - false for a nil submitter, an unknown account and an unknown team;
  - turning the team's setting off affects team scans only;
  - a newly inserted submission has `may_train = false`.

  Also add a pure test, `privacy_body_needs_one_of_the_two_flags`, against a new `fn privacy_flags(body: &Value) -> Result<(Option<bool>, Option<bool>), ApiError>`, which returns `(share, train)`:
  - `{}` gives Err;
  - `{"trainOnFiles": false}` gives `(None, Some(false))`;
  - `{"shareFilesWithVirusTotal": true, "trainOnFiles": true}` gives both.
- [ ] **Step 2: Run it and watch it fail.** Run `cargo test -p api-gateway privacy_body_needs` in `backend`. Expected: compile error, `privacy_flags` not found. The DB test prints "skipping" locally; CI runs it.
- [ ] **Step 3: Implement.** Write the migration, `feedback::may_train`, `privacy_flags`, and the GET and PUT changes. In the three scan-creation sites, compute `may_train` next to `may_upload_file` and insert it.
- [ ] **Step 4: Run the tests and watch them pass.** Run `cargo test -p api-gateway privacy`, then `cargo clippy -p api-gateway --all-targets -- -D warnings` and `cargo fmt --check`. Expected: pass and clean.
- [ ] **Step 5: Commit.** `git commit -m "feat(feedback): training opt-out, recorded on each scan"` with the files above.

### Task 2: Reporting a wrong verdict

**Files:**
- Create: `backend/api-gateway/src/handlers/feedback.rs` (register in `handlers/mod.rs`)
- Modify: `backend/api-gateway/src/services/feedback.rs`, `backend/api-gateway/src/routes/v1.rs` (next to `/submissions/{id}/sharing`)

**Interfaces:**
- Consumes: the `verdict_reports` table (Task 1); `submission::may_view` and the loader it pairs with.
- Produces:
  - In `services/feedback.rs`:
    - `pub enum ShouldBe { Malicious, Safe }`, with `fn parse(&str) -> Option<Self>`, `fn as_str(&self) -> &'static str` and `fn label(&self) -> u8` (1 for Malicious, 0 for Safe);
    - `pub fn validate_report(body: &Value) -> Result<(ShouldBe, String), &'static str>`;
    - `pub const MAX_OPEN_REPORTS: i64 = 20`.
  - `POST /submissions/{id}/report {"shouldBe","reason"}` answers in this order:
    - 401 when signed out;
    - 403 "a team key can't report scans";
    - 404 when the caller may not view the scan;
    - 409 "scans made while signed out can't be reported";
    - 400 with the validation message;
    - 409 "you've already reported this scan";
    - 429 "you have 20 open reports; wait for them to be reviewed";
    - 201 `{"id","status":"open"}` on success.
    `scan_owner_id` and `organization_id` are copied from the submission.
  - `GET /submissions/{id}/report` answers 200 `{"id","shouldBe","status","createdAt","decidedAt"}` for the caller's own report, otherwise 404.

- [ ] **Step 1: Write the failing tests.** These are pure tests in `services/feedback.rs`:

```rust
#[test]
fn a_report_needs_a_direction_and_a_reason_of_10_to_1000_chars() {
    assert!(validate_report(&json!({"shouldBe":"malicious","reason":"short"})).is_err());
    assert!(validate_report(&json!({"shouldBe":"bad","reason":"long enough reason"})).is_err());
    assert!(validate_report(&json!({"shouldBe":"safe","reason":"é".repeat(1000)})).is_ok());
    assert!(validate_report(&json!({"shouldBe":"safe","reason":"x".repeat(1001)})).is_err());
    let (s, r) = validate_report(&json!({"shouldBe":"safe","reason":"  our own installer  "})).unwrap();
    assert_eq!((s.as_str(), r.as_str()), ("safe", "our own installer"));
}
```

  Add a DB test, `reports_are_limited_and_unique`, guarded like Task 1's. It inserts a user and a scan, then checks:
  - the 21st open report is refused through the helper `feedback::open_report_count(pool, user) -> i64`;
  - a second insert for the same `(submission, reporter)` fails the unique constraint.
- [ ] **Step 2: Run it and watch it fail.** Run `cargo test -p api-gateway a_report_needs`. Expected: compile error, `validate_report` not found.
- [ ] **Step 3: Implement** the helpers and both handlers. Map the unique violation (`23505`) to the 409.
- [ ] **Step 4: Run the tests and watch them pass.** Run `cargo test -p api-gateway feedback`, then clippy and fmt. Expected: pass and clean.
- [ ] **Step 5: Commit.** `git commit -m "feat(feedback): report a wrong verdict"`.

### Task 3: URL scans store their redirect chain

**Files:**
- Modify: `backend/analysis-engine/src/scanners/url_verdicts.rs` (metadata block near line 637)

**Interfaces:**
- Produces: the URL scan metadata gains `"redirect_chain"`, which is `scan.redirect_chain` as stored for the model:
  - at most 20 entries, and the first 20 are kept;
  - each entry is cut to at most 2,048 bytes on a char boundary;
  - it's present only when the chain has more than one entry.

  `"redirects"` and `"final_url"` are unchanged.

- [ ] **Step 1: Write the failing test.** `redirect_chain_is_stored_capped_at_20_urls_of_2048_bytes` builds a scan with 25 hops, one of them 3,000 bytes long with a multi-byte character near the cut. It asserts:
  - the stored array has 20 entries;
  - every entry is 2,048 bytes or less and valid UTF-8;
  - the first entry equals the submitted URL;
  - a one-entry chain stores no `redirect_chain`.
- [ ] **Step 2: Run it and watch it fail.** Run `cargo test -p analysis-engine redirect_chain_is_stored`. Expected: FAIL, the key is missing.
- [ ] **Step 3: Implement** `fn stored_chain(chain: &[String]) -> Vec<String>` and insert it.
- [ ] **Step 4: Run the tests and watch them pass.** Run `cargo test -p analysis-engine`. Expected: all pass. Then run clippy and fmt.
- [ ] **Step 5: Commit.** `git commit -m "feat(url): keep the redirect chain with the scan"`.

### Task 4: Features and evidence for review

**Files:**
- Modify: `ml/verdyx_ml/server.py`, `ml/tests/test_server.py` (or the existing server test file)
- Create: `backend/analysis-engine/src/feedback.rs` (routes registered in `main.rs`)
- Modify: `backend/analysis-engine/src/main.rs`, `backend/analysis-engine/src/analyzers/pe_model_analyzer.rs` (reuse its base URL and token config), `backend/analysis-engine/src/scanners/url_reputation.rs` (make the Safe Browsing lookup `pub(crate)`)

**Interfaces:**
- Produces, on the ML side: `POST /v1/pe/features`, with the file's raw bytes as the body. It answers:
  - 200 `{"featureset": "<PE_FEATURES.version>:<layout_hash(PE_FEATURES)>", "dim": int, "vector": [float|null]}`;
  - 422 `{"error":"not a Windows PE file"}` when `not ext.is_pe`;
  - 401 on a wrong token.

  It doesn't need a loaded model. It uses the same body limit and concurrency gate as `/v1/pe/score`.
- Produces, on the engine side:
  - `POST /feedback/pe-features {"submissionId"}` loads `file_path` from `submissions` and calls `consumer::load_artifact`, then the ML endpoint. It answers:
    - 200 with the ML body passed through;
    - 404 `{"error":"file deleted"}` when `file_path` is null or the load fails with not-found;
    - 422 passed through;
    - 503 `{"error":"PE model service not configured"}` when `PE_MODEL_URL` is unset;
    - 502 on other ML failures.
  - `POST /feedback/evidence {"submissionId"}` answers 200 `{"sources":[{"name","status","detail"}]}`, where `status` is `"listed"`, `"not listed"` or `"unavailable"`:
    - files: the MalwareBazaar hash lookup that `hash_analyzer` already makes;
    - links: `AbuseChClient::check_url` and the Safe Browsing lookup;
    - a missing key gives `"unavailable"` with detail "key not set".

- [ ] **Step 1: Write the failing Python tests.**
  - `test_pe_features_returns_the_vector_for_a_pe` posts a fixture PE (reuse the one the score tests use). It asserts 200, `len(vector) == dim == PE_FEATURES.dim`, and that `featureset` ends with `layout_hash(PE_FEATURES)`.
  - `test_pe_features_refuses_a_non_pe`: `b"hello"` gives 422.
  - `test_pe_features_send_nan_as_null` monkeypatches `extract` to give a vector with a NaN, and asserts `null` at that index.
- [ ] **Step 2: Run them and watch them fail.** Run `python3 -m pytest ml/tests -k pe_features -q`. Expected: 404 or not found.
- [ ] **Step 3: Implement the ML route.**
- [ ] **Step 4: Write the failing Rust test.** `pe_features_maps_answers`, against a local axum or `wiremock`-style stub (follow the stub pattern already used in `pe_model_analyzer.rs` tests). It checks:
  - ML 200 passes through;
  - ML 422 passes through;
  - an unset URL gives 503;
  - a submission with null `file_path` gives 404, through the pure `fn file_gone(file_path: Option<&str>) -> bool`.
- [ ] **Step 5: Implement the engine routes, then run everything.** Run `cargo test -p analysis-engine feedback` and the full Python test run. Expected: pass. Then run clippy and fmt.
- [ ] **Step 6: Commit.** `git commit -m "feat(feedback): feature vector and evidence lookups for review"`.

### Task 5: Review queue, decision, example and email

**Files:**
- Modify: `backend/api-gateway/src/handlers/feedback.rs`, `backend/api-gateway/src/services/feedback.rs`, `backend/api-gateway/src/routes/v1.rs` (`admin_routes()`)

**Interfaces:**
- Consumes:
  - Task 4's `/feedback/pe-features` and `/feedback/evidence`, through `state.proxy.post("analysis-engine", …)`;
  - `services::mailer::Mailer::from_env()` and `send_text`.
- Produces, in `services/feedback.rs`:
  - `pub fn is_owner(claims: &Claims) -> bool`;
  - `pub struct LinkRoute { pub url: String, pub final_url: Option<String>, pub redirects: Vec<String> }`;
  - `pub fn link_route(url: &str, reports: &[Value]) -> LinkRoute`. It searches each engine's `detailed_report` and its `metadata` object for `redirect_chain` and `final_url`. A chain wins; otherwise it falls back to `final_url`, otherwise to the URL alone.
  - `pub enum ExamplePlan { Pe, Url, None(&'static str) }`;
  - `pub fn plan_example(submission_type: &str, may_train: bool, file_purged: bool) -> ExamplePlan`. Precedence, with the exact notes:
    1. `!may_train` gives `None("the scan's owner turned off model training")`;
    2. a file with `file_purged` gives `None("file already deleted (after 30 days): confirming records the verdict but can't make a model example")`;
    3. a file gives `Pe`;
    4. a URL gives `Url`.

    A PE features answer of 422 becomes `None("no model for this file type yet")`, and 404 becomes the "file already deleted" note.
  - `pub fn decision_email(should_be: ShouldBe, confirmed: bool, scan_link: &str, to: Option<&str>) -> Option<(String, String, String)>`. It returns `(to, subject, body)`, or None when there's no address. The subjects are exactly:
    - "Your report on a Verdyx scan was confirmed";
    - "Your report on a Verdyx scan was reviewed".
- Produces, endpoints. Each one answers 403 "only the site owner can review reports" unless `is_owner`.
  - `GET /admin/verdict-reports?status=open|confirmed|rejected` (default open, newest first, at most 100). Each row has:
    - `id`, `submissionId`, `shouldBe`, `reason`, `status`, `createdAt`;
    - `scan: {type, target, verdict, confidence}`;
    - `engines: [{name, verdict, confidence}]`;
    - `reporter: username`;
    - `preview`: the `ExamplePlan` note, or null.
  - `GET /admin/verdict-reports/{id}/evidence` proxies Task 4.
  - `POST /admin/verdict-reports/{id}/decision {"decision":"confirm"|"reject"}`:
    - 409 when not open;
    - on confirm, it builds the example first (PE through the engine, URL through `link_route`), then sets `status`, `example_kind`, `example`, `example_note`, `decided_at` and `decided_by` in one UPDATE … WHERE status = 'open';
    - 502 leaves the report untouched;
    - then it emails the reporter, logging any failure;
    - it returns 200 `{"status","exampleKind","exampleNote"}`;
    - audit event `feedback.decided`.
  - Stored `example` JSON:
    - PE: `{"featureset","vector"}`;
    - URL: `{"url","final_url","redirects"}`.

- [ ] **Step 1: Write the failing tests.** These are pure, in `services/feedback.rs`:
  - `link_route_prefers_the_stored_chain`: metadata with `redirect_chain [a,b,c]` gives `final_url c`, redirects `[a,b,c]`.
  - `link_route_without_a_chain_uses_the_submitted_url`: metadata with only `final_url x` gives `final_url Some(x)`, redirects `[]`. With no metadata, `final_url` is None.
  - `plan_example_follows_opt_out_then_purge_then_type`: one assert per precedence row above, including that an opted-out URL scan gives None.
  - `only_the_owner_reviews`: admin role passes; `is_admin` passes; moderator fails; admin with `org_id` Some fails.
  - `decision_email_is_none_without_an_address`, and the two subject strings.
  - `confirm_keeps_the_report_open_when_features_fail`: a DB test, guarded. It calls `decide(state_like, id, Confirm)` with a features closure that returns Err, and asserts the row is still `open` and `decided_at` is null. Build `decide` to take the example builder as an argument, so the test needs no live engine.
- [ ] **Step 2: Run them and watch them fail.** Run `cargo test -p api-gateway feedback`. Expected: compile errors for the missing items.
- [ ] **Step 3: Implement** the helpers, `decide` and the three endpoints.
- [ ] **Step 4: Run the tests and watch them pass.** Run `cargo test -p api-gateway`, clippy and fmt. Expected: pass and clean.
- [ ] **Step 5: Commit.** `git commit -m "feat(feedback): owner review queue and labelled examples"`.

### Task 6: Export, and deletion with the account

**Files:**
- Modify: `backend/api-gateway/src/handlers/feedback.rs`, `backend/api-gateway/src/services/feedback.rs`, `backend/api-gateway/src/handlers/data.rs` (`delete_personal_records`)

**Interfaces:**
- Produces:
  - `pub fn export_line(kind: &str, id: Uuid, label: u8, confirmed_at: DateTime<Utc>, example: &Value) -> Option<String>`. It returns one JSON line without a newline, holding `{"id","label","confirmed_at":<unix seconds>, …example}`. It returns None when the example's kind doesn't match.
  - `GET /admin/verdict-reports/export?model=pe|url`:
    - owner only;
    - answers `application/gzip` with `Content-Disposition: attachment; filename="verdyx-feedback-<model>.jsonl.gz"`;
    - contains every confirmed report with that `example_kind`, oldest first;
    - 400 for another model value.
  - `delete_personal_records` also runs `DELETE FROM verdict_reports WHERE reporter_id = $1 OR scan_owner_id = $1`. Scans and teams are already covered by the cascades in Task 1.

- [ ] **Step 1: Write the failing tests.**
  - `export_line_flattens_the_example`: the PE line has `featureset` and `vector`, `label` 1 and an integer `confirmed_at`; a URL example asked for as `pe` gives None.
  - `deleting_an_account_or_team_or_scan_removes_its_reports`: a DB test, guarded. It inserts one report per path, then:
    - deletes the scan through `retention::delete_scans`;
    - deletes the team row;
    - calls `delete_personal_records` for an owner and for a reporter.

    After each, it asserts the report is gone.
- [ ] **Step 2: Run them and watch them fail.** Expected: compile error, then FAIL for the account path.
- [ ] **Step 3: Implement.** Gzip with `flate2::write::GzEncoder`; the gateway already depends on `flate2 = "1.0"`.
- [ ] **Step 4: Run the tests and watch them pass.** Run `cargo test -p api-gateway`, clippy and fmt.
- [ ] **Step 5: Commit.** `git commit -m "feat(feedback): export examples; delete them with the account"`.

### Task 7: Trainers read feedback

**Files:**
- Create: `ml/verdyx_ml/feedback.py`, `ml/tests/test_feedback.py`
- Modify: `ml/verdyx_ml/train_pe.py`, `ml/verdyx_ml/train_url.py`, `ml/README.md` (training section)

**Interfaces:**
- Produces, in `feedback.py`:
  - `FEEDBACK_WEIGHT = 5.0` and `HOLDOUT_FRAC = 0.2`;
  - `@dataclass PeFeedback: X: np.ndarray (float32, [n, dim]); y: np.ndarray (int8); confirmed_at: np.ndarray (int64); skipped_featureset: int`;
  - `read_pe_feedback(path: Path, featureset: str, dim: int) -> PeFeedback`. It reads gzip JSONL, turns `null` into NaN, and skips lines whose `featureset` differs or whose vector length isn't `dim`.
  - `read_url_feedback(path: Path) -> list[UrlRecord]`, with `source="feedback"`, `status="ok"`, `html=None`, `first_seen=confirmed_at` and `missed_by_feeds=None`;
  - `holdout_mask(confirmed_at: np.ndarray, frac: float = HOLDOUT_FRAC) -> np.ndarray[bool]`. It marks the newest `floor(frac * n)` rows; ties are broken by input order, latest first.
  - `drop_held_domains(records: list[UrlRecord], held: set[str]) -> tuple[list[UrlRecord], int]`;
  - `past_mistakes(y: np.ndarray, flagged: np.ndarray) -> dict`, returning `{"malicious": {"right","total"}, "safe": {"right","total"}}`;
  - `class Stacked(lgb.Sequence)`, which joins the public `X` (possibly a memmap) and the feedback `X` without copying the public one.
- Produces, CLI: `--feedback FILE` on both trainers, optional.
  - The training data becomes `Stacked(public, feedback_train)`, with `weight = [1.0]*n_public + [5.0]*n_feedback_train`.
  - "Flagged" means `raw >= thresholds["malicious"]`.
  - `meta["feedback"]` holds:
    - `{"read","trained","held_out","weight":5.0,"past_mistakes"}`;
    - plus `"skipped_featureset"` for the PE trainer or `"dropped_for_domain"` for the URL trainer.
  - `report.md` gains `## Past mistakes`:
    - one line per label: "malicious: R of T right";
    - "too few confirmed reports to hold any out" when `held_out == 0`;
    - the dropped and skipped counts;
    - the weight used.

- [ ] **Step 1: Write the failing tests** in `ml/tests/test_feedback.py`:
  - `test_holdout_takes_the_newest_fifth`: 10 dates mark the 2 newest; 4 dates mark none.
  - `test_null_in_a_vector_reads_back_as_nan`.
  - `test_a_vector_from_another_featureset_is_skipped`: a mismatched featureset and a wrong length both count in `skipped_featureset`, and neither raises.
  - `test_url_feedback_becomes_address_only_records`: `html is None` and `source == "feedback"`.
  - `test_feedback_on_a_test_domain_is_dropped`, using `drop_held_domains`.
  - `test_past_mistakes_counts_per_label`.
  - `test_stacked_reads_rows_across_the_join`.
  - `test_train_url_with_feedback_reports_past_mistakes`: use the existing small URL training fixture from `conftest.py`, plus a 10-line feedback file. Assert that `meta["feedback"]["held_out"] == 2`, the trained count is 8 minus any dropped, and `"## Past mistakes"` is in `report.md`.
- [ ] **Step 2: Run them and watch them fail.** Run `python3 -m pytest ml/tests/test_feedback.py -q`. Expected: ImportError.
- [ ] **Step 3: Implement** `feedback.py` and the trainer wiring. Feedback never touches valid, calib or test: only the train-side dataset grows.
- [ ] **Step 4: Run the tests and watch them pass.** Run `python3 -m pytest ml/tests -q`. Expected: all pass. Then update the README training section with `--feedback`.
- [ ] **Step 5: Commit.** `git commit -m "feat(ml): train on confirmed reports, score past mistakes"`.

### Task 8: Frontend

**Files:**
- Create: `frontend/client/src/lib/feedback.ts`, `frontend/client/src/components/report-verdict.tsx`, `frontend/client/src/components/admin-verdict-reports.tsx`, `frontend/tests/report-verdict.test.tsx`, `frontend/tests/admin-verdict-reports.test.tsx`
- Modify: `frontend/client/src/pages/analysis-details.tsx` (near the owner-only controls at line 338), `frontend/client/src/pages/admin.tsx`, `frontend/client/src/components/privacy-settings.tsx`, `frontend/client/src/lib/privacy.ts`, `frontend/client/src/components/legal-content.tsx`, `frontend/tests/privacy.test.tsx`

**Interfaces:**
- Consumes: the endpoints from Tasks 1, 2, 5 and 6, under the existing `/api` prefix.
- Produces:
  - `feedback.ts` holds the types `VerdictReport` and `AdminVerdictReport`, the function `validReason(s: string): boolean` (trimmed length 10–1,000), and the paths.
  - On the scan page, signed-in users on non-guest scans see a "Report wrong verdict" button:
    - it opens a dialog with "Should be: Malicious / Safe" and a reason box with a counter;
    - once reported, the button becomes a status chip: "Report open", "Report confirmed" or "Report rejected".
  - The admin page gets a "Reported verdicts" section:
    - a status filter;
    - each row shows the scan target, verdict, engine votes, reason, reporter and the preview note;
    - a "Check outside sources" button loads the evidence;
    - Confirm and Reject buttons;
    - two download links: "Export Windows program examples" and "Export link examples".
  - Privacy settings get a second switch per account and per team, "Don't use our files to improve the models", which is checked when `trainOnFiles` is false.
  - The privacy page gets a new `<h2>Improving our models</h2>` section, after "How we use it". It says:
    - a confirmed report can train Verdyx's models;
    - only derived features and the link are kept, never the file or the page;
    - the setting above turns this off for new scans;
    - deleting a scan, account or team deletes them;
    - copies in exports already taken go away when the next export replaces them.

- [ ] **Step 1: Write the failing tests.**
  - `report-verdict.test.tsx`:
    - "Submit stays disabled until a direction is picked and the reason has 10 characters";
    - "posts shouldBe and the trimmed reason";
    - "shows the status chip instead of the button once reported";
    - "is hidden on a guest scan".
  - `admin-verdict-reports.test.tsx`:
    - "lists open reports with their engine votes";
    - "Confirm posts the decision and shows the example note";
    - "shows the purged-file note before confirming".
  - `privacy.test.tsx`:
    - "the training switch sends trainOnFiles false when checked";
    - "the privacy page explains model training".
- [ ] **Step 2: Run them and watch them fail.** Run `npx vitest run tests/report-verdict.test.tsx tests/admin-verdict-reports.test.tsx tests/privacy.test.tsx` in `frontend`. Expected: modules not found or assertions fail.
- [ ] **Step 3: Implement**, following existing component patterns (shadcn Dialog, react-query `apiRequest`).
- [ ] **Step 4: Run the tests and watch them pass.** Run `npx vitest run` and `npx tsc --noEmit` in `frontend`. Expected: all pass and no type errors.
- [ ] **Step 5: Commit.** `git commit -m "feat(feedback): report button, review queue, training opt-out"`.

## Rulings made while planning (spec deviations)

- **No live toast for the reporter.** The gateway's WebSocket (`handlers/websocket.rs`) sends every message to every connected browser, with no per-user routing, so a "your report was confirmed" toast would reach everyone. The reporter gets the email and the status chip on the scan page. *Cost if wrong:* a reporter who is online sees no pop-up. Per-user WebSocket routing can come later.
- **Email goes through the gateway's own `Mailer`** (already used for alert email), not the notification service. The gateway never actually calls the notification service's send endpoint. *Cost if wrong:* none to users. Mail settings are the existing SMTP ones.
- **PE features are computed by the analysis engine.** It already loads stored files (`load_artifact`) and holds the ML URL and token. This is the spec's "left to the builder" item.
- **Existing scans get `may_train = FALSE`.** They were made before the privacy page said anything about training.
