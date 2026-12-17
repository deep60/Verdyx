# Two-Factor Sign-In Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** People with a password can turn on authenticator-app codes with recovery codes; sign-in asks for the code; the site admin can reset it.

**Architecture:** The logic lives in a new `user-service/src/services/two_factor.rs` (pure crypto and code checks, plus DB functions over `&PgPool`), called by `UserService::login` and new settings/admin handlers. The gateway forwards the routes (sessions only), passes the code at login, records audit events and rotates session cookies. The site adds a sign-in step, a card on Profile → Account, and an admin reset.

**Tech Stack:** Rust (axum, sqlx, redis, totp-lite, ring/aes-gcm as already in the tree), React/TS (vitest).

**Spec:** `docs/superpowers/specs/2026-12-17-two-factor-sign-in-design.md`

## Global Constraints

- TOTP: 6 digits, 30-second steps, SHA-1, accept current step ±1, constant-time compare, step must be > `two_factor_last_step`.
- Secret at rest: `v1:` + base64(nonce ‖ AES-256-GCM ciphertext), key = HKDF-SHA256 of the JWT secret, info `b"two-factor"`. A stored secret without `v1:` is accepted and re-sealed on the next successful code.
- Recovery codes: 10, each 10 chars from `23456789abcdefghjkmnpqrstuvwxyz`, shown `xxxxx-xxxxx`; stored as hex SHA-256 of the normalised code (lowercase, no `-` or spaces); one use each.
- Login error message when a code is needed: exactly `two_factor_required`. Wrong code: `Invalid two-factor code`.
- Settings guess limit: Redis key `2fa_attempts:{user_id}`, 5 failures per 900 s, then 429 `Too many attempts. Try again in 15 minutes.` Separate from the sign-in lockout.
- Setup needs the current password; refused (409) when two-factor is already on.
- Settings endpoints refuse API keys at the gateway (403 `Two-factor settings need a signed-in session`).
- Audit actions: `account.two_factor_enabled`, `account.two_factor_disabled`, `account.recovery_codes_regenerated`, `account.two_factor_reset` (actor admin, subject person). `auth.login` gets `details.twoFactor = "code" | "recovery"` when used. The `two_factor_required` step writes no `auth.login_failed`; a wrong code writes `auth.login_failed` with `details.reason = "invalid_two_factor"`.
- Emails from the user service when turned on, off, or reset by "a Verdyx administrator".
- Admins can't reset their own two-factor.
- No Claude attribution in commits or the PR.
- DB tests skip without `USER_SERVICE_DATABASE_URL` / `API_GATEWAY_DATABASE_URL`.

## Review Focus

1. A stolen session (cookie only) can't turn two-factor off or regenerate codes without a code, and can't brute-force through settings: covered by Task 3's limit tests.
2. A code accepted once is refused on reuse, including in the ±1 window: Task 1 and Task 2 tests.
3. Setup while two-factor is on is refused and leaves the live secret untouched: Task 2 test.
4. An API key calling the settings routes through the gateway is refused: Task 4 test.
5. The login page doesn't keep the password in the second step if the person goes back, and a wrong code keeps them on the code step: Task 5 test.

---

### Task 1: Codes, recovery codes and sealing (pure)

**Files:** Create `backend/user-service/src/services/two_factor.rs`; modify `services/mod.rs`, `Cargo.toml` if `ring` or `hkdf`/`aes-gcm` is missing (prefer `ring`, as the gateway uses).

**Interfaces (produces):**
- `pub struct SecretKey; impl SecretKey { pub fn from_jwt_secret(s: &str) -> Self; pub fn seal(&self, plain: &str) -> String; pub fn open(&self, stored: &str) -> Option<String> }` (`open` returns the input unchanged when it lacks `v1:`).
- `pub fn new_secret() -> String` (base32, 20 random bytes).
- `pub fn otpauth_url(account: &str, secret: &str) -> String` (`otpauth://totp/Verdyx:{account}?secret=…&issuer=Verdyx`, account URL-encoded).
- `pub fn check_code(secret_b32: &str, code: &str, now: u64, last_step: Option<i64>) -> Option<i64>`: the matching step, or None.
- `pub fn new_recovery_codes() -> Vec<String>`; `pub fn normalise_recovery(s: &str) -> String`; `pub fn hash_recovery(s: &str) -> String`.

- [ ] **Step 1: Failing tests:** `seal_then_open_round_trips_and_differs_each_time`; `open_passes_legacy_plain_secrets_through`; `check_code_accepts_neighbouring_steps_once` (code for `now` matches; the same step with `last_step = Some(step)` is refused; code for `now-30` matches with `last_step = Some(step-2)`; a 5-digit or non-digit code is None); `recovery_codes_are_ten_formatted_and_distinct` (regex `^[2-9a-hjkmnp-z]{5}-[2-9a-hjkmnp-z]{5}$`); `recovery_matching_ignores_case_dashes_and_spaces`.
- [ ] **Step 2:** `cargo test -p user-service two_factor` → FAIL (module missing).
- [ ] **Step 3:** Implement. Remove `AuthService::verify_2fa_code` and `generate_2fa_secret` once Task 2 no longer calls them.
- [ ] **Step 4:** `cargo test -p user-service two_factor` → PASS.
- [ ] **Step 5:** Commit `feat(two-factor): codes, recovery codes and an encrypted secret`.

### Task 2: Storage and the sign-in check

**Files:** Create `backend/user-service/migrations/20261220000000_two_factor.sql`; modify `services/two_factor.rs`, `services/user_service.rs`, `models/mod.rs`.

**Migration:** `users.two_factor_last_step BIGINT`; table `two_factor_recovery_codes (user_id UUID REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, used_at TIMESTAMPTZ, PRIMARY KEY (user_id, code_hash))`; `UPDATE users SET two_factor_secret = NULL WHERE NOT two_factor_enabled`.

**Interfaces (produces), all `async fn(pool: &PgPool, key: &SecretKey, …) -> UserResult<…>`:**
- `begin_setup(user) -> String` (the plain secret; 409 `Two-factor is already on` if enabled).
- `finish_setup(user, code) -> Vec<String>` (turns on, stores 10 recovery hashes, returns codes).
- `pub enum Proof { Code(String), Recovery(String) }`; `pub enum Used { Code, Recovery }`.
- `verify(user, proof) -> UserResult<Used>`: checks the code (updating `two_factor_last_step`, re-sealing legacy secrets) or spends a recovery code; `AuthenticationError("Invalid two-factor code")` otherwise.
- `turn_off(user, proof)`, `regenerate(user, proof) -> Vec<String>`, `status(user) -> (bool, i64 codes_left)`, `admin_reset(user)`.
- `LoginRequest` gains `recovery_code: Option<String>`; `AuthResponse` gains `two_factor: Option<String>` (`"code"`/`"recovery"`).
- `UserService::login`: no code and no recovery code → `AuthenticationError("two_factor_required")` without recording a login failure; otherwise `verify`, recording a failure when it fails.

- [ ] **Step 1: Failing DB test** `two_factor_lifecycle` in `two_factor.rs` (skips without `USER_SERVICE_DATABASE_URL`): begin → finish with a code for now → enabled, 10 codes; `begin_setup` again → error and the stored secret unchanged; `verify(Code)` with the same code → error (replay); a recovery code works once, then fails; `status` → 9 left; `regenerate` with a recovery code → 10 new, old ones fail; `turn_off` → disabled, secret NULL, no codes; legacy plain secret row → `verify` succeeds and the row now starts with `v1:`.
- [ ] **Step 2:** Run against a throwaway Postgres → FAIL.
- [ ] **Step 3:** Implement; replace the old `enable_2fa`/`verify_2fa`/`disable_2fa` in `UserService`.
- [ ] **Step 4:** `cargo test -p user-service` (with DB) → PASS; clippy/fmt clean.
- [ ] **Step 5:** Commit `feat(two-factor): store it, check it at sign-in, recovery codes`.

### Task 3: User-service routes, limits, sessions and emails

**Files:** Modify `handlers/settings.rs`, `handlers/admin.rs`, `main.rs`, `services/user_service.rs`, `services/mailer.rs`.

**Routes:** `GET /api/v1/settings/2fa` → `{enabled, recoveryCodesLeft}`; `POST …/2fa/setup {password}` → `{secret, otpauthUrl}`; `POST …/2fa/enable {code}` → `{recoveryCodes, session}`; `POST …/2fa/disable {code?|recoveryCode?}` → `{session}`; `POST …/2fa/recovery-codes {code?|recoveryCode?}` → `{recoveryCodes, session}`; `POST /api/v1/admin/users/{id}/2fa/reset` (admin; refuses own id with 400). Remove `/2fa/verify`. `session` is the `AuthResponse` from `issue_session` (fresh tokens). Admin reset deletes `session:{id}`.

**Interfaces:** `pub fn over_limit(failures: i64) -> bool` (`failures >= 5`); `UserService::two_factor_attempt_failed(user)` / `two_factor_attempts(user) -> i64` on Redis; `mailer::send_two_factor_notice(config, to, Notice::{On, Off, Reset})`.

- [ ] **Step 1: Failing tests:** `over_limit_after_five_failures`; `notice_texts` (subject and first line for each `Notice`, Reset says "a Verdyx administrator"); `admin_cant_reset_own_two_factor` (pure helper `reset_allowed(admin, target) -> bool`).
- [ ] **Step 2:** `cargo test -p user-service` → FAIL.
- [ ] **Step 3:** Implement. Every settings handler checks the limit first (429), records a failure on a wrong password/code, and sends emails after success (logging, never failing on mail errors).
- [ ] **Step 4:** `cargo test -p user-service`, clippy, fmt → PASS/clean.
- [ ] **Step 5:** Commit `feat(two-factor): settings and admin routes, guess limit, emails`.

### Task 4: Gateway

**Files:** Modify `api-gateway/src/handlers/auth.rs`, `routes/v1.rs`; create `api-gateway/src/handlers/two_factor.rs`; `handlers/mod.rs`.

**Interfaces:**
- Gateway `LoginRequest` gains `#[serde(rename = "twoFactorCode")] two_factor_code: Option<String>` and `#[serde(rename = "recoveryCode")] recovery_code: Option<String>`; `fn login_body(&LoginRequest) -> Value` (snake_case keys for user-service).
- `fn two_factor_required_response() -> Response` = 401 `{"success":false,"error":"two_factor_required","code":"two_factor_required"}`; `forward_auth` returns it when user-service's 401 message is `two_factor_required` (new `AuthOutcome`/error variant as needed), and `login` records no `auth.login_failed` for it, but `reason = "invalid_two_factor"` for `Invalid two-factor code`.
- `auth.login` audit adds `twoFactor` from `UsAuthResponse.two_factor`.
- `handlers/two_factor.rs`: `status`, `setup`, `enable`, `disable`, `recovery_codes` under `/api/v1/users/me/two-factor[...]`; `fn session_only(claims) -> Result<(), ApiError>` (refuses `token_type == "api_key"`); on success record the audit action and, when a `session` comes back, set cookies for web clients (`session_cookies`) or return tokens for others. Admin: `POST /api/v1/admin/users/two-factor-reset {identifier}` → resolve with `audit::user_for_identifier`, refuse unknown (404) and self (400), call user-service, audit `account.two_factor_reset`.

- [ ] **Step 1: Failing tests:** `login_body_passes_codes_through`; `two_factor_required_is_a_401_with_a_code`; `api_keys_cant_change_two_factor` (`session_only` with an api_key claims → Err 403, session → Ok).
- [ ] **Step 2:** `cargo test -p api-gateway two_factor` → FAIL.
- [ ] **Step 3:** Implement; update the audit action table in `services/audit.rs` and `docs/API.md`.
- [ ] **Step 4:** `cargo test -p api-gateway` (with DB), clippy, fmt → PASS/clean.
- [ ] **Step 5:** Commit `feat(two-factor): sign-in code, settings and admin reset through the gateway`.

### Task 5: The site

**Files:** Create `frontend/client/src/lib/two-factor.ts`, `frontend/client/src/components/two-factor-card.tsx`; modify `contexts/auth-context.tsx`, `pages/login.tsx`, `pages/profile.tsx` (Account tab), `pages/admin.tsx`; tests `frontend/tests/two-factor.test.tsx`.

**Interfaces:** `isTwoFactorRequired(err): boolean`; `login(identifier, password, proof?: {twoFactorCode?: string; recoveryCode?: string})`; `formatRecoveryCodes(codes): string` (one per line, for Copy/Download); `cleanCode(s): string` (digits only, max 6).

- [ ] **Step 1: Failing tests:** `isTwoFactorRequired` true only for an error whose code/message is `two_factor_required`; `cleanCode(" 12 34-56 7")` = `"123456"`; `formatRecoveryCodes`; the card renders "Set up" when off and "Turn off" + "9 recovery codes left" when on (static render with query data); the Google/GitHub warning text is shown before setup.
- [ ] **Step 2:** `npx vitest run tests/two-factor.test.tsx` → FAIL.
- [ ] **Step 3:** Implement. Login: on `two_factor_required` switch to a code step that keeps identifier/password in memory only, with "Use a recovery code instead" and "Back" (clears password). Card flow: password → QR (render `otpauthUrl` with an existing QR dependency if present, else show the key and the URL as a link) → code → recovery codes with Copy, Download, "I've saved them". Admin: a "Reset two-factor" form (username or email) with confirm.
- [ ] **Step 4:** `npx vitest run` and `npx tsc --noEmit -p .` → pass.
- [ ] **Step 5:** Commit `feat(two-factor): sign-in step, profile card and admin reset`.

### Task 6: Trust and docs

**Files:** `frontend/client/src/components/trust-content.tsx` (drop the "No two-factor sign-in" item; add a security line), `frontend/tests/trust.test.tsx`, `docs/privacy.md` or a new `docs/two-factor.md` (how it works, recovery, admin reset).

- [ ] **Step 1:** Failing test in `trust.test.tsx`: the trust page doesn't contain "No two-factor sign-in" and does contain "two-factor sign-in with an authenticator app".
- [ ] **Step 2–4:** Run → FAIL; edit; run → PASS.
- [ ] **Step 5:** Commit `docs: two-factor sign-in`.

## Closing checks

- `cargo test -p user-service -p api-gateway` with both DB URLs and a local Redis; clippy `-D warnings`; `cargo fmt --check`; `cargo check --workspace`.
- `cd frontend && npx vitest run && npx tsc --noEmit -p .`.
