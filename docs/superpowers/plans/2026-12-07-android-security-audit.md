# Android Security Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a static security audit (findings, MASVS area, A–F grade) to the Android App Analyzer's output, without changing its verdict.

**Architecture:** `inspect()` in `apk_analyzer.rs` collects raw audit inputs during its existing pass over the zip: the network config, the certificate DER, secret matches and tracker names. A new module `apk_audit.rs` turns them into an `Audit` using pure functions. `detection()` adds the `Audit` as metadata key `audit`.

**Tech Stack:** Rust, `zip`, `regex` (bytes `RegexSet`), and `x509-parser = "0.18"` (new).

**Spec:** `docs/superpowers/specs/2026-12-07-android-security-audit-design.md`

## Global Constraints

- The audit never changes `verdict`, `confidence`, `STRONG_SIGNAL_KEY` or `FORMAT_SPECIALIST_KEY`.
- Severity points: high −20, medium −8, low −3, info 0. A repeated finding counts once. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F.
- Secrets are never stored or output in full: only the kind, the first 4 characters, the length and the location.
- Google API keys (`AIza…`) are info only.
- Limits: at most 20 secrets, at most 50 evidence items per finding, `resources.arsc` read up to 16 MB, at most 200 `res/` XML files probed for the network config.
- The grade label text: "Static check, not a MASVS certification".
- MASVS areas are written exactly as `MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-NETWORK`, `MASVS-PLATFORM`, `MASVS-CODE`, `MASVS-RESILIENCE`, `MASVS-PRIVACY`.
- No Claude attribution in commits or PRs.

## Review Focus

- **An app with no network config file and target SDK ≥ 28.** Cleartext is off by default, so there should be no cleartext finding. Test in Task 3.
- **A launcher activity with an intent filter.** It must not be listed as exported. Test in Task 2.
- **A secret pattern matching inside a tracker SDK's own code.** For example, AppsFlyer ships a public key: a PEM *public* key must not count as a private key. Test in Task 4.
- **v1-only signature, v2+ block present, or no signature.** The certificate must come from the right source, and an unsigned app gets a high finding. Test in Task 3.
- **The clean apps.** Bitwarden, Thunderbird, KeePassDX and Orbot must grade A or B. Checked in Task 5.

---

### Task 1: Shared binary-XML walker and the `exported` flag

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/apk_analyzer.rs` (`parse_axml`, `handle_start`, `Component`, `android_attr`)

**Interfaces:**
- Produces: `fn walk_axml(data: &[u8], on_start: impl FnMut(&str, &HashMap<String, AttrValue>, &[String]), on_end: impl FnMut(&str)) -> bool` (returns true if any element was seen). `Component.exported: Option<bool>`. `Component.has_intent_filter: bool`.

- [ ] **Step 1:** Test `component_exported_flag_is_read`: build a manifest with the existing test helper, with one activity `exported=false` and one with no attribute. Assert `Some(false)` and `None`. Test `intent_filter_is_recorded`: an activity with an intent filter has `has_intent_filter == true`.
- [ ] **Step 2:** Run `cargo test -p analysis-engine --lib apk_analyzer` and expect it to fail to compile.
- [ ] **Step 3:** Split the chunk walk out of `parse_axml` into `walk_axml`, with `parse_axml` built on it. Set `exported` from the `exported` attribute, and `has_intent_filter` when an `intent-filter` starts inside a component.
- [ ] **Step 4:** Run all `apk_analyzer` tests and expect them to pass, existing tests included.
- [ ] **Step 5:** Commit `refactor(apk): share the binary XML walker and read exported`.

### Task 2: Audit model, scoring and manifest findings

**Files:**
- Create: `backend/analysis-engine/src/analyzers/apk_audit.rs`
- Modify: `backend/analysis-engine/src/analyzers/mod.rs` (`pub mod apk_audit;`)

**Interfaces:**
- Consumes: `apk_analyzer::{ApkReport, Manifest, Component}`.
- Produces (all `Serialize`, camelCase):
  - `pub enum Severity { High, Medium, Low, Info }`
  - `pub struct Finding { id: &'static str, title: String, severity: Severity, masvs: &'static str, risk: &'static str, fix: &'static str, evidence: Vec<String> }`
  - `pub struct Audit { grade: char, score: u8, label: &'static str, findings: Vec<Finding>, certificate: Option<CertInfo>, trackers: Vec<Tracker>, network: Option<NetworkConfig> }`
  - `pub fn audit(r: &ApkReport) -> Audit`
  - `fn grade(findings: &[Finding]) -> (u8, char)`

Manifest finding ids:

| id | Severity | Area | Condition |
|---|---|---|---|
| `debuggable` | high | `MASVS-RESILIENCE` | `android:debuggable` is true |
| `allow_backup` | low | `MASVS-STORAGE` | `allowBackup` is true, or absent with target SDK < 31 |
| `cleartext_manifest` | medium | `MASVS-NETWORK` | `usesCleartextTraffic` is true, or absent with target SDK < 28 and no network config file |
| `old_min_sdk` | low | `MASVS-CODE` | min SDK < 23 |
| `exported_components` | medium | `MASVS-PLATFORM` | `exported == Some(true)`, or `None` with an intent filter and target SDK < 31; no permission; not MAIN+LAUNCHER. Providers with `None` and target SDK < 17 count too. Evidence is the short names. |

- [ ] **Step 1:** Tests:
  - `grade_bands`: no findings gives `(100,'A')`; one high gives `(80,'B')`; one high and two medium give `(64,'D')`; info findings give 100.
  - `launcher_activity_is_not_exported_finding`
  - `implicit_export_only_below_sdk_31`
  - `backup_default_depends_on_target_sdk`
  - `debuggable_is_high`
  - `audit_does_not_change_verdict`: run `detection()` on a report and assert the verdict is the same with and without the audit inputs.
- [ ] **Step 2:** Run the tests and expect them to fail.
- [ ] **Step 3:** Implement `audit()` for the manifest findings and `grade()`. Sort findings by severity, then id.
- [ ] **Step 4:** Run the tests and expect them to pass.
- [ ] **Step 5:** Commit.

### Task 3: Signing certificate and network security config

**Files:**
- Modify: `apk_analyzer.rs` (`ApkReport` gains `certificates: Vec<Vec<u8>>`, `network_config: Option<NetworkConfig>`; `inspect`)
- Modify: `apk_audit.rs`
- Modify: `backend/analysis-engine/Cargo.toml` (`x509-parser = "0.18"`)

**Interfaces:**
- Produces:
  - `pub fn signing_block_certs(data: &[u8]) -> (bool /*v2*/, bool /*v3*/, Vec<Vec<u8>>)`, which reads the APK Signing Block before the central directory. Ids are `0x7109871a` (v2) and `0xf05368c0` (v3). All length prefixes are little-endian u32, except the block's u64 pairs.
  - `pub fn pkcs7_cert(der: &[u8]) -> Option<Vec<u8>>`: the first offset with `0x30 0x82` where `x509_parser::parse_x509_certificate` succeeds.
  - `pub struct CertInfo { subject, issuer, not_before, not_after, key_algorithm, key_bits: Option<u32>, signature_algorithm, sha256: String, schemes: Vec<&'static str>, debug: bool, expired: bool }`
  - `pub struct NetworkConfig { cleartext_base: Option<bool>, cleartext_domains: Vec<String>, user_cas_outside_debug: bool, pinned_domains: Vec<String> }`, from `fn parse_network_config(axml: &[u8]) -> Option<NetworkConfig>` (root tag must be `network-security-config`).
  - `Signing` gains `v3: bool`.

Findings:

| id | Severity | Area |
|---|---|---|
| `unsigned` | high | `MASVS-RESILIENCE` |
| `debug_certificate` | high | `MASVS-RESILIENCE` |
| `cert_expired` | low | `MASVS-RESILIENCE` |
| `weak_key` (RSA < 2048) | medium | `MASVS-CRYPTO` |
| `weak_signature` (SHA-1 or MD5) | low | `MASVS-CRYPTO` |
| `v1_only` | medium | `MASVS-RESILIENCE` |
| `cleartext_config` (base or domain) | medium | `MASVS-NETWORK` |
| `user_cas_trusted` | medium | `MASVS-NETWORK` |
| `cert_pinning` | info (positive) | `MASVS-NETWORK` |

Android's debug certificate is detected by the subject containing `CN=Android Debug`.

- [ ] **Step 1:** Tests:
  - `signing_block_round_trip`: build a minimal zip with a hand-made signing block holding one v2 signer and a test certificate DER (generated once with openssl into a test fixture under `src/analyzers/testdata/`). Assert the cert comes back and v2 is true.
  - `pkcs7_cert_found_after_header`
  - `network_config_cleartext_and_pins`
  - `user_cas_in_debug_overrides_are_fine`
  - `no_signature_is_unsigned_finding`
  - `debug_cert_finding`
- [ ] **Step 2:** Run the tests and expect them to fail.
- [ ] **Step 3:** Implement. In `inspect`, probe `res/` entries ending in `.xml` (at most 200) whose first bytes are `03 00 08 00`, and keep the first that parses as a network config. Take certificates from the signing block, or from the v1 file when there is no block.
- [ ] **Step 4:** Run the tests and expect them to pass. Also run clippy.
- [ ] **Step 5:** Commit.

### Task 4: Secrets and trackers

**Files:**
- Create: `backend/analysis-engine/src/analyzers/apk_audit_rules.rs` (the tracker list and secret patterns, as data)
- Modify: `apk_analyzer.rs` (`scan_dex` also collects secrets and trackers; read `resources.arsc` for secrets)
- Modify: `apk_audit.rs`

**Interfaces:**
- Produces:
  - `pub struct Tracker { name: &'static str, category: &'static str /* analytics | ads | attribution | crash */ }`
  - `pub const TRACKERS: &[(&str /*name*/, &str /*category*/, &str /*dex descriptor prefix, e.g. "Lcom/appsflyer/"*/)]`, about 40 entries
  - `pub struct SecretHit { kind: &'static str, preview: String /*first 4 chars + "…"*/, length: usize, location: String }`
  - `pub fn find_secrets(bytes: &[u8], location: &str, out: &mut Vec<SecretHit>)`
  - `ApkReport` gains `secrets: Vec<SecretHit>` and `trackers: BTreeSet<&'static str>`

Secret kinds and patterns:

| Kind | Pattern | Severity |
|---|---|---|
| `aws_access_key` | `AKIA[0-9A-Z]{16}` | high |
| `stripe_live` | `sk_live_[0-9a-zA-Z]{24,}` | high |
| `private_key` | `-----BEGIN (RSA \|EC \|OPENSSH \|)PRIVATE KEY-----` | high |
| `slack` | `xox[baprs]-[0-9A-Za-z-]{10,}` | high |
| `github` | `gh[pousr]_[0-9A-Za-z]{36}` | high |
| `sendgrid` | `SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}` | high |
| `telegram_bot` | `\d{8,10}:AA[0-9A-Za-z_-]{33}` | medium |
| `discord_webhook` | `discord(app)?\.com/api/webhooks/\d+/[\w-]{60,}` | medium |
| `google_api_key` | `AIza[0-9A-Za-z_-]{35}` | info |

Findings:
- `hardcoded_secrets`, `MASVS-STORAGE`: severity of the worst hit; evidence is `"{kind} {preview} ({length} chars) in {location}"`.
- `trackers`, `MASVS-PRIVACY`: low if any; evidence is the names.

- [ ] **Step 1:** Tests:
  - `secret_preview_is_masked`: the full secret string never appears in `serde_json::to_string(&audit)`.
  - `public_key_pem_is_not_a_private_key`
  - `google_api_key_is_info_only`: the grade stays 100.
  - `tracker_found_by_descriptor`
  - `secrets_capped_at_20`
- [ ] **Step 2:** Run the tests and expect them to fail.
- [ ] **Step 3:** Implement with one bytes `RegexSet` plus per-pattern `Regex` for the matches, and an Aho-Corasick-free tracker match using one `RegexSet` of escaped prefixes. Scan each DEX buffer and `resources.arsc`.
- [ ] **Step 4:** Run the tests and expect them to pass.
- [ ] **Step 5:** Commit.

### Task 5: Output and tuning on the clean apps

**Files:**
- Modify: `apk_analyzer.rs` (`detection()`: `put("audit", json!(apk_audit::audit(r)))`)
- Modify: `apk_audit.rs` (weights, if tuning requires it)

- [ ] **Step 1:** Test `audit_is_in_metadata`.
- [ ] **Step 2:** Run the benchmark binary on the scratchpad `cleanapks11` folder, then print each app's grade and finding ids from `report.json`. Expected: Bitwarden, Thunderbird, KeePassDX and Orbot get A or B, and none gets F. If not, find the finding that over-fires, fix its condition (not just its weight), and repeat.
- [ ] **Step 3:** Run `cargo test -p analysis-engine --lib`, `cargo clippy -p analysis-engine --all-targets -- -D warnings` and `cargo fmt --check`. All must pass.
- [ ] **Step 4:** Commit. Open a PR with the spec, this plan and the clean-app grade table.
