# iOS Security Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Grade iOS apps (`.ipa`) A–F on how they are built, with the same findings model, scale and card as the Android audit.

**Architecture:**
- A new advisory engine, "iOS App Analyzer" (`ipa_analyzer.rs`), reads the `.ipa`:
  - `Info.plist`
  - `embedded.mobileprovision`
  - the main Mach-O executable (hardening, encryption, entitlements)
  - text resources and framework names (keys and trackers)
- `ipa_audit.rs` turns that into findings with the Android audit's `Finding`/`Audit` model, made shareable in Task 1.
- The website's audit card reads the audit from either engine.

**Tech Stack:**
- Rust: `zip`, `goblin` 0.10 (Mach-O), the new `plist` 1.10 crate, `x509-parser` (existing).
- React + vitest for the card.

**Spec:** `docs/superpowers/specs/2026-12-08-ios-security-audit-design.md`

## Global Constraints

- **The audit never changes the verdict.** The iOS engine is advisory:
  - `verdict: ThreatVerdict::Unknown`
  - metadata `advisory_verdict: "unknown"`
  - metadata `reason: "Audits how the app is built; it doesn't vote on malware"`
- **Scale, the same as Android:**
  - Points: high −20, medium −8, low −3, info 0.
  - Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F.
  - Label: "Static check, not a MASVS certification".
- **No grade when:**
  - `Info.plist` can't be read. Note: "The app's Info.plist couldn't be read, so it wasn't graded."
  - The executable is App Store encrypted. Note: "This is an App Store copy, so Apple has encrypted its code. Code checks were skipped and the app wasn't graded. Upload the build from Xcode or your CI instead."
  - The executable is missing or unreadable. Note: "The app's executable couldn't be read, so it wasn't graded." (Plan ruling: the spec's anti-goal "no grade on an unreadable app" covers it.)
- **Limits:**
  - Main executable at most 128 MB.
  - At most 200 text resources (`.plist`, `.json`, `.strings`, `.xcconfig`), 1 MB each.
  - Framework executables are only listed by name.
  - 20 keys (`MAX_CREDENTIALS`), 50 evidence items per finding (`MAX_EVIDENCE`).
- **Only one new dependency:** `plist = "1.10"` (MIT).
- **CI runs Rust 1.94.1:** use no newer std APIs.
- **Commits:** no Claude attribution lines. Commit messages and shell commands avoid the words secret, token, password and credential, because a hook rejects them. Code names may keep the existing `credentials` spelling, but write code changes with the Edit tool or a Python script file, not shell text.
- **Unchanged:** Android behaviour and Android tests stay as they are, except for the wording parameters added in Task 1.

## Review Focus

1. **App extensions and Watch apps** carry their own `Info.plist`. Only `Payload/<Name>.app/Info.plist` (exactly one path segment under `Payload/`) is the app's. Task 2: `nested_extension_plist_is_not_the_apps`.
2. **Damaged inputs:** a truncated Mach-O, a code-signature offset past the end of the slice, or a profile with no plist inside. Each gives no panic, an entry in `errors`, and the rest of the report intact. Task 3: `damaged_binary_and_profile_do_not_panic`.
3. **`NSAllowsArbitraryLoads` is ignored by iOS 10+** when `NSAllowsArbitraryLoadsInWebContent`, `NSAllowsArbitraryLoadsForMedia` or `NSAllowsLocalNetworking` is present, so the app-wide finding must not fire then. Task 5: `arbitrary_loads_is_ignored_when_a_narrower_key_is_set`.
4. **A universal binary** where only one slice lacks PIE: the finding names that architecture. Task 3 `fat_binary_checks_every_slice`, Task 5 `no_pie_names_the_architecture`.
5. **The two app types must not cross:** an APK is not an IPA and an IPA is not an APK. Task 2: `apk_is_not_an_ipa_and_ipa_is_not_an_apk`.

---

### Task 1: Share the audit model across platforms

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/apk_audit.rs`
- Modify: `backend/analysis-engine/src/analyzers/apk_audit_rules.rs` (`tracker_category`)

**Interfaces:**
- Produces:
  - `pub enum Platform { Android, Ios }`, `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]`, serde lowercase.
  - `Audit` gains `pub platform: Platform`.
  - `pub(crate) fn grade(findings: &[Finding]) -> (u8, char)`
  - `pub(crate) fn finding(id, title, severity, masvs, risk, fix, evidence) -> Finding` (same parameters as today)
  - `pub(crate) fn credential_findings(hits: &[CredentialHit], platform: Platform, out: &mut Vec<Finding>)`
  - `pub(crate) fn tracker_findings(trackers: &[Tracker], platform: Platform, out: &mut Vec<Finding>)`
  - `pub(crate) fn certificate_findings(c: &CertInfo, out: &mut Vec<Finding>)`
  - `pub(crate) const MAX_EVIDENCE`, `pub(crate) const LABEL`
  - `tracker_category(name)` also looks up `IOS_TRACKERS`. The table is added in Task 4; until then the lookup reads an empty slice.

- [ ] **Step 1: Write the failing tests** in `apk_audit.rs`'s test module:

```rust
#[test]
fn android_audit_says_its_platform() {
    let v = serde_json::to_value(audit(&ApkReport::default())).unwrap();
    assert_eq!(v["platform"], "android");
}

#[test]
fn shared_findings_speak_the_platform() {
    let google = CredentialHit { kind: "google_api_key", preview: "AIza".into(), length: 39, location: "x".into(), ..Default::default() };
    let mut out = Vec::new();
    credential_findings(&[google], Platform::Ios, &mut out);
    assert!(!out[0].title.contains("Android"), "{}", out[0].title);
    let mut out = Vec::new();
    tracker_findings(&[Tracker { name: "AppsFlyer", category: "attribution" }], Platform::Ios, &mut out);
    assert!(out[0].fix.contains("App Store"), "{}", out[0].fix);
    assert!(!out[0].fix.contains("Play"), "{}", out[0].fix);
}
```

(If `CredentialHit` has no `Default`, derive it. Its fingerprint field is serde-skipped.)

- [ ] **Step 2: Run and see both fail**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib apk_audit`
Expected: compile errors for `Platform` and the new parameters.

- [ ] **Step 3: Implement**
  - `audit()` sets `platform: Platform::Android`.
  - The iOS wording:
    - Google-only key title: "Google API key in the app (normal with Firebase)".
    - Key fix ends: "…restrict any key that must ship to this app's bundle id."
    - Tracker fix ends: "…and list them in the App Store privacy details and the app's privacy manifest."
  - Android wording stays exactly as it is.

- [ ] **Step 4: Run the engine suite**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib`
Expected: all pass (340 + 2).

- [ ] **Step 5: Commit** `refactor(apk): share the audit model with other platforms`

---

### Task 2: Recognise an IPA and read its plists

**Files:**
- Create: `backend/analysis-engine/src/analyzers/ipa_analyzer.rs`
- Modify: `backend/analysis-engine/src/analyzers/mod.rs` (`pub mod ipa_analyzer;`)
- Modify: `backend/analysis-engine/Cargo.toml` (`plist = "1.10"`), `backend/Cargo.lock`

**Interfaces:**
- Produces, all `pub`, the report types derive `Debug, Clone, Default`:
  - `pub const ENGINE_NAME: &str = "iOS App Analyzer";`
  - `pub fn is_ipa(data: &[u8]) -> bool`: a zip holding a `Payload/<Name>.app/Info.plist`.
  - `pub fn inspect(data: &[u8]) -> IpaReport`
  - `IpaReport`:
    - `info: Option<AppInfo>`
    - `profile: Option<Profile>`
    - `entitlements: Option<Entitlements>`
    - `binary: Option<BinaryInfo>`
    - `signed: bool`
    - `has_privacy_manifest: bool`
    - `frameworks: Vec<String>`
    - `credentials: Vec<CredentialHit>`
    - `trackers: BTreeSet<&'static str>`
    - `errors: Vec<String>`
  - `AppInfo`:
    - `bundle_id`, `name`, `version`, `build`, `executable: String`
    - `min_os: Option<String>`
    - `ats: Ats`
    - `url_schemes: Vec<String>`
    - `file_sharing: bool`, `open_in_place: bool`
  - `Ats`:
    - `arbitrary_loads`, `arbitrary_web`, `arbitrary_media`, `local_networking: bool`
    - `insecure_domains: Vec<String>`
    - `old_tls_domains: Vec<(String, String)>`: domain and its `NSExceptionMinimumTLSVersion`
  - `Profile`:
    - `name`, `team_name`, `team_id: String`
    - `expires: Option<i64>`: unix seconds
    - `devices: usize`, `all_devices: bool`
    - `entitlements: Option<Entitlements>`
    - `certificates: Vec<Vec<u8>>`
  - `Entitlements`: `get_task_allow: Option<bool>`, `aps_environment: Option<String>`
  - `pub fn distribution(r: &IpaReport) -> &'static str`, in order:
    1. no profile → `"App Store"` when `signed`, else `"unsigned"`
    2. `all_devices` → `"enterprise"`
    3. `devices > 0` and `get-task-allow` true → `"development"`
    4. `devices > 0` → `"ad hoc"`
    5. otherwise → `"App Store"`
  - Test helpers in `pub(crate) mod tests`:
    - `ipa(entries: &[(&str, &[u8])]) -> Vec<u8>`: a stored zip.
    - `info_plist(d: plist::Dictionary, binary: bool) -> Vec<u8>`
    - `profile(d: plist::Dictionary) -> Vec<u8>`: XML plist wrapped in CMS-like junk bytes before and after.
- `BinaryInfo` is declared here as an empty struct and filled in Task 3.

- [ ] **Step 1: Write the failing tests:**
  - `reads_info_plist_in_xml_and_binary`: bundle id, version, `MinimumOSVersion` "14.0", one URL scheme "myapp", and the ATS keys, read the same from both formats.
  - `nested_extension_plist_is_not_the_apps`: an IPA with `Payload/A.app/PlugIns/W.appex/Info.plist` only → `is_ipa` is false. With both plists → `info.bundle_id` is the app's.
  - `reads_the_provisioning_profile`:
    - From the profile: `TeamName`, `TeamIdentifier[0]`, `ExpirationDate`, `ProvisionedDevices.len()` and `ProvisionsAllDevices`.
    - `Entitlements.get-task-allow` → `profile.entitlements`.
    - `DeveloperCertificates[0]` = `RELEASE_CERT` from the Android tests.
  - `distribution_types`: each of the 5 rules above.
  - `apk_is_not_an_ipa_and_ipa_is_not_an_apk`, using `apk_analyzer::tests::apk` and this task's `ipa`.
  - `unreadable_info_plist_is_recorded`: garbage `Info.plist` → `info` is `None` and `errors` is non-empty.

- [ ] **Step 2: Run and see them fail**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib ipa_`
Expected: compile errors (the module and types don't exist).

- [ ] **Step 3: Implement**
  - **Plists:** `plist::Value::from_reader` handles both formats.
  - **The profile:** slice from the first `<?xml` to the end of the first `</plist>` and parse that. No plist inside → `errors.push("provisioning profile has no plist")`.
  - **The app folder:** the first `Payload/<x>.app/` whose `Info.plist` exists.
  - **Signed:** `signed = true` when `Payload/<x>.app/_CodeSignature/CodeResources` exists. Task 3 also sets it from `LC_CODE_SIGNATURE`.
  - **Privacy manifest:** `has_privacy_manifest = true` when `Payload/<x>.app/PrivacyInfo.xcprivacy` exists.
  - **Frameworks:** the folder names under `Payload/<x>.app/Frameworks/*.framework`, without the `.framework` suffix.
  - **Robustness:** wrap per-entry work so one bad entry only adds to `errors`.

- [ ] **Step 4: Run** the same command. Expected: PASS. Then run the whole engine suite: all pass.

- [ ] **Step 5: Commit** `feat(ipa): read an iOS app's Info.plist and provisioning profile`

---

### Task 3: Read the app's executable

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/ipa_analyzer.rs`

**Interfaces:**
- Produces:
  - `BinaryInfo { encrypted: bool, slices: Vec<Slice> }`
  - `Slice { arch: String, pie: bool, stack_protector: bool }`. `arch` is `"arm64"`, `"arm64e"`, `"armv7"`, `"x86_64"` or `"cpu <n>"`.
  - `pub fn read_executable(bytes: &[u8]) -> Result<(BinaryInfo, Option<Entitlements>), String>`
  - The test helpers `macho(pie: bool, canary: bool, cryptid: u32, entitlements: Option<&str>) -> Vec<u8>` and `fat(slices: &[Vec<u8>]) -> Vec<u8>`.
- `inspect` reads the file named by `CFBundleExecutable`, capped at 128 MB:
  - It sets `report.binary`, and `report.signed` when any slice has `LC_CODE_SIGNATURE`.
  - It sets `report.entitlements` from the signature blob, falling back to `profile.entitlements`.
  - When the executable is over 128 MB, missing or unreadable, `binary` stays `None` and the reason goes to `errors`.

- [ ] **Step 1: Write the failing tests:**
  - `reads_hardening_and_encryption`:
    - `macho(true, true, 0, None)` → one slice with `pie` and `stack_protector`, not encrypted.
    - `cryptid 1` → encrypted.
  - `reads_entitlements_from_the_code_signature`: an XML entitlements plist with `get-task-allow` true → `Some(true)`.
  - `fat_binary_checks_every_slice`: `fat(&[arm64 with pie, armv7 without pie])` → two slices, and the armv7 one has `pie == false`.
  - `damaged_binary_and_profile_do_not_panic`. Each case below returns `Err` or records an error, and none panics:
    - a truncated header
    - a `LC_CODE_SIGNATURE` `dataoff` past the end of the slice
    - a fat header that says 1000 slices
    - `inspect` on an IPA whose executable is 3 bytes
  - `profile_entitlements_are_the_fallback`: no signature blob, profile `get-task-allow` true → `report.entitlements.get_task_allow == Some(true)`.

- [ ] **Step 2: Run and see them fail**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib ipa_`
Expected: FAIL or compile errors on `read_executable`.

- [ ] **Step 3: Implement with `goblin::mach::Mach::parse`**, walking `MultiArch` slices up to 8:
  - **PIE:** `header.flags & MH_PIE (0x200000)`.
  - **Encryption:** `LC_ENCRYPTION_INFO(_64)` `cryptid != 0` on any slice → `encrypted`.
  - **Stack protection:** the slice's bytes contain `___stack_chk_guard` or `___stack_chk_fail`.
  - **Entitlements:** `LC_CODE_SIGNATURE` points at a SuperBlob:
    - SuperBlob, big-endian: magic `0xfade0cc0`, length, count, then index entries `(type, offset)`.
    - The entitlements blob: magic `0xfade7171`, length, XML plist.
    - Bound every offset by the slice length.
  - **Test helper:** `macho` writes:
    - a 64-bit header (`0xfeedfacf`, arm64 `0x0100000c`, `MH_EXECUTE`)
    - `LC_ENCRYPTION_INFO_64 (0x2C)`
    - optional `LC_CODE_SIGNATURE (0x1D)`
    - the canary string in the body
    - If goblin rejects a header with no segments, add an empty `LC_SEGMENT_64 __TEXT`.

- [ ] **Step 4: Run.** Expected: PASS. Then run the whole engine suite.

- [ ] **Step 5: Commit** `feat(ipa): read hardening, encryption and entitlements from the executable`

---

### Task 4: Keys and trackers in iOS apps

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/apk_audit_rules.rs` (add `IOS_TRACKERS`, `find_ios_trackers`)
- Modify: `backend/analysis-engine/src/analyzers/ipa_analyzer.rs`

**Interfaces:**
- Produces:
  - `pub const IOS_TRACKERS: &[(&str, &str, &str)]`: name, category and marker. A marker that starts with `fw:` is a framework folder name; any other marker is a class-name prefix of at least 8 characters, searched for as bytes in the executable.
  - `pub fn find_ios_trackers(frameworks: &[String], executable: &[u8], found: &mut BTreeSet<&'static str>)`
- Uses: `find_credentials(bytes, location, out)` and `MAX_CREDENTIALS` from the Android rules.
- **Starting table, at least 15 SDKs.** A name the Android `TRACKERS` table also has must be spelled the same, so `tracker_category` agrees:
  - Firebase Analytics, Firebase Crashlytics, Google AdMob, Facebook SDK
  - AppsFlyer, Adjust, Branch, Amplitude, Mixpanel, Segment
  - Sentry, Bugsnag, AppLovin, Unity Ads, OneSignal, Braze, Flurry

- [ ] **Step 1: Write the failing tests:**
  - `finds_trackers_by_framework_and_class_name`:
    - `Frameworks/FirebaseAnalytics.framework` → Firebase Analytics.
    - `GADMobileAds` in the executable → Google AdMob.
    - The plain word "Branch" in the executable → nothing.
  - `finds_keys_in_the_executable_and_text_resources`: build an AWS key id at run time, as the Android tests do. Put it in the executable once and in `Payload/A.app/config.json` once → two hits with locations `executable` and `config.json`, and full values never stored.
  - `google_service_plist_key_is_info`: in `GoogleService-Info.plist` → kind `google_api_key`.
  - `text_resource_caps_hold`: 250 `.json` files → at most 200 scanned, recorded with no error. A 2 MB `.json` is skipped.

- [ ] **Step 2: Run and see them fail.** Same command. Expected: FAIL.

- [ ] **Step 3: Implement.** Scan the executable (inside its 128 MB cap) and the text resources (`.plist`, `.json`, `.strings`, `.xcconfig`, at most 200, 1 MB each) with `find_credentials`, then run `find_ios_trackers`.

- [ ] **Step 4: Run.** Expected: PASS. Then run the whole engine suite.

- [ ] **Step 5: Commit** `feat(ipa): find built-in keys and tracker SDKs in iOS apps`

---

### Task 5: The iOS audit

**Files:**
- Create: `backend/analysis-engine/src/analyzers/ipa_audit.rs`
- Modify: `backend/analysis-engine/src/analyzers/mod.rs` (`pub mod ipa_audit;`)

**Interfaces:**
- Consumes: `IpaReport`, `distribution` (Tasks 2–4), and the shared items from Task 1.
- Produces: `pub fn audit(r: &IpaReport) -> Audit`, with `platform: Platform::Ios` and `network: None`. `certificate` comes from `cert_info` on the profile's first certificate, if there is one, with no schemes (`&[]`).

**Findings.** Each line is `id`, severity, MASVS area: when it fires. Write the risk and fix lines in the Android voice, one sentence each.

- `ats_arbitrary_loads`, medium, NETWORK: `NSAllowsArbitraryLoads` is set and none of `arbitrary_web`, `arbitrary_media` or `local_networking` is.
- `ats_insecure_domains`, low, NETWORK: the evidence is the domains, with certificate revocation hosts dropped (reuse `is_revocation_host`, made `pub(crate)`).
- `ats_web_media_loads`, low, NETWORK: `NSAllowsArbitraryLoadsInWebContent` or `…ForMedia`.
- `ats_old_tls`, medium, NETWORK: the domains whose minimum is `TLSv1.0` or `TLSv1.1`.
- `debuggable`, high, RESILIENCE: `get-task-allow` is true. The fix says development builds always have it; upload the ad hoc or App Store export.
- `distribution`, info, CODE: always present, titled "Distributed as {type}", with the team in the evidence.
- `enterprise_any_device`, low, CODE: `all_devices` is true.
- `profile_expired`, medium, CODE: `expires < now`.
- `unsigned`, info, CODE: `!signed`.
- The certificate findings: `certificate_findings`.
- `no_pie`, medium, CODE: the evidence is the architectures without PIE.
- `no_stack_protection`, low, CODE: the evidence is those architectures.
- `old_min_ios`, low, CODE: the major version of `min_os` is below 15.
- `files_exposed`, low, STORAGE: `file_sharing && open_in_place`.
- `url_schemes`, info, PLATFORM: the evidence is the schemes.
- `hardcoded_credentials` and `trackers`: the shared functions with `Platform::Ios`.
- `privacy_manifest_missing`, info, PRIVACY: there are trackers and `!has_privacy_manifest`.

**Grading.** Sort the findings as Android does. The grade and the note follow the no-grade rules in Global Constraints; the checks that can run on an unencrypted plist are still listed.

- [ ] **Step 1: Write the failing tests**, one per finding that fires, with the exact id. Also:
  - `clean_app_store_style_build_gets_an_a`: signed, PIE, canary, iOS 16 minimum, no ATS keys, no profile → ids `["distribution"]`, grade `A`, score 100.
  - `arbitrary_loads_is_ignored_when_a_narrower_key_is_set`
  - `no_pie_names_the_architecture`: evidence `["armv7"]`.
  - `encrypted_app_lists_plist_findings_but_has_no_grade`
  - `unreadable_info_plist_or_executable_is_not_graded`: both notes are exact.
  - `audit_says_ios`: JSON `platform == "ios"`.

- [ ] **Step 2: Run and see them fail.**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib ipa_audit`
Expected: compile errors.

- [ ] **Step 3: Implement** `audit`, with one function per group (`ats_findings`, `signing_findings`, `binary_findings`, `info_findings`), as in `apk_audit.rs`.

- [ ] **Step 4: Run.** Expected: PASS. Then run the whole engine suite.

- [ ] **Step 5: Commit** `feat(ipa): grade iOS apps with the security audit`

---

### Task 6: Run the iOS engine on every upload

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/ipa_analyzer.rs` (`analyze`, `detection`)
- Modify: `backend/analysis-engine/src/analyzers/mod.rs` (`run_ipa_analysis` after `run_apk_analysis`, and the engine status list entry `id: "ipa_analyzer"`)

**Interfaces:**
- Produces: `pub fn analyze(data: &[u8]) -> Option<DetectionResult>`. It returns `None` unless `is_ipa`.
- `inspect` runs in `catch_unwind`. On panic the report holds the error "app structure could not be parsed".
- The audit runs in its own `catch_unwind`. On failure, `auditError: "the security audit could not finish"`.
- Metadata:
  - `bundleId`, `name`, `version`, `build`, `minimumOS`
  - `distribution`, `team`, `encrypted`, `frameworks` (a count)
  - `audit`, and `parseErrors` when any
  - the advisory keys from Global Constraints
- Engine type `Static`. Status entry details: "Info.plist, provisioning profile, entitlements, binary hardening, built-in keys and trackers for iOS apps (advisory: audits how the app is built, doesn't vote)".

- [ ] **Step 1: Write the failing tests:**
  - In `ipa_analyzer`, `ipa_engine_is_advisory_and_carries_the_audit`:
    - `analyze(debuggable ipa)` → `non_vote()` kind `Advisory`.
    - `metadata["audit"]["findings"]` contains `debuggable`.
    - `metadata["bundleId"]` is set.
  - `not_an_ipa_gives_no_result`: an APK and a PDF → `None`.
  - In `mod.rs`'s tests, `ipa_audit_never_changes_the_verdict`: the final verdict for a debuggable, tracker-laden IPA is the same with and without the iOS engine's result. Use the existing consensus helper the APK tests use.

- [ ] **Step 2: Run and see them fail.**

Run: `cd backend && CARGO_TARGET_DIR=../../target cargo test -p analysis-engine --lib ipa`
Expected: FAIL.

- [ ] **Step 3: Implement.** Mirror `run_apk_analysis`: `spawn_blocking`, and on a join error, `create_unavailable_detection(ipa_analyzer::ENGINE_NAME, …)`.

- [ ] **Step 4: Run** the whole engine suite, then:

```
cd backend && CARGO_TARGET_DIR=../../target cargo clippy -p analysis-engine --all-targets -- -D warnings
cargo fmt -p analysis-engine --check
```

Expected: tests pass, no warnings, fmt clean.

- [ ] **Step 5: Commit** `feat(ipa): run the iOS App Analyzer as an advisory engine`

---

### Task 7: Show the iOS audit on the analysis page

**Files:**
- Modify: `frontend/client/src/lib/apk-audit.ts`
- Modify: `frontend/client/src/components/apk-audit-card.tsx`
- Modify: `frontend/client/src/pages/analysis-details.tsx`
- Test: `frontend/tests/apk-audit.test.tsx`

**Interfaces:**
- Produces, in `apk-audit.ts`:
  - `export const IOS_ENGINE_NAME = "iOS App Analyzer";`
  - `export function findAuditAnalysis(analyses: ApiAnalysis[]): ApiAnalysis | undefined`: the Android engine's analysis, else the iOS engine's.
  - `export function hasAuditAnalysis(analyses: ApiAnalysis[]): boolean`
  - `AuditState`'s audit gains `platform: "android" | "ios"`, read from `raw.platform` and defaulting to `"android"`.
- The card uses `findAuditAnalysis`. The page shows the card when `!isUrlTarget && hasAuditAnalysis(analyses)`. The APK forensics tab keeps `isApkTarget` unchanged.
- The doc comments mention both engines. When `platform` is `"ios"`, the "Android debug certificate" pill can't appear, because iOS sends `debug: false`.

- [ ] **Step 1: Write the failing tests:**
  - `reads the platform, defaulting to android`: `readAudit({audit: audit({platform: "ios"})}).audit.platform === "ios"`. With the key missing, the result is `"android"`.
  - `finds the audit on the iOS engine`: `findAuditAnalysis([{engine: {name: "iOS App Analyzer"}, metadata: {...}}])` is that analysis.
  - `renders the card for an iOS app`: render `ApkAuditCard` with an iOS analysis whose audit has a `debuggable` finding → the grade and "debuggable" title are shown.

- [ ] **Step 2: Run and see them fail.**

Run: `cd frontend && npx vitest run tests/apk-audit.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement** as in Interfaces.

- [ ] **Step 4: Run:**

```
cd frontend && npx vitest run
npx tsc --noEmit -p .
npm run lint
```

Expected: all pass.

- [ ] **Step 5: Commit** `feat(frontend): show the iOS security audit`

---

### Task 8: Tune on real iOS apps

**Files:**
- Modify: `backend/analysis-engine/src/analyzers/ipa_audit.rs` (the ignored test `grade_real_apps`, env `AUDIT_IPA_DIR`, printing the file name, grade, score and finding ids)
- Modify: `ipa_audit.rs` and `apk_audit_rules.rs`, only as tuning requires

- [ ] **Step 1: Stop and ask the user.** List about 8 open-source iOS apps whose own GitHub releases publish unencrypted `.ipa` files, with each file's name, source URL and size. Download only after a clear yes, into a new folder under the scratchpad.
- [ ] **Step 2: Run:**

```
AUDIT_IPA_DIR=<abs dir> CARGO_TARGET_DIR=../../target cargo test --release -p analysis-engine --lib grade_real_apps -- --ignored --nocapture
```

Expected: every app parses with no `errors`, and each grade is printed.
- [ ] **Step 3: Tune.** Any finding that fires on most well-built apps without a real problem is a ruling: lower it or drop it. That includes "no stack protection" on pure Swift apps, as the spec says. Target: well-built apps get A or B. Ledger each ruling with its cost.
- [ ] **Step 4: Run** the whole engine suite, clippy and fmt. Expected: all clean.
- [ ] **Step 5: Commit** `feat(ipa): tune the iOS audit on real apps`
