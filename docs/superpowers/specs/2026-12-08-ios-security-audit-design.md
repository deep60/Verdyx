# iOS security audit: design

## Intent

The Android security audit (PR 310) and its card on the analysis page (PR 313) grade how an Android app is built. This brings the same audit to iOS apps (`.ipa` files), for the same two readers:

- **A company vetting an app** before staff may install it. They want a grade and a short "should we allow this?" answer.
- **A developer checking their own build.** They want each problem with a fix.

Both read one list of findings. Each finding has a risk line, a fix line, a MASVS area and a severity, exactly as on Android.

The uploads we design for are **developers' own builds and companies' in-house apps**: development, ad hoc, enterprise and pre-submission builds, whose code is readable. App Store downloads are encrypted by Apple. They get a short note saying why the code couldn't be checked, not a guess.

Today the engine treats an `.ipa` as a plain zip. Nothing reads `Info.plist`, entitlements or the provisioning profile, so this is Verdyx's first iOS support.

## Goals

- Recognise an `.ipa`: a zip with `Payload/<Name>.app/Info.plist`. Read the app's facts: bundle id, version, minimum iOS version, team, distribution type and signing certificate.
- Findings, each with an id, title, severity (high, medium, low, info), OWASP MASVS area, risk, fix and evidence:
  - **App Transport Security (MASVS-NETWORK):**
    - `NSAllowsArbitraryLoads` turns off HTTPS enforcement for the whole app.
    - Per-domain `NSExceptionAllowsInsecureHTTPLoads` allows plain HTTP to those domains.
    - Arbitrary loads in web views or media.
    - A minimum TLS below 1.2.
    - Certificate revocation hosts are left out of the evidence, as on Android.
  - **Debuggable build (MASVS-RESILIENCE):** the `get-task-allow` entitlement, which lets a debugger attach to the app and read its memory.
  - **Distribution and signing (MASVS-CODE):**
    - The distribution type (development, ad hoc, enterprise, App Store), always shown as info.
    - Enterprise profiles that install on any device.
    - An expired provisioning profile (the app stops opening).
    - An unsigned app.
    - The signing certificate's findings, shared with Android: expired certificate, weak key, weak signature.
  - **Binary hardening (MASVS-CODE):** the main executable built without PIE (fixed addresses make attacks easier), or without stack protection. Every architecture in a universal binary is checked.
  - **Old minimum iOS version (MASVS-CODE):** the app supports iOS versions that no longer get security fixes.
  - **Files exposed in the Files app (MASVS-STORAGE):** `UIFileSharingEnabled` together with `LSSupportsOpeningDocumentsInPlace` shows the app's Documents folder to the user and to anyone holding the phone.
  - **Custom URL schemes (MASVS-PLATFORM), info:** any app can claim the same scheme, so it must not carry sign-in callbacks. The fix is universal links.
  - **Built-in keys (MASVS-STORAGE):** the same key patterns and masking as Android. They are searched in the main executable and in the bundle's small text resources (`.plist`, `.json`, `.strings`, `.xcconfig`). Google API keys in `GoogleService-Info.plist` are info, as on Android.
  - **Trackers (MASVS-PRIVACY):** analytics, ad and attribution SDKs, found by their framework folder names and their Objective-C or Swift class names in the executable. The same rule applies: crash reporters alone are info.
  - **Privacy manifest (MASVS-PRIVACY), info:** trackers are present but there is no `PrivacyInfo.xcprivacy`, which Apple has required for these SDKs since 2024.
- **Starting severities** (tuned on the real apps):

  | Finding | Severity |
  |---|---|
  | Debuggable (`get-task-allow`) | high |
  | `NSAllowsArbitraryLoads`, minimum TLS below 1.2, expired profile, no PIE | medium |
  | Insecure HTTP domains, arbitrary loads in web views or media, enterprise profile for any device, old minimum iOS, files exposed, no stack protection | low |
  | Distribution type, unsigned, custom URL schemes, privacy manifest missing, Google API key | info |

  Key, tracker and certificate findings keep their Android severities. The debuggable finding's fix tells developers to upload their release or ad hoc export, since development builds always carry `get-task-allow`. Unsigned is info because sideloading stores re-sign apps themselves.
- **Grade A to F** on the Android scale: high −20, medium −8, low −3, info 0. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F. It is labelled "Static check, not a MASVS certification".
- **No grade without a reliable basis:**
  - If `Info.plist` can't be read, the app isn't graded, as on Android.
  - If the main executable is App Store encrypted (`cryptid` ≠ 0), the plist and signing findings are still listed, but there is no grade. The note reads: "This is an App Store copy, so Apple has encrypted its code. Code checks were skipped and the app wasn't graded. Upload the build from Xcode or your CI instead."
- **The analysis page shows it** with the existing audit card, which finds the audit on either the Android or the iOS engine.

## Non-goals

- The audit never changes the verdict. The new iOS engine is **advisory**, the existing kind for engines whose results don't vote. Malware detection for iOS is not part of this.
- No decrypting App Store apps, no dynamic analysis, no disassembly.
- No noisy checks with weak evidence: "uses NSLog", "uses MD5", "binary not stripped", or "ARC missing", which is wrong for Swift apps.
- macOS apps, app extensions as separate grades, and Android-only fields (network security config, exported components).

## Anti-goals

- Well-built open-source iOS apps graded badly. As on Android, if they don't get an A or B, the audit is too noisy, not the apps.
- Full keys in a report. They are masked exactly as on Android.
- A grade on an encrypted or unreadable app, which would read as "checked and fine".

## Approaches considered

1. **A native iOS analyzer in the engine, sharing the audit model with Android (chosen).** It is fast, needs no new service, and the existing card shows it. We write the iOS checks ourselves.
2. **Run MobSF as a service.** That means a heavy, slow Python container whose grading won't match Android's, and a GPL licence that is a poor fit for a hosted product.
3. **Rebuild the Android audit as a shared "mobile audit" core first.** It is cleanest long-term, but it reworks just-merged code before any iOS check exists. Option 1 moves only the shared pieces and gets most of that benefit.

## How

- **New modules:**
  - `analyzers/ipa_analyzer.rs`:
    - `is_ipa`, and `inspect(&[u8]) -> IpaReport`.
    - `analyze`, which returns an advisory `DetectionResult` named "iOS App Analyzer". Its metadata holds the app facts and `audit`.
    - It runs from `run_ipa_analysis` in `analyzers/mod.rs`, alongside `run_apk_analysis`, under the static-analysis switch.
  - `analyzers/ipa_audit.rs`: `audit(&IpaReport) -> Audit`. Pure functions, unit tested.
- **Shared with Android:**
  - `Severity`, `Finding`, `Audit`, the grade, the finding builder, the key and tracker findings, and the certificate parsing and certificate findings become `pub(crate)`. They are reused, not copied.
  - `Audit` gains `platform: "android" | "ios"`. Its Android-only `network` stays `None` for iOS.
  - iOS trackers get their own table next to the Android one in `apk_audit_rules.rs`: name, category, framework names and class-name prefixes.
- **Parsing:**
  - **Plists:** `Info.plist`, entitlements and the profile are binary or XML plists, read with the `plist` crate (pure Rust, MIT). It is the only new dependency.
  - **Provisioning profile:** `embedded.mobileprovision` is a signed CMS envelope around an XML plist. The plist is taken from between `<?xml` and `</plist>`, and the signature is not verified. Its `DeveloperCertificates` give the certificate.
  - **Mach-O:** read with goblin, already a dependency. The main executable is named by `CFBundleExecutable`. Fat binaries are walked slice by slice.
  - **Hardening:** PIE comes from the header flag. Stack protection comes from imports of `___stack_chk_guard` or `___stack_chk_fail`.
  - **Encryption:** comes from `LC_ENCRYPTION_INFO(_64)`.
  - **Entitlements:** read from the code signature's entitlements blob (magic `0xfade7171`). When the executable carries none, the profile's entitlements are used.
- **Limits:**
  - Main executable up to 128 MB.
  - At most 200 text resources, 1 MB each.
  - Framework executables are only listed by name for tracker matching.
  - Keys and evidence keep the Android caps: 20 keys, 50 evidence items per finding.
- **Unchanged:** the archive engine still unpacks the `.ipa` and scans the files inside, as it does today.
- **Website:** `frontend/client/src/lib/apk-audit.ts`, `components/apk-audit-card.tsx` and `pages/analysis-details.tsx`.
  - The audit card and its data helpers read `metadata.audit` from either engine.
  - The page shows the card for iOS apps too.
  - Wording that says "Android" becomes platform-neutral or follows `platform`.
  - Android-only sections hide when empty, which they already do for missing data.

## Testing and tuning

- Unit tests build their inputs in code: plists with the `plist` crate, small IPAs as zips, and a minimal Mach-O header with the needed load commands. That covers each finding, an encrypted executable, a fat binary, a missing or broken `Info.plist`, and a damaged profile.
- **Real apps:** about eight open-source iOS apps whose projects publish unencrypted `.ipa` files in their own GitHub releases. Their grades are tuned with an ignored `grade_real_apps` test, as on Android. I'll list the apps and ask before downloading any.

## Left to the builder

The exact iOS tracker table, the wording of each finding, the minimum-iOS threshold (starting at iOS 15), and tuning against the real apps. Pure Swift code may not import the stack-protection symbols, so if well-built Swift apps trip "no stack protection", drop that check rather than keep a noisy one.
