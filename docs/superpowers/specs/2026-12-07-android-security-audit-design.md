# Android security audit: design

## Intent

When someone uploads an Android app, Verdyx already decides whether it is malicious. This adds a **security audit**: how well the app is built and what it does with users' data. Two readers use the same audit:

- **A company vetting a third-party app** before staff may install it. They want a grade and a short "should we allow this?" answer: trackers, risky settings, who signed it.
- **A developer checking their own app.** They want each problem with a fix.

Both read one list of findings. Each finding has a risk line (for the company), a fix line (for the developer), a MASVS area and a severity. There are no separate modes.

## Goals

- Findings, each with an id, title, severity (high, medium, low, info), OWASP MASVS area, risk text, fix text and evidence:
  - **Manifest settings:** debuggable, backups allowed, cleartext traffic allowed, an old minimum SDK.
  - **Exported components:** components other apps can start with no permission. This includes the implicit export of components with an intent filter when the target SDK is below 31. The launcher activity is left out, since it has to be exported.
  - **Network security config:** cleartext allowed (globally or per domain), user-installed CAs trusted outside debug builds, certificate pinning present (a positive note).
  - **Secrets:** known high-confidence key formats in code (DEX) and resources: AWS access key ids, Stripe live secret keys, private keys (PEM), Slack, GitHub and SendGrid keys, Telegram bot keys and Discord webhooks. Google API keys (`AIza…`) are expected in Android apps and limited by Google, so they are **info only** and never lower the grade.
  - **Trackers:** our own list of about 40 widely used analytics, ad and attribution SDKs, matched by their Java package names in the DEX code.
  - **Signing certificate:** subject, issuer, validity dates, key algorithm and size, signature algorithm, SHA-256 fingerprint, and the schemes used (v1, v2, v3). Findings for the debug certificate, an expired certificate, an RSA key under 2048 bits, SHA-1 or MD5 signatures, and v1-only signing.
- **Grade A to F** from a 0–100 score. Each finding takes off points by severity; info takes off none. The grade is labelled "static check, not a MASVS certification".

## Non-goals

- The audit never changes the Malicious, Suspicious or Benign verdict. Its findings are about quality, not malice, so they can't cause false positives.
- No dynamic analysis, decompiling or source reconstruction.
- No noisy MobSF-style findings with weak evidence, such as "uses SharedPreferences", "uses a random number generator" or "logs data". Findings need clear evidence.
- iOS is a separate, later design.
- The website panel is a separate, later PR that also covers the dashboard redesign.

## Anti-goals

- Well-built apps graded badly. Bitwarden, Thunderbird, KeePassDX and Orbot should get A or B. If they don't, the audit is too noisy, not the apps.
- Full secrets in a report. Reports can be shared by link, so a secret is shown masked: its type, the first 4 characters, its length and where it was found.

## Approaches considered

1. **Part of the Android analyzer's output (chosen).** The audit runs during the same pass over the zip, reusing the manifest parser, the DEX reads and the size limits. It is added to the analyzer's metadata as `audit`. It costs about one extra pass over the DEX bytes and needs no new engine.
2. **A separate "App Audit" engine.** It would show up as its own engine card, but it would have to unpack and parse the app a second time, and an engine that never votes would confuse the engine list.
3. **Wrap MobSF.** That means a Python service, a large Docker image and noisy output we couldn't tune. It goes against the anti-goals.

## How

- New module `analyzers/apk_audit.rs`. While inspecting the app, `inspect` collects:
  - the network security config: any `res/**.xml` binary XML whose root element is `network-security-config`. Its name isn't relied on, because R8 renames resources.
  - certificate DER from the APK Signing Block (v2 `0x7109871a`, v3 `0xf05368c0`), or from the PKCS#7 `META-INF/*.RSA|DSA|EC` file for v1-only apps
  - secret matches and tracker package names from each DEX file, and secret matches from `resources.arsc`
- `audit(&ApkReport) -> Audit` turns these into findings, a score and a grade. Pure functions, unit tested.
- The binary XML walker is split out of `parse_axml`, so the manifest and the network config share it. `Component` gains an `exported: Option<bool>`.
- Certificates are parsed with `x509-parser`, a pure-Rust crate. It is the only new dependency.
- Limits stay as they are: 32 MB per DEX, 12 DEX files, at most 50 findings per kind, at most 20 secrets.

## Scoring (starting values, tuned on the 11 clean apps)

High −20, medium −8, low −3, info 0. A finding that repeats, such as many exported components, counts once with all the evidence listed. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F.

## Left to the builder

The exact tracker list and secret patterns, the wording of each finding, and how the score is tuned against the clean apps.
