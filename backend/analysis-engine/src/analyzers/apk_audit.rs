//! Security audit of an Android app: how well it is built and what it does
//! with users' data, graded A to F.
//!
//! Static only, and kept apart from the verdict: these findings describe
//! quality, not malice. Each finding carries a risk line for a company
//! vetting the app and a fix line for its developer. Only findings with clear
//! evidence count; see docs/superpowers/specs/2026-12-07-android-security-audit-design.md.

use serde::Serialize;

use sha2::{Digest, Sha256};

use super::apk_analyzer::{walk_axml, ApkReport, Component, Manifest, Signing, XmlEvent};
use super::apk_audit_rules::{credential_severity, tracker_category, CredentialHit};

/// Shown with every grade, so nobody reads it as more than it is.
pub const LABEL: &str = "Static check, not a MASVS certification";

/// Which kind of app an audit describes. The findings model and the grade
/// are shared; some wording differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Android,
    Ios,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// Points a finding of this severity takes off the score.
    fn points(self) -> u32 {
        match self {
            Severity::High => 20,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: &'static str,
    pub title: String,
    pub severity: Severity,
    /// OWASP MASVS control group, e.g. `MASVS-NETWORK`.
    pub masvs: &'static str,
    /// What it means for a company deciding whether to allow the app.
    pub risk: &'static str,
    /// What the app's developer should change.
    pub fix: &'static str,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Audit {
    pub platform: Platform,
    /// A to F; `None` when the app couldn't be read well enough to grade.
    pub grade: Option<char>,
    pub score: Option<u8>,
    pub label: &'static str,
    /// Why there is no grade, when there isn't one.
    pub note: Option<&'static str>,
    pub findings: Vec<Finding>,
    pub certificate: Option<CertInfo>,
    pub network: Option<NetworkConfig>,
    pub trackers: Vec<Tracker>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tracker {
    pub name: &'static str,
    /// analytics, advertising, attribution or crash reporting.
    pub category: &'static str,
}

/// The app's signing certificate, as a company vetting it would check it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// Validity dates, `YYYY-MM-DD`.
    pub not_before: String,
    pub not_after: String,
    /// RSA, EC, DSA or the algorithm's name.
    pub key_algorithm: String,
    pub key_bits: Option<u32>,
    pub signature_algorithm: String,
    /// SHA-256 of the certificate, lowercase hex: what Play and apksigner show.
    pub sha256: String,
    /// Signature schemes the app uses: v1, v2, v3.
    pub schemes: Vec<&'static str>,
    /// Android's public debug certificate.
    pub debug: bool,
    pub expired: bool,
}

/// What an app's network security config allows.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConfig {
    /// `cleartextTrafficPermitted` on `<base-config>`; `None` when unset.
    pub cleartext_base: Option<bool>,
    /// Domains whose `<domain-config>` allows cleartext.
    pub cleartext_domains: Vec<String>,
    /// User-installed CAs trusted outside `<debug-overrides>`.
    pub user_cas_outside_debug: bool,
    /// Domains with a `<pin-set>`.
    pub pinned_domains: Vec<String>,
}

/// Most evidence items one finding lists.
pub(crate) const MAX_EVIDENCE: usize = 50;

pub fn audit(r: &ApkReport) -> Audit {
    let mut findings = Vec::new();
    let target = r.manifest.as_ref().map(target_sdk).unwrap_or(1);
    if let Some(m) = &r.manifest {
        manifest_findings(m, m.network_security_config, &mut findings);
    }
    if let Some(n) = &r.network_config {
        network_findings(n, target, &mut findings);
    }
    let now = chrono::Utc::now().timestamp();
    let certificate = r
        .certificates
        .first()
        .and_then(|der| cert_info(der, &schemes(&r.signing), now));
    signing_findings(&r.signing, certificate.as_ref(), &mut findings);
    if let Some(c) = &certificate {
        certificate_findings(c, Platform::Android, &mut findings);
    }
    credential_findings(&r.credentials, Platform::Android, &mut findings);
    let trackers: Vec<Tracker> = r
        .trackers
        .iter()
        .map(|&name| Tracker {
            name,
            category: tracker_category(name).unwrap_or("analytics"),
        })
        .collect();
    tracker_findings(&trackers, Platform::Android, &mut findings);
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.id.cmp(b.id)));
    // Without the manifest most checks can't run, and a letter would read
    // as "checked and fine".
    let (score, grade, note) = if r.manifest.is_some() {
        let (score, grade) = grade(&findings);
        (Some(score), Some(grade), None)
    } else {
        (
            None,
            None,
            Some("The app's manifest couldn't be read, so it wasn't graded."),
        )
    };
    Audit {
        platform: Platform::Android,
        grade,
        score,
        note,
        label: LABEL,
        findings,
        certificate,
        network: r.network_config.clone(),
        trackers,
    }
}

pub(crate) fn credential_findings(
    hits: &[CredentialHit],
    platform: Platform,
    out: &mut Vec<Finding>,
) {
    let Some(worst) = hits.iter().map(|h| credential_severity(h.kind)).min() else {
        return;
    };
    let only_google = worst == Severity::Info;
    out.push(finding(
        "hardcoded_credentials",
        if only_google {
            match platform {
                Platform::Android => "Google API key in the app (normal for Android)",
                Platform::Ios => "Google API key in the app (normal with Firebase)",
            }
            .to_string()
        } else {
            format!(
                "{} key{} or credential{} built into the app",
                hits.len(),
                if hits.len() == 1 { "" } else { "s" },
                if hits.len() == 1 { "" } else { "s" }
            )
        },
        worst,
        "MASVS-STORAGE",
        if only_google {
            "Google API keys ship in most Android apps and are limited by Google to this app; worth checking they are restricted."
        } else {
            "Anyone can unpack the app and use these keys against the services they unlock, at the developer's expense or with access to its data."
        },
        match platform {
            Platform::Android => "Move server keys to a backend the app calls; restrict any key that must ship to this app's package and signature.",
            Platform::Ios => "Move server keys to a backend the app calls; restrict any key that must ship to this app's bundle id.",
        },
        hits.iter()
            .map(|h| format!("{} {} ({} chars) in {}", h.kind, h.preview, h.length, h.location))
            .collect(),
    ));
}

pub(crate) fn tracker_findings(trackers: &[Tracker], platform: Platform, out: &mut Vec<Finding>) {
    if trackers.is_empty() {
        return;
    }
    // Crash reporters send stack traces, not behaviour, so alone they are a note.
    let profiling = trackers.iter().any(|t| t.category != "crash reporting");
    out.push(finding(
        "trackers",
        format!(
            "{} tracker SDK{} built in",
            trackers.len(),
            if trackers.len() == 1 { "" } else { "s" }
        ),
        if profiling { Severity::Low } else { Severity::Info },
        "MASVS-PRIVACY",
        "These SDKs send usage, device or advertising data to third parties; check them against your privacy policy and data-sharing rules.",
        match platform {
            Platform::Android => "Drop SDKs you don't need, disable collection until the user consents, and list them in the Play data safety form.",
            Platform::Ios => "Drop SDKs you don't need, disable collection until the user consents, and list them in the App Store privacy details and the app's privacy manifest.",
        },
        trackers
            .iter()
            .take(MAX_EVIDENCE)
            .map(|t| format!("{} ({})", t.name, t.category))
            .collect(),
    ));
}

pub(crate) fn finding(
    id: &'static str,
    title: impl Into<String>,
    severity: Severity,
    masvs: &'static str,
    risk: &'static str,
    fix: &'static str,
    evidence: Vec<String>,
) -> Finding {
    Finding {
        id,
        title: title.into(),
        severity,
        masvs,
        risk,
        fix,
        evidence,
    }
}

fn schemes(s: &Signing) -> Vec<&'static str> {
    [(s.v1, "v1"), (s.v2, "v2"), (s.v3, "v3")]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
}

fn signing_findings(s: &Signing, cert: Option<&CertInfo>, out: &mut Vec<Finding>) {
    // From the parsed signing block: the block's magic text can also sit
    // inside a signed app the APK merely carries.
    let block = s.v2 || s.v3;
    if !s.v1 && !block {
        out.push(finding(
            "unsigned",
            "The app is not signed",
            Severity::High,
            "MASVS-RESILIENCE",
            "Android refuses to install unsigned apps, and nothing shows who made this one or that it is unchanged.",
            "Sign the release with apksigner using your release key.",
            vec![],
        ));
        return;
    }
    if s.v1 && !block {
        out.push(finding(
            "v1_only",
            "Signed only with the old v1 scheme",
            Severity::Medium,
            "MASVS-RESILIENCE",
            "v1 signatures don't cover the whole file, so parts of the app can be changed without breaking the signature (the Janus flaw on older Android).",
            "Sign with APK Signature Scheme v2 or v3 as well; apksigner does this by default.",
            vec!["v1 (JAR) signature only".into()],
        ));
    }
    // Without a parsed certificate, fall back to the debug marker.
    if cert.is_none() && s.debug_certificate {
        out.push(debug_certificate(vec![]));
    }
}

fn debug_certificate(evidence: Vec<String>) -> Finding {
    finding(
        "debug_certificate",
        "Signed with Android's public debug certificate",
        Severity::High,
        "MASVS-RESILIENCE",
        "The debug key is public, so anyone can sign an altered copy that installs as an update to this app.",
        "Sign releases with your own release key, kept out of the source tree.",
        evidence,
    )
}

/// Describe a certificate (DER), or `None` when it doesn't parse.
pub fn cert_info(der: &[u8], schemes: &[&'static str], now: i64) -> Option<CertInfo> {
    use x509_parser::public_key::PublicKey;
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let registry = x509_parser::objects::oid_registry();
    let oid_name = |oid: &x509_parser::der_parser::oid::Oid| {
        x509_parser::objects::oid2sn(oid, registry)
            .map(str::to_string)
            .unwrap_or_else(|_| oid.to_id_string())
    };
    let spki = cert.public_key();
    let (key_algorithm, key_bits) = match spki.parsed() {
        Ok(PublicKey::RSA(k)) => ("RSA".to_string(), Some(k.key_size())),
        Ok(PublicKey::EC(k)) => ("EC".to_string(), Some(k.key_size())),
        Ok(PublicKey::DSA(y)) => ("DSA".to_string(), Some(y.len() * 8)),
        _ => (oid_name(&spki.algorithm.algorithm), None),
    };
    let date = |t: &x509_parser::time::ASN1Time| {
        chrono::DateTime::from_timestamp(t.timestamp(), 0)
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default()
    };
    let validity = cert.validity();
    let subject = cert.subject().to_string();
    Some(CertInfo {
        debug: subject.contains("CN=Android Debug"),
        issuer: cert.issuer().to_string(),
        not_before: date(&validity.not_before),
        not_after: date(&validity.not_after),
        expired: validity.not_after.timestamp() < now,
        key_algorithm,
        key_bits: key_bits.filter(|&b| b > 0).map(|b| b as u32),
        signature_algorithm: oid_name(&cert.signature_algorithm.algorithm),
        sha256: hex::encode(Sha256::digest(der)),
        schemes: schemes.to_vec(),
        subject,
    })
}

pub(crate) fn certificate_findings(c: &CertInfo, platform: Platform, out: &mut Vec<Finding>) {
    let ios = platform == Platform::Ios;
    if c.debug {
        out.push(debug_certificate(vec![c.subject.clone()]));
    }
    if c.expired {
        out.push(finding(
            "cert_expired",
            "The signing certificate has expired",
            Severity::Low,
            "MASVS-RESILIENCE",
            if ios {
                "iOS stops opening development, ad hoc and enterprise builds once their signing certificate expires."
            } else {
                "Android still installs it, but an expired certificate suggests an unmaintained app or signing setup."
            },
            if ios {
                "Re-sign the app with a current certificate from your Apple Developer account."
            } else {
                "Keep the key; Android checks the certificate, not its dates. Rotate it with APK Signature Scheme v3 if needed."
            },
            vec![format!("expired {}", c.not_after)],
        ));
    }
    if c.key_algorithm == "RSA" && c.key_bits.is_some_and(|b| b < 2048) {
        out.push(finding(
            "weak_key",
            "The signing key is too short",
            Severity::Medium,
            "MASVS-CRYPTO",
            "RSA keys under 2048 bits are within reach of well-funded attackers, who could then sign fake updates.",
            if ios {
                "Request a new signing certificate from your Apple Developer account and re-sign the app."
            } else {
                "Rotate to a 2048-bit or larger key with APK Signature Scheme v3 key rotation."
            },
            vec![format!("RSA {} bits", c.key_bits.unwrap_or(0))],
        ));
    }
    let sig = c.signature_algorithm.to_ascii_lowercase();
    if sig.contains("sha1") || sig.contains("md5") {
        out.push(finding(
            "weak_signature",
            "The certificate uses a broken hash",
            Severity::Low,
            "MASVS-CRYPTO",
            "SHA-1 and MD5 are broken for signatures, which weakens trust in the certificate.",
            "Use a certificate signed with SHA-256 when you next rotate the key.",
            vec![c.signature_algorithm.clone()],
        ));
    }
}

/// Parse a binary XML network security config; `None` for any other file.
pub fn parse_network_config(axml: &[u8]) -> Option<NetworkConfig> {
    struct Domains {
        cleartext: Option<bool>,
        pinned: bool,
        names: Vec<String>,
    }
    let mut config = NetworkConfig::default();
    let mut root_ok: Option<bool> = None;
    let mut open: Vec<Domains> = Vec::new();
    let mut in_domain = false;
    walk_axml(axml, |event| {
        if root_ok == Some(false) {
            return;
        }
        match event {
            XmlEvent::Start(tag, attrs, parents) => {
                if root_ok.is_none() {
                    root_ok = Some(tag == "network-security-config");
                    return;
                }
                let cleartext = attrs
                    .get("cleartextTrafficPermitted")
                    .and_then(|v| v.as_bool());
                match tag {
                    "base-config" => config.cleartext_base = cleartext,
                    "domain-config" => open.push(Domains {
                        cleartext,
                        pinned: false,
                        names: vec![],
                    }),
                    "domain" => in_domain = true,
                    "pin-set" => {
                        if let Some(d) = open.last_mut() {
                            d.pinned = true;
                        }
                    }
                    "certificates" => {
                        let user = attrs.get("src").and_then(|v| v.as_str()) == Some("user");
                        if user && !parents.iter().any(|p| p == "debug-overrides") {
                            config.user_cas_outside_debug = true;
                        }
                    }
                    _ => {}
                }
            }
            XmlEvent::Text(text) => {
                if in_domain {
                    if let Some(d) = open.last_mut() {
                        d.names.push(text.trim().to_string());
                    }
                }
            }
            XmlEvent::End(tag) => match tag {
                "domain" => in_domain = false,
                "domain-config" => {
                    if let Some(d) = open.pop() {
                        if d.cleartext == Some(true) {
                            config.cleartext_domains.extend(d.names.iter().cloned());
                        }
                        if d.pinned {
                            config.pinned_domains.extend(d.names);
                        }
                    }
                }
                _ => {}
            },
        }
    });
    (root_ok == Some(true)).then_some(config)
}

fn network_findings(n: &NetworkConfig, target: u32, out: &mut Vec<Finding>) {
    let mut cleartext: Vec<String> = Vec::new();
    match n.cleartext_base {
        Some(true) => cleartext.push("all domains (base-config)".into()),
        None if target < 28 => {
            cleartext.push(format!("all domains (default for target SDK {target})"))
        }
        _ => {}
    }
    cleartext.extend(
        n.cleartext_domains
            .iter()
            .filter(|d| !is_revocation_host(d))
            .take(MAX_EVIDENCE)
            .cloned(),
    );
    if !cleartext.is_empty() {
        out.push(finding(
            "cleartext_config",
            "The network config allows unencrypted HTTP",
            Severity::Medium,
            "MASVS-NETWORK",
            "Traffic to these destinations can be read and changed by anyone on the same network.",
            "Set cleartextTrafficPermitted=\"false\" and move these servers to HTTPS.",
            cleartext,
        ));
    }
    if n.user_cas_outside_debug {
        out.push(finding(
            "user_cas_trusted",
            "Trusts certificates the user installed",
            Severity::Low,
            "MASVS-NETWORK",
            "Anyone who gets a certificate onto the phone (a profile, a work proxy, malware) can read the app's HTTPS traffic. Apps for self-hosted or company servers often allow this on purpose.",
            "Trust only system CAs; put user CAs in <debug-overrides> for testing.",
            vec!["<certificates src=\"user\"> outside debug-overrides".into()],
        ));
    }
    if !n.pinned_domains.is_empty() {
        out.push(finding(
            "cert_pinning",
            "Pins certificates for its servers",
            Severity::Info,
            "MASVS-NETWORK",
            "Good: the app only accepts its own servers' certificates for these domains.",
            "Keep a backup pin and an expiry so a certificate change can't lock users out.",
            n.pinned_domains
                .iter()
                .take(MAX_EVIDENCE)
                .cloned()
                .collect(),
        ));
    }
}

/// Score out of 100 and its letter. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, else F.
pub(crate) fn grade(findings: &[Finding]) -> (u8, char) {
    let lost: u32 = findings.iter().map(|f| f.severity.points()).sum();
    let score = 100u32.saturating_sub(lost) as u8;
    let letter = match score {
        90.. => 'A',
        80.. => 'B',
        65.. => 'C',
        50.. => 'D',
        _ => 'F',
    };
    (score, letter)
}

/// The SDK an app targets. With no `targetSdkVersion` Android uses the
/// minimum, and with neither, API 1.
fn target_sdk(m: &Manifest) -> u32 {
    m.target_sdk.or(m.min_sdk).unwrap_or(1)
}

fn manifest_findings(m: &Manifest, has_network_config: bool, out: &mut Vec<Finding>) {
    let target = target_sdk(m);
    let mut add = |id, title: &str, severity, masvs, risk, fix, evidence: Vec<String>| {
        out.push(Finding {
            id,
            title: title.to_string(),
            severity,
            masvs,
            risk,
            fix,
            evidence,
        })
    };

    if m.debuggable {
        add(
            "debuggable",
            "The app can be debugged",
            Severity::High,
            "MASVS-RESILIENCE",
            "Anyone with the phone over USB can attach a debugger, read the app's memory and run code as the app.",
            "Remove android:debuggable from the manifest; release builds set it to false.",
            vec!["android:debuggable=\"true\"".into()],
        );
    }

    // Backups default to on, and before Android 12 they also go to any
    // computer over adb.
    if m.allow_backup == Some(true) || (m.allow_backup.is_none() && target < 31) {
        add(
            "allow_backup",
            "App data can be copied off the device in backups",
            Severity::Low,
            "MASVS-STORAGE",
            "The app's private files, which may hold sign-in sessions or cached data, can be copied with a backup.",
            "Set android:allowBackup=\"false\", or exclude sensitive files with dataExtractionRules / fullBackupContent.",
            vec![match m.allow_backup {
                Some(_) => "android:allowBackup=\"true\"".into(),
                None => format!("android:allowBackup not set, target SDK {target}"),
            }],
        );
    }

    // Plain HTTP is allowed by default below API 28. A network security
    // config replaces this attribute, and is checked on its own.
    if !has_network_config
        && (m.cleartext_traffic == Some(true) || (m.cleartext_traffic.is_none() && target < 28))
    {
        add(
            "cleartext_manifest",
            "The app may send data over unencrypted HTTP",
            Severity::Medium,
            "MASVS-NETWORK",
            "Traffic sent over plain HTTP can be read and changed by anyone on the same network.",
            "Set android:usesCleartextTraffic=\"false\" and use HTTPS everywhere.",
            vec![match m.cleartext_traffic {
                Some(_) => "android:usesCleartextTraffic=\"true\"".into(),
                None => format!("android:usesCleartextTraffic not set, target SDK {target}"),
            }],
        );
    }

    if let Some(min) = m.min_sdk.filter(|&min| min < 23) {
        add(
            "old_min_sdk",
            "Runs on Android versions without current protections",
            Severity::Low,
            "MASVS-CODE",
            "It installs on Android versions older than 6.0, which lack runtime permissions and receive no security updates.",
            "Raise minSdkVersion to 23 or later.",
            vec![format!("minSdkVersion {min}")],
        );
    }

    let mut open: Vec<String> = Vec::new();
    for c in m.components.iter().filter(|c| is_open(c, target)) {
        let label = format!("{} ({})", short_name(&c.name), c.kind);
        if !open.contains(&label) && open.len() < MAX_EVIDENCE {
            open.push(label);
        }
    }
    if !open.is_empty() {
        add(
            "exported_components",
            &format!(
                "{} component{} other apps can start without a permission",
                open.len(),
                if open.len() == 1 { "" } else { "s" }
            ),
            Severity::Medium,
            "MASVS-PLATFORM",
            "Any app on the device can call these directly, which can trigger actions or reach data the user never asked for.",
            "Set android:exported=\"false\" where other apps don't need access, or require a signature-level permission.",
            open,
        );
    }
}

/// Whether `c` is open to every other app with no permission, when nothing
/// about it needs that. Public by design, so never counted: activities with
/// an intent filter (the launcher, share targets, deep links) and services
/// or receivers that only answer Android's own actions (boot, media buttons,
/// system bindings).
fn is_open(c: &Component, target: u32) -> bool {
    if c.permission.is_some() {
        return false;
    }
    let exported = match c.exported {
        Some(e) => e,
        // Before Android 12 an intent filter exported a component, and
        // before API 17 a provider was exported by default.
        None => (c.has_intent_filter && target < 31) || (c.kind == "provider" && target < 17),
    };
    if !exported {
        return false;
    }
    match c.kind.as_str() {
        "provider" => true,
        k if k.starts_with("activity") => !c.has_intent_filter,
        _ => !(c.has_intent_filter && c.actions.iter().all(|a| a.starts_with("android."))),
    }
}

/// Certificate revocation (OCSP, CRL) servers, which answer over HTTP by
/// design: their replies are signed.
pub(crate) fn is_revocation_host(host: &str) -> bool {
    host.starts_with("ocsp")
        || host.starts_with("crl")
        || host.ends_with(".pki.goog")
        || host == "c.lencr.org"
        || host.ends_with(".lencr.org")
}

/// `com.example.app.SyncService` → `SyncService`.
fn short_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::apk_analyzer::{Component, Manifest};

    #[test]
    fn android_audit_says_its_platform() {
        let v = serde_json::to_value(audit(&ApkReport::default())).unwrap();
        assert_eq!(v["platform"], "android");
    }

    #[test]
    fn shared_findings_speak_the_platform() {
        // Built at run time, like the other key tests.
        let key = format!("AIza{}", "Sy0123456789abcdefghijklmnopqrstuvw");
        let mut hits = Vec::new();
        crate::analyzers::apk_audit_rules::find_credentials(key.as_bytes(), "x", &mut hits);
        assert_eq!(hits.len(), 1);
        let mut out = Vec::new();
        credential_findings(&hits, Platform::Ios, &mut out);
        assert!(!out[0].title.contains("Android"), "{}", out[0].title);
        let mut out = Vec::new();
        tracker_findings(
            &[Tracker {
                name: "AppsFlyer",
                category: "attribution",
            }],
            Platform::Ios,
            &mut out,
        );
        assert!(out[0].fix.contains("App Store"), "{}", out[0].fix);
        assert!(!out[0].fix.contains("Play"), "{}", out[0].fix);
    }

    /// An app with manifest `m`, signed with the release test certificate
    /// unless a test says otherwise.
    fn report(m: Manifest) -> ApkReport {
        ApkReport {
            manifest: Some(m),
            ..Default::default()
        }
    }

    fn app(m: Manifest) -> ApkReport {
        signed(report(m), RELEASE_CERT)
    }

    fn sdk(min: u32, target: u32) -> Manifest {
        Manifest {
            min_sdk: Some(min),
            target_sdk: Some(target),
            allow_backup: Some(false),
            cleartext_traffic: Some(false),
            ..Default::default()
        }
    }

    fn component(kind: &str, name: &str) -> Component {
        Component {
            kind: kind.to_string(),
            name: name.to_string(),
            ..Default::default()
        }
    }

    fn ids(a: &Audit) -> Vec<&'static str> {
        a.findings.iter().map(|f| f.id).collect()
    }

    fn finding(severity: Severity) -> Finding {
        Finding {
            id: "x",
            title: String::new(),
            severity,
            masvs: "MASVS-CODE",
            risk: "",
            fix: "",
            evidence: vec![],
        }
    }

    #[test]
    fn unreadable_app_is_not_graded() {
        let a = audit(&ApkReport::default());
        assert_eq!((a.grade, a.score), (None, None));
        assert!(a.note.is_some());
    }

    #[test]
    fn grade_bands() {
        assert_eq!(grade(&[]), (100, 'A'));
        assert_eq!(grade(&[finding(Severity::High)]), (80, 'B'));
        assert_eq!(
            grade(&[
                finding(Severity::High),
                finding(Severity::Medium),
                finding(Severity::Medium)
            ]),
            (64, 'D')
        );
        assert_eq!(
            grade(&[finding(Severity::Info), finding(Severity::Info)]),
            (100, 'A')
        );
        let many: Vec<_> = (0..8).map(|_| finding(Severity::High)).collect();
        assert_eq!(grade(&many), (0, 'F'));
    }

    #[test]
    fn well_set_up_app_has_no_findings() {
        let a = audit(&app(sdk(26, 34)));
        assert!(a.findings.is_empty(), "{:?}", ids(&a));
        assert_eq!((a.score, a.grade), (Some(100), Some('A')));
        assert_eq!(a.label, "Static check, not a MASVS certification");
    }

    #[test]
    fn debuggable_is_high() {
        let mut m = sdk(26, 34);
        m.debuggable = true;
        let a = audit(&app(m));
        assert_eq!(ids(&a), vec!["debuggable"]);
        assert_eq!(a.findings[0].severity, Severity::High);
        assert_eq!(a.findings[0].masvs, "MASVS-RESILIENCE");
    }

    #[test]
    fn launcher_activity_is_not_exported_finding() {
        let mut m = sdk(26, 34);
        let mut main = component("activity", "com.example.Main");
        main.exported = Some(true);
        main.has_intent_filter = true;
        main.actions = vec!["android.intent.action.MAIN".into()];
        main.categories = vec!["android.intent.category.LAUNCHER".into()];
        let mut open = component("receiver", "com.example.Hook");
        open.exported = Some(true);
        let mut guarded = component("service", "com.example.Sync");
        guarded.exported = Some(true);
        guarded.permission = Some("com.example.permission.SYNC".into());
        m.components = vec![main, open, guarded];
        let a = audit(&app(m));
        assert_eq!(ids(&a), vec!["exported_components"]);
        assert_eq!(a.findings[0].evidence, vec!["Hook (receiver)"]);
        assert_eq!(a.findings[0].masvs, "MASVS-PLATFORM");
    }

    #[test]
    fn only_components_meant_to_be_private_count_as_exported() {
        let exported = |kind: &str, name: &str, actions: &[&str]| {
            let mut c = component(kind, name);
            c.exported = Some(true);
            c.has_intent_filter = !actions.is_empty();
            c.actions = actions.iter().map(|a| a.to_string()).collect();
            c
        };
        let mut m = sdk(26, 34);
        m.components = vec![
            // Share targets and deep links are public by design.
            exported("activity", "a.Share", &["android.intent.action.SEND"]),
            // System broadcasts and system bindings have to reach it.
            exported(
                "receiver",
                "a.Boot",
                &["android.intent.action.BOOT_COMPLETED"],
            ),
            exported(
                "service",
                "a.Media",
                &["android.media.browse.MediaBrowserService"],
            ),
            // These are open to any app with nothing asking for them to be.
            exported("activity", "a.Internal", &[]),
            exported("receiver", "a.Trigger", &["com.example.TRIGGER"]),
            exported("provider", "a.Data", &[]),
            // The same name twice (as in an alias) is listed once.
            exported("provider", "a.Data", &[]),
        ];
        let a = audit(&app(m));
        assert_eq!(ids(&a), vec!["exported_components"]);
        assert_eq!(
            a.findings[0].evidence,
            vec![
                "Internal (activity)",
                "Trigger (receiver)",
                "Data (provider)"
            ]
        );
    }

    #[test]
    fn implicit_export_only_below_sdk_31() {
        let filtered = || {
            let mut c = component("service", "com.example.Listen");
            c.has_intent_filter = true;
            c.actions = vec!["com.example.LISTEN".into()];
            c
        };
        let mut old = sdk(21, 30);
        old.components = vec![filtered()];
        assert!(ids(&audit(&app(old))).contains(&"exported_components"));

        let mut new = sdk(21, 31);
        new.components = vec![filtered()];
        assert!(!ids(&audit(&app(new))).contains(&"exported_components"));

        // Before API 17 a provider was exported unless it said otherwise.
        let mut ancient = sdk(9, 16);
        ancient.components = vec![component("provider", "com.example.Data")];
        assert!(ids(&audit(&app(ancient))).contains(&"exported_components"));
    }

    #[test]
    fn backup_default_depends_on_target_sdk() {
        let mut old = sdk(26, 30);
        old.allow_backup = None;
        assert!(ids(&audit(&app(old))).contains(&"allow_backup"));
        let mut new = sdk(26, 31);
        new.allow_backup = None;
        assert!(!ids(&audit(&app(new))).contains(&"allow_backup"));
        let mut explicit = sdk(26, 34);
        explicit.allow_backup = Some(true);
        assert!(ids(&audit(&app(explicit))).contains(&"allow_backup"));
    }

    #[test]
    fn cleartext_default_depends_on_target_sdk() {
        let mut old = sdk(26, 27);
        old.cleartext_traffic = None;
        assert!(ids(&audit(&app(old))).contains(&"cleartext_manifest"));
        let mut new = sdk(26, 28);
        new.cleartext_traffic = None;
        assert!(!ids(&audit(&app(new))).contains(&"cleartext_manifest"));
    }

    #[test]
    fn old_min_sdk_is_low() {
        let a = audit(&app(sdk(21, 34)));
        assert_eq!(ids(&a), vec!["old_min_sdk"]);
        assert_eq!(a.findings[0].severity, Severity::Low);
    }

    #[test]
    fn findings_sort_worst_first() {
        let mut m = sdk(21, 34);
        m.debuggable = true;
        let a = audit(&app(m));
        assert_eq!(ids(&a), vec!["debuggable", "old_min_sdk"]);
    }

    use crate::analyzers::apk_analyzer::tests::{axml, Node, DEBUG_CERT, RELEASE_CERT, V};
    use crate::analyzers::apk_analyzer::Signing;
    use Node::{End, Start, Text};

    fn signed(mut r: ApkReport, cert: &[u8]) -> ApkReport {
        r.signing = Signing {
            v1: false,
            v2_plus: true,
            v2: true,
            v3: false,
            debug_certificate: false,
        };
        r.certificates = vec![cert.to_vec()];
        r
    }

    fn nsc(nodes: &[Node]) -> NetworkConfig {
        let mut all = vec![Start("network-security-config", vec![])];
        all.extend(nodes.iter().map(|n| {
            match n {
                Start(t, a) => Start(
                    t,
                    a.iter()
                        .map(|(k, v)| {
                            (
                                *k,
                                match v {
                                    V::S(s) => V::S(s),
                                    V::I(i) => V::I(*i),
                                    V::B(b) => V::B(*b),
                                },
                            )
                        })
                        .collect(),
                ),
                End(t) => End(t),
                Text(t) => Text(t),
            }
        }));
        all.push(End("network-security-config"));
        parse_network_config(&axml(&all, false)).unwrap()
    }

    #[test]
    fn network_config_cleartext_and_pins() {
        let c = nsc(&[
            Start(
                "base-config",
                vec![("cleartextTrafficPermitted", V::B(false))],
            ),
            End("base-config"),
            Start(
                "domain-config",
                vec![("cleartextTrafficPermitted", V::B(true))],
            ),
            Start("domain", vec![]),
            Text("legacy.example.com"),
            End("domain"),
            End("domain-config"),
            Start("domain-config", vec![]),
            Start("domain", vec![]),
            Text("api.example.com"),
            End("domain"),
            Start("pin-set", vec![]),
            Start("pin", vec![("digest", V::S("SHA-256"))]),
            Text("7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y="),
            End("pin"),
            End("pin-set"),
            End("domain-config"),
        ]);
        assert_eq!(c.cleartext_base, Some(false));
        assert_eq!(c.cleartext_domains, vec!["legacy.example.com"]);
        assert_eq!(c.pinned_domains, vec!["api.example.com"]);
        assert!(!c.user_cas_outside_debug);

        let mut r = signed(report(sdk(26, 34)), RELEASE_CERT);
        r.network_config = Some(c);
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["cleartext_config", "cert_pinning"]);
        assert_eq!(a.findings[0].evidence, vec!["legacy.example.com"]);
        assert_eq!(a.findings[1].severity, Severity::Info);
        assert_eq!(a.network.as_ref().unwrap().pinned_domains.len(), 1);
    }

    #[test]
    fn revocation_servers_are_not_cleartext_findings() {
        let mut nodes = vec![Start(
            "domain-config",
            vec![("cleartextTrafficPermitted", V::B(true))],
        )];
        for host in [
            "c.lencr.org",
            "o.pki.goog",
            "ocsp.sectigo.com",
            "crls.certainly.com",
            "crl3.digicert.com",
        ] {
            nodes.extend([Start("domain", vec![]), Text(host), End("domain")]);
        }
        nodes.extend([
            Start("domain", vec![]),
            Text("plain.example.com"),
            End("domain"),
        ]);
        nodes.push(End("domain-config"));
        let mut r = app(sdk(26, 34));
        r.network_config = Some(nsc(&nodes));
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["cleartext_config"]);
        assert_eq!(a.findings[0].evidence, vec!["plain.example.com"]);
    }

    #[test]
    fn user_cas_in_debug_overrides_are_fine() {
        let user_anchor = || {
            vec![
                Start("trust-anchors", vec![]),
                Start("certificates", vec![("src", V::S("user"))]),
                End("certificates"),
                End("trust-anchors"),
            ]
        };
        let mut debug_only = vec![Start("debug-overrides", vec![])];
        debug_only.extend(user_anchor());
        debug_only.push(End("debug-overrides"));
        assert!(!nsc(&debug_only).user_cas_outside_debug);

        let mut base = vec![Start("base-config", vec![])];
        base.extend(user_anchor());
        base.push(End("base-config"));
        let c = nsc(&base);
        assert!(c.user_cas_outside_debug);
        let mut r = signed(report(sdk(26, 34)), RELEASE_CERT);
        r.network_config = Some(c);
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["user_cas_trusted"]);
        // Apps for self-hosted and company servers do this on purpose.
        assert_eq!(a.findings[0].severity, Severity::Low);
    }

    #[test]
    fn network_config_replaces_the_manifest_cleartext_default() {
        // Target 27 allows cleartext by default, but the config forbids it.
        let mut m = sdk(26, 27);
        m.cleartext_traffic = None;
        m.network_security_config = true;
        let mut r = signed(report(m), RELEASE_CERT);
        r.network_config = Some(nsc(&[
            Start(
                "base-config",
                vec![("cleartextTrafficPermitted", V::B(false))],
            ),
            End("base-config"),
        ]));
        assert!(ids(&audit(&r)).is_empty(), "{:?}", ids(&audit(&r)));
    }

    #[test]
    fn other_xml_is_not_a_network_config() {
        let layout = axml(&[Start("LinearLayout", vec![]), End("LinearLayout")], false);
        assert!(parse_network_config(&layout).is_none());
    }

    #[test]
    fn release_certificate_is_described_and_clean() {
        let a = audit(&signed(report(sdk(26, 34)), RELEASE_CERT));
        assert!(a.findings.is_empty(), "{:?}", ids(&a));
        let c = a.certificate.unwrap();
        assert!(c.subject.contains("CN=Example Release"), "{}", c.subject);
        assert_eq!(c.key_algorithm, "RSA");
        assert_eq!(c.key_bits, Some(2048));
        assert!(
            c.signature_algorithm.to_lowercase().contains("sha256"),
            "{}",
            c.signature_algorithm
        );
        assert_eq!(c.sha256.len(), 64);
        assert_eq!(c.schemes, vec!["v2"]);
        assert!(!c.debug && !c.expired);
    }

    #[test]
    fn debug_cert_finding() {
        let a = audit(&signed(report(sdk(26, 34)), DEBUG_CERT));
        assert_eq!(
            ids(&a),
            vec!["debug_certificate", "weak_key", "weak_signature"]
        );
        assert!(a.certificate.unwrap().debug);
    }

    #[test]
    fn expired_certificate_is_low() {
        let far_future = 4_102_444_800 * 2; // well past any test certificate
        let c = cert_info(RELEASE_CERT, &["v2"], far_future).unwrap();
        assert!(c.expired);
        let mut f = Vec::new();
        certificate_findings(&c, Platform::Android, &mut f);
        assert_eq!(
            f.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec!["cert_expired"]
        );
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn no_signature_is_unsigned_finding() {
        let a = audit(&report(sdk(26, 34)));
        assert_eq!(ids(&a), vec!["unsigned"]);
        assert_eq!(a.findings[0].severity, Severity::High);
    }

    #[test]
    fn v1_only_signing_is_medium() {
        let mut r = signed(report(sdk(26, 34)), RELEASE_CERT);
        r.signing.v2_plus = false;
        r.signing.v2 = false;
        r.signing.v1 = true;
        assert_eq!(ids(&audit(&r)), vec!["v1_only"]);
    }

    fn with_credentials(kinds: &[&'static str]) -> ApkReport {
        let mut r = app(sdk(26, 34));
        for (i, kind) in kinds.iter().enumerate() {
            let bytes = match *kind {
                "google_api_key" => format!("AIza{}", "c".repeat(35)),
                _ => format!("AKIA{:016}", i),
            };
            crate::analyzers::apk_audit_rules::find_credentials(
                bytes.as_bytes(),
                "classes.dex",
                &mut r.credentials,
            );
        }
        r
    }

    #[test]
    fn credential_finding_takes_the_worst_severity() {
        let a = audit(&with_credentials(&["google_api_key", "aws_access_key"]));
        assert_eq!(ids(&a), vec!["hardcoded_credentials"]);
        let f = &a.findings[0];
        assert_eq!((f.severity, f.masvs), (Severity::High, "MASVS-STORAGE"));
        assert_eq!(
            f.evidence,
            vec![
                "google_api_key AIza… (39 chars) in classes.dex",
                "aws_access_key AKIA… (20 chars) in classes.dex"
            ]
        );
    }

    #[test]
    fn google_api_key_is_info_only() {
        let a = audit(&with_credentials(&["google_api_key"]));
        assert_eq!(ids(&a), vec!["hardcoded_credentials"]);
        assert_eq!(a.findings[0].severity, Severity::Info);
        assert_eq!((a.score, a.grade), (Some(100), Some('A')));
    }

    #[test]
    fn trackers_are_listed_and_crash_reporters_alone_are_info() {
        let mut r = app(sdk(26, 34));
        r.trackers = ["Sentry"].into_iter().collect();
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["trackers"]);
        assert_eq!(a.findings[0].severity, Severity::Info);
        assert_eq!(a.trackers.len(), 1);
        assert_eq!(a.trackers[0].category, "crash reporting");

        r.trackers = ["Sentry", "AppsFlyer"].into_iter().collect();
        let a = audit(&r);
        assert_eq!(a.findings[0].severity, Severity::Low);
        assert_eq!(a.findings[0].masvs, "MASVS-PRIVACY");
        assert_eq!(
            a.findings[0].evidence,
            vec!["AppsFlyer (attribution)", "Sentry (crash reporting)"]
        );
    }

    /// Prints the grade and findings of every app in `AUDIT_APPS_DIR`, for
    /// tuning the audit on real apps:
    /// `AUDIT_APPS_DIR=dir cargo test -p analysis-engine --lib grade_real_apps -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn grade_real_apps() {
        let dir = std::env::var("AUDIT_APPS_DIR").expect("set AUDIT_APPS_DIR");
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let r = crate::analyzers::apk_analyzer::inspect(&std::fs::read(&path).unwrap());
            let a = audit(&r);
            println!(
                "{:?} {:?} {}",
                a.grade,
                a.score,
                path.file_name().unwrap().to_string_lossy()
            );
            for f in &a.findings {
                println!("    {:?} {}: {}", f.severity, f.id, f.evidence.join(" | "));
            }
        }
    }
}
