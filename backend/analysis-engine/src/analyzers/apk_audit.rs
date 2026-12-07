//! Security audit of an Android app: how well it is built and what it does
//! with users' data, graded A to F.
//!
//! Static only, and kept apart from the verdict: these findings describe
//! quality, not malice. Each finding carries a risk line for a company
//! vetting the app and a fix line for its developer. Only findings with clear
//! evidence count; see docs/superpowers/specs/2026-12-07-android-security-audit-design.md.

use serde::Serialize;

use super::apk_analyzer::{ApkReport, Component, Manifest};

/// Shown with every grade, so nobody reads it as more than it is.
pub const LABEL: &str = "Static check, not a MASVS certification";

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
    pub grade: char,
    pub score: u8,
    pub label: &'static str,
    pub findings: Vec<Finding>,
}

/// Most evidence items one finding lists.
const MAX_EVIDENCE: usize = 50;

pub fn audit(r: &ApkReport) -> Audit {
    let mut findings = Vec::new();
    if let Some(m) = &r.manifest {
        manifest_findings(m, &mut findings);
    }
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.id.cmp(b.id)));
    let (score, grade) = grade(&findings);
    Audit {
        grade,
        score,
        label: LABEL,
        findings,
    }
}

/// Score out of 100 and its letter. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, else F.
fn grade(findings: &[Finding]) -> (u8, char) {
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

fn manifest_findings(m: &Manifest, out: &mut Vec<Finding>) {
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
    // config can override that; Task 3 of the plan reads it.
    if m.cleartext_traffic == Some(true) || (m.cleartext_traffic.is_none() && target < 28) {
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

    let open: Vec<String> = m
        .components
        .iter()
        .filter(|c| is_open(c, target))
        .take(MAX_EVIDENCE)
        .map(|c| format!("{} ({})", short_name(&c.name), c.kind))
        .collect();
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

/// Whether other apps can start `c` with no permission. The launcher
/// activity has to be reachable, so it never counts.
fn is_open(c: &Component, target: u32) -> bool {
    if c.permission.is_some() || is_launcher(c) {
        return false;
    }
    match c.exported {
        Some(e) => e,
        // Before Android 12 an intent filter exported a component, and
        // before API 17 a provider was exported by default.
        None => (c.has_intent_filter && target < 31) || (c.kind == "provider" && target < 17),
    }
}

fn is_launcher(c: &Component) -> bool {
    c.kind.starts_with("activity")
        && c.actions.iter().any(|a| a == "android.intent.action.MAIN")
        && c.categories
            .iter()
            .any(|a| a == "android.intent.category.LAUNCHER")
}

/// `com.example.app.SyncService` → `SyncService`.
fn short_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::apk_analyzer::{Component, Manifest};

    fn report(m: Manifest) -> ApkReport {
        ApkReport {
            manifest: Some(m),
            ..Default::default()
        }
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
        let a = audit(&report(sdk(26, 34)));
        assert!(a.findings.is_empty(), "{:?}", ids(&a));
        assert_eq!((a.score, a.grade), (100, 'A'));
        assert_eq!(a.label, "Static check, not a MASVS certification");
    }

    #[test]
    fn debuggable_is_high() {
        let mut m = sdk(26, 34);
        m.debuggable = true;
        let a = audit(&report(m));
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
        let a = audit(&report(m));
        assert_eq!(ids(&a), vec!["exported_components"]);
        assert_eq!(a.findings[0].evidence, vec!["Hook (receiver)"]);
        assert_eq!(a.findings[0].masvs, "MASVS-PLATFORM");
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
        assert!(ids(&audit(&report(old))).contains(&"exported_components"));

        let mut new = sdk(21, 31);
        new.components = vec![filtered()];
        assert!(!ids(&audit(&report(new))).contains(&"exported_components"));

        // Before API 17 a provider was exported unless it said otherwise.
        let mut ancient = sdk(9, 16);
        ancient.components = vec![component("provider", "com.example.Data")];
        assert!(ids(&audit(&report(ancient))).contains(&"exported_components"));
    }

    #[test]
    fn backup_default_depends_on_target_sdk() {
        let mut old = sdk(26, 30);
        old.allow_backup = None;
        assert!(ids(&audit(&report(old))).contains(&"allow_backup"));
        let mut new = sdk(26, 31);
        new.allow_backup = None;
        assert!(!ids(&audit(&report(new))).contains(&"allow_backup"));
        let mut explicit = sdk(26, 34);
        explicit.allow_backup = Some(true);
        assert!(ids(&audit(&report(explicit))).contains(&"allow_backup"));
    }

    #[test]
    fn cleartext_default_depends_on_target_sdk() {
        let mut old = sdk(26, 27);
        old.cleartext_traffic = None;
        assert!(ids(&audit(&report(old))).contains(&"cleartext_manifest"));
        let mut new = sdk(26, 28);
        new.cleartext_traffic = None;
        assert!(!ids(&audit(&report(new))).contains(&"cleartext_manifest"));
    }

    #[test]
    fn old_min_sdk_is_low() {
        let a = audit(&report(sdk(21, 34)));
        assert_eq!(ids(&a), vec!["old_min_sdk"]);
        assert_eq!(a.findings[0].severity, Severity::Low);
    }

    #[test]
    fn findings_sort_worst_first() {
        let mut m = sdk(21, 34);
        m.debuggable = true;
        let a = audit(&report(m));
        assert_eq!(ids(&a), vec!["debuggable", "old_min_sdk"]);
    }
}
