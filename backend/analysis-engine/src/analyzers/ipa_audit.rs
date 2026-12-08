//! Security audit of an iOS app, graded A to F on the Android audit's scale.
//!
//! Static only, and kept apart from the verdict. Each finding carries a risk
//! line for a company vetting the app and a fix line for its developer; see
//! docs/superpowers/specs/2026-12-08-ios-security-audit-design.md.

use super::apk_audit::{
    cert_info, certificate_findings, credential_findings, finding, grade, is_revocation_host,
    tracker_findings, Audit, Finding, Platform, Severity, Tracker, LABEL, MAX_EVIDENCE,
};
use super::apk_audit_rules::tracker_category;
use super::ipa_analyzer::{distribution, AppInfo, IpaReport};

/// Below this iOS major version the system no longer gets security fixes.
const MIN_SUPPORTED_IOS: u32 = 15;

const NOTE_NO_INFO: &str = "The app's Info.plist couldn't be read, so it wasn't graded.";
const NOTE_NO_EXECUTABLE: &str = "The app's executable couldn't be read, so it wasn't graded.";
const NOTE_ENCRYPTED: &str = "This is an App Store copy, so Apple has encrypted its code. Code checks were skipped and the app wasn't graded. Upload the build from Xcode or your CI instead.";

pub fn audit(r: &IpaReport) -> Audit {
    let mut findings = Vec::new();
    if let Some(info) = &r.info {
        ats_findings(info, &mut findings);
        info_findings(info, &mut findings);
    }
    let now = chrono::Utc::now().timestamp();
    let certificate = r
        .profile
        .as_ref()
        .and_then(|p| p.certificates.first())
        .and_then(|der| cert_info(der, &[], now));
    signing_findings(r, now, &mut findings);
    if let Some(c) = &certificate {
        certificate_findings(c, Platform::Ios, &mut findings);
    }
    let encrypted = r.binary.as_ref().is_some_and(|b| b.encrypted);
    if !encrypted {
        binary_findings(r, &mut findings);
    }
    credential_findings(&r.credentials, Platform::Ios, &mut findings);
    let trackers: Vec<Tracker> = r
        .trackers
        .iter()
        .map(|&name| Tracker {
            name,
            category: tracker_category(name).unwrap_or("analytics"),
        })
        .collect();
    tracker_findings(&trackers, Platform::Ios, &mut findings);
    if !trackers.is_empty() && !r.has_privacy_manifest {
        findings.push(finding(
            "privacy_manifest_missing",
            "No privacy manifest",
            Severity::Info,
            "MASVS-PRIVACY",
            "Apple requires a privacy manifest (PrivacyInfo.xcprivacy) declaring what these SDKs collect; without it the data use is undocumented.",
            "Add a PrivacyInfo.xcprivacy and update the SDKs to versions that ship their own.",
            vec![],
        ));
    }
    count_expiry_once(&mut findings);
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.id.cmp(b.id)));
    // A letter would read as "checked and fine", so none when the checks
    // couldn't run.
    let note = if r.info.is_none() {
        Some(NOTE_NO_INFO)
    } else if r.binary.is_none() {
        Some(NOTE_NO_EXECUTABLE)
    } else if encrypted {
        Some(NOTE_ENCRYPTED)
    } else {
        None
    };
    let (score, letter) = match note {
        None => {
            let (score, letter) = grade(&findings);
            (Some(score), Some(letter))
        }
        Some(_) => (None, None),
    };
    Audit {
        platform: Platform::Ios,
        grade: letter,
        score,
        label: LABEL,
        note,
        findings,
        certificate,
        network: None,
        trackers,
    }
}

/// An expired profile and an expired certificate both mean the build no
/// longer opens on iOS, so only the profile finding is kept.
fn count_expiry_once(findings: &mut Vec<Finding>) {
    if findings.iter().any(|f| f.id == "profile_expired") {
        findings.retain(|f| f.id != "cert_expired");
    }
}

fn ats_findings(info: &AppInfo, out: &mut Vec<Finding>) {
    let ats = &info.ats;
    // iOS 10 and later ignore NSAllowsArbitraryLoads when a narrower key is set.
    let narrower = ats.arbitrary_loads_overridden
        || ats.arbitrary_web
        || ats.arbitrary_media
        || ats.local_networking;
    if ats.arbitrary_loads && !narrower {
        out.push(finding(
            "ats_arbitrary_loads",
            "HTTPS is not enforced (NSAllowsArbitraryLoads)",
            Severity::Medium,
            "MASVS-NETWORK",
            "The app may send data over plain HTTP to any server, where anyone on the network can read or change it.",
            "Remove NSAllowsArbitraryLoads and add exceptions only for the domains that need them.",
            vec!["NSAllowsArbitraryLoads".to_string()],
        ));
    }
    let insecure: Vec<String> = ats
        .insecure_domains
        .iter()
        .filter(|d| !is_revocation_host(d))
        .take(MAX_EVIDENCE)
        .cloned()
        .collect();
    if !insecure.is_empty() {
        out.push(finding(
            "ats_insecure_domains",
            "Plain HTTP allowed to some domains",
            Severity::Low,
            "MASVS-NETWORK",
            "Traffic to these domains can be read or changed by anyone on the network.",
            "Serve these domains over HTTPS and remove their NSExceptionAllowsInsecureHTTPLoads.",
            insecure,
        ));
    }
    if ats.arbitrary_web || ats.arbitrary_media {
        let keys = [
            (ats.arbitrary_web, "NSAllowsArbitraryLoadsInWebContent"),
            (ats.arbitrary_media, "NSAllowsArbitraryLoadsForMedia"),
        ];
        out.push(finding(
            "ats_web_media_loads",
            "HTTPS is not enforced in web views or media",
            Severity::Low,
            "MASVS-NETWORK",
            "Pages or media the app loads may come over plain HTTP, where they can be read or swapped on the network.",
            "Load web content and media over HTTPS and remove these keys.",
            keys.iter()
                .filter(|(on, _)| *on)
                .map(|(_, k)| k.to_string())
                .collect(),
        ));
    }
    let old: Vec<String> = ats
        .old_tls_domains
        .iter()
        .filter(|(_, v)| v == "TLSv1.0" || v == "TLSv1.1")
        .take(MAX_EVIDENCE)
        .map(|(d, v)| format!("{d} ({v})"))
        .collect();
    if !old.is_empty() {
        out.push(finding(
            "ats_old_tls",
            "Old TLS versions allowed",
            Severity::Medium,
            "MASVS-NETWORK",
            "TLS 1.0 and 1.1 have known weaknesses and are retired by browsers and most servers.",
            "Require TLS 1.2 or later for these domains.",
            old,
        ));
    }
}

fn info_findings(info: &AppInfo, out: &mut Vec<Finding>) {
    let major = info
        .min_os
        .as_deref()
        .and_then(|v| v.split('.').next())
        .and_then(|m| m.trim().parse::<u32>().ok());
    if let Some(m) = major.filter(|&m| m < MIN_SUPPORTED_IOS) {
        out.push(finding(
            "old_min_ios",
            format!("Supports iOS {m}, which no longer gets security fixes"),
            Severity::Low,
            "MASVS-CODE",
            "Users on old iOS versions run without current security fixes, and the app may keep old code paths for them.",
            "Raise the deployment target to iOS 15 or later.",
            vec![info.min_os.clone().unwrap_or_default()],
        ));
    }
    if info.file_sharing && info.open_in_place {
        out.push(finding(
            "files_exposed",
            "The app's files are visible in the Files app",
            Severity::Low,
            "MASVS-STORAGE",
            "Everything in the app's Documents folder can be opened, copied or shared by anyone holding the unlocked phone.",
            "Keep private data outside Documents (e.g. Application Support), or turn off UIFileSharingEnabled.",
            vec![
                "UIFileSharingEnabled".to_string(),
                "LSSupportsOpeningDocumentsInPlace".to_string(),
            ],
        ));
    }
    if !info.url_schemes.is_empty() {
        out.push(finding(
            "url_schemes",
            "Custom URL schemes",
            Severity::Info,
            "MASVS-PLATFORM",
            "Any app can register the same scheme, so links to it can be intercepted; they must not carry sign-in codes.",
            "Use universal links for sign-in callbacks and anything sensitive.",
            info.url_schemes.iter().take(MAX_EVIDENCE).cloned().collect(),
        ));
    }
}

fn signing_findings(r: &IpaReport, now: i64, out: &mut Vec<Finding>) {
    if r.entitlements.as_ref().and_then(|e| e.get_task_allow) == Some(true) {
        out.push(finding(
            "debuggable",
            "Debugging is allowed (get-task-allow)",
            Severity::High,
            "MASVS-RESILIENCE",
            "A debugger can attach to the app and read or change its memory, including keys and user data.",
            "Development builds always allow this; upload the ad hoc or App Store export instead.",
            vec!["get-task-allow".to_string()],
        ));
    }
    let kind = distribution(r);
    out.push(finding(
        "distribution",
        format!("Distributed as {kind}"),
        Severity::Info,
        "MASVS-CODE",
        "How the app reaches devices: App Store builds pass Apple's review; development, ad hoc, enterprise and self-signed builds don't.",
        "Nothing to change; shown so you know which build this is.",
        r.profile
            .iter()
            .flat_map(|p| [p.team_name.clone(), p.team_id.clone(), p.name.clone()])
            .filter(|s| !s.is_empty())
            .collect(),
    ));
    if let Some(p) = &r.profile {
        if p.all_devices {
            out.push(finding(
                "enterprise_any_device",
                "Enterprise profile: installs on any device",
                Severity::Low,
                "MASVS-CODE",
                "Enterprise apps skip App Review and install on any device that trusts the team, so the app's origin needs vetting.",
                "Distribute through the App Store or Apple Business Manager where you can.",
                vec![p.team_name.clone()],
            ));
        }
        if p.expires.is_some_and(|e| e < now) {
            out.push(finding(
                "profile_expired",
                "The provisioning profile has expired",
                Severity::Medium,
                "MASVS-CODE",
                "iOS won't open the app once its profile expires, so this build no longer runs.",
                "Renew the profile in your Apple Developer account and re-sign the app.",
                vec![p.name.clone()],
            ));
        }
    }
    if !r.signed {
        out.push(finding(
            "unsigned",
            "The app is not signed",
            Severity::Info,
            "MASVS-CODE",
            "iPhones only install it after someone re-signs it, as sideloading stores do, so who built it can't be checked.",
            "Sign the app with your Apple Developer certificate.",
            vec![],
        ));
    }
}

fn binary_findings(r: &IpaReport, out: &mut Vec<Finding>) {
    let Some(b) = &r.binary else { return };
    let archs = |pick: fn(&super::ipa_analyzer::Slice) -> bool| -> Vec<String> {
        b.slices
            .iter()
            .filter(|s| pick(s))
            .map(|s| s.arch.clone())
            .collect()
    };
    let no_pie = archs(|s| !s.pie);
    if !no_pie.is_empty() {
        out.push(finding(
            "no_pie",
            "Built without PIE",
            Severity::Medium,
            "MASVS-CODE",
            "Code loads at a fixed address, which makes memory-corruption bugs much easier to exploit.",
            "Build with position-independent code (the Xcode default); remove any -no_pie linker flag.",
            no_pie,
        ));
    }
    let no_canary = archs(|s| !s.stack_protector);
    if !no_canary.is_empty() {
        out.push(finding(
            "no_stack_protection",
            "Built without stack protection",
            Severity::Low,
            "MASVS-CODE",
            "Stack buffer overflows in C or Objective-C code go undetected, making them easier to exploit.",
            "Build with -fstack-protector-all (the Xcode default) and remove -fno-stack-protector.",
            no_canary,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::apk_analyzer::tests::RELEASE_CERT;
    use crate::analyzers::ipa_analyzer::{
        AppInfo, Ats, BinaryInfo, Entitlements, IpaReport, Profile, Slice,
    };

    fn slice(arch: &str, pie: bool, canary: bool) -> Slice {
        Slice {
            arch: arch.to_string(),
            pie,
            stack_protector: canary,
        }
    }

    /// A signed, hardened build with nothing to report but its distribution.
    fn clean() -> IpaReport {
        IpaReport {
            info: Some(AppInfo {
                bundle_id: "dev.example.notes".into(),
                executable: "Notes".into(),
                min_os: Some("16.0".into()),
                ..Default::default()
            }),
            binary: Some(BinaryInfo {
                encrypted: false,
                code_signature: true,
                slices: vec![slice("arm64", true, true)],
            }),
            signed: true,
            ..Default::default()
        }
    }

    fn ids(a: &Audit) -> Vec<&'static str> {
        a.findings.iter().map(|f| f.id).collect()
    }

    fn with_ats(ats: Ats) -> IpaReport {
        let mut r = clean();
        r.info.as_mut().unwrap().ats = ats;
        r
    }

    fn profile(devices: usize, all: bool, expires: i64) -> Profile {
        Profile {
            team_name: "Example Ltd".into(),
            team_id: "ABCDE12345".into(),
            expires: Some(expires),
            devices,
            all_devices: all,
            certificates: vec![RELEASE_CERT.to_vec()],
            ..Default::default()
        }
    }

    const FUTURE: i64 = 4_000_000_000;

    #[test]
    fn clean_app_store_style_build_gets_an_a() {
        let a = audit(&clean());
        assert_eq!(ids(&a), vec!["distribution"]);
        assert_eq!((a.grade, a.score), (Some('A'), Some(100)));
        assert_eq!(a.findings[0].title, "Distributed as self-signed");
    }

    #[test]
    fn audit_says_ios() {
        let v = serde_json::to_value(audit(&clean())).unwrap();
        assert_eq!(v["platform"], "ios");
        assert!(v["network"].is_null());
    }

    #[test]
    fn ats_arbitrary_loads() {
        let a = audit(&with_ats(Ats {
            arbitrary_loads: true,
            ..Default::default()
        }));
        assert!(ids(&a).contains(&"ats_arbitrary_loads"));
        let f = a
            .findings
            .iter()
            .find(|f| f.id == "ats_arbitrary_loads")
            .unwrap();
        assert_eq!((f.severity, f.masvs), (Severity::Medium, "MASVS-NETWORK"));
    }

    #[test]
    fn arbitrary_loads_is_ignored_when_a_narrower_key_is_present_but_false() {
        let a = audit(&with_ats(Ats {
            arbitrary_loads: true,
            arbitrary_loads_overridden: true,
            ..Default::default()
        }));
        assert!(!ids(&a).contains(&"ats_arbitrary_loads"), "{:?}", ids(&a));
    }

    #[test]
    fn arbitrary_loads_is_ignored_when_a_narrower_key_is_set() {
        for narrower in 0..3 {
            let a = audit(&with_ats(Ats {
                arbitrary_loads: true,
                arbitrary_web: narrower == 0,
                arbitrary_media: narrower == 1,
                local_networking: narrower == 2,
                ..Default::default()
            }));
            assert!(!ids(&a).contains(&"ats_arbitrary_loads"), "{narrower}");
        }
    }

    #[test]
    fn ats_insecure_domains_skip_revocation_hosts() {
        let a = audit(&with_ats(Ats {
            insecure_domains: vec!["api.example.com".into(), "ocsp.apple.com".into()],
            ..Default::default()
        }));
        let f = a
            .findings
            .iter()
            .find(|f| f.id == "ats_insecure_domains")
            .unwrap();
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.evidence, vec!["api.example.com"]);
        // Only revocation hosts: nothing to report.
        let a = audit(&with_ats(Ats {
            insecure_domains: vec!["crl.apple.com".into()],
            ..Default::default()
        }));
        assert!(!ids(&a).contains(&"ats_insecure_domains"));
    }

    #[test]
    fn ats_web_media_loads() {
        let a = audit(&with_ats(Ats {
            arbitrary_web: true,
            ..Default::default()
        }));
        assert_eq!(ids(&a), vec!["ats_web_media_loads", "distribution"]);
    }

    #[test]
    fn ats_old_tls() {
        let a = audit(&with_ats(Ats {
            old_tls_domains: vec![
                ("a.example.com".into(), "TLSv1.0".into()),
                ("b.example.com".into(), "TLSv1.2".into()),
                ("c.example.com".into(), "TLSv1.1".into()),
            ],
            ..Default::default()
        }));
        let f = a.findings.iter().find(|f| f.id == "ats_old_tls").unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(
            f.evidence,
            vec!["a.example.com (TLSv1.0)", "c.example.com (TLSv1.1)"]
        );
    }

    #[test]
    fn debuggable() {
        let mut r = clean();
        r.entitlements = Some(Entitlements {
            get_task_allow: Some(true),
            ..Default::default()
        });
        let a = audit(&r);
        let f = a.findings.iter().find(|f| f.id == "debuggable").unwrap();
        assert_eq!((f.severity, f.masvs), (Severity::High, "MASVS-RESILIENCE"));
        assert!(f.fix.contains("ad hoc"), "{}", f.fix);
        assert_eq!(a.grade, Some('B'));
    }

    #[test]
    fn distribution_and_profile_findings() {
        let mut r = clean();
        r.profile = Some(profile(0, true, FUTURE));
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["enterprise_any_device", "distribution"]);
        assert_eq!(a.findings[1].title, "Distributed as enterprise");
        assert!(a.findings[1]
            .evidence
            .iter()
            .any(|e| e.contains("Example Ltd")));
        assert!(a.certificate.is_some());

        let mut r = clean();
        r.profile = Some(profile(2, false, 1_000));
        let a = audit(&r);
        let f = a
            .findings
            .iter()
            .find(|f| f.id == "profile_expired")
            .unwrap();
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn expired_profile_and_certificate_count_once() {
        // On iOS both mean "this build won't open", so it costs points once.
        let c = cert_info(RELEASE_CERT, &[], i64::MAX).unwrap();
        let mut findings = Vec::new();
        certificate_findings(&c, Platform::Ios, &mut findings);
        assert!(findings.iter().any(|f| f.id == "cert_expired"));
        let mut r = clean();
        r.profile = Some(profile(2, false, 1_000));
        let mut both = audit(&r).findings;
        both.extend(findings.clone());
        count_expiry_once(&mut both);
        let ids: Vec<_> = both.iter().map(|f| f.id).collect();
        assert!(
            ids.contains(&"profile_expired") && !ids.contains(&"cert_expired"),
            "{ids:?}"
        );
        // Without an expired profile the certificate finding stays.
        count_expiry_once(&mut findings);
        assert!(findings.iter().any(|f| f.id == "cert_expired"));
    }

    #[test]
    fn unsigned_is_info() {
        let mut r = clean();
        r.signed = false;
        let a = audit(&r);
        assert_eq!(ids(&a), vec!["distribution", "unsigned"]);
        assert_eq!(a.score, Some(100));
    }

    #[test]
    fn no_pie_names_the_architecture() {
        let mut r = clean();
        r.binary.as_mut().unwrap().slices =
            vec![slice("arm64", true, true), slice("armv7", false, true)];
        let a = audit(&r);
        let f = a.findings.iter().find(|f| f.id == "no_pie").unwrap();
        assert_eq!(
            (f.severity, f.evidence.clone()),
            (Severity::Medium, vec!["armv7".to_string()])
        );
    }

    #[test]
    fn no_stack_protection() {
        let mut r = clean();
        r.binary.as_mut().unwrap().slices = vec![slice("arm64", true, false)];
        let f = audit(&r)
            .findings
            .into_iter()
            .find(|f| f.id == "no_stack_protection")
            .unwrap();
        assert_eq!(
            (f.severity, f.evidence),
            (Severity::Low, vec!["arm64".to_string()])
        );
    }

    #[test]
    fn old_min_ios() {
        let mut r = clean();
        r.info.as_mut().unwrap().min_os = Some("12.4".into());
        assert!(ids(&audit(&r)).contains(&"old_min_ios"));
        r.info.as_mut().unwrap().min_os = Some("15.0".into());
        assert!(!ids(&audit(&r)).contains(&"old_min_ios"));
    }

    #[test]
    fn files_exposed_needs_both_keys() {
        let mut r = clean();
        r.info.as_mut().unwrap().file_sharing = true;
        assert!(!ids(&audit(&r)).contains(&"files_exposed"));
        r.info.as_mut().unwrap().open_in_place = true;
        let f = audit(&r)
            .findings
            .into_iter()
            .find(|f| f.id == "files_exposed")
            .unwrap();
        assert_eq!((f.severity, f.masvs), (Severity::Low, "MASVS-STORAGE"));
    }

    #[test]
    fn url_schemes_are_info() {
        let mut r = clean();
        r.info.as_mut().unwrap().url_schemes = vec!["notes".into()];
        let a = audit(&r);
        let f = a.findings.iter().find(|f| f.id == "url_schemes").unwrap();
        assert_eq!(
            (f.severity, f.evidence.clone()),
            (Severity::Info, vec!["notes".to_string()])
        );
        assert_eq!(a.score, Some(100));
    }

    #[test]
    fn trackers_and_privacy_manifest() {
        let mut r = clean();
        r.trackers.insert("AppsFlyer");
        let a = audit(&r);
        assert_eq!(
            ids(&a),
            vec!["trackers", "distribution", "privacy_manifest_missing"]
        );
        assert_eq!(a.trackers[0].category, "attribution");
        r.has_privacy_manifest = true;
        assert!(!ids(&audit(&r)).contains(&"privacy_manifest_missing"));
    }

    #[test]
    fn keys_use_ios_wording() {
        let key = format!("AKIA{}", "7".repeat(16));
        let mut r = clean();
        crate::analyzers::apk_audit_rules::find_credentials(
            key.as_bytes(),
            "executable",
            &mut r.credentials,
        );
        let a = audit(&r);
        let f = &a.findings[0];
        assert_eq!(
            (f.id, f.severity),
            ("hardcoded_credentials", Severity::High)
        );
        assert!(f.fix.contains("bundle id"), "{}", f.fix);
    }

    #[test]
    fn expired_certificate_speaks_ios() {
        let c = crate::analyzers::apk_audit::cert_info(RELEASE_CERT, &[], i64::MAX).unwrap();
        let mut out = Vec::new();
        certificate_findings(&c, Platform::Ios, &mut out);
        let f = out.iter().find(|f| f.id == "cert_expired").unwrap();
        assert!(
            !f.risk.contains("Android") && !f.fix.contains("APK"),
            "{f:?}"
        );
    }

    #[test]
    fn encrypted_app_lists_plist_findings_but_has_no_grade() {
        let mut r = with_ats(Ats {
            arbitrary_loads: true,
            ..Default::default()
        });
        r.binary.as_mut().unwrap().encrypted = true;
        let a = audit(&r);
        assert!(ids(&a).contains(&"ats_arbitrary_loads"));
        assert_eq!((a.grade, a.score), (None, None));
        assert_eq!(
            a.note,
            Some("This is an App Store copy, so Apple has encrypted its code. Code checks were skipped and the app wasn't graded. Upload the build from Xcode or your CI instead.")
        );
    }

    /// Grades every `.ipa` in `AUDIT_IPA_DIR`, for tuning on real apps:
    /// `AUDIT_IPA_DIR=/abs/dir cargo test --release -p analysis-engine --lib
    /// grade_real_ipas -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn grade_real_ipas() {
        let dir = std::env::var("AUDIT_IPA_DIR").expect("AUDIT_IPA_DIR");
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "ipa"))
            .collect();
        paths.sort();
        for path in paths {
            let r = crate::analyzers::ipa_analyzer::inspect(&std::fs::read(&path).unwrap());
            let a = audit(&r);
            println!(
                "{} {:?} {:?} {:?} errors={:?}",
                path.file_name().unwrap().to_string_lossy(),
                a.grade,
                a.score,
                ids(&a),
                r.errors
            );
        }
    }

    #[test]
    fn unreadable_info_plist_or_executable_is_not_graded() {
        let mut r = clean();
        r.info = None;
        let a = audit(&r);
        assert_eq!(a.grade, None);
        assert_eq!(
            a.note,
            Some("The app's Info.plist couldn't be read, so it wasn't graded.")
        );
        let mut r = clean();
        r.binary = None;
        let a = audit(&r);
        assert_eq!(a.grade, None);
        assert_eq!(
            a.note,
            Some("The app's executable couldn't be read, so it wasn't graded.")
        );
    }
}
