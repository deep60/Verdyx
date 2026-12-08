//! iOS apps (`.ipa`): reads Info.plist, the provisioning profile, the main
//! executable and the bundle's text resources for the security audit.
//!
//! Advisory: it describes how the app is built and never votes on malware.
//! See docs/superpowers/specs/2026-12-08-ios-security-audit-design.md.

use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use serde::Serialize;

use super::apk_audit_rules::CredentialHit;

pub const ENGINE_NAME: &str = "iOS App Analyzer";

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// Most zip entries looked at.
const MAX_ENTRIES: usize = 50_000;
/// Largest Info.plist or provisioning profile read.
const MAX_PLIST_BYTES: u64 = 4 * 1024 * 1024;

/// What the security audit needs from an iOS app.
#[derive(Debug, Clone, Default)]
pub struct IpaReport {
    pub info: Option<AppInfo>,
    pub profile: Option<Profile>,
    pub entitlements: Option<Entitlements>,
    pub binary: Option<BinaryInfo>,
    pub signed: bool,
    pub has_privacy_manifest: bool,
    /// Names of the bundled frameworks, without `.framework`.
    pub frameworks: Vec<String>,
    pub credentials: Vec<CredentialHit>,
    pub trackers: BTreeSet<&'static str>,
    pub errors: Vec<String>,
}

/// The app's Info.plist.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub build: String,
    /// `CFBundleExecutable`: the main executable's file name.
    pub executable: String,
    pub min_os: Option<String>,
    pub ats: Ats,
    pub url_schemes: Vec<String>,
    /// `UIFileSharingEnabled`.
    pub file_sharing: bool,
    /// `LSSupportsOpeningDocumentsInPlace`.
    pub open_in_place: bool,
}

/// App Transport Security exceptions.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ats {
    pub arbitrary_loads: bool,
    pub arbitrary_web: bool,
    pub arbitrary_media: bool,
    pub local_networking: bool,
    /// Domains allowed over plain HTTP.
    pub insecure_domains: Vec<String>,
    /// Domains with their own minimum TLS version, and that version.
    pub old_tls_domains: Vec<(String, String)>,
}

/// `embedded.mobileprovision`.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    pub name: String,
    pub team_name: String,
    pub team_id: String,
    /// Unix seconds.
    pub expires: Option<i64>,
    pub devices: usize,
    pub all_devices: bool,
    pub entitlements: Option<Entitlements>,
    /// DER certificates the profile allows to sign.
    pub certificates: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entitlements {
    pub get_task_allow: Option<bool>,
    pub aps_environment: Option<String>,
}

/// The main executable.
#[derive(Debug, Clone, Default)]
pub struct BinaryInfo {}

/// `Payload/<Name>.app/` when `name` is that app's own Info.plist. Plists
/// of extensions and Watch apps sit deeper and don't count.
fn app_root(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("Payload/")?;
    let (dir, file) = rest.split_once('/')?;
    (dir.ends_with(".app") && file == "Info.plist")
        .then(|| &name[.."Payload/".len() + dir.len() + 1])
}

/// True when `data` is a zip holding a `Payload/<Name>.app/Info.plist`.
pub fn is_ipa(data: &[u8]) -> bool {
    if !data.starts_with(ZIP_MAGIC) {
        return false;
    }
    let Ok(archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        return false;
    };
    let found = archive
        .file_names()
        .any(|n| n.is_ok_and(|n| app_root(&n).is_some()));
    found
}

pub fn inspect(data: &[u8]) -> IpaReport {
    let mut report = IpaReport::default();
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        report.errors.push("not a readable zip".to_string());
        return report;
    };
    let names: Vec<String> = (0..archive.len().min(MAX_ENTRIES))
        .filter_map(|i| archive.name_for_index(i)?.ok().map(|n| n.to_string()))
        .collect();
    let Some(root) = names.iter().find_map(|n| app_root(n)).map(str::to_string) else {
        report.errors.push("no app folder in Payload/".to_string());
        return report;
    };

    match read_entry(&mut archive, &format!("{root}Info.plist"), MAX_PLIST_BYTES)
        .and_then(|b| parse_info(&b))
    {
        Ok(info) => report.info = Some(info),
        Err(e) => report.errors.push(format!("Info.plist: {e}")),
    }
    let profile_name = format!("{root}embedded.mobileprovision");
    if names.contains(&profile_name) {
        match read_entry(&mut archive, &profile_name, MAX_PLIST_BYTES)
            .and_then(|b| parse_profile(&b))
        {
            Ok(p) => report.profile = Some(p),
            Err(e) => report.errors.push(format!("provisioning profile: {e}")),
        }
    }
    report.signed = names.contains(&format!("{root}_CodeSignature/CodeResources"));
    report.has_privacy_manifest = names.contains(&format!("{root}PrivacyInfo.xcprivacy"));
    let frameworks_dir = format!("{root}Frameworks/");
    let frameworks: BTreeSet<String> = names
        .iter()
        .filter_map(|n| n.strip_prefix(&frameworks_dir))
        .filter_map(|rest| rest.split('/').next())
        .filter_map(|dir| dir.strip_suffix(".framework"))
        .map(str::to_string)
        .collect();
    report.frameworks = frameworks.into_iter().collect();
    report.entitlements = report.profile.as_ref().and_then(|p| p.entitlements.clone());
    report
}

/// The whole entry `name`, or why not.
fn read_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    name: &str,
    cap: u64,
) -> Result<Vec<u8>, String> {
    let entry = archive.by_name(name).map_err(|e| e.to_string())?;
    if entry.size() > cap {
        return Err(format!("larger than {cap} bytes"));
    }
    let mut buf = Vec::new();
    entry
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

fn parse_dict(bytes: &[u8]) -> Result<plist::Dictionary, String> {
    match plist::Value::from_reader(Cursor::new(bytes)).map_err(|e| e.to_string())? {
        plist::Value::Dictionary(d) => Ok(d),
        _ => Err("not a dictionary".to_string()),
    }
}

fn string(d: &plist::Dictionary, key: &str) -> String {
    d.get(key)
        .and_then(|v| v.as_string())
        .unwrap_or_default()
        .to_string()
}

fn boolean(d: &plist::Dictionary, key: &str) -> bool {
    d.get(key).and_then(|v| v.as_boolean()).unwrap_or(false)
}

fn parse_info(bytes: &[u8]) -> Result<AppInfo, String> {
    let d = parse_dict(bytes)?;
    let url_schemes = d
        .get("CFBundleURLTypes")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_dictionary())
        .filter_map(|t| t.get("CFBundleURLSchemes").and_then(|v| v.as_array()))
        .flatten()
        .filter_map(|v| v.as_string())
        .map(str::to_string)
        .collect();
    Ok(AppInfo {
        bundle_id: string(&d, "CFBundleIdentifier"),
        name: string(&d, "CFBundleName"),
        version: string(&d, "CFBundleShortVersionString"),
        build: string(&d, "CFBundleVersion"),
        executable: string(&d, "CFBundleExecutable"),
        min_os: d
            .get("MinimumOSVersion")
            .and_then(|v| v.as_string())
            .map(str::to_string),
        ats: d
            .get("NSAppTransportSecurity")
            .and_then(|v| v.as_dictionary())
            .map(parse_ats)
            .unwrap_or_default(),
        url_schemes,
        file_sharing: boolean(&d, "UIFileSharingEnabled"),
        open_in_place: boolean(&d, "LSSupportsOpeningDocumentsInPlace"),
    })
}

fn parse_ats(d: &plist::Dictionary) -> Ats {
    let mut ats = Ats {
        arbitrary_loads: boolean(d, "NSAllowsArbitraryLoads"),
        arbitrary_web: boolean(d, "NSAllowsArbitraryLoadsInWebContent"),
        arbitrary_media: boolean(d, "NSAllowsArbitraryLoadsForMedia"),
        local_networking: boolean(d, "NSAllowsLocalNetworking"),
        ..Default::default()
    };
    let domains = d.get("NSExceptionDomains").and_then(|v| v.as_dictionary());
    for (domain, v) in domains.into_iter().flatten() {
        let Some(e) = v.as_dictionary() else { continue };
        if boolean(e, "NSExceptionAllowsInsecureHTTPLoads")
            || boolean(e, "NSTemporaryExceptionAllowsInsecureHTTPLoads")
        {
            ats.insecure_domains.push(domain.clone());
        }
        let tls = e
            .get("NSExceptionMinimumTLSVersion")
            .or_else(|| e.get("NSTemporaryExceptionMinimumTLSVersion"))
            .and_then(|v| v.as_string());
        if let Some(tls) = tls {
            ats.old_tls_domains.push((domain.clone(), tls.to_string()));
        }
    }
    ats.insecure_domains.sort();
    ats.old_tls_domains.sort();
    ats
}

pub(crate) fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// The profile is a CMS envelope around an XML plist. The signature is not
/// checked: the profile is read only to describe the app.
fn parse_profile(bytes: &[u8]) -> Result<Profile, String> {
    let start = find(bytes, b"<?xml", 0).ok_or("no plist inside")?;
    let end = find(bytes, b"</plist>", start).ok_or("no plist inside")? + b"</plist>".len();
    let d = parse_dict(&bytes[start..end])?;
    Ok(Profile {
        name: string(&d, "Name"),
        team_name: string(&d, "TeamName"),
        team_id: d
            .get("TeamIdentifier")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string())
            .unwrap_or_default()
            .to_string(),
        expires: d.get("ExpirationDate").and_then(|v| v.as_date()).map(|t| {
            let t: std::time::SystemTime = t.into();
            match t.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(e) => -(e.duration().as_secs() as i64),
            }
        }),
        devices: d
            .get("ProvisionedDevices")
            .and_then(|v| v.as_array())
            .map_or(0, |a| a.len()),
        all_devices: boolean(&d, "ProvisionsAllDevices"),
        entitlements: d
            .get("Entitlements")
            .and_then(|v| v.as_dictionary())
            .map(entitlements_from),
        certificates: d
            .get("DeveloperCertificates")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_data())
            .map(<[u8]>::to_vec)
            .collect(),
    })
}

pub(crate) fn entitlements_from(d: &plist::Dictionary) -> Entitlements {
    Entitlements {
        get_task_allow: d.get("get-task-allow").and_then(|v| v.as_boolean()),
        aps_environment: d
            .get("aps-environment")
            .and_then(|v| v.as_string())
            .map(str::to_string),
    }
}

/// How the app is distributed, from its provisioning profile.
pub fn distribution(r: &IpaReport) -> &'static str {
    let Some(p) = &r.profile else {
        return if r.signed { "App Store" } else { "unsigned" };
    };
    let debug = p.entitlements.as_ref().and_then(|e| e.get_task_allow) == Some(true);
    if p.all_devices {
        "enterprise"
    } else if p.devices > 0 && debug {
        "development"
    } else if p.devices > 0 {
        "ad hoc"
    } else {
        "App Store"
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    use crate::analyzers::apk_analyzer::tests::{apk, RELEASE_CERT};

    /// A stored (uncompressed) zip with these entries.
    pub(crate) fn ipa(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    pub(crate) fn info_plist(d: plist::Dictionary, binary: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let v = plist::Value::Dictionary(d);
        if binary {
            v.to_writer_binary(&mut out).unwrap();
        } else {
            v.to_writer_xml(&mut out).unwrap();
        }
        out
    }

    /// An XML plist wrapped in bytes standing in for the CMS signature.
    pub(crate) fn profile(d: plist::Dictionary) -> Vec<u8> {
        let mut out = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02".to_vec();
        out.extend(info_plist(d, false));
        out.extend(b"\x00\x00\xa0\x82signature");
        out
    }

    pub(crate) fn dict(pairs: Vec<(&str, plist::Value)>) -> plist::Dictionary {
        pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }

    pub(crate) fn s(v: &str) -> plist::Value {
        plist::Value::String(v.to_string())
    }

    pub(crate) fn app_info() -> plist::Dictionary {
        dict(vec![
            ("CFBundleIdentifier", s("dev.example.notes")),
            ("CFBundleName", s("Notes")),
            ("CFBundleShortVersionString", s("2.1")),
            ("CFBundleVersion", s("45")),
            ("CFBundleExecutable", s("Notes")),
            ("MinimumOSVersion", s("14.0")),
            (
                "CFBundleURLTypes",
                plist::Value::Array(vec![plist::Value::Dictionary(dict(vec![(
                    "CFBundleURLSchemes",
                    plist::Value::Array(vec![s("myapp")]),
                )]))]),
            ),
            (
                "NSAppTransportSecurity",
                plist::Value::Dictionary(dict(vec![
                    ("NSAllowsArbitraryLoads", plist::Value::Boolean(true)),
                    (
                        "NSExceptionDomains",
                        plist::Value::Dictionary(dict(vec![
                            (
                                "old.example.com",
                                plist::Value::Dictionary(dict(vec![(
                                    "NSExceptionMinimumTLSVersion",
                                    s("TLSv1.0"),
                                )])),
                            ),
                            (
                                "plain.example.com",
                                plist::Value::Dictionary(dict(vec![(
                                    "NSExceptionAllowsInsecureHTTPLoads",
                                    plist::Value::Boolean(true),
                                )])),
                            ),
                        ])),
                    ),
                ])),
            ),
        ])
    }

    fn profile_dict(devices: usize, all: bool, debug: bool) -> plist::Dictionary {
        let mut d = dict(vec![
            ("Name", s("Notes Dev")),
            ("TeamName", s("Example Ltd")),
            ("TeamIdentifier", plist::Value::Array(vec![s("ABCDE12345")])),
            (
                "ExpirationDate",
                plist::Value::Date(
                    (std::time::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000)).into(),
                ),
            ),
            (
                "Entitlements",
                plist::Value::Dictionary(dict(vec![(
                    "get-task-allow",
                    plist::Value::Boolean(debug),
                )])),
            ),
            (
                "DeveloperCertificates",
                plist::Value::Array(vec![plist::Value::Data(RELEASE_CERT.to_vec())]),
            ),
        ]);
        if devices > 0 {
            d.insert(
                "ProvisionedDevices".into(),
                plist::Value::Array((0..devices).map(|i| s(&format!("udid{i}"))).collect()),
            );
        }
        if all {
            d.insert("ProvisionsAllDevices".into(), plist::Value::Boolean(true));
        }
        d
    }

    #[test]
    fn reads_info_plist_in_xml_and_binary() {
        for binary in [false, true] {
            let data = ipa(&[(
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), binary),
            )]);
            assert!(is_ipa(&data));
            let r = inspect(&data);
            let i = r.info.expect("info");
            assert_eq!(i.bundle_id, "dev.example.notes");
            assert_eq!((i.version.as_str(), i.build.as_str()), ("2.1", "45"));
            assert_eq!(i.executable, "Notes");
            assert_eq!(i.min_os.as_deref(), Some("14.0"));
            assert_eq!(i.url_schemes, vec!["myapp"]);
            assert!(i.ats.arbitrary_loads);
            assert_eq!(i.ats.insecure_domains, vec!["plain.example.com"]);
            assert_eq!(
                i.ats.old_tls_domains,
                vec![("old.example.com".to_string(), "TLSv1.0".to_string())]
            );
        }
    }

    #[test]
    fn nested_extension_plist_is_not_the_apps() {
        let mut ext = app_info();
        ext.insert("CFBundleIdentifier".into(), s("dev.example.notes.widget"));
        let ext = info_plist(ext, false);
        assert!(!is_ipa(&ipa(&[(
            "Payload/Notes.app/PlugIns/W.appex/Info.plist",
            &ext
        )])));
        let both = ipa(&[
            ("Payload/Notes.app/PlugIns/W.appex/Info.plist", &ext),
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
        ]);
        assert_eq!(inspect(&both).info.unwrap().bundle_id, "dev.example.notes");
    }

    #[test]
    fn reads_the_provisioning_profile() {
        let data = ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            (
                "Payload/Notes.app/embedded.mobileprovision",
                &profile(profile_dict(3, false, true)),
            ),
        ]);
        let p = inspect(&data).profile.expect("profile");
        assert_eq!(p.team_name, "Example Ltd");
        assert_eq!(p.team_id, "ABCDE12345");
        assert_eq!(p.expires, Some(2_000_000_000));
        assert_eq!((p.devices, p.all_devices), (3, false));
        assert_eq!(p.entitlements.unwrap().get_task_allow, Some(true));
        assert_eq!(p.certificates, vec![RELEASE_CERT.to_vec()]);
    }

    #[test]
    fn distribution_types() {
        let mut r = IpaReport::default();
        assert_eq!(distribution(&r), "unsigned");
        r.signed = true;
        assert_eq!(distribution(&r), "App Store");
        let with = |devices, all, debug| {
            let data = ipa(&[
                (
                    "Payload/Notes.app/Info.plist",
                    &info_plist(app_info(), false),
                ),
                (
                    "Payload/Notes.app/embedded.mobileprovision",
                    &profile(profile_dict(devices, all, debug)),
                ),
            ]);
            distribution(&inspect(&data))
        };
        assert_eq!(with(0, true, false), "enterprise");
        assert_eq!(with(2, false, true), "development");
        assert_eq!(with(2, false, false), "ad hoc");
        assert_eq!(with(0, false, false), "App Store");
    }

    #[test]
    fn apk_is_not_an_ipa_and_ipa_is_not_an_apk() {
        let a = apk(b"manifest", b"", &[]);
        assert!(!is_ipa(&a));
        let i = ipa(&[(
            "Payload/Notes.app/Info.plist",
            &info_plist(app_info(), false),
        )]);
        assert!(!crate::analyzers::apk_analyzer::is_apk(&i));
    }

    #[test]
    fn unreadable_info_plist_is_recorded() {
        let r = inspect(&ipa(&[("Payload/Notes.app/Info.plist", b"not a plist")]));
        assert!(r.info.is_none());
        assert!(!r.errors.is_empty());
    }
}
