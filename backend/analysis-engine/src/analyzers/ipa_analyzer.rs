//! iOS apps (`.ipa`): reads Info.plist, the provisioning profile, the main
//! executable and the bundle's text resources for the security audit.
//!
//! Advisory: it describes how the app is built and never votes on malware.
//! See docs/superpowers/specs/2026-12-08-ios-security-audit-design.md.

use std::collections::{BTreeSet, HashMap};
use std::io::{Cursor, Read};

use chrono::Utc;
use serde::Serialize;
use uuid::Uuid;

use crate::models::analysis_result::{DetectionResult, EngineType, SeverityLevel, ThreatVerdict};

use super::apk_audit_rules::{find_credentials, find_ios_trackers, CredentialHit};

pub const ENGINE_NAME: &str = "iOS App Analyzer";

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// Most zip entries looked at.
const MAX_ENTRIES: usize = 50_000;
/// Largest Info.plist or provisioning profile read.
const MAX_PLIST_BYTES: u64 = 4 * 1024 * 1024;
/// Largest main executable read.
const MAX_EXECUTABLE_BYTES: u64 = 128 * 1024 * 1024;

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
    /// A narrower key is present (even as false), so iOS 10+ ignores
    /// NSAllowsArbitraryLoads.
    pub arbitrary_loads_overridden: bool,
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
pub struct BinaryInfo {
    /// App Store encryption (`cryptid` ≠ 0) on any architecture.
    pub encrypted: bool,
    /// Any architecture carries a code signature.
    pub code_signature: bool,
    pub slices: Vec<Slice>,
}

/// One architecture of the executable.
#[derive(Debug, Clone, Default)]
pub struct Slice {
    pub arch: String,
    pub pie: bool,
    pub stack_protector: bool,
}

/// Most architectures read from a universal binary; real apps have one to
/// three.
const MAX_SLICES: usize = 8;
const MH_PIE: u32 = 0x0020_0000;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;

fn arch_name(cputype: u32, cpusubtype: u32) -> String {
    match (cputype, cpusubtype & 0xff) {
        (0x0100_000c, 2) => "arm64e".to_string(),
        (0x0100_000c, _) => "arm64".to_string(),
        (12, 11) => "armv7s".to_string(),
        (12, _) => "armv7".to_string(),
        (0x0100_0007, _) => "x86_64".to_string(),
        (n, _) => format!("cpu {n}"),
    }
}

/// Hardening, encryption and signed entitlements of an executable, or why
/// it couldn't be read. Every architecture of a universal binary is checked.
pub fn read_executable(bytes: &[u8]) -> Result<(BinaryInfo, Option<Entitlements>), String> {
    use goblin::mach::Mach;
    let mut info = BinaryInfo::default();
    let mut ents = None;
    match Mach::parse(bytes).map_err(|e| e.to_string())? {
        Mach::Binary(m) => read_slice(&m, bytes, &mut info, &mut ents)?,
        Mach::Fat(multi) => {
            if multi.narches > MAX_SLICES {
                return Err(format!("{} architectures", multi.narches));
            }
            for arch in multi.iter_arches() {
                let arch = arch.map_err(|e| e.to_string())?;
                let data = bytes
                    .get(arch.offset as usize..)
                    .and_then(|d| d.get(..arch.size as usize))
                    .ok_or("architecture out of range")?;
                let m = goblin::mach::MachO::parse(data, 0).map_err(|e| e.to_string())?;
                read_slice(&m, data, &mut info, &mut ents)?;
            }
        }
    }
    if info.slices.is_empty() {
        return Err("no architectures".to_string());
    }
    Ok((info, ents))
}

fn read_slice(
    m: &goblin::mach::MachO,
    data: &[u8],
    info: &mut BinaryInfo,
    ents: &mut Option<Entitlements>,
) -> Result<(), String> {
    use goblin::mach::load_command::CommandVariant;
    for lc in &m.load_commands {
        match &lc.command {
            CommandVariant::EncryptionInfo32(c) => info.encrypted |= c.cryptid != 0,
            CommandVariant::EncryptionInfo64(c) => info.encrypted |= c.cryptid != 0,
            CommandVariant::CodeSignature(c) => {
                info.code_signature = true;
                let sig = data
                    .get(c.dataoff as usize..)
                    .and_then(|d| d.get(..c.datasize as usize))
                    .ok_or("code signature out of range")?;
                if ents.is_none() {
                    *ents = signed_entitlements(sig);
                }
            }
            _ => {}
        }
    }
    info.slices.push(Slice {
        arch: arch_name(m.header.cputype, m.header.cpusubtype),
        pie: m.header.flags & MH_PIE != 0,
        stack_protector: find(data, b"___stack_chk_guard", 0).is_some()
            || find(data, b"___stack_chk_fail", 0).is_some(),
    });
    Ok(())
}

/// The XML entitlements in a code signature's SuperBlob (big-endian).
fn signed_entitlements(sig: &[u8]) -> Option<Entitlements> {
    let be = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(sig.get(at..at + 4)?.try_into().ok()?))
    };
    if be(0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    for i in 0..be(8)?.min(32) as usize {
        let offset = be(12 + i * 8 + 4)? as usize;
        if be(offset)? != CSMAGIC_EMBEDDED_ENTITLEMENTS {
            continue;
        }
        let len = be(offset + 4)? as usize;
        let xml = sig.get(offset + 8..offset.checked_add(len)?)?;
        return parse_dict(xml).ok().map(|d| entitlements_from(&d));
    }
    None
}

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
    let mut signed_ents = None;
    let mut exe_bytes = Vec::new();
    if let Some(exe) = report.info.as_ref().map(|i| i.executable.clone()) {
        match read_entry(&mut archive, &format!("{root}{exe}"), MAX_EXECUTABLE_BYTES) {
            Ok(bytes) => exe_bytes = bytes,
            Err(e) => report.errors.push(format!("executable: {e}")),
        }
        if !exe_bytes.is_empty() {
            match read_executable(&exe_bytes) {
                Ok((binary, ents)) => {
                    report.signed |= binary.code_signature;
                    report.binary = Some(binary);
                    signed_ents = ents;
                }
                Err(e) => report.errors.push(format!("executable: {e}")),
            }
        }
    }
    // What the app was signed with wins; the profile only says what it may have.
    report.entitlements =
        signed_ents.or_else(|| report.profile.as_ref().and_then(|p| p.entitlements.clone()));

    find_credentials(&exe_bytes, "executable", &mut report.credentials);
    find_ios_trackers(&report.frameworks, &exe_bytes, &mut report.trackers);
    drop(exe_bytes);
    let mut resources: Vec<&String> = names
        .iter()
        .filter(|n| {
            n.strip_prefix(root.as_str())
                .is_some_and(|rest| TEXT_RESOURCES.iter().any(|ext| rest.ends_with(ext)))
        })
        .collect();
    // The app's own config files sit at the bundle root; localizations and
    // embedded frameworks are nested. Read the root first so the cap can't
    // be used up before them. The sort is stable, so ties keep zip order.
    resources.sort_by_key(|n| n.matches('/').count());
    resources.truncate(MAX_TEXT_RESOURCES);
    for name in resources {
        // Too large to be a config file: skipped, not an error.
        if let Ok(bytes) = read_entry(&mut archive, name, MAX_TEXT_RESOURCE_BYTES) {
            find_credentials(&bytes, &name[root.len()..], &mut report.credentials);
        }
    }
    report
}

/// Bundle files small enough and textual enough to hold a pasted key.
const TEXT_RESOURCES: &[&str] = &[".plist", ".json", ".strings", ".xcconfig"];
const MAX_TEXT_RESOURCES: usize = 200;
const MAX_TEXT_RESOURCE_BYTES: u64 = 1024 * 1024;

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
        arbitrary_loads_overridden: [
            "NSAllowsArbitraryLoadsInWebContent",
            "NSAllowsArbitraryLoadsForMedia",
            "NSAllowsLocalNetworking",
        ]
        .iter()
        .any(|k| d.contains_key(k)),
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

const ENGINE_VERSION: &str = "1.0.0";
const ADVISORY_REASON: &str = "Audits how the app is built; it doesn't vote on malware";

/// The iOS App Analyzer's result for `data`, or `None` when it isn't an
/// iOS app. Advisory: it never votes on the verdict.
pub fn analyze(data: &[u8]) -> Option<DetectionResult> {
    if !is_ipa(data) {
        return None;
    }
    let started = std::time::Instant::now();
    let report = std::panic::catch_unwind(|| inspect(data)).unwrap_or_else(|_| IpaReport {
        errors: vec!["app structure could not be parsed".to_string()],
        ..Default::default()
    });
    Some(detection(&report, started.elapsed().as_millis() as u64))
}

fn detection(r: &IpaReport, processing_time_ms: u64) -> DetectionResult {
    let mut metadata = HashMap::new();
    let mut put = |k: &str, v: serde_json::Value| {
        metadata.insert(k.to_string(), v);
    };
    put("advisory_verdict", serde_json::json!("unknown"));
    put("reason", serde_json::json!(ADVISORY_REASON));
    if let Some(i) = &r.info {
        put("bundleId", serde_json::json!(i.bundle_id));
        put("name", serde_json::json!(i.name));
        put("version", serde_json::json!(i.version));
        put("build", serde_json::json!(i.build));
        put("minimumOS", serde_json::json!(i.min_os));
    }
    put("distribution", serde_json::json!(distribution(r)));
    if let Some(p) = &r.profile {
        put("team", serde_json::json!(p.team_name));
    }
    put(
        "encrypted",
        serde_json::json!(r.binary.as_ref().is_some_and(|b| b.encrypted)),
    );
    put("frameworks", serde_json::json!(r.frameworks.len()));
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| super::ipa_audit::audit(r))) {
        Ok(audit) => put("audit", serde_json::json!(audit)),
        Err(_) => put(
            "auditError",
            serde_json::json!("the security audit could not finish"),
        ),
    }
    if !r.errors.is_empty() {
        put("parseErrors", serde_json::json!(r.errors));
    }
    DetectionResult {
        detection_id: Uuid::new_v4(),
        engine_name: ENGINE_NAME.to_string(),
        engine_version: ENGINE_VERSION.to_string(),
        engine_type: EngineType::Static,
        verdict: ThreatVerdict::Unknown,
        confidence: 0.0,
        severity: SeverityLevel::Info,
        categories: vec![],
        metadata,
        detected_at: Utc::now(),
        processing_time_ms: processing_time_ms.max(1),
        error_message: None,
    }
}

/// How the app is distributed, from its provisioning profile.
pub fn distribution(r: &IpaReport) -> &'static str {
    let Some(p) = &r.profile else {
        // App Store downloads carry no profile but are encrypted by Apple;
        // a readable signed build with no profile was signed by hand.
        let encrypted = r.binary.as_ref().is_some_and(|b| b.encrypted);
        return if encrypted {
            "App Store"
        } else if r.signed {
            "self-signed"
        } else {
            "unsigned"
        };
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
        assert_eq!(distribution(&r), "self-signed");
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
    fn signed_build_without_a_profile_is_not_called_app_store() {
        // ldid or re-signed sideload builds: a code signature, no profile,
        // readable code. Only Apple's encryption marks an App Store copy.
        let self_signed = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            (
                "Payload/Notes.app/Notes",
                &macho(true, true, 0, Some(DEBUG_ENTS)),
            ),
        ]));
        assert_eq!(distribution(&self_signed), "self-signed");
        let store = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            (
                "Payload/Notes.app/Notes",
                &macho(true, true, 1, Some(DEBUG_ENTS)),
            ),
        ]));
        assert_eq!(distribution(&store), "App Store");
    }

    #[test]
    fn narrower_ats_key_counts_when_present_even_if_false() {
        let mut d = app_info();
        d.insert(
            "NSAppTransportSecurity".into(),
            plist::Value::Dictionary(dict(vec![
                ("NSAllowsArbitraryLoads", plist::Value::Boolean(true)),
                (
                    "NSAllowsArbitraryLoadsInWebContent",
                    plist::Value::Boolean(false),
                ),
            ])),
        );
        let r = inspect(&ipa(&[(
            "Payload/Notes.app/Info.plist",
            &info_plist(d, false),
        )]));
        let ats = r.info.unwrap().ats;
        assert!(ats.arbitrary_loads && !ats.arbitrary_web);
        assert!(ats.arbitrary_loads_overridden);
    }

    #[test]
    fn root_config_files_are_scanned_before_nested_ones() {
        let key = format!("AKIA{}", "6".repeat(16));
        let names: Vec<String> = (0..250)
            .map(|i| format!("Payload/Notes.app/Frameworks/F{i:03}.framework/Info.plist"))
            .collect();
        let info = info_plist(app_info(), false);
        let mut entries: Vec<(&str, &[u8])> = vec![("Payload/Notes.app/Info.plist", &info)];
        let empty: &[u8] = b"{}";
        entries.extend(names.iter().map(|n| (n.as_str(), empty)));
        entries.push(("Payload/Notes.app/config.json", key.as_bytes()));
        let r = inspect(&ipa(&entries));
        assert_eq!(r.credentials.len(), 1, "{:?}", r.credentials);
        assert_eq!(r.credentials[0].location, "config.json");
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

    const ARM64: (u32, u32) = (0x0100_000c, 0);
    const ARMV7: (u32, u32) = (12, 9);

    /// A minimal arm64 executable.
    pub(crate) fn macho(pie: bool, canary: bool, cryptid: u32, ents: Option<&str>) -> Vec<u8> {
        macho_for(ARM64, pie, canary, cryptid, ents)
    }

    /// A minimal 64-bit Mach-O executable: a __TEXT segment, an encryption
    /// command, an optional code signature holding `ents` as entitlements,
    /// and the stack-protection symbol in its body when `canary`.
    fn macho_for(
        cpu: (u32, u32),
        pie: bool,
        canary: bool,
        cryptid: u32,
        ents: Option<&str>,
    ) -> Vec<u8> {
        let le = |v: u32| v.to_le_bytes();
        let mut cmds = Vec::new();
        // LC_SEGMENT_64 __TEXT
        cmds.extend(le(0x19));
        cmds.extend(le(72));
        cmds.extend(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        cmds.extend([0u8; 32]);
        cmds.extend([0u8; 16]);
        // LC_ENCRYPTION_INFO_64
        cmds.extend(le(0x2c));
        cmds.extend(le(24));
        cmds.extend(le(0x4000));
        cmds.extend(le(0x1000));
        cmds.extend(le(cryptid));
        cmds.extend(le(0));
        let ncmds = if ents.is_some() { 3 } else { 2 };
        let sizeofcmds = cmds.len() as u32 + if ents.is_some() { 16 } else { 0 };
        let mut body: Vec<u8> = Vec::new();
        body.extend(b"\0padding\0");
        if canary {
            body.extend(b"___stack_chk_guard\0");
        }
        let header_len = 32 + sizeofcmds as usize;
        let mut sig = Vec::new();
        if let Some(xml) = ents {
            let be = |v: u32| v.to_be_bytes();
            let blob_len = 8 + xml.len() as u32;
            sig.extend(be(0xfade_0cc0));
            sig.extend(be(20 + blob_len));
            sig.extend(be(1));
            sig.extend(be(5));
            sig.extend(be(20));
            sig.extend(be(0xfade_7171));
            sig.extend(be(blob_len));
            sig.extend(xml.as_bytes());
            // LC_CODE_SIGNATURE
            cmds.extend(le(0x1d));
            cmds.extend(le(16));
            cmds.extend(le((header_len + body.len()) as u32));
            cmds.extend(le(sig.len() as u32));
        }
        let mut out = Vec::new();
        out.extend(le(0xfeed_facf));
        out.extend(le(cpu.0));
        out.extend(le(cpu.1));
        out.extend(le(2)); // MH_EXECUTE
        out.extend(le(ncmds));
        out.extend(le(sizeofcmds));
        out.extend(le(if pie { 0x0020_0000 } else { 0 }));
        out.extend(le(0));
        out.extend(cmds);
        out.extend(body);
        out.extend(sig);
        out
    }

    /// A universal binary holding `slices` (each arm64 or armv7 by its header).
    fn fat(slices: &[Vec<u8>]) -> Vec<u8> {
        let be = |v: u32| v.to_be_bytes();
        let align = 0x4000usize;
        let mut out = Vec::new();
        out.extend(be(0xcafe_babe));
        out.extend(be(slices.len() as u32));
        let mut offset = align;
        for s in slices {
            out.extend(be(u32::from_le_bytes(s[4..8].try_into().unwrap())));
            out.extend(be(u32::from_le_bytes(s[8..12].try_into().unwrap())));
            out.extend(be(offset as u32));
            out.extend(be(s.len() as u32));
            out.extend(be(14));
            offset += s.len().div_ceil(align) * align;
        }
        for s in slices {
            out.resize(out.len().div_ceil(align) * align, 0);
            out.extend(s);
        }
        out
    }

    const DEBUG_ENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>get-task-allow</key><true/></dict></plist>"#;

    #[test]
    fn reads_hardening_and_encryption() {
        let (b, _) = read_executable(&macho(true, true, 0, None)).unwrap();
        assert!(!b.encrypted);
        assert_eq!(b.slices.len(), 1);
        assert_eq!(b.slices[0].arch, "arm64");
        assert!(b.slices[0].pie && b.slices[0].stack_protector);
        let (b, _) = read_executable(&macho(false, false, 1, None)).unwrap();
        assert!(b.encrypted);
        assert!(!b.slices[0].pie && !b.slices[0].stack_protector);
    }

    #[test]
    fn reads_entitlements_from_the_code_signature() {
        let (b, e) = read_executable(&macho(true, true, 0, Some(DEBUG_ENTS))).unwrap();
        assert!(b.code_signature);
        assert_eq!(e.unwrap().get_task_allow, Some(true));
    }

    #[test]
    fn fat_binary_checks_every_slice() {
        let bin = fat(&[
            macho(true, true, 0, None),
            macho_for(ARMV7, false, true, 0, None),
        ]);
        let (b, _) = read_executable(&bin).unwrap();
        let archs: Vec<_> = b.slices.iter().map(|s| (s.arch.as_str(), s.pie)).collect();
        assert_eq!(archs, vec![("arm64", true), ("armv7", false)]);
    }

    #[test]
    fn damaged_binary_and_profile_do_not_panic() {
        let good = macho(true, true, 0, Some(DEBUG_ENTS));
        assert!(read_executable(&good[..20]).is_err());
        // The code signature's offset points past the end.
        let mut bad_sig = good.clone();
        let at = bad_sig
            .windows(4)
            .position(|w| w == 0x1du32.to_le_bytes())
            .unwrap();
        bad_sig[at + 8..at + 12].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        assert!(read_executable(&bad_sig).is_err());
        // A universal header claiming 1000 slices.
        let mut many = fat(&[macho(true, true, 0, None)]);
        many[4..8].copy_from_slice(&1000u32.to_be_bytes());
        assert!(read_executable(&many).is_err());
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            ("Payload/Notes.app/Notes", b"abc"),
            (
                "Payload/Notes.app/embedded.mobileprovision",
                b"no plist here",
            ),
        ]));
        assert!(r.binary.is_none());
        assert!(r.info.is_some());
        assert_eq!(r.errors.len(), 2, "{:?}", r.errors);
    }

    #[test]
    fn profile_entitlements_are_the_fallback() {
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            ("Payload/Notes.app/Notes", &macho(true, true, 0, None)),
            (
                "Payload/Notes.app/embedded.mobileprovision",
                &profile(profile_dict(2, false, true)),
            ),
        ]));
        assert!(r.binary.is_some());
        assert!(!r.signed);
        assert_eq!(r.entitlements.unwrap().get_task_allow, Some(true));
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            (
                "Payload/Notes.app/Notes",
                &macho(true, true, 0, Some(DEBUG_ENTS)),
            ),
        ]));
        assert!(r.signed);
        assert_eq!(r.entitlements.unwrap().get_task_allow, Some(true));
    }

    #[test]
    fn finds_trackers_by_framework_and_class_name() {
        let mut exe = macho(true, true, 0, None);
        exe.extend(b"\0GADMobileAds\0Branch\0");
        let fw: &[u8] = b"framework binary";
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            ("Payload/Notes.app/Notes", &exe),
            (
                "Payload/Notes.app/Frameworks/FirebaseAnalytics.framework/FirebaseAnalytics",
                fw,
            ),
        ]));
        assert_eq!(r.frameworks, vec!["FirebaseAnalytics"]);
        let found: Vec<_> = r.trackers.iter().copied().collect();
        assert_eq!(found, vec!["Google AdMob", "Google Firebase Analytics"]);
    }

    #[test]
    fn finds_keys_in_the_executable_and_text_resources() {
        // Built at run time so no key-shaped text sits in the source.
        let one = format!("AKIA{}", "7".repeat(16));
        let two = format!("AKIA{}", "8".repeat(16));
        let mut exe = macho(true, true, 0, None);
        exe.extend(format!("\0{one}\0").as_bytes());
        let json = format!("{{\"k\": \"{two}\"}}");
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            ("Payload/Notes.app/Notes", &exe),
            ("Payload/Notes.app/config.json", json.as_bytes()),
        ]));
        let hits: Vec<_> = r
            .credentials
            .iter()
            .map(|h| (h.kind, h.location.as_str(), h.preview.as_str()))
            .collect();
        assert_eq!(
            hits,
            vec![
                ("aws_access_key", "executable", "AKIA…"),
                ("aws_access_key", "config.json", "AKIA…")
            ]
        );
    }

    #[test]
    fn google_service_plist_key_is_info() {
        let key = format!("AIza{}", "Sy0123456789abcdefghijklmnopqrstuvw");
        let r = inspect(&ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            (
                "Payload/Notes.app/GoogleService-Info.plist",
                format!("<string>{key}</string>").as_bytes(),
            ),
        ]));
        assert_eq!(r.credentials.len(), 1);
        assert_eq!(r.credentials[0].kind, "google_api_key");
        assert_eq!(r.credentials[0].location, "GoogleService-Info.plist");
    }

    /// A debuggable development build with a tracker: plenty for the audit
    /// to say, nothing that makes it malware.
    pub(crate) fn debug_build() -> Vec<u8> {
        let mut exe = macho(true, true, 0, Some(DEBUG_ENTS));
        exe.extend(b"\0GADMobileAds\0");
        ipa(&[
            (
                "Payload/Notes.app/Info.plist",
                &info_plist(app_info(), false),
            ),
            ("Payload/Notes.app/Notes", &exe),
            (
                "Payload/Notes.app/embedded.mobileprovision",
                &profile(profile_dict(2, false, true)),
            ),
        ])
    }

    #[test]
    fn ipa_engine_is_advisory_and_carries_the_audit() {
        let d = analyze(&debug_build()).expect("an iOS app");
        assert_eq!(d.engine_name, ENGINE_NAME);
        assert_eq!(
            d.non_vote().map(|(k, _)| k),
            Some(crate::models::analysis_result::NonVoteKind::Advisory)
        );
        let ids: Vec<&str> = d.metadata["audit"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"debuggable"), "{ids:?}");
        assert_eq!(d.metadata["bundleId"], "dev.example.notes");
        assert_eq!(d.metadata["distribution"], "development");
    }

    #[test]
    fn not_an_ipa_gives_no_result() {
        assert!(analyze(&apk(b"manifest", b"", &[])).is_none());
        assert!(analyze(b"%PDF-1.4\n%%EOF").is_none());
    }

    #[test]
    fn text_resource_caps_hold() {
        let key = format!("AKIA{}", "9".repeat(16));
        let names: Vec<String> = (0..250)
            .map(|i| format!("Payload/Notes.app/r{i:03}.json"))
            .collect();
        let info = info_plist(app_info(), false);
        let mut entries: Vec<(&str, &[u8])> = vec![("Payload/Notes.app/Info.plist", &info)];
        let empty: &[u8] = b"{}";
        entries.extend(names.iter().map(|n| (n.as_str(), empty)));
        // Past the 200-file cap: never read.
        entries.push(("Payload/Notes.app/zz-late.json", key.as_bytes()));
        let mut big = vec![b' '; 2 * 1024 * 1024];
        big[..20].copy_from_slice(key.as_bytes());
        entries.insert(1, ("Payload/Notes.app/big.json", &big));
        let r = inspect(&ipa(&entries));
        assert!(r.credentials.is_empty(), "{:?}", r.credentials);
        assert!(
            r.errors.iter().all(|e| !e.contains("json")),
            "{:?}",
            r.errors
        );
    }
}
