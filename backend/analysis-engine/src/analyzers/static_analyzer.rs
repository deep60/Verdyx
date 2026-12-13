use anyhow::{anyhow, Result};
use chrono::Utc;
use goblin::elf::Elf;
use goblin::pe::section_table::{SectionTable, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE};
use goblin::pe::PE;
use goblin::Object;
use lazy_static::lazy_static;
use regex::bytes::Regex as ByteRegex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::borrow::Cow;
use std::collections::HashMap;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::models::analysis_result::{
    DetectionResult, EngineType, SeverityLevel, ThreatCategory, ThreatVerdict,
};

/// Whole-file entropy above which a Windows program counts as packed.
/// Ordinary programs mix code, tables and resources and stay below it: in the
/// benchmark's clean set the highest was 7.24 (PuTTY, libiconv); the packed
/// malware flagged on entropy alone was 7.38 and up.
const PE_WHOLE_FILE_PACKED: f64 = 7.3;

/// File type enumeration based on magic bytes and headers
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
pub enum FileType {
    PE,      // Windows Portable Executable
    ELF,     // Linux Executable and Linkable Format
    MachO,   // macOS Mach-O
    PDF,     // Portable Document Format
    Office,  // Microsoft Office documents
    Archive, // ZIP, RAR, etc.
    Script,  // JavaScript, PowerShell, etc.
    Image,   // JPEG, PNG, etc.
    Unknown,
}

/// PE (Portable Executable) specific analysis data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PEAnalysis {
    pub machine_type: String,
    pub timestamp: Option<u32>,
    pub entry_point: u32,
    pub sections: Vec<PESection>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub resources: Vec<String>,
    pub is_packed: bool,
    /// Why `is_packed` is set, for the report.
    pub packing_reason: Option<String>,
    /// Ordinary data sections (.rsrc, .rdata, ...) with high entropy. Weak
    /// evidence: they usually hold compressed images or lookup tables.
    pub high_entropy_data_sections: Vec<String>,
    pub is_signed: bool,
    /// Whole-file entropy, not counting embedded PNG images.
    pub entropy: f64,
    pub suspicious_imports: Vec<String>,
    pub packer_signatures: Vec<String>,
}

/// ELF dynamic imports and packing signals. Goblin already detects ELF;
/// this records the symbols a technique mapping can cite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfAnalysis {
    pub class: String,
    pub entry_point: u64,
    pub is_lib: bool,
    pub libraries: Vec<String>,
    pub imports: Vec<String>,
    pub suspicious_imports: Vec<String>,
    pub entropy: f64,
    pub is_packed: bool,
    pub interpreter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PESection {
    pub name: String,
    pub virtual_address: u32,
    pub size: u32,
    pub characteristics: u32,
    /// Entropy of the section, not counting embedded PNG images.
    pub entropy: f64,
    pub is_executable: bool,
    pub is_suspicious: bool,
}

/// String analysis results
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringAnalysis {
    pub suspicious_strings: Vec<SuspiciousString>,
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub email_addresses: Vec<String>,
    pub file_paths: Vec<String>,
    pub registry_keys: Vec<String>,
    pub crypto_indicators: Vec<String>,
    pub bitcoin_addresses: Vec<String>,
    pub ethereum_addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousString {
    pub content: String,
    pub category: StringCategory,
    pub confidence: f64,
    pub offset: usize,
    pub severity: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StringCategory {
    Malware,
    Vulnerability,
    Cryptographic,
    Network,
    SystemCall,
    Obfuscation,
    AntiAnalysis,
    ProcessInjection,
    Keylogging,
    Ransomware,
    CredentialTheft,
    CryptoMining,
    C2Communication,
}

/// Entropy analysis for detecting packed/encrypted content
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyAnalysis {
    pub overall_entropy: f64,
    pub section_entropies: HashMap<String, f64>,
    pub high_entropy_regions: Vec<EntropyRegion>,
    pub is_likely_packed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyRegion {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
}

/// Configuration for static analyzer
#[derive(Debug, Clone)]
pub struct StaticAnalyzerConfig {
    pub max_file_size: usize,
    pub max_string_length: usize,
    pub entropy_threshold: f64,
    pub enable_pe_analysis: bool,
    pub enable_string_analysis: bool,
    pub enable_entropy_analysis: bool,
    pub suspicious_string_threshold: f64,
    pub min_string_length: usize,
    pub entropy_window_size: usize,
}

impl Default for StaticAnalyzerConfig {
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024, // 100MB
            max_string_length: 1000,
            entropy_threshold: 7.0,
            enable_pe_analysis: true,
            enable_string_analysis: true,
            enable_entropy_analysis: true,
            suspicious_string_threshold: 0.7,
            min_string_length: 8,
            entropy_window_size: 1024,
        }
    }
}

/// Most matches the string scan keeps per list. A large JSON or data file
/// can hold millions of matches ("md5", "des", bare numbers that look like
/// IP addresses), and keeping them all cost minutes and memory. Scoring only
/// asks whether a list is empty or holds two different names.
const MAX_FOUND: usize = 200;

/// A string-scan regex that runs on raw bytes, with ASCII meanings for `\b`,
/// `\s` and case-insensitivity. Unicode word boundaries stop the regex
/// crate's fast engine on the first non-ASCII byte, which made the scan of a
/// large program or app crawl. Every pattern here is ASCII.
fn ascii_regex(pattern: &str) -> ByteRegex {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("static analyzer pattern compiles")
}

/// Distinct matches of `re` in `data`, as text, at most `MAX_FOUND`.
fn distinct_matches(re: &ByteRegex, data: &[u8]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(data) {
        if seen.insert(m.as_bytes()) {
            out.push(String::from_utf8_lossy(m.as_bytes()).into_owned());
            if out.len() == MAX_FOUND {
                break;
            }
        }
    }
    out
}

// Lazy-loaded regex patterns for string analysis
lazy_static! {
    static ref URL_REGEX: ByteRegex = ascii_regex(r"https?://\S+");
    static ref IP_REGEX: ByteRegex = ascii_regex(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b");
    static ref IP_URL_REGEX: Regex = Regex::new(r"https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}").unwrap();
    static ref EMAIL_REGEX: ByteRegex = ascii_regex(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b");
    static ref REGISTRY_REGEX: ByteRegex = ascii_regex(r"HKEY_[A-Z_]+\\[^\\]+(?:\\[^\\]+)*");
    static ref CRYPTO_REGEX: ByteRegex = ascii_regex(r"(?i)(aes|des|rsa|md5|sha\d+|base64|encrypt|decrypt|cipher)");
    static ref BITCOIN_REGEX: ByteRegex = ascii_regex(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b");
    static ref ETHEREUM_REGEX: ByteRegex = ascii_regex(r"\b0x[a-fA-F0-9]{40}\b");
    static ref FILE_PATH_REGEX: ByteRegex = ascii_regex(r#"[A-Za-z]:\\[^<>:"|?*\r\n]+|/(?:usr|home|etc|var|tmp)/[^\s<>:"|?*\r\n]+"#);

    // Strings worth recording. Only the categories in `string_points` count
    // toward the verdict; the rest are evidence shown in the report.
    //
    // Tuned on the detection benchmark (benchmark/results): ordinary words such
    // as "password", "system", "decode", "payload" and "c2" fired on 15-28% of
    // clean files and were dropped. No pattern uses an unbounded `.*`, which
    // matched across kilobytes of unrelated .NET metadata.
    static ref MALWARE_PATTERNS: Vec<(ByteRegex, StringCategory, u8)> = vec![
        (ascii_regex(r"\b(CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtUnmapViewOfSection|ZwUnmapViewOfSection)\b"), StringCategory::ProcessInjection, 10),
        (ascii_regex(r"\b(SetWindowsHookEx[AW]?|GetAsyncKeyState|WH_KEYBOARD_LL)\b"), StringCategory::Keylogging, 9),
        (ascii_regex(r"(?i)\b(mimikatz|lsass\.exe)\b"), StringCategory::CredentialTheft, 10),
        // File extensions only: ".Crypto" is the start of .NET's
        // System.Security.Cryptography, and jQuery has a `.locked()` method,
        // so the extension must end the name. The name needs two characters:
        // OpenSSL's libcrypto holds the ASN.1 field path "d.encrypted".
        (ascii_regex(r#"[A-Za-z0-9_\-]{2}\.(encrypted|locked|Encrypted|Locked)(?:$|[\s"'\x00,;)\]])|(\*|\.[A-Za-z0-9]{2,4})\.crypto(?:$|[\s"'\x00,;)\]])|DECRYPT_INSTRUCTIONS|HELP_instructions|YOUR_FILES_ARE_ENCRYPTED"#), StringCategory::Ransomware, 10),
        (ascii_regex(r"(?i)\b(backdoor|rootkit|keylogger)\b"), StringCategory::Malware, 8),
        (ascii_regex(r"\b(IsDebuggerPresent|CheckRemoteDebuggerPresent)\b"), StringCategory::AntiAnalysis, 8),
        (ascii_regex(r"(?i)\b(VBoxService|vmtoolsd|SbieDll\.dll|wine_get_unix_file_name)\b"), StringCategory::AntiAnalysis, 7),
        (ascii_regex(r"(?i)\bshellcode\b"), StringCategory::Vulnerability, 8),
    ];

    // Suspicious Windows API imports
    static ref SUSPICIOUS_IMPORTS: Vec<(&'static str, u8)> = vec![
        // Critical (10)
        ("CreateRemoteThread", 10),
        ("WriteProcessMemory", 10),
        ("VirtualAllocEx", 10),
        ("SetWindowsHookEx", 10),
        ("NtCreateThreadEx", 10),

        // High (8-9)
        ("VirtualAlloc", 8),
        ("VirtualProtect", 8),
        ("IsDebuggerPresent", 8),
        ("CheckRemoteDebuggerPresent", 8),
        ("ZwUnmapViewOfSection", 9),
        ("NtSetContextThread", 9),

        // Medium (5-7)
        ("GetAsyncKeyState", 7),
        ("GetKeyState", 6),
        ("CreateToolhelp32Snapshot", 6),
        ("Process32First", 5),
        ("Process32Next", 5),
        ("GetProcAddress", 5),
        ("LoadLibrary", 5),
    ];

    static ref ELF_SUSPICIOUS_IMPORTS: Vec<(&'static str, u8)> = vec![
        ("process_vm_writev", 10),
        ("process_vm_readv", 8),
        ("ptrace", 9),
        ("memfd_create", 9),
        ("mprotect", 7),
        ("execve", 7),
        ("posix_spawn", 7),
        ("system", 6),
        ("popen", 6),
        ("dlopen", 6),
        ("setuid", 6),
        ("prctl", 6),
    ];

    // Known packer signatures
    static ref PACKER_SIGNATURES: Vec<&'static str> = vec![
        "UPX", "ASPack", "PECompact", "Themida", "VMProtect",
        "Enigma", "Obsidium", "MPRESS", "FSG", "PESpin",
        "Petite", "WWPack", "NsPack", "MEW", "Morphine"
    ];
}

const PACKED: &str = "packed";

/// Evidence that counts toward the verdict. Each kind counts once, however
/// many times it was seen, so one large file can't add up a verdict from
/// repetition.
#[derive(Default)]
struct Evidence {
    items: Vec<(&'static str, String, u8)>,
}

impl Evidence {
    fn add(&mut self, key: &'static str, label: String, points: u8) {
        if !self.items.iter().any(|(k, _, _)| *k == key) {
            self.items.push((key, label, points));
        }
    }

    fn points(&self) -> u32 {
        self.items.iter().map(|(_, _, p)| *p as u32).sum()
    }

    fn labels(&self) -> Vec<String> {
        self.items.iter().map(|(_, l, _)| l.clone()).collect()
    }
}

/// Points at which a file is suspicious, and malicious. One strong indicator
/// (packing, ransomware extensions, process injection) is suspicious; several
/// together are malicious.
const SUSPICIOUS_AT: u32 = 2;
const MALICIOUS_AT: u32 = 5;

fn verdict_for(points: u32) -> (ThreatVerdict, f32, SeverityLevel) {
    if points >= MALICIOUS_AT {
        (ThreatVerdict::Malicious, 0.8, SeverityLevel::High)
    } else if points >= SUSPICIOUS_AT {
        (ThreatVerdict::Suspicious, 0.6, SeverityLevel::Medium)
    } else {
        // Static analysis can't prove a file safe; it found nothing it trusts.
        (ThreatVerdict::Benign, 0.6, SeverityLevel::Low)
    }
}

/// Scored string evidence: (kind, label, points).
fn string_points(sa: &StringAnalysis) -> Vec<(&'static str, String, u8)> {
    let mut out = Vec::new();
    let found = |cat: fn(&StringCategory) -> bool| -> Vec<String> {
        let mut v: Vec<String> = sa
            .suspicious_strings
            .iter()
            .filter(|s| cat(&s.category))
            .map(|s| s.content.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };

    // Injection takes several calls together; one alone appears in ordinary
    // programs (Git uses CreateRemoteThread).
    let injection = found(|c| matches!(c, StringCategory::ProcessInjection));
    if injection.len() >= 2 {
        out.push((
            "injection",
            format!("Process injection APIs: {}", injection.join(", ")),
            2,
        ));
    }
    let ransom = found(|c| matches!(c, StringCategory::Ransomware));
    if !ransom.is_empty() {
        out.push((
            "ransomware",
            format!("Ransomware markers: {}", ransom.join(", ")),
            2,
        ));
    }
    // mimikatz is a credential-dumping tool. lsass.exe alone is weaker: security
    // tooling and documentation name it too.
    let creds = found(|c| matches!(c, StringCategory::CredentialTheft));
    if !creds.is_empty() {
        let tool = creds.iter().any(|c| c.eq_ignore_ascii_case("mimikatz"));
        out.push((
            "credential_tools",
            format!("Credential theft: {}", creds.join(", ")),
            if tool { 3 } else { 1 },
        ));
    }
    // SetWindowsHookEx alone is common: editors and UI toolkits hook messages,
    // the mouse or window creation (Notepad++, its updater, MSAL). Count it
    // only with a key-state call or the low-level keyboard hook.
    let keylog = found(|c| matches!(c, StringCategory::Keylogging));
    if keylog.iter().any(|k| !k.starts_with("SetWindowsHookEx")) {
        out.push((
            "keylogging",
            format!("Keylogging APIs: {}", keylog.join(", ")),
            1,
        ));
    }
    let ip_urls = sa.urls.iter().filter(|u| IP_URL_REGEX.is_match(u)).count();
    if ip_urls > 0 {
        out.push(("ip_urls", format!("{ip_urls} URLs to bare IP addresses"), 1));
    }
    if !sa.bitcoin_addresses.is_empty() || !sa.ethereum_addresses.is_empty() {
        out.push((
            "crypto_addresses",
            "Cryptocurrency wallet addresses".to_string(),
            1,
        ));
    }
    out
}

/// Whether `s` is a Base58Check Bitcoin address (P2PKH or P2SH) with a valid
/// checksum. Most of the base58 alphabet is plain alphanumerics, so the regex
/// alone matches base64 in certificates and identifiers in binaries; one
/// random string in 2^32 passes the checksum.
fn is_bitcoin_address(s: &str) -> bool {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 25];
    for c in s.bytes() {
        let Some(digit) = ALPHABET.iter().position(|&a| a == c) else {
            return false;
        };
        let mut carry = digit as u32;
        for b in bytes.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return false; // more than 25 bytes
        }
    }
    // Each leading '1' encodes one leading zero byte.
    let ones = s.bytes().take_while(|&c| c == b'1').count();
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    if ones != zeros || !matches!(bytes[0], 0x00 | 0x05) {
        return false;
    }
    let check = Sha256::digest(Sha256::digest(&bytes[..21]));
    check[..4] == bytes[21..]
}

/// Whether `s` (0x + 40 hex digits) is a plausible Ethereum address. Mixed
/// case must carry a valid EIP-55 checksum; uniform case has none to check.
fn is_ethereum_address(s: &str) -> bool {
    let hex = s.get(2..).unwrap_or_default();
    if hex.len() != 40 || hex.bytes().all(|b| b == hex.as_bytes()[0]) {
        return false;
    }
    let lower = hex.bytes().any(|b| b.is_ascii_lowercase());
    let upper = hex.bytes().any(|b| b.is_ascii_uppercase());
    if !(lower && upper) {
        return true;
    }
    let hash = Keccak256::digest(hex.to_ascii_lowercase().as_bytes());
    hex.bytes().enumerate().all(|(i, b)| {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        !b.is_ascii_alphabetic() || (nibble >= 8) == b.is_ascii_uppercase()
    })
}

/// Section names compilers and linkers give to data. High entropy here is
/// usually compressed icons or lookup tables, not a packed program.
const DATA_SECTIONS: &[&str] = &[
    ".rsrc",
    ".rdata",
    ".data",
    ".pdata",
    ".xdata",
    ".idata",
    ".edata",
    ".reloc",
    ".tls",
    ".bss",
    ".CRT",
    ".didat",
    ".00cfg",
    "_RDATA",
    ".gfids",
    ".giats",
    ".sdata",
    ".srdata",
    ".buildid",
    ".eh_fram",
    ".eh_frame",
];

fn is_data_section(name: &str) -> bool {
    DATA_SECTIONS.contains(&name) || name.starts_with(".debug_")
}

/// The section's full name. MinGW and MSYS DLLs keep debug sections whose
/// names are longer than eight bytes in the COFF string table and store
/// "/4", "/19", ... in the header; goblin resolves those.
fn pe_section_name(section: &SectionTable) -> String {
    match section.name() {
        Ok(name) => name.trim_end_matches('\0').to_string(),
        Err(_) => String::from_utf8_lossy(&section.name)
            .trim_end_matches('\0')
            .to_string(),
    }
}

/// A name no compiler emits: empty, one character, or with bytes outside
/// [A-Za-z0-9._$]. An unresolved "/digits" long-name reference is normal.
fn is_unusual_section_name(name: &str) -> bool {
    let long_name_ref =
        name.len() > 1 && name.starts_with('/') && name[1..].bytes().all(|b| b.is_ascii_digit());
    !long_name_ref
        && (name.len() < 2
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$')))
}

fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// `data` without the PNG images embedded in it. Windows programs carry
/// their icons as PNG resources, which are compressed and push the entropy
/// of .rsrc, and of small programs as a whole, past the packing threshold.
fn without_png_images(data: &[u8]) -> Cow<'_, [u8]> {
    const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    let mut kept: Option<Vec<u8>> = None;
    let mut pos = 0;
    while let Some(start) = find_from(data, SIGNATURE, pos) {
        // The image ends after the IEND chunk type and its 4-byte CRC.
        let Some(iend) = find_from(data, b"IEND", start + SIGNATURE.len()) else {
            break;
        };
        let end = (iend + 8).min(data.len());
        kept.get_or_insert_with(|| Vec::with_capacity(data.len()))
            .extend_from_slice(&data[pos..start]);
        pos = end;
    }
    match kept {
        None => Cow::Borrowed(data),
        Some(mut v) => {
            v.extend_from_slice(&data[pos..]);
            Cow::Owned(v)
        }
    }
}

/// Main static analyzer implementation
pub struct StaticAnalyzer {
    config: StaticAnalyzerConfig,
}

impl StaticAnalyzer {
    /// Create a new static analyzer instance
    pub fn new(config: StaticAnalyzerConfig) -> Self {
        Self { config }
    }

    /// Perform comprehensive static analysis on file data
    pub async fn analyze(
        &self,
        file_data: &[u8],
        filename: Option<&str>,
    ) -> Result<DetectionResult> {
        info!(
            "Starting enhanced static analysis for file: {:?} ({} bytes)",
            filename.unwrap_or("unknown"),
            file_data.len()
        );

        if file_data.len() > self.config.max_file_size {
            return Err(anyhow!(
                "File too large for static analysis: {} bytes",
                file_data.len()
            ));
        }

        let start = std::time::Instant::now();
        let file_type = self.detect_file_type(file_data);
        debug!("Detected file type: {:?}", file_type);

        let mut metadata = HashMap::new();
        metadata.insert("file_type".to_string(), serde_json::to_value(&file_type)?);
        // Evidence that counts toward the verdict, with its weight. Weights and
        // thresholds come from the detection benchmark: each indicator kept
        // fires on malware several times more often than on clean software.
        let mut evidence = Evidence::default();
        // Whole-file entropy. For a PE that parses, the section-aware check in
        // analyze_pe replaces it.
        let mut entropy_label = None;

        if self.config.enable_entropy_analysis {
            let analysis = self.analyze_entropy(file_data, &file_type);
            debug!(
                "Overall entropy: {:.2}, Packed: {}",
                analysis.overall_entropy, analysis.is_likely_packed
            );
            // Images, archives and PDFs (whose streams are deflate-compressed)
            // are compressed by design, so high entropy says nothing about
            // them. Archive contents and the PDF Analyzer look inside instead.
            let compressed_format = matches!(
                file_type,
                FileType::Image | FileType::Archive | FileType::PDF
            );
            // A program's sections are judged one by one in analyze_pe; as a
            // whole it only counts as packed when nearly all of it is.
            let packed = if matches!(file_type, FileType::PE) {
                analysis.overall_entropy > PE_WHOLE_FILE_PACKED
            } else {
                analysis.is_likely_packed
                    || analysis.overall_entropy > self.config.entropy_threshold
            };
            if !compressed_format && packed {
                entropy_label = Some(format!(
                    "Packed or encrypted content (entropy {:.2})",
                    analysis.overall_entropy
                ));
            }
            metadata.insert(
                "entropy_analysis".to_string(),
                serde_json::to_value(&analysis)?,
            );
        }

        let string_analysis = if self.config.enable_string_analysis {
            let analysis = self.analyze_strings(file_data);
            debug!(
                "Found {} suspicious strings, {} URLs, {} IPs",
                analysis.suspicious_strings.len(),
                analysis.urls.len(),
                analysis.ips.len()
            );
            for (key, label, points) in string_points(&analysis) {
                evidence.add(key, label, points);
            }
            metadata.insert(
                "string_analysis".to_string(),
                serde_json::to_value(&analysis)?,
            );
            Some(analysis)
        } else {
            None
        };

        if self.config.enable_pe_analysis && matches!(file_type, FileType::PE) {
            match self.analyze_pe(file_data).await {
                Ok(analysis) => {
                    debug!(
                        "PE analysis: {} sections, {} imports, packed: {}",
                        analysis.sections.len(),
                        analysis.imports.len(),
                        analysis.is_packed
                    );
                    entropy_label = None;
                    if analysis.is_packed {
                        let reason = analysis
                            .packing_reason
                            .clone()
                            .unwrap_or_else(|| "Packed executable".to_string());
                        evidence.add(PACKED, reason, 2);
                    } else if !analysis.high_entropy_data_sections.is_empty() {
                        evidence.add(
                            "data_entropy",
                            format!(
                                "High-entropy data sections: {}",
                                analysis.high_entropy_data_sections.join(", ")
                            ),
                            1,
                        );
                    }
                    if !analysis.packer_signatures.is_empty() {
                        evidence.add(
                            "packer",
                            format!("Packer detected: {}", analysis.packer_signatures.join(", ")),
                            2,
                        );
                    }
                    let suspicious_sections =
                        analysis.sections.iter().filter(|s| s.is_suspicious).count();
                    if suspicious_sections > 0 {
                        evidence.add(
                            "sections",
                            format!("{suspicious_sections} suspicious sections"),
                            1,
                        );
                    }
                    // Imports alone are recorded, not scored: 12% of clean
                    // programs import at least one of them.
                    metadata.insert("pe_analysis".to_string(), serde_json::to_value(&analysis)?);
                }
                Err(e) => {
                    warn!("PE analysis failed: {}", e);
                }
            }
        }

        if matches!(file_type, FileType::ELF) {
            match self.analyze_elf(file_data) {
                Ok(analysis) => {
                    debug!(
                        "ELF analysis: {} imports, {} libraries, packed: {}",
                        analysis.imports.len(),
                        analysis.libraries.len(),
                        analysis.is_packed
                    );
                    if analysis.is_packed {
                        evidence.add(
                            PACKED,
                            "ELF entropy suggests packing or encryption".to_string(),
                            2,
                        );
                    }
                    metadata.insert("elf_analysis".to_string(), serde_json::to_value(&analysis)?);
                }
                Err(e) => {
                    warn!("ELF analysis failed: {}", e);
                }
            }
        }

        if let Some(label) = entropy_label {
            evidence.add(PACKED, label, 2);
        }

        let points = evidence.points();
        let threat_details = evidence.labels();
        let threat_score = (points as f64 / 10.0).min(1.0);
        let (verdict, confidence, severity) = verdict_for(points);

        // Record why: the score and the indicators behind it.
        metadata.insert("threat_score".to_string(), serde_json::json!(threat_score));
        metadata.insert("evidence_points".to_string(), serde_json::json!(points));
        metadata.insert(
            "threat_details".to_string(),
            serde_json::json!(&threat_details),
        );

        // Categorize threats
        let categories = self.categorize_threats(&threat_details, string_analysis.as_ref());

        let processing_time_ms = start.elapsed().as_millis() as u64;

        info!(
            "Static analysis complete: verdict={:?}, score={:.2}, confidence={:.2}, time={}ms",
            verdict, threat_score, confidence, processing_time_ms
        );

        Ok(DetectionResult {
            detection_id: Uuid::new_v4(),
            engine_name: "Verdyx Static Analyzer".to_string(),
            engine_version: "2.0.0".to_string(),
            engine_type: EngineType::Static,
            verdict,
            confidence,
            severity,
            categories,
            metadata,
            detected_at: Utc::now(),
            processing_time_ms,
            error_message: None,
        })
    }

    fn detect_file_type(&self, data: &[u8]) -> FileType {
        if data.len() < 4 {
            return FileType::Unknown;
        }

        // Try goblin first
        match Object::parse(data) {
            Ok(Object::PE(_)) => return FileType::PE,
            Ok(Object::Elf(_)) => return FileType::ELF,
            Ok(Object::Mach(_)) => return FileType::MachO,
            _ => {}
        }

        // Check magic bytes
        match &data[0..4] {
            [0x25, 0x50, 0x44, 0x46] => FileType::PDF,
            [0xD0, 0xCF, 0x11, 0xE0] => FileType::Office,
            [0x50, 0x4B, 0x03, 0x04] => FileType::Archive,
            // Compiled HTML Help ("ITSF"): an LZX-compressed container, so
            // its entropy is high by design.
            [0x49, 0x54, 0x53, 0x46] => FileType::Archive,
            // 7z, RAR, xz, zstd and CAB: compressed containers.
            [0x37, 0x7A, 0xBC, 0xAF] => FileType::Archive,
            [0x52, 0x61, 0x72, 0x21] => FileType::Archive,
            [0xFD, 0x37, 0x7A, 0x58] => FileType::Archive,
            [0x28, 0xB5, 0x2F, 0xFD] => FileType::Archive,
            [0x4D, 0x53, 0x43, 0x46] => FileType::Archive,
            // gzip and bzip2 have shorter magic numbers.
            [0x1F, 0x8B, ..] => FileType::Archive,
            [0x42, 0x5A, 0x68, ..] => FileType::Archive,
            [0x47, 0x49, 0x46, 0x38] => FileType::Image,
            [0xFF, 0xD8, 0xFF, ..] => FileType::Image,
            [0x89, 0x50, 0x4E, 0x47] => FileType::Image,
            _ => {
                // Check for script files
                if let Ok(text) = std::str::from_utf8(&data[..data.len().min(256)]) {
                    if text.starts_with("#!") || text.contains("function") || text.contains("var ")
                    {
                        return FileType::Script;
                    }
                }
                FileType::Unknown
            }
        }
    }

    fn calculate_entropy(&self, data: &[u8]) -> f64 {
        if data.is_empty() {
            return 0.0;
        }

        let mut freq = [0u32; 256];
        for &byte in data {
            freq[byte as usize] += 1;
        }

        let len = data.len() as f64;
        freq.iter().filter(|&&f| f > 0).fold(0.0, |ent, &f| {
            let p = f as f64 / len;
            ent - p * p.log2()
        })
    }

    fn analyze_entropy(&self, file_data: &[u8], file_type: &FileType) -> EntropyAnalysis {
        let overall_entropy = self.calculate_entropy(file_data);
        let mut section_entropies = HashMap::new();
        let mut high_entropy_regions = Vec::new();

        // Sliding window entropy analysis
        let window_size = self.config.entropy_window_size;
        if file_data.len() > window_size {
            for (i, window) in file_data.chunks(window_size).enumerate() {
                let entropy = self.calculate_entropy(window);
                if entropy > self.config.entropy_threshold {
                    high_entropy_regions.push(EntropyRegion {
                        offset: i * window_size,
                        size: window.len(),
                        entropy,
                    });
                }
            }
        }

        // PE section-level entropy
        if matches!(file_type, FileType::PE) {
            if let Ok(Object::PE(pe)) = Object::parse(file_data) {
                for section in pe.sections {
                    let section_name = pe_section_name(&section);
                    let offset = section.pointer_to_raw_data as usize;
                    let size = section.size_of_raw_data as usize;

                    if offset + size <= file_data.len() {
                        let section_data = &file_data[offset..offset + size];
                        let entropy = self.calculate_entropy(section_data);
                        section_entropies.insert(section_name, entropy);
                    }
                }
            }
        }

        let is_likely_packed = overall_entropy > self.config.entropy_threshold
            || section_entropies
                .values()
                .any(|&e| e > self.config.entropy_threshold);

        EntropyAnalysis {
            overall_entropy,
            section_entropies,
            high_entropy_regions,
            is_likely_packed,
        }
    }

    fn analyze_strings(&self, data: &[u8]) -> StringAnalysis {
        let urls = distinct_matches(&URL_REGEX, data);
        let ips = distinct_matches(&IP_REGEX, data);
        let email_addresses = distinct_matches(&EMAIL_REGEX, data);
        let registry_keys = distinct_matches(&REGISTRY_REGEX, data);
        let crypto_indicators = distinct_matches(&CRYPTO_REGEX, data);
        let bitcoin_addresses: Vec<String> = distinct_matches(&BITCOIN_REGEX, data)
            .into_iter()
            .filter(|s| is_bitcoin_address(s))
            .collect();
        let ethereum_addresses: Vec<String> = distinct_matches(&ETHEREUM_REGEX, data)
            .into_iter()
            .filter(|s| is_ethereum_address(s))
            .collect();
        let file_paths: Vec<String> = distinct_matches(&FILE_PATH_REGEX, data)
            .into_iter()
            .take(50)
            .collect();

        // Extract suspicious strings using patterns, the first offset of each
        // distinct string.
        let mut suspicious_strings = Vec::new();
        for (pattern, category, severity) in MALWARE_PATTERNS.iter() {
            let mut seen = std::collections::HashSet::new();
            for mat in pattern.find_iter(data) {
                if !seen.insert(mat.as_bytes()) {
                    continue;
                }
                suspicious_strings.push(SuspiciousString {
                    content: String::from_utf8_lossy(mat.as_bytes()).into_owned(),
                    category: category.clone(),
                    confidence: 0.8,
                    offset: mat.start(),
                    severity: *severity,
                });
                if seen.len() == MAX_FOUND {
                    break;
                }
            }
        }

        // Deduplicate by content
        suspicious_strings.sort_by(|a, b| a.content.cmp(&b.content));
        suspicious_strings.dedup_by(|a, b| a.content == b.content);

        StringAnalysis {
            suspicious_strings,
            urls,
            ips,
            email_addresses,
            file_paths,
            registry_keys,
            crypto_indicators,
            bitcoin_addresses,
            ethereum_addresses,
        }
    }

    async fn analyze_pe(&self, data: &[u8]) -> Result<PEAnalysis> {
        let pe = PE::parse(data).map_err(|e| anyhow!("PE parse error: {e}"))?;

        let threshold = self.config.entropy_threshold;
        let overall_entropy = self.calculate_entropy(&without_png_images(data));

        // Analyze sections
        let mut sections = Vec::new();
        let mut is_packed = false;
        let mut packing_reason = None;
        let mut high_entropy_data_sections = Vec::new();
        let mut packer_signatures = Vec::new();

        for section in &pe.sections {
            let section_name = pe_section_name(section);
            let is_executable =
                section.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) != 0;

            let offset = section.pointer_to_raw_data as usize;
            let size = section.size_of_raw_data as usize;
            let entropy = match offset.checked_add(size) {
                Some(end) if end <= data.len() => {
                    self.calculate_entropy(&without_png_images(&data[offset..end]))
                }
                _ => 0.0,
            };

            // High entropy is packing in code, or in a section no compiler
            // names. In .rsrc or .rdata it is usually compressed images or
            // tables, so it is recorded as weak evidence instead.
            let high = entropy > threshold;
            let packed_section = high && (is_executable || !is_data_section(&section_name));
            if packed_section && packing_reason.is_none() {
                is_packed = true;
                packing_reason = Some(format!(
                    "Packed or encrypted {} {} (entropy {:.2})",
                    if is_executable {
                        "code section"
                    } else {
                        "section"
                    },
                    section_name,
                    entropy
                ));
            } else if high && !packed_section {
                high_entropy_data_sections.push(format!("{section_name} ({entropy:.2})"));
            }
            let is_suspicious = packed_section || is_unusual_section_name(&section_name);

            // Check for packer signatures in section names
            for packer in PACKER_SIGNATURES.iter() {
                if section_name.contains(packer) {
                    packer_signatures.push(packer.to_string());
                    is_packed = true;
                }
            }

            sections.push(PESection {
                name: section_name,
                virtual_address: section.virtual_address,
                size: section.virtual_size,
                characteristics: section.characteristics,
                entropy,
                is_executable,
                is_suspicious,
            });
        }

        // Only a program that is nearly all compressed or encrypted bytes is
        // packed as a whole: signed programs with large data and resources
        // sit near 7.0-7.25.
        if overall_entropy > PE_WHOLE_FILE_PACKED {
            is_packed = true;
            packing_reason.get_or_insert_with(|| {
                format!("Packed or encrypted content (entropy {overall_entropy:.2})")
            });
        }

        // Extract imports
        let imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();

        // Identify suspicious imports
        let mut suspicious_imports = Vec::new();
        for import in &imports {
            for (suspicious_api, _severity) in SUSPICIOUS_IMPORTS.iter() {
                if import.contains(suspicious_api) {
                    suspicious_imports.push(import.clone());
                    break;
                }
            }
        }

        // Extract exports
        let exports: Vec<String> = pe
            .exports
            .iter()
            .filter_map(|e| e.name.map(|n| n.to_string()))
            .collect();

        // Extract resource section names from PE sections
        let resources: Vec<String> = pe
            .sections
            .iter()
            .filter(|s| {
                let name = String::from_utf8_lossy(&s.name)
                    .trim_end_matches('\0')
                    .to_string();
                name == ".rsrc" || name == ".rdata"
            })
            .map(|s| {
                let name = String::from_utf8_lossy(&s.name)
                    .trim_end_matches('\0')
                    .to_string();
                format!("{} (size: {} bytes)", name, s.size_of_raw_data)
            })
            .collect();

        Ok(PEAnalysis {
            machine_type: format!("{:?}", pe.header.coff_header.machine),
            timestamp: Some(pe.header.coff_header.time_date_stamp),
            entry_point: pe.entry,
            sections,
            imports,
            exports,
            resources,
            is_packed,
            packing_reason,
            high_entropy_data_sections,
            is_signed: false, // goblin doesn't expose is_signed directly
            entropy: overall_entropy,
            suspicious_imports,
            packer_signatures,
        })
    }

    fn analyze_elf(&self, data: &[u8]) -> Result<ElfAnalysis> {
        let elf = Elf::parse(data).map_err(|e| anyhow!("ELF parse error: {e}"))?;
        let entropy = self.calculate_entropy(data);

        let mut imports = Vec::new();
        for sym in elf.dynsyms.iter() {
            if !sym.is_import() {
                continue;
            }
            let Some(name) = elf.dynstrtab.get_at(sym.st_name) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            imports.push(name.to_string());
        }

        let mut suspicious_imports = Vec::new();
        for import in &imports {
            let base = import.split('@').next().unwrap_or(import);
            for (symbol, _severity) in ELF_SUSPICIOUS_IMPORTS.iter() {
                if base == *symbol {
                    suspicious_imports.push(import.clone());
                    break;
                }
            }
        }

        imports.truncate(400);
        let libraries: Vec<String> = elf.libraries.iter().map(|s| (*s).to_string()).collect();

        Ok(ElfAnalysis {
            class: if elf.is_64 {
                "ELF64".to_string()
            } else {
                "ELF32".to_string()
            },
            entry_point: elf.entry,
            is_lib: elf.is_lib,
            libraries,
            imports,
            suspicious_imports,
            entropy,
            is_packed: entropy > self.config.entropy_threshold,
            interpreter: elf.interpreter.map(|s| s.to_string()),
        })
    }

    fn categorize_threats(
        &self,
        threats: &[String],
        string_analysis: Option<&StringAnalysis>,
    ) -> Vec<ThreatCategory> {
        let mut categories = Vec::new();

        if let Some(sa) = string_analysis {
            for s in &sa.suspicious_strings {
                let category = match s.category {
                    StringCategory::Malware => ThreatCategory::Other("Malware".to_string()),
                    StringCategory::Ransomware => ThreatCategory::Other("Ransomware".to_string()),
                    StringCategory::ProcessInjection => {
                        ThreatCategory::Other("Process Injection".to_string())
                    }
                    StringCategory::Keylogging => ThreatCategory::Other("Keylogger".to_string()),
                    StringCategory::CredentialTheft => {
                        ThreatCategory::Other("Credential Theft".to_string())
                    }
                    StringCategory::C2Communication => {
                        ThreatCategory::Other("C2 Communication".to_string())
                    }
                    _ => continue,
                };

                if !categories.contains(&category) {
                    categories.push(category);
                }
            }
        }

        // Add general categories based on threat descriptions
        for threat in threats {
            if threat.contains("packed") || threat.contains("encrypted") {
                let cat = ThreatCategory::Other("Packed/Encrypted".to_string());
                if !categories.contains(&cat) {
                    categories.push(cat);
                }
            }
        }

        // If no specific categories, mark as general suspicious
        if categories.is_empty() && !threats.is_empty() {
            categories.push(ThreatCategory::Other("Suspicious Activity".to_string()));
        }

        categories
    }
}

impl Default for StaticAnalyzer {
    fn default() -> Self {
        Self::new(StaticAnalyzerConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_calculation() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Test with uniform data (should have high entropy)
        let uniform_data: Vec<u8> = (0..=255).collect();
        let entropy = analyzer.calculate_entropy(&uniform_data);
        assert!(
            entropy > 7.9,
            "Uniform data should have high entropy, got: {}",
            entropy
        );

        // Test with repeated data (low entropy)
        let repeated_data = vec![0u8; 256];
        let entropy = analyzer.calculate_entropy(&repeated_data);
        assert!(
            entropy < 0.1,
            "Repeated data should have low entropy, got: {}",
            entropy
        );

        // Test with semi-random data
        let mixed_data: Vec<u8> = (0..128).chain(0..128).collect();
        let entropy = analyzer.calculate_entropy(&mixed_data);
        assert!(
            entropy > 6.0 && entropy < 8.0,
            "Mixed data should have medium entropy, got: {}",
            entropy
        );
    }

    #[test]
    fn test_file_type_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // PE file — minimal MZ stub may not parse as full PE in goblin
        let mut pe_data = vec![0x4D, 0x5A, 0x90, 0x00];
        pe_data.extend_from_slice(&[0u8; 100]);
        let detected = analyzer.detect_file_type(&pe_data);
        assert!(
            matches!(detected, FileType::PE | FileType::Unknown),
            "MZ stub should detect as PE or Unknown, got: {:?}",
            detected
        );

        // ELF file
        let mut elf_data = vec![0x7F, 0x45, 0x4C, 0x46];
        elf_data.extend_from_slice(&[0u8; 100]);
        // Note: goblin might need more valid ELF structure
        let detected = analyzer.detect_file_type(&elf_data);
        assert!(matches!(detected, FileType::ELF | FileType::Unknown));

        let err = analyzer.analyze_elf(&[0x7F, 0x45, 0x4C, 0x46, 0, 0, 0, 0]);
        assert!(err.is_err());

        // PDF file
        let pdf_data = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3";
        assert_eq!(analyzer.detect_file_type(pdf_data), FileType::PDF);

        // Script file
        let script_data = b"#!/bin/bash\necho 'Hello World'";
        assert_eq!(analyzer.detect_file_type(script_data), FileType::Script);
    }

    #[test]
    fn test_suspicious_string_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Test data with suspicious content
        let data = b"CreateRemoteThread VirtualAllocEx mimikatz http://192.168.1.1/payload.exe";
        let analysis = analyzer.analyze_strings(data);

        assert!(
            !analysis.suspicious_strings.is_empty(),
            "Should detect suspicious strings"
        );

        // Check for specific categories
        let has_injection = analysis
            .suspicious_strings
            .iter()
            .any(|s| matches!(s.category, StringCategory::ProcessInjection));
        assert!(has_injection, "Should detect process injection patterns");

        let has_cred_theft = analysis
            .suspicious_strings
            .iter()
            .any(|s| matches!(s.category, StringCategory::CredentialTheft));
        assert!(has_cred_theft, "Should detect credential theft patterns");
    }

    #[test]
    fn test_ip_url_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        let data = b"http://192.168.1.100/malware.exe https://10.0.0.1:8080/c2";
        let analysis = analyzer.analyze_strings(data);

        assert_eq!(analysis.urls.len(), 2, "Should detect 2 URLs");
        assert!(!analysis.ips.is_empty(), "Should detect IP addresses");
    }

    #[test]
    fn test_crypto_address_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Bitcoin address
        let btc_data = b"Send payment to: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let analysis = analyzer.analyze_strings(btc_data);
        assert!(
            !analysis.bitcoin_addresses.is_empty(),
            "Should detect Bitcoin address"
        );

        // Ethereum address
        let eth_data = b"Wallet: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e";
        let analysis = analyzer.analyze_strings(eth_data);
        assert!(
            !analysis.ethereum_addresses.is_empty(),
            "Should detect Ethereum address"
        );
    }

    #[tokio::test]
    async fn test_full_analysis_benign() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Test with benign data
        let benign_data = b"Hello, this is a normal text file with normal content. \
                           It contains no suspicious patterns or malicious code.";
        let result = analyzer.analyze(benign_data, Some("test.txt")).await;
        assert!(result.is_ok(), "Analysis should succeed");

        let detection = result.unwrap();
        assert_eq!(
            detection.verdict,
            ThreatVerdict::Benign,
            "Should be classified as benign"
        );
        assert_eq!(detection.engine_name, "Verdyx Static Analyzer");
    }

    #[tokio::test]
    async fn test_full_analysis_suspicious() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Test with suspicious data
        let suspicious_data = b"CreateRemoteThread VirtualAllocEx WriteProcessMemory \
                               http://192.168.1.1/malware.exe mimikatz lsass.exe";
        let result = analyzer
            .analyze(suspicious_data, Some("suspicious.bin"))
            .await;
        assert!(result.is_ok(), "Analysis should succeed");

        let detection = result.unwrap();
        assert!(
            matches!(
                detection.verdict,
                ThreatVerdict::Suspicious | ThreatVerdict::Malicious
            ),
            "Should be classified as suspicious or malicious, got: {:?}",
            detection.verdict
        );
        assert!(
            detection.confidence > 0.5,
            "Should have medium to high confidence"
        );
    }

    #[tokio::test]
    async fn test_high_entropy_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Create high-entropy data (pseudo-random)
        let high_entropy_data: Vec<u8> = (0..1024).map(|i| ((i * 137 + 91) % 256) as u8).collect();

        let result = analyzer
            .analyze(&high_entropy_data, Some("packed.exe"))
            .await;
        assert!(result.is_ok(), "Analysis should succeed");

        let detection = result.unwrap();

        // Check metadata for entropy analysis
        if let Some(entropy_data) = detection.metadata.get("entropy_analysis") {
            let entropy_analysis: EntropyAnalysis =
                serde_json::from_value(entropy_data.clone()).unwrap();
            assert!(
                entropy_analysis.overall_entropy > 6.0,
                "Should detect high entropy"
            );
        }
    }

    #[tokio::test]
    async fn test_file_size_limit() {
        let config = StaticAnalyzerConfig {
            max_file_size: 1024, // 1KB limit
            ..Default::default()
        };
        let analyzer = StaticAnalyzer::new(config);

        // Create data larger than limit
        let large_data = vec![0u8; 2048];
        let result = analyzer.analyze(&large_data, Some("large.bin")).await;

        assert!(result.is_err(), "Should fail for oversized files");
        assert!(result.unwrap_err().to_string().contains("too large"));
    }

    #[test]
    fn test_registry_key_detection() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        let data = b"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let analysis = analyzer.analyze_strings(data);

        assert!(
            !analysis.registry_keys.is_empty(),
            "Should detect registry keys"
        );
    }

    #[test]
    fn test_packer_signature_detection() {
        // This would require a real PE file with UPX signature
        // Placeholder test - in production, use actual packed samples
        let _analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        // Test that the packer signatures list is loaded
        assert!(
            !PACKER_SIGNATURES.is_empty(),
            "Should have packer signatures"
        );
        assert!(PACKER_SIGNATURES.contains(&"UPX"), "Should include UPX");
    }

    #[test]
    fn test_suspicious_imports_list() {
        // Verify suspicious imports are configured
        assert!(
            !SUSPICIOUS_IMPORTS.is_empty(),
            "Should have suspicious imports"
        );

        let has_critical = SUSPICIOUS_IMPORTS
            .iter()
            .any(|(name, severity)| *name == "CreateRemoteThread" && *severity == 10);
        assert!(
            has_critical,
            "Should include critical API with high severity"
        );
    }

    #[test]
    fn test_malware_patterns() {
        // Verify malware patterns are loaded
        assert!(!MALWARE_PATTERNS.is_empty(), "Should have malware patterns");
        assert!(
            MALWARE_PATTERNS.len() >= 6,
            "Should keep the strong patterns"
        );

        // Check severity distribution
        let high_severity = MALWARE_PATTERNS
            .iter()
            .filter(|(_, _, sev)| *sev >= 8)
            .count();
        assert!(
            high_severity >= 5,
            "Should have multiple high-severity patterns"
        );
    }

    #[test]
    fn test_string_category_variety() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());

        let test_data = b"backdoor rootkit CreateRemoteThread IsDebuggerPresent \
                         shellcode mimikatz bitcoin 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let analysis = analyzer.analyze_strings(test_data);

        // Should detect multiple categories
        let categories: std::collections::HashSet<_> = analysis
            .suspicious_strings
            .iter()
            .map(|s| std::mem::discriminant(&s.category))
            .collect();

        assert!(
            categories.len() >= 3,
            "Should detect multiple threat categories"
        );
    }

    #[tokio::test]
    async fn ordinary_words_no_longer_flag_a_file() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        // Each of these used to add to the score or count as high severity.
        let data = b"Enter your password to login. system exec decode payload c2 \
                     System.Security.Cryptography.Aes vulnerability worm credential";
        let d = analyzer.analyze(data, Some("notes.txt")).await.unwrap();
        assert_eq!(
            d.verdict,
            ThreatVerdict::Benign,
            "{:?}",
            d.metadata.get("threat_details")
        );
    }

    #[tokio::test]
    async fn one_injection_api_is_not_enough_but_several_are() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let one = analyzer
            .analyze(b"CreateRemoteThread", Some("a.bin"))
            .await
            .unwrap();
        assert_eq!(one.verdict, ThreatVerdict::Benign);
        let three = analyzer
            .analyze(
                b"VirtualAllocEx WriteProcessMemory CreateRemoteThread",
                Some("a.bin"),
            )
            .await
            .unwrap();
        assert_eq!(three.verdict, ThreatVerdict::Suspicious);
    }

    #[test]
    fn dotnet_cryptography_is_not_a_ransomware_extension() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let sa = analyzer.analyze_strings(b"System.Security.Cryptography .Crypto namespace");
        assert!(string_points(&sa).is_empty());
        let sa = analyzer.analyze_strings(b"files renamed to *.locked and report.encrypted");
        assert_eq!(string_points(&sa)[0].0, "ransomware");
    }

    #[test]
    fn patterns_do_not_span_unrelated_text() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let data = b"Processed\0IsFlowSuppressed\0get_ActivityStarted\0reflective\0injection";
        let sa = analyzer.analyze_strings(data);
        assert!(sa.suspicious_strings.iter().all(|s| s.content.len() < 64));
        assert!(string_points(&sa).is_empty());
    }

    #[test]
    fn evidence_counts_each_kind_once_and_sets_the_verdict() {
        let mut e = Evidence::default();
        e.add(PACKED, "a".into(), 2);
        e.add(PACKED, "b".into(), 2);
        assert_eq!(e.points(), 2);
        assert_eq!(verdict_for(e.points()).0, ThreatVerdict::Suspicious);
        e.add("ransomware", "c".into(), 2);
        e.add("keylogging", "d".into(), 1);
        assert_eq!(verdict_for(e.points()).0, ThreatVerdict::Malicious);
        assert_eq!(verdict_for(1).0, ThreatVerdict::Benign);
    }

    #[test]
    fn package_names_are_not_a_crypto_extension() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let sa = analyzer.analyze_strings(b"Lks.crypto ;ok.crypto ;rd.crypto \0");
        assert!(string_points(&sa).is_empty());
        let sa = analyzer.analyze_strings(b"all files renamed to *.crypto and photo.jpg.crypto\n");
        assert_eq!(string_points(&sa)[0].0, "ransomware");
    }

    #[test]
    fn compressed_containers_are_recognised() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        for magic in [
            &b"7z\xBC\xAF\x27\x1C"[..],
            b"Rar!\x1A\x07\x01\x00",
            b"\x1F\x8B\x08\x00\x00\x00",
            b"BZh91AY&SY",
            b"\xFD7zXZ\x00",
            b"MSCF\x00\x00",
        ] {
            assert_eq!(
                analyzer.detect_file_type(magic),
                FileType::Archive,
                "{magic:?}"
            );
        }
    }

    #[tokio::test]
    async fn compressed_files_and_pdfs_are_not_called_packed() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        // Pseudo-random bytes: entropy near 8, as in any compressed file.
        let mut x: u32 = 1;
        let noise: Vec<u8> = (0..64 * 1024)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        for header in [
            &b"7z\xBC\xAF\x27\x1C"[..],
            b"\x1F\x8B\x08\x00",
            b"%PDF-1.7\n",
        ] {
            let mut data = header.to_vec();
            data.extend(&noise);
            let d = analyzer.analyze(&data, None).await.unwrap();
            let summary = d
                .metadata
                .get("summary")
                .map(|v| v.to_string())
                .unwrap_or_default();
            assert!(!summary.contains("Packed"), "{header:?}: {summary}");
            assert_eq!(
                d.verdict,
                ThreatVerdict::Benign,
                "{header:?}: {:?}",
                d.metadata
            );
        }
        // The same bytes with no known header still count as packed.
        let d = analyzer.analyze(&noise, None).await.unwrap();
        assert_ne!(d.verdict, ThreatVerdict::Benign);
    }

    #[test]
    fn a_locked_method_is_not_a_ransomware_extension() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let sa = analyzer.analyze_strings(b"if ( callbacks.locked() ) { return; }");
        assert!(string_points(&sa).is_empty());
        let sa =
            analyzer.analyze_strings(b"Your files now end in .locked and invoice.pdf.locked\n");
        assert_eq!(string_points(&sa)[0].0, "ransomware");
    }

    #[test]
    fn lsass_alone_is_weak_but_mimikatz_is_strong() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let weak = string_points(&analyzer.analyze_strings(b"Protects lsass.exe from dumping"));
        assert_eq!(weak[0].2, 1);
        let strong = string_points(&analyzer.analyze_strings(b"mimikatz sekurlsa lsass.exe"));
        assert_eq!(strong[0].2, 3);
    }

    #[tokio::test]
    async fn compressed_images_are_not_called_packed() {
        let analyzer = StaticAnalyzer::new(StaticAnalyzerConfig::default());
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend((0..8192u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8));
        let d = analyzer.analyze(&png, Some("logo.png")).await.unwrap();
        assert_eq!(d.verdict, ThreatVerdict::Benign);
    }

    const CODE: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | 0x4000_0000;
    const DATA: u32 = 0x0000_0040 | 0x4000_0000; // initialized data, readable

    /// Bytes that look encrypted (entropy near 8).
    fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// Bytes that look like compiled code or text (entropy about 4).
    fn plain_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| b"mov rax, [rbp]; "[i % 16]).collect()
    }

    /// A PNG image: signature, compressed-looking body, IEND chunk and CRC.
    fn png(len: usize, seed: u64) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend(random_bytes(len, seed));
        v.extend_from_slice(b"\0\0\0\0IEND\xaeB`\x82");
        v
    }

    /// A minimal PE32+ image goblin parses, with the given sections.
    fn build_pe(sections: &[(&str, u32, Vec<u8>)]) -> Vec<u8> {
        let align = |n: usize| n.div_ceil(0x200) * 0x200;
        let headers = align(0x40 + 4 + 20 + 240 + 40 * sections.len());
        let mut pe = vec![0u8; headers];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        pe[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&(headers as u32).to_le_bytes());
        pe[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let mut va = 0x1000u32;
        for (i, (name, characteristics, data)) in sections.iter().enumerate() {
            let raw_size = align(data.len());
            let raw_ptr = pe.len();
            let h = opt + 240 + 40 * i;
            let mut n = [0u8; 8];
            n[..name.len()].copy_from_slice(name.as_bytes());
            pe[h..h + 8].copy_from_slice(&n);
            pe[h + 8..h + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            pe[h + 12..h + 16].copy_from_slice(&va.to_le_bytes());
            pe[h + 16..h + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            pe[h + 20..h + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
            pe[h + 36..h + 40].copy_from_slice(&characteristics.to_le_bytes());
            pe.extend_from_slice(data);
            pe.resize(raw_ptr + raw_size, 0);
            va += (raw_size as u32).div_ceil(0x1000) * 0x1000;
        }
        let size_of_image = va;
        pe[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
        pe
    }

    fn reasons(d: &DetectionResult) -> Vec<String> {
        serde_json::from_value(d.metadata["threat_details"].clone()).unwrap()
    }

    fn pe_analysis(d: &DetectionResult) -> PEAnalysis {
        serde_json::from_value(d.metadata["pe_analysis"].clone()).unwrap()
    }

    #[tokio::test]
    async fn a_gui_program_with_compressed_resources_is_not_packed() {
        // Notepad++'s shape: plain code, a lone SetWindowsHookExW import,
        // base58-looking identifiers, and a .rsrc of compressed images.
        let mut rdata = plain_bytes(4096);
        rdata.extend_from_slice(b"\0SetWindowsHookExW\0SetWindowsHookEx\0");
        rdata.extend_from_slice(b"\x001yg9iXHZqjNB6hQbbCEAwGxCGX6faVsgQt\0");
        rdata.extend_from_slice(b"\x0032BKScreenQueryBaseContainerParams\0");
        let mut rsrc = Vec::new();
        for i in 0..6 {
            rsrc.extend(png(8000, 7 + i));
            rsrc.extend(plain_bytes(512));
        }
        rsrc.extend(random_bytes(12000, 99)); // a compressed blob that isn't a PNG
        let pe = build_pe(&[
            (".text", CODE, plain_bytes(96 * 1024)),
            (".rdata", DATA, rdata),
            (".rsrc", DATA, rsrc),
        ]);
        let analyzer = StaticAnalyzer::default();
        let d = analyzer.analyze(&pe, Some("notepad++.exe")).await.unwrap();
        let r = reasons(&d);
        assert_eq!(d.verdict, ThreatVerdict::Benign, "{r:?}");
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(
            r[0].starts_with("High-entropy data sections: .rsrc"),
            "{r:?}"
        );
        let pa = pe_analysis(&d);
        assert!(!pa.is_packed);
        assert!(pa.sections.iter().all(|s| !s.is_suspicious));
        assert!(pa.sections[0].is_executable && !pa.sections[2].is_executable);
    }

    #[tokio::test]
    async fn png_icons_do_not_raise_section_or_file_entropy() {
        let rsrc: Vec<u8> = (0..20).flat_map(|i| png(6000, 100 + i)).collect();
        let pe = build_pe(&[(".text", CODE, plain_bytes(8192)), (".rsrc", DATA, rsrc)]);
        // Without the PNGs stripped the file itself reads as packed.
        assert!(StaticAnalyzer::default().calculate_entropy(&pe) > 7.0);
        let d = StaticAnalyzer::default()
            .analyze(&pe, Some("pageant.exe"))
            .await
            .unwrap();
        assert!(reasons(&d).is_empty(), "{:?}", reasons(&d));
        assert!(pe_analysis(&d).sections[1].entropy < 7.0);
    }

    #[tokio::test]
    async fn encrypted_code_and_upx_sections_still_count_as_packed() {
        let analyzer = StaticAnalyzer::default();
        let pe = build_pe(&[
            (".text", CODE, random_bytes(32 * 1024, 5)),
            (".rdata", DATA, plain_bytes(64 * 1024)),
        ]);
        let d = analyzer.analyze(&pe, Some("a.exe")).await.unwrap();
        let r = reasons(&d);
        assert!(
            r.iter()
                .any(|s| s.starts_with("Packed or encrypted code section .text")),
            "{r:?}"
        );
        assert_eq!(d.verdict, ThreatVerdict::Suspicious, "{r:?}");

        let upx = build_pe(&[
            ("UPX0", CODE | 0x8000_0000, Vec::new()),
            ("UPX1", CODE | 0x8000_0000, random_bytes(64 * 1024, 11)),
            (".rsrc", DATA, plain_bytes(4096)),
        ]);
        let d = analyzer.analyze(&upx, Some("b.exe")).await.unwrap();
        let r = reasons(&d);
        assert_eq!(d.verdict, ThreatVerdict::Malicious, "{r:?}");
        assert!(r.iter().any(|s| s.starts_with("Packer detected: UPX")));
        assert!(r.iter().any(|s| s == "1 suspicious sections"), "{r:?}");
    }

    #[tokio::test]
    async fn high_entropy_in_an_unnamed_data_section_is_packing() {
        let pe = build_pe(&[
            (".text", CODE, plain_bytes(64 * 1024)),
            (".enc", DATA, random_bytes(16 * 1024, 3)),
        ]);
        let d = StaticAnalyzer::default()
            .analyze(&pe, Some("loader.exe"))
            .await
            .unwrap();
        let r = reasons(&d);
        assert!(
            r.iter()
                .any(|s| s.starts_with("Packed or encrypted section .enc")),
            "{r:?}"
        );
        assert_eq!(d.verdict, ThreatVerdict::Suspicious);
    }

    #[test]
    fn mingw_long_section_names_are_not_unusual() {
        assert!(!is_unusual_section_name("/4"));
        assert!(!is_unusual_section_name("/19"));
        assert!(!is_unusual_section_name(".debug_info"));
        assert!(!is_unusual_section_name(".text$mn"));
        assert!(is_unusual_section_name("/"));
        assert!(is_unusual_section_name("x"));
        assert!(is_unusual_section_name(".t\u{1}xt"));
        assert!(is_unusual_section_name("/4a"));
        assert!(is_data_section(".debug_line"));
        assert!(!is_data_section(".text"));
    }

    #[test]
    fn png_stripping_removes_whole_images_only() {
        let mut data = b"head".to_vec();
        data.extend(png(100, 1));
        data.extend_from_slice(b"middle");
        data.extend(png(50, 2));
        data.extend_from_slice(b"tail");
        assert_eq!(&*without_png_images(&data), b"headmiddletail");
        // A signature with no IEND is left alone.
        let broken = b"x\x89PNG\r\n\x1a\nno end".to_vec();
        assert_eq!(&*without_png_images(&broken), &broken[..]);
        assert!(matches!(without_png_images(b"plain"), Cow::Borrowed(_)));
    }

    #[test]
    fn bitcoin_addresses_need_a_valid_checksum() {
        assert!(is_bitcoin_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(is_bitcoin_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));
        assert!(is_bitcoin_address("12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw")); // WannaCry
                                                                           // One character changed.
        assert!(!is_bitcoin_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));
        // Base64 from a certificate bundle and identifiers from binaries.
        for junk in [
            "3euvAgMBAAGjQjBAMA8GA1UdEwEB",
            "1yg9iXHZqjNB6hQbbCEAwGxCGX6faVsgQt",
            "32BKScreenQueryBaseContainerParams",
            "33333333333333333333333333333333",
            "1EEbbEEbEEbEEbEEbEEbEEbEEbE",
        ] {
            assert!(!is_bitcoin_address(junk), "{junk}");
        }
        let sa = StaticAnalyzer::default().analyze_strings(
            b"MIIB 3euvAgMBAAGjQjBAMA8GA1UdEwEB 1yg9iXHZqjNB6hQbbCEAwGxCGX6faVsgQt",
        );
        assert!(sa.bitcoin_addresses.is_empty());
        assert!(string_points(&sa).is_empty());
    }

    #[test]
    fn ethereum_mixed_case_needs_eip55() {
        assert!(is_ethereum_address(
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        ));
        assert!(is_ethereum_address(
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
        ));
        assert!(!is_ethereum_address(
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"
        ));
        assert!(is_ethereum_address(
            "0x52908400098527886e0f7030069857d2e4169ee7"
        ));
        assert!(!is_ethereum_address(
            "0x0000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn a_lone_window_hook_is_not_keylogging() {
        let analyzer = StaticAnalyzer::default();
        let sa = analyzer.analyze_strings(b"\0SetWindowsHookExW\0SetWindowsHookEx\0");
        assert_eq!(sa.suspicious_strings.len(), 2, "still recorded");
        assert!(string_points(&sa).is_empty());
        let sa = analyzer.analyze_strings(b"\0SetWindowsHookExW\0GetAsyncKeyState\0");
        assert_eq!(string_points(&sa)[0].0, "keylogging");
        let sa = analyzer.analyze_strings(b"WH_KEYBOARD_LL");
        assert_eq!(string_points(&sa)[0].0, "keylogging");
    }

    #[test]
    fn openssl_asn1_field_names_are_not_ransomware() {
        let analyzer = StaticAnalyzer::default();
        let sa = analyzer
            .analyze_strings(b"veloped\0d.signed_and_enveloped\0d.digest\0d.encrypted\0d.other\0");
        assert!(string_points(&sa).is_empty(), "{:?}", sa.suspicious_strings);
        let sa = analyzer.analyze_strings(b"\0%s.docx.encrypted\0");
        assert_eq!(string_points(&sa)[0].0, "ransomware");
    }

    #[tokio::test]
    async fn compiled_help_files_are_compressed_not_packed() {
        let mut chm = b"ITSF\x03\0\0\0".to_vec();
        chm.extend(random_bytes(64 * 1024, 42));
        let d = StaticAnalyzer::default()
            .analyze(&chm, Some("PUTTY.CHM"))
            .await
            .unwrap();
        assert_eq!(d.verdict, ThreatVerdict::Benign, "{:?}", reasons(&d));
    }

    #[test]
    fn string_scan_works_on_binary_and_keeps_few_repeats() {
        let analyzer = StaticAnalyzer::default();
        // Names between non-text bytes still count as whole words.
        let sa =
            analyzer.analyze_strings(b"\xff\xfeCreateRemoteThread\x80\x81WriteProcessMemory\xc3");
        assert_eq!(
            string_points(&sa)[0].0,
            "injection",
            "{:?}",
            sa.suspicious_strings
        );

        // A data file that says "md5" a million times keeps one entry, and
        // no list grows past the cap.
        let analyzer = StaticAnalyzer::default();
        let sa = analyzer.analyze_strings(&b"md5 ".repeat(1_000_000));
        assert_eq!(sa.crypto_indicators, vec!["md5".to_string()]);
        let many: Vec<u8> = (0..1000u32)
            .flat_map(|i| format!("10.0.{}.{} ", i / 256, i % 256).into_bytes())
            .collect();
        assert_eq!(analyzer.analyze_strings(&many).ips.len(), MAX_FOUND);
    }
}
