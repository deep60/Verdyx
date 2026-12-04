//! CVE enrichment: published vulnerabilities in the software versions a site
//! shows. See `docs/design/cve-enrichment.md`.
//!
//! One GET of the scanned page gives:
//!
//! - **Server banners**: the `Server` and `X-Powered-By` headers
//!   (`nginx/1.18.0`, `Apache/2.4.49`, `PHP/7.4.3`, `OpenSSL/1.1.1f`, …).
//! - **Generator tags**: `<meta name="generator" content="WordPress 6.1.1">`.
//! - **JavaScript libraries** loaded with a version in their URL
//!   (`jquery-3.4.1.min.js`, `/npm/bootstrap@4.3.1/`, `/ajax/libs/lodash.js/4.17.15/`),
//!   and Angular's `ng-version` attribute.
//!
//! Library versions are looked up in OSV.dev (npm); server software in NVD by
//! CPE, re-checked here against each CVE's version ranges. CVEs are marked
//! when CISA lists them as known exploited (KEV) and given their EPSS score.
//!
//! A match is only ever a **possible** vulnerability: the version is all
//! Verdyx saw, nothing was tested, and vendors often backport fixes without
//! changing the version. Severity is capped at medium unless a CVE is known
//! exploited. A version Verdyx couldn't see, or a lookup that failed, is never
//! read as "not vulnerable": a failed lookup makes the check incomplete.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::{stream, StreamExt};
use regex::Regex;
use serde_json::{json, Value};
use url::Url;

use super::web_recon::{api_client, describe, target_client, Recheck, MAX_PAGE_BYTES, SCRIPT_SRC};
use crate::services::webhook_delivery::check_url;

/// How long a lookup, the KEV list and EPSS scores are kept.
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
const CACHE_MAX: usize = 2000;
/// At most this many versions are looked up per scan.
const MAX_COMPONENTS: usize = 20;
/// At most this many vulnerabilities are kept in a finding's evidence.
const MAX_LISTED: usize = 25;
const OSV_QUERY: &str = "https://api.osv.dev/v1/query";
const NVD_CVES: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_FEED: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_API: &str = "https://api.first.org/data/v1/epss";
/// NVD allows 5 requests in 30 seconds without an API key, 50 with one.
const NVD_WINDOW: Duration = Duration::from_secs(30);
/// A scan waits at most this long for NVD's rate limit before giving up.
const NVD_MAX_WAIT: Duration = Duration::from_secs(45);

// ─── What Verdyx knows to look for ────────────────────────────────────────

/// Where a version can be seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    /// The `Server` or `X-Powered-By` header.
    Banner,
    /// `<meta name="generator">`.
    Generator,
    /// A script URL or Angular's `ng-version`.
    Script,
}

/// Which vulnerability database has the software.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Database {
    /// OSV.dev, an npm package.
    Osv(&'static str),
    /// NVD, a CPE vendor and product.
    Nvd(&'static str, &'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Software {
    /// Stable: part of a finding's fingerprint.
    pub key: &'static str,
    pub name: &'static str,
    pub found_in: Where,
    pub database: Database,
    /// The names it goes by in banners, generator tags and URLs, lowercase.
    pub aliases: &'static [&'static str],
}

const fn sw(
    key: &'static str,
    name: &'static str,
    found_in: Where,
    database: Database,
    aliases: &'static [&'static str],
) -> Software {
    Software {
        key,
        name,
        found_in,
        database,
        aliases,
    }
}

use Database::{Nvd, Osv};
use Where::{Banner, Generator, Script};

pub const SOFTWARE: &[Software] = &[
    sw("nginx", "nginx", Banner, Nvd("f5", "nginx"), &["nginx"]),
    sw(
        "apache-httpd",
        "Apache HTTP Server",
        Banner,
        Nvd("apache", "http_server"),
        &["apache"],
    ),
    sw("php", "PHP", Banner, Nvd("php", "php"), &["php"]),
    sw(
        "openssl",
        "OpenSSL",
        Banner,
        Nvd("openssl", "openssl"),
        &["openssl"],
    ),
    sw(
        "iis",
        "Microsoft IIS",
        Banner,
        Nvd("microsoft", "internet_information_services"),
        &["microsoft-iis"],
    ),
    sw(
        "lighttpd",
        "lighttpd",
        Banner,
        Nvd("lighttpd", "lighttpd"),
        &["lighttpd"],
    ),
    sw(
        "wordpress",
        "WordPress",
        Generator,
        Nvd("wordpress", "wordpress"),
        &["wordpress"],
    ),
    sw(
        "drupal",
        "Drupal",
        Generator,
        Nvd("drupal", "drupal"),
        &["drupal"],
    ),
    sw("jquery", "jQuery", Script, Osv("jquery"), &["jquery"]),
    sw(
        "jquery-ui",
        "jQuery UI",
        Script,
        Osv("jquery-ui"),
        &["jquery-ui", "jqueryui"],
    ),
    sw(
        "jquery-migrate",
        "jQuery Migrate",
        Script,
        Osv("jquery-migrate"),
        &["jquery-migrate"],
    ),
    sw(
        "bootstrap",
        "Bootstrap",
        Script,
        Osv("bootstrap"),
        &["bootstrap", "twitter-bootstrap"],
    ),
    sw(
        "angularjs",
        "AngularJS",
        Script,
        Osv("angular"),
        &["angular", "angular.js", "angularjs"],
    ),
    sw("angular", "Angular", Script, Osv("@angular/core"), &[]),
    sw(
        "lodash",
        "Lodash",
        Script,
        Osv("lodash"),
        &["lodash", "lodash.js"],
    ),
    sw(
        "underscore",
        "Underscore.js",
        Script,
        Osv("underscore"),
        &["underscore", "underscore.js"],
    ),
    sw(
        "moment",
        "Moment.js",
        Script,
        Osv("moment"),
        &["moment", "moment.js"],
    ),
    sw(
        "handlebars",
        "Handlebars",
        Script,
        Osv("handlebars"),
        &["handlebars", "handlebars.js"],
    ),
    sw("vue", "Vue.js", Script, Osv("vue"), &["vue", "vue.js"]),
    sw(
        "dompurify",
        "DOMPurify",
        Script,
        Osv("dompurify"),
        &["dompurify"],
    ),
    sw(
        "knockout",
        "Knockout",
        Script,
        Osv("knockout"),
        &["knockout", "knockout.js"],
    ),
];

pub fn software(key: &str) -> Option<&'static Software> {
    SOFTWARE.iter().find(|s| s.key == key)
}

fn by_alias(found_in: Where, alias: &str) -> Option<&'static Software> {
    SOFTWARE
        .iter()
        .find(|s| s.found_in == found_in && s.aliases.contains(&alias))
}

// ─── Versions ─────────────────────────────────────────────────────────────

fn segments(v: &str) -> Vec<(u64, String)> {
    v.split(['.', '-', '+', '_'])
        .map(|s| {
            let digits = s.chars().take_while(char::is_ascii_digit).count();
            (
                s[..digits].parse().unwrap_or(0),
                s[digits..].to_ascii_lowercase(),
            )
        })
        .collect()
}

/// Compares versions segment by segment, numbers as numbers, so 1.10 is
/// after 1.9 and OpenSSL's 1.1.1f is after 1.1.1.
pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (x, y) = (segments(a), segments(b));
    let blank = (0, String::new());
    for i in 0..x.len().max(y.len()) {
        let (p, q) = (x.get(i).unwrap_or(&blank), y.get(i).unwrap_or(&blank));
        let o = p.0.cmp(&q.0).then_with(|| p.1.cmp(&q.1));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

// ─── Finding versions on a page ───────────────────────────────────────────

/// A version Verdyx saw.
#[derive(Clone, Debug, PartialEq)]
pub struct Component {
    pub software: &'static Software,
    pub version: String,
    /// Where: the header and its value, the generator tag, or the script URL.
    pub seen: String,
}

/// Software that was named without a usable version.
#[derive(Clone, Debug, PartialEq)]
pub struct Unversioned {
    pub software: &'static Software,
    pub seen: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detection {
    pub components: Vec<Component>,
    pub unversioned: Vec<Unversioned>,
}

static BANNER_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z][A-Za-z0-9_.-]*)/v?(\d+(?:\.\d+)+[a-z]?)\b").expect("banner regex")
});
static META_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<meta\b[^>]*>").expect("meta regex"));
static GENERATOR_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bname\s*=\s*["']?generator\b"#).expect("generator regex"));
static CONTENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("content regex")
});
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d+\.\d+(?:\.\d+)?)\b").expect("version regex"));
static NG_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bng-version\s*=\s*["']?(\d+\.\d+\.\d+)"#).expect("ng-version regex")
});
/// `/npm/jquery@3.4.1/…`, `unpkg.com/vue@2.6.10/…`
static AT_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|/)([a-z0-9][a-z0-9._-]*)@v?(\d+\.\d+(?:\.\d+)?)(?:/|$)").expect("npm regex")
});
/// `/ajax/libs/jquery/3.4.1/…` (cdnjs, Google Hosted Libraries)
static LIBS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/libs/([a-z0-9._-]+)/v?(\d+\.\d+(?:\.\d+)?)/").expect("libs regex")
});
/// `code.jquery.com/ui/1.12.1/jquery-ui.min.js`
static JQUERY_UI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/ui/(\d+\.\d+\.\d+)/jquery-ui").expect("jquery-ui regex"));
/// `jquery-3.4.1.min.js`, `jquery-ui-1.12.1.js`
static VERSIONED_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"/([a-z][a-z0-9._-]*?)[-.]v?(\d+\.\d+(?:\.\d+)?)(?:[.-](?:slim|min|bundle|esm|umd|prod|production))*\.js$",
    )
    .expect("file regex")
});

/// The library and version a script URL names, if Verdyx knows the library.
pub fn library_in_url(url: &str) -> Option<(&'static Software, String)> {
    let path = Url::parse(url).ok()?.path().to_ascii_lowercase();
    let from = |re: &Regex, name: Option<usize>, version: usize| {
        re.captures(&path).and_then(|c| {
            let alias = name.map_or("jquery-ui", |n| c.get(n).map_or("", |m| m.as_str()));
            let sw = by_alias(Script, alias)?;
            Some((sw, c.get(version)?.as_str().to_string()))
        })
    };
    from(&AT_VERSION, Some(1), 2)
        .or_else(|| from(&LIBS_PATH, Some(1), 2))
        .or_else(|| from(&JQUERY_UI, None, 1))
        .or_else(|| from(&VERSIONED_FILE, Some(1), 2))
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// The versions in a page's headers and HTML. `page_url` resolves relative
/// script URLs.
pub fn detect(
    server: Option<&str>,
    powered_by: Option<&str>,
    html: &str,
    page_url: &str,
) -> Detection {
    let mut d = Detection::default();
    for (header, value) in [("Server", server), ("X-Powered-By", powered_by)] {
        let Some(value) = value else { continue };
        let seen = clip(&format!("{header}: {value}"), 200);
        let mut versioned = HashSet::new();
        for c in BANNER_TOKEN.captures_iter(value) {
            let name = c[1].to_ascii_lowercase();
            if let Some(sw) = by_alias(Banner, &name) {
                versioned.insert(sw.key);
                d.components.push(Component {
                    software: sw,
                    version: c[2].to_string(),
                    seen: seen.clone(),
                });
            }
        }
        let lower = value.to_ascii_lowercase();
        for token in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            if let Some(sw) = by_alias(Banner, token) {
                if !versioned.contains(sw.key) {
                    d.unversioned.push(Unversioned {
                        software: sw,
                        seen: seen.clone(),
                    });
                }
            }
        }
    }

    for tag in META_TAG.find_iter(html) {
        let tag = tag.as_str();
        if !GENERATOR_NAME.is_match(tag) {
            continue;
        }
        let Some(content) = CONTENT
            .captures(tag)
            .and_then(|c| c.get(1).or(c.get(2)))
            .map(|m| m.as_str().trim().to_string())
        else {
            continue;
        };
        let lower = content.to_ascii_lowercase();
        let Some(sw) = SOFTWARE
            .iter()
            .filter(|s| s.found_in == Generator)
            .find(|s| s.aliases.iter().any(|a| lower.starts_with(a)))
        else {
            continue;
        };
        let seen = clip(
            &format!("<meta name=\"generator\" content=\"{content}\">"),
            200,
        );
        match VERSION.captures(&lower) {
            Some(c) => d.components.push(Component {
                software: sw,
                version: c[1].to_string(),
                seen,
            }),
            None => d.unversioned.push(Unversioned { software: sw, seen }),
        }
    }

    let base = Url::parse(page_url).ok();
    for c in SCRIPT_SRC.captures_iter(html) {
        let src = c[1].trim();
        let Some(url) = base.as_ref().and_then(|b| b.join(src).ok()) else {
            continue;
        };
        if let Some((sw, version)) = library_in_url(url.as_str()) {
            d.components.push(Component {
                software: sw,
                version,
                seen: clip(url.as_str(), 500),
            });
        }
    }
    if let Some(c) = NG_VERSION.captures(html) {
        if let Some(sw) = software("angular") {
            d.components.push(Component {
                software: sw,
                version: c[1].to_string(),
                seen: format!("ng-version=\"{}\"", &c[1]),
            });
        }
    }

    let mut seen = HashSet::new();
    d.components
        .retain(|c| seen.insert((c.software.key, c.version.clone())));
    d.components.truncate(MAX_COMPONENTS);
    let versioned: HashSet<&str> = d.components.iter().map(|c| c.software.key).collect();
    let mut named = HashSet::new();
    d.unversioned
        .retain(|u| !versioned.contains(u.software.key) && named.insert(u.software.key));
    d
}

// ─── Vulnerabilities ──────────────────────────────────────────────────────

/// A published vulnerability that applies to a version.
#[derive(Clone, Debug, PartialEq)]
pub struct Vuln {
    /// The CVE when there is one, else the database's own id (GHSA-…).
    pub id: String,
    /// critical, high, medium or low, when the database gives one.
    pub rating: Option<&'static str>,
    /// CVSS base score, when the database gives one.
    pub score: Option<f64>,
    pub summary: String,
}

fn rating_rank(r: Option<&str>) -> u8 {
    match r {
        Some("critical") => 4,
        Some("high") => 3,
        Some("medium") => 2,
        Some("low") => 1,
        _ => 0,
    }
}

fn rating_from_score(score: f64) -> Option<&'static str> {
    match score {
        s if s >= 9.0 => Some("critical"),
        s if s >= 7.0 => Some("high"),
        s if s >= 4.0 => Some("medium"),
        s if s > 0.0 => Some("low"),
        _ => None,
    }
}

/// The vulnerabilities in an OSV `/v1/query` answer.
pub fn parse_osv(v: &Value) -> Vec<Vuln> {
    v["vulns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["withdrawn"].is_null())
        .filter_map(|x| {
            let id = x["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|a| a.starts_with("CVE-"))
                .or(x["id"].as_str())?
                .to_string();
            let rating = match x["database_specific"]["severity"]
                .as_str()
                .map(str::to_ascii_uppercase)
                .as_deref()
            {
                Some("CRITICAL") => Some("critical"),
                Some("HIGH") => Some("high"),
                Some("MODERATE" | "MEDIUM") => Some("medium"),
                Some("LOW") => Some("low"),
                _ => None,
            };
            let summary = x["summary"]
                .as_str()
                .or(x["details"].as_str())
                .unwrap_or_default();
            Some(Vuln {
                id,
                rating,
                score: None,
                summary: clip(summary.trim(), 200),
            })
        })
        .collect()
}

/// Whether one NVD `cpeMatch` entry makes `version` of vendor:product
/// vulnerable. A bare `*` with no range is ignored: NVD uses it for "any
/// version" in records about plugins and modules running on the product.
fn cpe_match_applies(m: &Value, vendor: &str, product: &str, version: &str) -> bool {
    if m["vulnerable"] != json!(true) {
        return false;
    }
    let Some(criteria) = m["criteria"].as_str() else {
        return false;
    };
    let parts: Vec<&str> = criteria.split(':').collect();
    if parts.len() < 6 || parts[2] != "a" || parts[3] != vendor || parts[4] != product {
        return false;
    }
    if !matches!(parts[5], "*" | "-") {
        return cmp_versions(version, parts[5]) == Ordering::Equal;
    }
    let bound = |k: &str| m[k].as_str();
    let (si, se, ei, ee) = (
        bound("versionStartIncluding"),
        bound("versionStartExcluding"),
        bound("versionEndIncluding"),
        bound("versionEndExcluding"),
    );
    if si.is_none() && se.is_none() && ei.is_none() && ee.is_none() {
        return false;
    }
    let c = |b: &str| cmp_versions(version, b);
    si.is_none_or(|b| c(b) != Ordering::Less)
        && se.is_none_or(|b| c(b) == Ordering::Greater)
        && ei.is_none_or(|b| c(b) != Ordering::Greater)
        && ee.is_none_or(|b| c(b) == Ordering::Less)
}

fn nvd_score(cve: &Value) -> Option<f64> {
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let Some(metrics) = cve["metrics"][key].as_array() else {
            continue;
        };
        let pick = metrics
            .iter()
            .find(|m| m["type"] == "Primary")
            .or(metrics.first());
        if let Some(s) = pick.and_then(|m| m["cvssData"]["baseScore"].as_f64()) {
            return Some(s);
        }
    }
    None
}

/// The CVEs in an NVD answer that apply to `version`, checked against each
/// CVE's own version ranges.
pub fn parse_nvd(v: &Value, vendor: &str, product: &str, version: &str) -> Vec<Vuln> {
    v["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| &x["cve"])
        .filter(|cve| cve["vulnStatus"] != "Rejected")
        .filter(|cve| {
            cve["configurations"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|c| c["nodes"].as_array().into_iter().flatten())
                .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
                .any(|m| cpe_match_applies(m, vendor, product, version))
        })
        .filter_map(|cve| {
            let id = cve["id"].as_str()?.to_string();
            let score = nvd_score(cve);
            let summary = cve["descriptions"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|d| d["lang"] == "en")
                .and_then(|d| d["value"].as_str())
                .unwrap_or_default();
            Some(Vuln {
                id,
                rating: score.and_then(rating_from_score),
                score,
                summary: clip(summary.trim(), 200),
            })
        })
        .collect()
}

// ─── Lookups ──────────────────────────────────────────────────────────────

struct Cache<V: Clone> {
    entries: Mutex<HashMap<String, (Instant, V)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl<V: Clone> Cache<V> {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, key: &str) -> Option<V> {
        lock(&self.entries)
            .get(key)
            .filter(|(at, _)| at.elapsed() < CACHE_TTL)
            .map(|(_, v)| v.clone())
    }

    fn put(&self, key: String, value: V) {
        let mut map = lock(&self.entries);
        map.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        if map.len() >= CACHE_MAX {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, (Instant::now(), value));
    }
}

static LOOKUPS: LazyLock<Cache<Vec<Vuln>>> = LazyLock::new(Cache::new);
static EPSS: LazyLock<Cache<f64>> = LazyLock::new(Cache::new);
type KevList = Arc<HashSet<String>>;
static KEV: LazyLock<Mutex<Option<(Instant, KevList)>>> = LazyLock::new(|| Mutex::new(None));
static NVD_CALLS: LazyLock<Mutex<VecDeque<Instant>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));

fn nvd_key() -> Option<String> {
    std::env::var("NVD_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())
}

/// Waits for a slot under NVD's rate limit, shared by every scan in this
/// process. Gives up rather than hold a scan for long.
async fn nvd_slot(limit: usize) -> Result<(), String> {
    let deadline = Instant::now() + NVD_MAX_WAIT;
    loop {
        let wait = {
            let mut calls = lock(&NVD_CALLS);
            while calls.front().is_some_and(|t| t.elapsed() >= NVD_WINDOW) {
                calls.pop_front();
            }
            if calls.len() < limit {
                calls.push_back(Instant::now());
                return Ok(());
            }
            let oldest = calls.front().map_or(Duration::ZERO, Instant::elapsed);
            NVD_WINDOW.saturating_sub(oldest) + Duration::from_millis(100)
        };
        if Instant::now() + wait > deadline {
            return Err("NVD's rate limit was reached".into());
        }
        tokio::time::sleep(wait).await;
    }
}

async fn send_json(req: reqwest::RequestBuilder) -> Result<Value, String> {
    let resp = req
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| describe(&e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    resp.json::<Value>()
        .await
        .map_err(|_| "the response wasn't valid JSON".to_string())
}

async fn osv_lookup(package: &str, version: &str) -> Result<Vec<Vuln>, String> {
    let client = api_client(Duration::from_secs(20));
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..5 {
        let mut body =
            json!({ "package": { "name": package, "ecosystem": "npm" }, "version": version });
        if let Some(t) = &token {
            body["page_token"] = json!(t);
        }
        let page = send_json(client.post(OSV_QUERY).json(&body))
            .await
            .map_err(|e| format!("OSV.dev: {e}"))?;
        out.extend(parse_osv(&page));
        match page["next_page_token"].as_str() {
            Some(t) if !t.is_empty() => token = Some(t.to_string()),
            _ => return Ok(out),
        }
    }
    Err("OSV.dev: too many results".into())
}

async fn nvd_lookup(vendor: &str, product: &str, version: &str) -> Result<Vec<Vuln>, String> {
    let client = api_client(Duration::from_secs(30));
    let key = nvd_key();
    let limit = if key.is_some() { 50 } else { 5 };
    let cpe = format!("cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*");
    let mut out = Vec::new();
    let mut start = 0usize;
    for _ in 0..5 {
        nvd_slot(limit).await.map_err(|e| format!("NVD: {e}"))?;
        let mut req = client.get(NVD_CVES).query(&[
            ("cpeName", cpe.as_str()),
            ("resultsPerPage", "2000"),
            ("startIndex", &start.to_string()),
        ]);
        if let Some(k) = &key {
            req = req.header("apiKey", k);
        }
        let page = send_json(req).await.map_err(|e| format!("NVD: {e}"))?;
        let got = page["vulnerabilities"].as_array().map_or(0, Vec::len);
        out.extend(parse_nvd(&page, vendor, product, version));
        start += got;
        let total = page["totalResults"].as_u64().unwrap_or(0) as usize;
        if got == 0 || start >= total {
            return Ok(out);
        }
    }
    Err("NVD: too many results".into())
}

/// The vulnerabilities published for a version, from cache when fresh.
pub async fn lookup(sw: &'static Software, version: &str) -> Result<Vec<Vuln>, String> {
    let cache_key = format!("{}@{version}", sw.key);
    if let Some(v) = LOOKUPS.get(&cache_key) {
        return Ok(v);
    }
    let found = match sw.database {
        Osv(package) => osv_lookup(package, version).await?,
        Nvd(vendor, product) => nvd_lookup(vendor, product, version).await?,
    };
    let mut ids = HashSet::new();
    let found: Vec<Vuln> = found
        .into_iter()
        .filter(|v| ids.insert(v.id.clone()))
        .collect();
    LOOKUPS.put(cache_key, found.clone());
    Ok(found)
}

/// CISA's known exploited vulnerabilities. A stale copy is used if a fresh
/// one can't be read.
pub async fn known_exploited() -> Result<KevList, String> {
    let cached = lock(&KEV).clone();
    if let Some((at, list)) = &cached {
        if at.elapsed() < CACHE_TTL {
            return Ok(list.clone());
        }
    }
    let fetched = send_json(api_client(Duration::from_secs(30)).get(KEV_FEED)).await;
    match fetched {
        Ok(v) => {
            let list: HashSet<String> = v["vulnerabilities"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x["cveID"].as_str().map(str::to_string))
                .collect();
            if list.is_empty() {
                return cached
                    .map(|(_, l)| l)
                    .ok_or_else(|| "CISA KEV: the list was empty".to_string());
            }
            let list = Arc::new(list);
            *lock(&KEV) = Some((Instant::now(), list.clone()));
            Ok(list)
        }
        Err(e) => cached
            .map(|(_, l)| l)
            .ok_or_else(|| format!("CISA KEV: {e}")),
    }
}

/// EPSS scores (the chance of exploitation in the next 30 days) for CVEs.
pub async fn epss_scores(ids: &[String]) -> Result<HashMap<String, f64>, String> {
    let mut out = HashMap::new();
    let mut missing = Vec::new();
    for id in ids.iter().filter(|i| i.starts_with("CVE-")) {
        match EPSS.get(id) {
            Some(s) => {
                out.insert(id.clone(), s);
            }
            None => missing.push(id.clone()),
        }
    }
    let client = api_client(Duration::from_secs(15));
    for chunk in missing.chunks(50) {
        let v = send_json(client.get(EPSS_API).query(&[("cve", chunk.join(","))]))
            .await
            .map_err(|e| format!("EPSS: {e}"))?;
        for row in v["data"].as_array().into_iter().flatten() {
            let (Some(id), Some(score)) = (
                row["cve"].as_str(),
                row["epss"].as_str().and_then(|s| s.parse::<f64>().ok()),
            ) else {
                continue;
            };
            EPSS.put(id.to_string(), score);
            out.insert(id.to_string(), score);
        }
    }
    Ok(out)
}

// ─── The report section ───────────────────────────────────────────────────

fn database_name(sw: &Software) -> &'static str {
    match sw.database {
        Osv(_) => "OSV.dev",
        Nvd(..) => "NVD",
    }
}

fn found_in_label(w: Where) -> &'static str {
    match w {
        Banner => "banner",
        Generator => "generator",
        Script => "script",
    }
}

/// How bad a possible match is: the worst rating, but no more than medium
/// unless one of the CVEs is known to be exploited.
pub fn severity_for(vulns: &[Vuln], kev: &HashSet<String>) -> &'static str {
    let worst = vulns
        .iter()
        .map(|v| v.rating)
        .max_by_key(|r| rating_rank(*r))
        .flatten()
        .unwrap_or("low");
    if vulns.iter().any(|v| kev.contains(&v.id)) || rating_rank(Some(worst)) <= 2 {
        worst
    } else {
        "medium"
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The finding-shaped issue for one version with vulnerabilities.
pub fn issue_for(
    c: &Component,
    vulns: &[Vuln],
    kev: &HashSet<String>,
    kev_known: bool,
    epss: &HashMap<String, f64>,
    page_url: &str,
) -> Value {
    let sw = c.software;
    let exploited = vulns.iter().filter(|v| kev.contains(&v.id)).count();
    let mut sorted: Vec<&Vuln> = vulns.iter().collect();
    sorted.sort_by(|a, b| {
        kev.contains(&b.id)
            .cmp(&kev.contains(&a.id))
            .then_with(|| rating_rank(b.rating).cmp(&rating_rank(a.rating)))
            .then_with(|| {
                b.score
                    .unwrap_or(0.0)
                    .partial_cmp(&a.score.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| b.id.cmp(&a.id))
    });
    let listed: Vec<Value> = sorted
        .iter()
        .take(MAX_LISTED)
        .map(|v| {
            json!({
                "id": v.id, "rating": v.rating, "score": v.score,
                "knownExploited": kev.contains(&v.id), "epss": epss.get(&v.id),
                "summary": v.summary,
            })
        })
        .collect();
    let cve_list = sorted
        .iter()
        .take(10)
        .map(|v| {
            let mut bits = Vec::new();
            if kev.contains(&v.id) {
                bits.push("known exploited".to_string());
            }
            match (v.rating, v.score) {
                (Some(r), Some(s)) => bits.push(format!("{r} {s:.1}")),
                (Some(r), None) => bits.push(r.to_string()),
                _ => {}
            }
            if let Some(e) = epss.get(&v.id) {
                bits.push(format!("EPSS {:.0}%", e * 100.0));
            }
            if bits.is_empty() {
                v.id.clone()
            } else {
                format!("{} ({})", v.id, bits.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ");
    let cve_list = if sorted.len() > 10 {
        format!("{cve_list}; and {} more", sorted.len() - 10)
    } else {
        cve_list
    };

    let count = plural(
        vulns.len(),
        "published vulnerability",
        "published vulnerabilities",
    );
    let title = if exploited > 0 {
        format!(
            "Possibly vulnerable: {} {} ({count}, {exploited} known exploited)",
            sw.name, c.version
        )
    } else {
        format!("Possibly vulnerable: {} {} ({count})", sw.name, c.version)
    };
    let (confidence, why) = match sw.found_in {
        Script => (
            "version-match",
            "The version comes from the script's URL, so it's likely right, but whether \
             these vulnerabilities can be exploited depends on how the site uses the library.",
        ),
        Banner | Generator => (
            "banner-match",
            "The version comes from what the server says about itself. Vendors and Linux \
             distributions often backport fixes without changing it, so check the installed \
             version before acting.",
        ),
    };
    let mut detail = format!(
        "{} reports {} {}, a version with {count} in {}. Verdyx matched the version only and \
         didn't test anything. {why}",
        c.seen,
        sw.name,
        c.version,
        database_name(sw)
    );
    if !kev_known {
        detail.push_str(
            " CISA's list of exploited vulnerabilities couldn't be read, so none are marked \
             as exploited.",
        );
    }
    let asset = if sw.found_in == Script {
        c.seen.clone()
    } else {
        page_url.to_string()
    };
    json!({
        "id": format!("{}@{}", sw.key, c.version),
        "severity": severity_for(vulns, kev),
        "title": title,
        "detail": detail,
        "component": sw.name,
        "key": sw.key,
        "version": c.version,
        "foundIn": found_in_label(sw.found_in),
        "seen": c.seen,
        "asset": asset,
        "database": database_name(sw),
        "confidence": confidence,
        "vulnerabilityCount": vulns.len(),
        "knownExploited": exploited,
        "cveList": cve_list,
        "vulnerabilities": listed,
    })
}

/// The `cve` section, from what was detected and looked up.
pub fn build_section(
    host: &str,
    page_url: &str,
    det: &Detection,
    lookups: &[(Component, Result<Vec<Vuln>, String>)],
    kev: &Result<KevList, String>,
    epss: &Result<HashMap<String, f64>, String>,
) -> Value {
    let empty_kev = HashSet::new();
    let kev_list: &HashSet<String> = kev.as_ref().map_or(&empty_kev, |k| k.as_ref());
    let empty_epss = HashMap::new();
    let epss_map = epss.as_ref().unwrap_or(&empty_epss);
    let mut components = Vec::new();
    let mut issues = Vec::new();
    let mut errors = Vec::new();
    for (c, r) in lookups {
        let sw = c.software;
        let mut entry = json!({
            "key": sw.key, "name": sw.name, "version": c.version,
            "foundIn": found_in_label(sw.found_in), "seen": c.seen, "database": database_name(sw),
        });
        match r {
            Ok(v) => {
                entry["vulnerabilities"] = json!(v.len());
                if !v.is_empty() {
                    issues.push(issue_for(c, v, kev_list, kev.is_ok(), epss_map, page_url));
                }
            }
            Err(e) => {
                entry["error"] = json!(e);
                errors.push(format!(
                    "{} {} couldn't be looked up ({e})",
                    sw.name, c.version
                ));
            }
        }
        components.push(entry);
    }
    let unversioned: Vec<Value> = det
        .unversioned
        .iter()
        .map(|u| json!({ "key": u.software.key, "name": u.software.name, "seen": u.seen }))
        .collect();
    let mut section = json!({
        "available": errors.is_empty(),
        "host": host,
        "pageUrl": page_url,
        "components": components,
        "unversioned": unversioned,
        "knownExploitedList": match kev {
            Ok(_) => json!({ "available": true }),
            Err(e) => json!({ "available": false, "error": e }),
        },
        "epss": match epss {
            Ok(_) => json!({ "available": true }),
            Err(e) => json!({ "available": false, "error": e }),
        },
        "issues": issues,
    });
    if !errors.is_empty() {
        section["error"] = json!(errors.join("; "));
    }
    if lookups.is_empty() {
        section["note"] = json!(
            "The site showed no software versions Verdyx recognizes, so nothing was looked up. \
             That isn't the same as having no vulnerable software."
        );
    }
    section
}

/// What a GET of the page showed.
pub struct Page {
    pub final_url: String,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub html: String,
}

async fn fetch_page(url: &str) -> Result<Page, String> {
    check_url(url).map_err(str::to_string)?;
    let client = target_client(Duration::from_secs(10));
    let mut resp = client.get(url).send().await.map_err(|e| describe(&e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let header = |name: &str| {
        let values: Vec<String> = resp
            .headers()
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        (!values.is_empty()).then(|| values.join(", "))
    };
    let server = header("server");
    let powered_by = header("x-powered-by");
    let final_url = resp.url().to_string();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| describe(&e))? {
        body.extend_from_slice(&chunk);
        if body.len() >= MAX_PAGE_BYTES {
            body.truncate(MAX_PAGE_BYTES);
            break;
        }
    }
    Ok(Page {
        final_url,
        server,
        powered_by,
        html: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn detect_page(p: &Page) -> Detection {
    detect(
        p.server.as_deref(),
        p.powered_by.as_deref(),
        &p.html,
        &p.final_url,
    )
}

/// The `cve` section for a findings scan of `page_url` on `host`.
pub async fn cve_section(page_url: &str, host: &str) -> Value {
    let page = match fetch_page(page_url).await {
        Ok(p) => p,
        Err(e) => {
            return json!({
                "available": false,
                "host": host,
                "pageUrl": page_url,
                "error": format!("The page couldn't be fetched: {e}"),
            })
        }
    };
    let det = detect_page(&page);
    let mut lookups: Vec<(usize, Component, Result<Vec<Vuln>, String>)> =
        stream::iter(det.components.iter().cloned().enumerate())
            .map(|(i, c)| async move {
                let r = lookup(c.software, &c.version).await;
                (i, c, r)
            })
            .buffer_unordered(4)
            .collect()
            .await;
    lookups.sort_by_key(|(i, ..)| *i);
    let lookups: Vec<(Component, Result<Vec<Vuln>, String>)> =
        lookups.into_iter().map(|(_, c, r)| (c, r)).collect();
    let ids: Vec<String> = lookups
        .iter()
        .filter_map(|(_, r)| r.as_ref().ok())
        .flatten()
        .map(|v| v.id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (kev, epss) = if ids.is_empty() {
        (Ok(Arc::new(HashSet::new())), Ok(HashMap::new()))
    } else {
        tokio::join!(known_exploited(), epss_scores(&ids))
    };
    build_section(host, page_url, &det, &lookups, &kev, &epss)
}

// ─── Retests ──────────────────────────────────────────────────────────────

/// What a retest does after reading the page again.
#[derive(Debug, PartialEq)]
pub enum Step {
    Done(Recheck),
    /// The same version is still there: look up whether it's still affected.
    LookUp(&'static Software),
}

/// The first part of a retest: is the same version of `key` still there?
pub fn recheck_step(det: &Detection, key: &str, version: &str) -> Step {
    let Some(sw) = software(key) else {
        return Step::Done(Recheck::Inconclusive(
            "Verdyx doesn't check this software any more.".into(),
        ));
    };
    let same: Vec<&Component> = det
        .components
        .iter()
        .filter(|c| c.software.key == key)
        .collect();
    if same.iter().any(|c| c.version == version) {
        return Step::LookUp(sw);
    }
    if let Some(c) = same.first() {
        let now: Vec<&str> = same.iter().map(|c| c.version.as_str()).collect();
        return Step::Done(Recheck::Absent(json!({
            "detail": format!("{} {version} isn't seen any more: it's now {}.", sw.name, now.join(", ")),
            "seen": c.seen,
        })));
    }
    if det.unversioned.iter().any(|u| u.software.key == key) {
        return Step::Done(Recheck::Inconclusive(format!(
            "{} no longer shows its version, so Verdyx can't tell whether it was updated. \
             Hiding a version doesn't fix its vulnerabilities.",
            sw.name
        )));
    }
    match sw.found_in {
        Script => Step::Done(Recheck::Absent(json!({
            "detail": format!("The page no longer loads {} {version}.", sw.name),
        }))),
        Banner | Generator => Step::Done(Recheck::Inconclusive(format!(
            "The site doesn't name {} any more, so Verdyx can't tell whether it was updated.",
            sw.name
        ))),
    }
}

/// The second part: whether the version still has vulnerabilities.
pub fn recheck_after_lookup(
    sw: &Software,
    version: &str,
    found: Result<Vec<Vuln>, String>,
) -> Recheck {
    match found {
        Err(e) => Recheck::Inconclusive(format!("The vulnerability lookup failed: {e}")),
        Ok(v) if v.is_empty() => Recheck::Absent(json!({
            "detail": format!(
                "{} {version} is still there, but {} no longer lists vulnerabilities for it.",
                sw.name,
                database_name(sw)
            ),
        })),
        Ok(v) => Recheck::Present(json!({
            "detail": format!(
                "{} {version} is still there, with {}.",
                sw.name,
                plural(v.len(), "published vulnerability", "published vulnerabilities")
            ),
            "vulnerabilityCount": v.len(),
        })),
    }
}

/// Retests a `vulnerable_component` finding.
pub async fn recheck_component(page_url: &str, key: &str, version: &str) -> Recheck {
    let page = match fetch_page(page_url).await {
        Ok(p) => p,
        Err(e) => return Recheck::Inconclusive(format!("The page couldn't be fetched: {e}")),
    };
    match recheck_step(&detect_page(&page), key, version) {
        Step::Done(r) => r,
        Step::LookUp(sw) => recheck_after_lookup(sw, version, lookup(sw, version).await),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(d: &Detection) -> Vec<String> {
        d.components
            .iter()
            .map(|c| format!("{}@{}", c.software.key, c.version))
            .collect()
    }

    fn vuln(id: &str, rating: Option<&'static str>) -> Vuln {
        Vuln {
            id: id.into(),
            rating,
            score: None,
            summary: String::new(),
        }
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert_eq!(cmp_versions("1.10.0", "1.9.9"), Ordering::Greater);
        assert_eq!(cmp_versions("2.4", "2.4.0"), Ordering::Equal);
        assert_eq!(cmp_versions("1.1.1f", "1.1.1g"), Ordering::Less);
        assert_eq!(cmp_versions("1.1.1", "1.1.1f"), Ordering::Less);
        assert_eq!(cmp_versions("10.0", "8.5"), Ordering::Greater);
    }

    #[test]
    fn banners_give_versions_and_say_when_there_is_none() {
        let d = detect(
            Some("Apache/2.4.49 (Unix) OpenSSL/1.1.1f mod_wsgi/4.9"),
            Some("PHP/7.4.3"),
            "",
            "https://example.com/",
        );
        assert_eq!(
            keys(&d),
            vec!["apache-httpd@2.4.49", "openssl@1.1.1f", "php@7.4.3"]
        );
        assert_eq!(
            d.components[0].seen,
            "Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1f mod_wsgi/4.9"
        );
        assert!(d.unversioned.is_empty());

        let d = detect(Some("nginx"), Some("Express"), "", "https://example.com/");
        assert!(d.components.is_empty());
        assert_eq!(d.unversioned.len(), 1);
        assert_eq!(d.unversioned[0].software.key, "nginx");
        // A major version only can't be matched.
        let d = detect(Some("Apache/2"), None, "", "https://example.com/");
        assert!(d.components.is_empty());
        assert_eq!(d.unversioned[0].software.key, "apache-httpd");
        // Software Verdyx doesn't know is ignored.
        let d = detect(Some("cloudflare"), None, "", "https://example.com/");
        assert_eq!(d, Detection::default());
        let d = detect(Some("Microsoft-IIS/10.0"), None, "", "https://example.com/");
        assert_eq!(keys(&d), vec!["iis@10.0"]);
    }

    #[test]
    fn generator_tags_and_script_urls_give_versions() {
        let html = r#"<meta content="WordPress 6.1.1" name="generator">
            <meta name='generator' content='Drupal 10 (https://www.drupal.org)'>
            <script src="/wp-includes/js/jquery/jquery-3.4.1.min.js?ver=6.1.1"></script>
            <script src="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.bundle.min.js"></script>
            <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js"></script>
            <script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.7.8/angular.min.js"></script>
            <script src="https://code.jquery.com/ui/1.12.1/jquery-ui.min.js"></script>
            <script src="/static/jquery-migrate-3.0.1.min.js"></script>
            <script src="/static/app-2.3.4.min.js"></script>
            <script src="/static/jquery.min.js"></script>
            <app-root ng-version="12.2.16"></app-root>"#;
        let d = detect(None, None, html, "https://www.example.com/blog/");
        assert_eq!(
            keys(&d),
            vec![
                "wordpress@6.1.1",
                "jquery@3.4.1",
                "bootstrap@4.3.1",
                "lodash@4.17.15",
                "angularjs@1.7.8",
                "jquery-ui@1.12.1",
                "jquery-migrate@3.0.1",
                "angular@12.2.16",
            ]
        );
        assert_eq!(
            d.components[1].seen,
            "https://www.example.com/wp-includes/js/jquery/jquery-3.4.1.min.js?ver=6.1.1"
        );
        // Drupal named only its major version.
        assert_eq!(d.unversioned.len(), 1);
        assert_eq!(d.unversioned[0].software.key, "drupal");
    }

    #[test]
    fn the_same_version_is_listed_once() {
        let html = r#"<script src="/a/jquery-3.4.1.min.js"></script><script src="https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js"></script>"#;
        let d = detect(Some("nginx/1.18.0"), None, html, "https://example.com/");
        assert_eq!(keys(&d), vec!["nginx@1.18.0", "jquery@3.4.1"]);
    }

    #[test]
    fn osv_answers_prefer_the_cve_and_skip_withdrawn() {
        let v = json!({"vulns": [
            {"id": "GHSA-gxr4-xjj5-5px2", "aliases": ["BIT-x", "CVE-2020-11022"], "summary": "XSS",
             "database_specific": {"severity": "MODERATE"}},
            {"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "summary": "s", "database_specific": {"severity": "HIGH"}},
            {"id": "GHSA-dead", "withdrawn": "2024-01-01T00:00:00Z"}
        ]});
        let got = parse_osv(&v);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, "CVE-2020-11022");
        assert_eq!(got[0].rating, Some("medium"));
        assert_eq!(got[1].id, "GHSA-aaaa-bbbb-cccc");
        assert_eq!(got[1].rating, Some("high"));
        assert!(parse_osv(&json!({})).is_empty());
    }

    fn nvd_cve(id: &str, status: &str, matches: Value, score: f64) -> Value {
        json!({"cve": {"id": id, "vulnStatus": status,
            "descriptions": [{"lang": "en", "value": "desc"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]},
            "configurations": [{"nodes": [{"cpeMatch": matches}]}]}})
    }

    #[test]
    fn nvd_answers_are_checked_against_each_range() {
        let v = json!({"vulnerabilities": [
            nvd_cve("CVE-1", "Analyzed", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}]), 7.7),
            // Fixed before this version.
            nvd_cve("CVE-2", "Analyzed", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "1.17.0"}]), 9.8),
            // "Any version", in a record about something running on nginx.
            nvd_cve("CVE-3", "Analyzed", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]), 5.0),
            // nginx isn't the vulnerable part.
            nvd_cve("CVE-4", "Analyzed", json!([{"vulnerable": false, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}]), 5.0),
            // The exact version.
            nvd_cve("CVE-5", "Modified", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}]), 3.1),
            nvd_cve("CVE-6", "Rejected", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}]), 9.0),
            // Another product.
            nvd_cve("CVE-7", "Analyzed", json!([{"vulnerable": true, "criteria": "cpe:2.3:a:f5:njs:1.18.0:*:*:*:*:*:*:*"}]), 9.0),
        ]});
        let got = parse_nvd(&v, "f5", "nginx", "1.18.0");
        let ids: Vec<&str> = got.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-1", "CVE-5"]);
        assert_eq!(got[0].rating, Some("high"));
        assert_eq!(got[0].score, Some(7.7));
        assert_eq!(got[1].rating, Some("low"));
    }

    #[test]
    fn severity_is_capped_unless_exploited() {
        let vulns = vec![vuln("CVE-A", Some("critical")), vuln("CVE-B", Some("low"))];
        assert_eq!(severity_for(&vulns, &HashSet::new()), "medium");
        let kev: HashSet<String> = ["CVE-B".to_string()].into();
        assert_eq!(severity_for(&vulns, &kev), "critical");
        assert_eq!(
            severity_for(&[vuln("CVE-C", Some("low"))], &HashSet::new()),
            "low"
        );
        assert_eq!(
            severity_for(&[vuln("GHSA-x", None)], &HashSet::new()),
            "low"
        );
    }

    fn component(key: &str, version: &str, seen: &str) -> Component {
        Component {
            software: software(key).unwrap(),
            version: version.into(),
            seen: seen.into(),
        }
    }

    #[test]
    fn a_match_is_only_ever_possible() {
        let c = component("nginx", "1.18.0", "Server: nginx/1.18.0");
        let kev: HashSet<String> = ["CVE-2021-23017".to_string()].into();
        let epss: HashMap<String, f64> = [("CVE-2021-23017".to_string(), 0.53)].into();
        let i = issue_for(
            &c,
            &[
                Vuln {
                    score: Some(7.7),
                    ..vuln("CVE-2021-23017", Some("high"))
                },
                vuln("CVE-2022-41741", Some("medium")),
            ],
            &kev,
            true,
            &epss,
            "https://example.com/",
        );
        assert_eq!(i["id"], "nginx@1.18.0");
        assert_eq!(
            i["title"],
            "Possibly vulnerable: nginx 1.18.0 (2 published vulnerabilities, 1 known exploited)"
        );
        assert_eq!(i["severity"], "high");
        assert_eq!(i["confidence"], "banner-match");
        assert_eq!(i["asset"], "https://example.com/");
        assert!(i["detail"]
            .as_str()
            .unwrap()
            .contains("didn't test anything"));
        assert!(i["detail"].as_str().unwrap().contains("backport"));
        assert_eq!(
            i["cveList"],
            "CVE-2021-23017 (known exploited, high 7.7, EPSS 53%); CVE-2022-41741 (medium)"
        );
        assert_eq!(i["vulnerabilities"][0]["knownExploited"], true);

        let c = component("jquery", "3.4.1", "https://example.com/jquery-3.4.1.min.js");
        let i = issue_for(
            &c,
            &[vuln("CVE-2020-11022", Some("medium"))],
            &HashSet::new(),
            false,
            &HashMap::new(),
            "https://example.com/",
        );
        assert_eq!(
            i["title"],
            "Possibly vulnerable: jQuery 3.4.1 (1 published vulnerability)"
        );
        assert_eq!(i["confidence"], "version-match");
        assert_eq!(i["asset"], "https://example.com/jquery-3.4.1.min.js");
        assert!(i["detail"].as_str().unwrap().contains("couldn't be read"));
    }

    #[test]
    fn a_failed_lookup_makes_the_check_incomplete() {
        let det = Detection {
            components: vec![
                component("nginx", "1.18.0", "Server: nginx/1.18.0"),
                component("jquery", "3.4.1", "https://example.com/jquery-3.4.1.js"),
                component("vue", "3.4.0", "https://example.com/vue-3.4.0.js"),
            ],
            unversioned: vec![],
        };
        let lookups = vec![
            (det.components[0].clone(), Err("NVD: timed out".to_string())),
            (
                det.components[1].clone(),
                Ok(vec![vuln("CVE-2020-11022", Some("medium"))]),
            ),
            (det.components[2].clone(), Ok(vec![])),
        ];
        let s = build_section(
            "example.com",
            "https://example.com/",
            &det,
            &lookups,
            &Ok(Arc::new(HashSet::new())),
            &Err("EPSS: HTTP 503".into()),
        );
        assert_eq!(s["available"], false);
        assert!(s["error"]
            .as_str()
            .unwrap()
            .contains("nginx 1.18.0 couldn't be looked up"));
        // What was found is still reported.
        assert_eq!(s["issues"].as_array().unwrap().len(), 1);
        assert_eq!(s["components"][2]["vulnerabilities"], 0);
        assert_eq!(s["epss"]["available"], false);

        let s = build_section(
            "example.com",
            "https://example.com/",
            &Detection::default(),
            &[],
            &Ok(Arc::new(HashSet::new())),
            &Ok(HashMap::new()),
        );
        assert_eq!(s["available"], true);
        assert!(s["note"].as_str().unwrap().contains("isn't the same as"));
    }

    #[test]
    fn retests_never_call_a_hidden_version_fixed() {
        let det =
            |server: Option<&str>, html: &str| detect(server, None, html, "https://example.com/");
        // Same version: look it up again.
        assert_eq!(
            recheck_step(&det(Some("nginx/1.18.0"), ""), "nginx", "1.18.0"),
            Step::LookUp(software("nginx").unwrap())
        );
        // Updated.
        assert!(matches!(
            recheck_step(&det(Some("nginx/1.25.3"), ""), "nginx", "1.18.0"),
            Step::Done(Recheck::Absent(_))
        ));
        // Version hidden, or the banner gone: can't tell.
        assert!(matches!(
            recheck_step(&det(Some("nginx"), ""), "nginx", "1.18.0"),
            Step::Done(Recheck::Inconclusive(_))
        ));
        assert!(matches!(
            recheck_step(&det(None, ""), "nginx", "1.18.0"),
            Step::Done(Recheck::Inconclusive(_))
        ));
        // A library the page no longer loads is gone.
        assert!(matches!(
            recheck_step(&det(None, "<p>hi</p>"), "jquery", "3.4.1"),
            Step::Done(Recheck::Absent(_))
        ));
        assert!(matches!(
            recheck_step(&det(None, ""), "no-such", "1.0"),
            Step::Done(Recheck::Inconclusive(_))
        ));
        let sw = software("jquery").unwrap();
        assert!(matches!(
            recheck_after_lookup(sw, "3.4.1", Err("OSV.dev: timed out".into())),
            Recheck::Inconclusive(_)
        ));
        assert!(matches!(
            recheck_after_lookup(sw, "3.4.1", Ok(vec![vuln("CVE-2020-11022", None)])),
            Recheck::Present(_)
        ));
        assert!(matches!(
            recheck_after_lookup(sw, "3.4.1", Ok(vec![])),
            Recheck::Absent(_)
        ));
    }

    #[test]
    fn every_key_and_alias_is_unique() {
        let mut keys = HashSet::new();
        let mut aliases = HashSet::new();
        for s in SOFTWARE {
            assert!(keys.insert(s.key), "{}", s.key);
            assert!(!s.key.contains(':'), "{}", s.key);
            for a in s.aliases {
                assert!(aliases.insert((a, s.found_in as u8)), "{a}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "calls OSV.dev, NVD, CISA and FIRST"]
    async fn live_lookups() {
        let jquery = lookup(software("jquery").unwrap(), "3.4.1").await.unwrap();
        assert!(
            jquery.iter().any(|v| v.id == "CVE-2020-11022"),
            "{jquery:?}"
        );
        let nginx = lookup(software("nginx").unwrap(), "1.18.0").await.unwrap();
        assert!(nginx.iter().any(|v| v.id == "CVE-2021-23017"), "{nginx:?}");
        let kev = known_exploited().await.unwrap();
        assert!(kev.len() > 1000);
        let epss = epss_scores(&["CVE-2021-23017".to_string()]).await.unwrap();
        assert!(epss.contains_key("CVE-2021-23017"));
        let s = cve_section("https://example.com/", "example.com").await;
        assert_eq!(s["available"], true, "{s}");
    }
}
