//! A website's security grade, A to F.
//!
//! Built from what any visitor can observe: how the site is served (HTTPS,
//! its certificate, TLS version, HSTS), the protections its headers switch on
//! (CSP, clickjacking, MIME sniffing), its cookies, whether its domain can be
//! used to spoof email, the software versions it advertises, and services
//! exposed on its address. Each finding says what it risks and how to fix it.
//!
//! Passive only: one page load, DNS lookups, a TLS handshake and public data
//! (Shodan InternetDB). Nothing is attacked, so the grade fits any site, and
//! it is labelled as what it is, not a penetration test.
//!
//! The scoring is the Android audit's (see `analysis-engine/src/analyzers/
//! apk_audit.rs`), so the two grades read the same: high −20, medium −8,
//! low −3, info 0; A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F. Two faults
//! make it an F whatever else is right: no HTTPS, and a certificate browsers
//! reject (visitors get a full-page warning, and most apps refuse to connect).

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

/// Shown with every grade.
pub const LABEL: &str = "Passive check of what the site shows any visitor. Not a penetration test.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    fn points(self) -> u32 {
        match self {
            Severity::High => 20,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 0,
        }
    }

    fn parse(s: &str) -> Severity {
        match s.to_ascii_lowercase().as_str() {
            "critical" | "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    /// transport, headers, cookies, email, disclosure or exposure.
    pub category: &'static str,
    pub title: String,
    pub severity: Severity,
    /// What it means for the site and its visitors.
    pub risk: String,
    /// What to change, as specific as it can be.
    pub fix: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Passed {
    pub id: &'static str,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NotChecked {
    pub id: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteGrade {
    /// A to F; `None` when the site couldn't be read well enough to grade.
    pub grade: Option<char>,
    pub score: Option<u8>,
    pub label: &'static str,
    /// Why there is no grade, or why the grade is capped.
    pub note: Option<String>,
    pub findings: Vec<Finding>,
    pub passed: Vec<Passed>,
    pub not_checked: Vec<NotChecked>,
}

/// What the site check observed, as the grade needs it.
#[derive(Debug, Clone, Default)]
pub struct SiteFacts {
    /// The page answered at all.
    pub reachable: bool,
    pub status: u16,
    /// The address the page was finally served from.
    pub final_url: String,
    /// Response headers, lower-case names.
    pub headers: HashMap<String, String>,
    /// Raw `Set-Cookie` values.
    pub cookies: Vec<String>,
    /// `http://` resources loaded by an `https://` page.
    pub mixed_content: Vec<String>,
    /// The `tls` section from [`super::tls::tls_section`]; `Null` when not run.
    pub tls: Value,
    /// The `email` section from [`super::exposure::email_section`].
    pub email: Value,
    /// Open ports Shodan has seen; `None` when Shodan couldn't be reached.
    pub open_ports: Option<Vec<u64>>,
    /// CVEs Shodan links to the address; `None` when unavailable.
    pub host_cves: Option<Vec<String>>,
    pub dnssec: bool,
    pub caa: bool,
    pub security_txt: bool,
    /// [`super::site_probes::legacy_tls`]; `Null` when not run.
    pub legacy_tls: Value,
    /// [`super::site_probes::cors`].
    pub cors: Value,
    /// [`super::site_probes::source_maps`].
    pub source_maps: Value,
    /// [`super::site_probes::email_extras`], read only when the domain has MX records.
    pub email_extras: Value,
    pub has_mx: bool,
    /// The `cve` section from [`super::cve::cve_section`].
    pub components: Value,
    /// Forms from the page analysis (`action`, `method`, `passwordInputs`, `inputs`).
    pub forms: Vec<Value>,
}

const MAX_EVIDENCE: usize = 8;

/// Score out of 100 and its letter.
pub fn grade(findings: &[Finding]) -> (u8, char) {
    let lost: u32 = findings.iter().map(|f| f.severity.points()).sum();
    let score = 100u32.saturating_sub(lost) as u8;
    (score, letter(score))
}

fn letter(score: u8) -> char {
    match score {
        90.. => 'A',
        80.. => 'B',
        65.. => 'C',
        50.. => 'D',
        _ => 'F',
    }
}

struct Builder {
    findings: Vec<Finding>,
    passed: Vec<Passed>,
    not_checked: Vec<NotChecked>,
}

impl Builder {
    #[allow(clippy::too_many_arguments)]
    fn find(
        &mut self,
        id: &str,
        category: &'static str,
        severity: Severity,
        title: impl Into<String>,
        risk: impl Into<String>,
        fix: impl Into<String>,
        evidence: Vec<String>,
    ) {
        self.findings.push(Finding {
            id: id.to_string(),
            category,
            title: title.into(),
            severity,
            risk: risk.into(),
            fix: fix.into(),
            evidence: evidence.into_iter().take(MAX_EVIDENCE).collect(),
        });
    }

    fn pass(&mut self, id: &'static str, title: impl Into<String>) {
        self.passed.push(Passed {
            id,
            title: title.into(),
        });
    }

    fn skip(&mut self, id: &'static str, reason: impl Into<String>) {
        self.not_checked.push(NotChecked {
            id,
            reason: reason.into(),
        });
    }
}

/// Grade a site from what was observed.
pub fn grade_site(f: &SiteFacts) -> SiteGrade {
    let ungraded = |note: String| SiteGrade {
        grade: None,
        score: None,
        label: LABEL,
        note: Some(note),
        findings: Vec::new(),
        passed: Vec::new(),
        not_checked: Vec::new(),
    };
    if !f.reachable || f.status == 0 {
        // The page fetch refuses a certificate browsers reject, so a site with
        // one looks unreachable. The handshake still saw why: grade on that.
        let rejected = rejected_certificate(&f.tls);
        if !rejected.is_empty() {
            let mut b = Builder {
                findings: Vec::new(),
                passed: Vec::new(),
                not_checked: Vec::new(),
            };
            transport_tls(f, &mut b);
            b.skip(
                "page",
                "The page couldn't be loaded because its certificate is rejected, so its headers and cookies weren't checked.",
            );
            let (score, _) = grade(&b.findings);
            let score = score.min(49);
            return SiteGrade {
                grade: Some(letter(score)),
                score: Some(score),
                label: LABEL,
                note: Some("F: browsers reject this site's certificate.".to_string()),
                findings: b.findings,
                passed: b.passed,
                not_checked: b.not_checked,
            };
        }
        return ungraded("The site couldn't be reached, so it wasn't graded.".into());
    }
    if f.status >= 400 {
        return ungraded(format!(
            "The site answered HTTP {}, so the page a visitor would see wasn't read and the site wasn't graded.",
            f.status
        ));
    }

    let mut b = Builder {
        findings: Vec::new(),
        passed: Vec::new(),
        not_checked: Vec::new(),
    };
    let https = f.final_url.to_ascii_lowercase().starts_with("https://");

    transport(f, https, &mut b);
    headers(f, https, &mut b);
    cookies(f, https, &mut b);
    email(f, &mut b);
    email_extras(f, &mut b);
    login_forms(f, &mut b);
    app_layer(f, &mut b);
    components(f, &mut b);
    disclosure(f, &mut b);
    exposure(f, &mut b);
    extras(f, &mut b);

    b.findings.sort_by_key(|x| x.severity);
    let (mut score, _) = grade(&b.findings);
    let mut note = None;
    if !https {
        score = score.min(49);
        note = Some("Capped at F: the site isn't served over HTTPS.".to_string());
    } else if !rejected_certificate(&f.tls).is_empty() {
        score = score.min(49);
        note = Some("Capped at F: browsers reject this site's certificate.".to_string());
    }

    SiteGrade {
        grade: Some(letter(score)),
        score: Some(score),
        label: LABEL,
        note,
        findings: b.findings,
        passed: b.passed,
        not_checked: b.not_checked,
    }
}

// ─────────────────────────── Transport ───────────────────────────

fn transport(f: &SiteFacts, https: bool, b: &mut Builder) {
    if !https {
        b.find(
            "no-https",
            "transport",
            Severity::High,
            "The site isn't served over HTTPS",
            "Everything visitors send and receive, including passwords and cookies, can be read and changed by anyone on the network path.",
            "Get a free certificate (Let's Encrypt, or your host's or CDN's), serve the site over HTTPS, and redirect every http:// request to https:// with a 301.",
            vec![f.final_url.clone()],
        );
        return;
    }
    b.pass("https", "Served over HTTPS");
    transport_tls(f, b);
    transport_hsts_and_content(f, b);
}

/// Certificate problems that make browsers refuse the site.
fn rejected_certificate(tls: &Value) -> Vec<String> {
    tls.get("issues")
        .and_then(Value::as_array)
        .map(|issues| {
            issues
                .iter()
                .filter(|i| {
                    i.get("severity")
                        .and_then(Value::as_str)
                        .map(Severity::parse)
                        == Some(Severity::High)
                        && i.get("id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| id.starts_with("cert-"))
                })
                .filter_map(|i| i.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn transport_tls(f: &SiteFacts, b: &mut Builder) {
    match f.tls.get("available").and_then(Value::as_bool) {
        Some(true) => {
            let issues = f
                .tls
                .get("issues")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if issues.is_empty() {
                b.pass("certificate", "Certificate is valid and trusted");
            }
            for issue in issues {
                let id = issue
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("cert-problem");
                let severity = Severity::parse(
                    issue
                        .get("severity")
                        .and_then(Value::as_str)
                        .unwrap_or("medium"),
                );
                let title = issue
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Certificate problem");
                let detail = issue.get("detail").and_then(Value::as_str).unwrap_or("");
                let fix = match id {
                    "cert-expiring" => "Renew the certificate now, and turn on automatic renewal (certbot, your host or your CDN can do it).",
                    "cert-wrong-name" => "Issue a certificate that lists this host name (or a matching wildcard) and install it.",
                    "cert-untrusted" => "Use a certificate from a public CA and serve the full chain, including the intermediate certificate.",
                    _ => "Install a valid certificate from a public CA and set up automatic renewal.",
                };
                b.find(
                    id,
                    "transport",
                    severity,
                    title,
                    format!("{detail} Visitors get a security warning, and many apps refuse to connect."),
                    fix,
                    vec![],
                );
            }
            match f.tls.get("protocol").and_then(Value::as_str) {
                Some(p) if p.contains("1.0") || p.contains("1.1") || p.to_ascii_lowercase().contains("ssl") => b.find(
                    "old-tls",
                    "transport",
                    Severity::High,
                    format!("The server's best TLS version is {p}"),
                    "TLS 1.0 and 1.1 have known weaknesses, and current browsers refuse them.",
                    "Enable TLS 1.2 and TLS 1.3 on the server or CDN, and turn off TLS 1.0 and 1.1.",
                    vec![p.to_string()],
                ),
                Some(p) => b.pass("tls-version", format!("Negotiates {p}")),
                None => {}
            }
            legacy_tls(f, b);
        }
        _ => b.skip(
            "certificate",
            f.tls
                .get("error")
                .and_then(Value::as_str)
                .map(|e| format!("The TLS handshake couldn't be completed: {e}"))
                .unwrap_or_else(|| "The TLS handshake wasn't run.".to_string()),
        ),
    }
}

fn legacy_tls(f: &SiteFacts, b: &mut Builder) {
    match f.legacy_tls.get("available").and_then(Value::as_bool) {
        Some(true) => {
            let accepted: Vec<String> = f.legacy_tls["accepted"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if accepted.is_empty() {
                b.pass("legacy-tls", "TLS 1.0 and 1.1 are refused");
            } else {
                b.find(
                    "legacy-tls-accepted",
                    "transport",
                    Severity::Medium,
                    format!("The server still accepts {}", accepted.join(" and ")),
                    "These versions have known weaknesses and are no longer allowed by PCI DSS. Browsers won't pick them, but old clients and tools still can, and a downgrade attack has more to work with.",
                    "Set the minimum TLS version to 1.2 on the server, load balancer or CDN (in Cloudflare: SSL/TLS → Edge Certificates → Minimum TLS Version).",
                    accepted.iter().map(|v| format!("{v} handshake accepted")).collect(),
                );
            }
        }
        Some(false) => b.skip(
            "legacy-tls",
            format!(
                "Old TLS versions couldn't be checked: {}",
                f.legacy_tls["error"].as_str().unwrap_or("no answer")
            ),
        ),
        _ => {}
    }
}

fn transport_hsts_and_content(f: &SiteFacts, b: &mut Builder) {
    match f.headers.get("strict-transport-security") {
        None => b.find(
            "hsts-missing",
            "transport",
            Severity::Medium,
            "No HSTS header",
            "A visitor who types the address or follows an http:// link can be intercepted before the redirect to HTTPS.",
            "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response once the whole site works over HTTPS.",
            vec![],
        ),
        Some(h) => {
            let max_age = h
                .split(';')
                .find_map(|part| {
                    let (k, v) = part.trim().split_once('=')?;
                    k.trim().eq_ignore_ascii_case("max-age").then(|| v.trim().trim_matches('"').parse::<u64>().ok())?
                })
                .unwrap_or(0);
            if max_age < 15_552_000 {
                b.find(
                    "hsts-short",
                    "transport",
                    Severity::Low,
                    "HSTS lasts less than six months",
                    "Browsers forget the HTTPS-only rule soon after a visit, so later visits can be intercepted again.",
                    "Raise it to `max-age=31536000` (one year).",
                    vec![format!("Strict-Transport-Security: {h}")],
                );
            } else {
                b.pass("hsts", "HSTS is on for at least six months");
            }
        }
    }

    if f.mixed_content.is_empty() {
        b.pass(
            "mixed-content",
            "No insecure (http://) resources on the page",
        );
    } else {
        b.find(
            "mixed-content",
            "transport",
            Severity::Medium,
            format!("The page loads {} resource(s) over plain HTTP", f.mixed_content.len()),
            "Insecure scripts and styles can be swapped by an attacker on the network, which undoes HTTPS for the whole page; browsers also block or warn about them.",
            "Change these addresses to https://, or add `Content-Security-Policy: upgrade-insecure-requests`.",
            f.mixed_content.clone(),
        );
    }
}

// ─────────────────────────── Headers ───────────────────────────

/// Directives of a CSP, lower-case, name → sources.
fn csp_directives(csp: &str) -> HashMap<String, Vec<String>> {
    csp.split(';')
        .filter_map(|d| {
            let mut parts = d.split_whitespace();
            let name = parts.next()?.to_ascii_lowercase();
            Some((name, parts.map(|s| s.to_ascii_lowercase()).collect()))
        })
        .collect()
}

/// Why a CSP doesn't restrict scripts, or `None` when it does.
pub fn weak_csp_reason(csp: &str) -> Option<String> {
    let d = csp_directives(csp);
    let Some((which, sources)) = d
        .get("script-src")
        .map(|s| ("script-src", s))
        .or_else(|| d.get("default-src").map(|s| ("default-src", s)))
    else {
        return Some("it has no script-src or default-src, so it doesn't limit scripts".into());
    };
    let has = |needle: &str| sources.iter().any(|s| s == needle);
    let nonce_or_hash = sources.iter().any(|s| {
        s.starts_with("'nonce-")
            || s.starts_with("'sha256-")
            || s.starts_with("'sha384-")
            || s.starts_with("'sha512-")
    });
    // A nonce or hash with 'strict-dynamic' is the strongest form: browsers
    // that support it ignore host sources and 'unsafe-inline', which are left
    // in only as a fallback for old browsers.
    if nonce_or_hash && has("'strict-dynamic'") {
        return None;
    }
    if has("*") || has("http:") || has("https:") || has("data:") {
        return Some(format!(
            "its {which} allows scripts from any site ({})",
            sources
                .iter()
                .find(|s| ["*", "http:", "https:", "data:"].contains(&s.as_str()))
                .unwrap()
        ));
    }
    if has("'unsafe-eval'") {
        return Some(format!(
            "its {which} allows 'unsafe-eval', so strings can be run as code"
        ));
    }
    if has("'unsafe-inline'") && !nonce_or_hash && !has("'strict-dynamic'") {
        return Some(format!(
            "its {which} allows 'unsafe-inline' without a nonce or hash, so injected inline scripts run"
        ));
    }
    None
}

fn headers(f: &SiteFacts, https: bool, b: &mut Builder) {
    let csp = f.headers.get("content-security-policy");
    match csp {
        None => b.find(
            "csp-missing",
            "headers",
            Severity::Medium,
            "No Content Security Policy",
            "If any page has a cross-site scripting bug, injected scripts run with full access to the page and its users' sessions.",
            "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`, then allow the script and style sources the site really uses. Use nonces rather than 'unsafe-inline'.",
            if f.headers.contains_key("content-security-policy-report-only") {
                vec!["Only a report-only policy is sent, which blocks nothing".to_string()]
            } else {
                vec![]
            },
        ),
        Some(policy) => match weak_csp_reason(policy) {
            Some(reason) => b.find(
                "csp-weak",
                "headers",
                Severity::Low,
                "The Content Security Policy doesn't stop injected scripts",
                format!("The policy is there, but {reason}."),
                "Limit script-src to 'self' and the exact hosts you load scripts from, and replace 'unsafe-inline' with nonces or hashes.",
                vec![format!("Content-Security-Policy: {}", truncate(policy, 300))],
            ),
            None => b.pass("csp", "Content Security Policy restricts scripts"),
        },
    }

    let frame_ancestors = csp
        .map(|p| csp_directives(p).contains_key("frame-ancestors"))
        .unwrap_or(false);
    let xfo = f
        .headers
        .get("x-frame-options")
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| v == "DENY" || v == "SAMEORIGIN");
    if frame_ancestors || xfo.is_some() {
        b.pass(
            "clickjacking",
            "Other sites can't frame the page (clickjacking protection)",
        );
    } else {
        b.find(
            "clickjacking",
            "headers",
            Severity::Medium,
            "Other sites can put this page in a frame",
            "An attacker's page can show this site in an invisible frame and trick visitors into clicking its buttons (clickjacking).",
            "Add `frame-ancestors 'self'` to the Content Security Policy, or send `X-Frame-Options: SAMEORIGIN`.",
            vec![],
        );
    }

    match f.headers.get("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => {
            b.pass("nosniff", "Browsers can't guess content types (nosniff)")
        }
        _ => b.find(
            "nosniff-missing",
            "headers",
            Severity::Low,
            "No `X-Content-Type-Options: nosniff`",
            "Browsers may treat an uploaded or user-supplied file as a script or a page, which can turn an upload into cross-site scripting.",
            "Send `X-Content-Type-Options: nosniff` on every response.",
            vec![],
        ),
    }

    match f.headers.get("referrer-policy").map(|v| v.to_ascii_lowercase()) {
        Some(v) if v.contains("unsafe-url") || (v.trim() == "no-referrer-when-downgrade" && !https) => b.find(
            "referrer-leaky",
            "headers",
            Severity::Low,
            "The referrer policy sends full addresses to other sites",
            "Full page addresses, including any tokens or personal data in them, are sent to every site the page links to or loads from.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin`.",
            vec![format!("Referrer-Policy: {v}")],
        ),
        Some(_) => b.pass("referrer-policy", "Referrer policy is set"),
        None => b.find(
            "referrer-policy-missing",
            "headers",
            Severity::Info,
            "No Referrer-Policy header",
            "Current browsers default to a safe policy, so this mostly matters for older ones.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin` to make the choice explicit.",
            vec![],
        ),
    }

    if !f.headers.contains_key("permissions-policy") {
        b.find(
            "permissions-policy-missing",
            "headers",
            Severity::Info,
            "No Permissions-Policy header",
            "Nothing limits which browser features (camera, microphone, location) the page and the scripts it loads may ask for.",
            "Send a policy that turns off what the site doesn't use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
            vec![],
        );
    } else {
        b.pass("permissions-policy", "Permissions policy is set");
    }

    if f.headers.contains_key("cross-origin-opener-policy") {
        b.pass(
            "coop",
            "Cross-Origin-Opener-Policy isolates the page from pop-ups it opens",
        );
    } else {
        b.find(
            "coop-missing",
            "headers",
            Severity::Info,
            "No Cross-Origin-Opener-Policy",
            "A page this site opens, or that opens it, keeps a handle on the window, which some cross-site leak attacks rely on.",
            "Send `Cross-Origin-Opener-Policy: same-origin` (or `same-origin-allow-popups` if the site uses sign-in pop-ups).",
            vec![],
        );
    }
}

// ─────────────────────────── Cookies ───────────────────────────

static SESSIONISH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(sess|sid\b|^sid|token|auth|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|laravel_session|csrftoken|xsrf)").unwrap()
});

struct Cookie {
    name: String,
    secure: bool,
    http_only: bool,
}

fn parse_cookie(raw: &str) -> Cookie {
    let mut parts = raw.split(';').map(str::trim);
    let name = parts
        .next()
        .and_then(|nv| nv.split_once('=').map(|(n, _)| n.trim().to_string()))
        .unwrap_or_default();
    let attrs: Vec<String> = parts.map(|a| a.to_ascii_lowercase()).collect();
    Cookie {
        name,
        secure: attrs.iter().any(|a| a == "secure"),
        http_only: attrs.iter().any(|a| a == "httponly"),
    }
}

fn cookies(f: &SiteFacts, https: bool, b: &mut Builder) {
    if f.cookies.is_empty() {
        b.pass("cookies", "The page sets no cookies");
        return;
    }
    let parsed: Vec<Cookie> = f
        .cookies
        .iter()
        .map(|c| parse_cookie(c))
        .filter(|c| !c.name.is_empty())
        .collect();
    let insecure: Vec<String> = parsed
        .iter()
        .filter(|c| !c.secure)
        .map(|c| c.name.clone())
        .collect();
    if https && !insecure.is_empty() {
        b.find(
            "cookie-not-secure",
            "cookies",
            Severity::Medium,
            format!("{} cookie(s) can be sent over plain HTTP", insecure.len()),
            "Without the Secure flag, a cookie (often a login session) is also sent over unencrypted connections, where it can be stolen.",
            "Add the `Secure` attribute to every cookie the site sets.",
            insecure.clone(),
        );
    }
    let readable: Vec<String> = parsed
        .iter()
        .filter(|c| !c.http_only && SESSIONISH.is_match(&c.name))
        .map(|c| c.name.clone())
        .collect();
    if !readable.is_empty() {
        b.find(
            "cookie-not-httponly",
            "cookies",
            Severity::Low,
            "Session-like cookies can be read by page scripts",
            "If the site has a cross-site scripting bug, an injected script can read these cookies and take over the session.",
            "Add `HttpOnly` to session and authentication cookies (and keep `SameSite=Lax` or `Strict`).",
            readable,
        );
    }
    if (insecure.is_empty() || !https)
        && parsed
            .iter()
            .all(|c| c.http_only || !SESSIONISH.is_match(&c.name))
    {
        b.pass("cookies", "Cookies are set with the right flags");
    }
}

// ─────────────────────────── Email ───────────────────────────

fn email(f: &SiteFacts, b: &mut Builder) {
    match f.email.get("available").and_then(Value::as_bool) {
        Some(true) => {
            let issues = f
                .email
                .get("issues")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if issues.is_empty() {
                b.pass(
                    "email",
                    "SPF and DMARC stop others sending email as this domain",
                );
            }
            for issue in issues {
                let id = issue.get("id").and_then(Value::as_str).unwrap_or("email");
                let fix = match id {
                    "dmarc-missing" | "dmarc-invalid" => "Publish one DMARC record at _dmarc.<domain>, e.g. `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>`, and move to `p=reject` once reports look clean.",
                    "dmarc-none" => "Once DMARC reports show your own mail passes, change `p=none` to `p=quarantine`, then `p=reject`.",
                    "spf-allow-all" => "End the SPF record with `-all` (or `~all` while testing), never `+all`.",
                    "spf-multiple" => "Merge the SPF records into one; two records make SPF fail for every message.",
                    "spf-missing" => "Publish an SPF record listing the services that send your mail, e.g. `v=spf1 include:_spf.google.com -all`. A domain that sends no mail can use `v=spf1 -all`.",
                    _ => "Publish SPF and DMARC records that reject unauthorised senders.",
                };
                b.find(
                    id,
                    "email",
                    Severity::parse(
                        issue
                            .get("severity")
                            .and_then(Value::as_str)
                            .unwrap_or("low"),
                    ),
                    issue
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("Email spoofing protection is weak"),
                    issue.get("detail").and_then(Value::as_str).unwrap_or(""),
                    fix,
                    vec![],
                );
            }
        }
        _ => b.skip(
            "email",
            f.email
                .get("error")
                .and_then(Value::as_str)
                .map(|e| format!("SPF and DMARC couldn't be looked up: {e}"))
                .unwrap_or_else(|| "SPF and DMARC weren't looked up.".to_string()),
        ),
    }
}

fn email_extras(f: &SiteFacts, b: &mut Builder) {
    if !f.has_mx || f.email_extras.is_null() {
        return;
    }
    if f.email_extras.get("available").and_then(Value::as_bool) != Some(true) {
        b.skip("email-extras", "DKIM and MTA-STS couldn't be looked up.");
        return;
    }
    let x = &f.email_extras;
    match x["dkimSelectors"].as_array().filter(|a| !a.is_empty()) {
        Some(sel) => b.pass(
            "dkim",
            format!(
                "DKIM signing keys found ({})",
                sel.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
            ),
        ),
        None => b.find(
            "dkim-not-found",
            "email",
            Severity::Info,
            "No DKIM key found under the common selectors",
            "DKIM keys can only be found by name, so this may just be a selector Verdyx doesn't try. Without DKIM, DMARC relies on SPF alone, which breaks when mail is forwarded.",
            "Turn on DKIM signing in your mail service and publish its key (the service gives you the record).",
            vec![],
        ),
    }
    if x["mtaSts"].as_bool() == Some(true) {
        b.pass(
            "mta-sts",
            "MTA-STS makes mail servers use encrypted connections",
        );
    } else {
        b.find(
            "mta-sts-missing",
            "email",
            Severity::Low,
            "No MTA-STS policy",
            "Email sent to this domain can be downgraded to an unencrypted connection by anyone on the path, because nothing tells sending servers TLS is required.",
            "Publish `_mta-sts.<domain>` TXT `v=STSv1; id=<date>` and a policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt` (start with `mode: testing`).",
            vec![],
        );
    }
    if x["tlsRpt"].as_bool() == Some(true) {
        b.pass("tls-rpt", "TLS-RPT reports delivery encryption problems");
    }
    if x["bimi"].as_bool() == Some(true) {
        b.pass("bimi", "BIMI brand logo is published");
    }
}

// ─────────────────────────── Login forms ───────────────────────────

static CSRF_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(csrf|xsrf|authenticity_token|_token|requestverificationtoken|nonce|__requestverification)").unwrap()
});

fn login_forms(f: &SiteFacts, b: &mut Builder) {
    let login: Vec<&Value> = f
        .forms
        .iter()
        .filter(|form| form["passwordInputs"].as_u64().unwrap_or(0) > 0)
        .collect();
    if login.is_empty() {
        return;
    }
    let mut problems = false;
    for form in &login {
        let action = form["action"].as_str().unwrap_or("");
        let method = form["method"]
            .as_str()
            .unwrap_or("GET")
            .to_ascii_uppercase();
        if action.to_ascii_lowercase().starts_with("http://") {
            problems = true;
            b.find(
                "login-form-http",
                "transport",
                Severity::High,
                "The sign-in form sends passwords over plain HTTP",
                "The page is HTTPS, but the form posts to an http:// address, so the password travels unencrypted.",
                "Change the form's action to an https:// address, or a relative path.",
                vec![format!("action=\"{action}\"")],
            );
        }
        if method == "GET" {
            problems = true;
            b.find(
                "login-form-get",
                "cookies",
                Severity::High,
                "The sign-in form sends passwords in the address",
                "With method GET, the password ends up in the URL: in browser history, server logs and any analytics the page loads.",
                "Use `method=\"post\"` on the sign-in form.",
                vec![format!("<form action=\"{action}\"> without method=\"post\"")],
            );
        }
        let has_token = form["inputs"].as_array().is_some_and(|inputs| {
            inputs
                .iter()
                .any(|i| CSRF_FIELD.is_match(i["name"].as_str().unwrap_or("")))
        });
        if !has_token && method == "POST" {
            b.find(
                "login-form-no-csrf-field",
                "cookies",
                Severity::Info,
                "The sign-in form has no visible anti-CSRF token",
                "Without a token, another site may be able to submit the form in a visitor's browser. Many apps protect this differently (a header, SameSite cookies), so this is a lead, not a finding.",
                "If the form relies on cookies, add a CSRF token field or check the Origin header on the server.",
                vec![],
            );
        }
    }
    if !problems {
        b.pass(
            "login-form",
            "The sign-in form posts over HTTPS with method POST",
        );
    }
}

// ─────────────────────────── App layer ───────────────────────────

fn app_layer(f: &SiteFacts, b: &mut Builder) {
    match f.cors.get("available").and_then(Value::as_bool) {
        Some(true) => {
            let any = f.cors["anyOrigin"].as_str().unwrap_or("");
            let null = f.cors["nullOrigin"].as_str().unwrap_or("");
            if any == "reflects-with-credentials" || null == "reflects-with-credentials" {
                let which = if any == "reflects-with-credentials" {
                    "any website"
                } else {
                    "the `null` origin (sandboxed pages and local files)"
                };
                b.find(
                    "cors-reflects-credentials",
                    "headers",
                    Severity::High,
                    format!("CORS lets {which} read this page with the visitor's cookies"),
                    "The server copies the requesting origin into Access-Control-Allow-Origin and allows credentials, so an attacker's page can read whatever a signed-in visitor can see here.",
                    "Allow only your own origins, from a fixed list, before sending `Access-Control-Allow-Credentials: true`. Never echo the Origin header back, and never allow `null`.",
                    vec![
                        format!("Origin: {} → {any}", super::site_probes::CORS_PROBE_ORIGIN),
                        format!("Origin: null → {null}"),
                    ],
                );
            } else if any == "reflects" || null == "reflects" {
                b.find(
                    "cors-reflects",
                    "headers",
                    Severity::Low,
                    "CORS echoes any origin back",
                    "Without credentials this only exposes what's public anyway, but it's one setting away from letting other sites read signed-in pages.",
                    "Allow only the origins that need access, from a fixed list.",
                    vec![format!("Origin: {} was allowed", super::site_probes::CORS_PROBE_ORIGIN)],
                );
            } else {
                b.pass(
                    "cors",
                    "CORS doesn't let other websites read the page with cookies",
                );
            }
        }
        Some(false) => b.skip("cors", "CORS couldn't be checked."),
        None => {}
    }

    if let Some(exposed) = f.source_maps.get("exposed").and_then(Value::as_array) {
        if !exposed.is_empty() {
            b.find(
                "source-maps",
                "disclosure",
                Severity::Low,
                "Source maps are published",
                "Anyone can rebuild the site's original front-end source, with comments, internal routes and sometimes keys, which makes it much easier to look for flaws.",
                "Don't deploy `.map` files to production, or upload them only to your error tracker (Sentry and others accept them privately).",
                exposed.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            );
        } else if f.source_maps["checked"].as_u64().unwrap_or(0) > 0 {
            b.pass("source-maps", "Source maps aren't published");
        }
    }
}

// ─────────────────────────── Software versions ───────────────────────────

fn components(f: &SiteFacts, b: &mut Builder) {
    if f.components.is_null() {
        return;
    }
    if f.components.get("available").and_then(Value::as_bool) == Some(false) {
        b.skip(
            "components",
            f.components["error"]
                .as_str()
                .map(|e| format!("Software versions weren't checked: {e}"))
                .unwrap_or_else(|| "Software versions weren't checked.".to_string()),
        );
        return;
    }
    let issues = f.components["issues"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if issues.is_empty() {
        b.pass(
            "components",
            "No known-vulnerable library or server versions seen",
        );
    }
    for issue in issues {
        b.find(
            issue["id"].as_str().unwrap_or("vulnerable-component"),
            "components",
            Severity::parse(issue["severity"].as_str().unwrap_or("medium")),
            issue["title"].as_str().unwrap_or("Known-vulnerable software version"),
            issue["detail"].as_str().unwrap_or(""),
            "Update this library or server to a version without these vulnerabilities. A version read from a URL or banner is a possible match: confirm what really runs before treating it as confirmed.",
            vec![],
        );
    }
}

// ─────────────────────────── Disclosure ───────────────────────────

static VERSIONED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z][\w.+-]*/v?\d+(?:\.\d+)+").unwrap());

fn disclosure(f: &SiteFacts, b: &mut Builder) {
    let mut shown = Vec::new();
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        if let Some(v) = f.headers.get(name) {
            let versioned = name.starts_with("x-aspnet") || VERSIONED.is_match(v);
            if versioned {
                shown.push(format!("{name}: {v}"));
            }
        }
    }
    if shown.is_empty() {
        b.pass("versions", "Headers don't advertise software versions");
    } else {
        b.find(
            "version-disclosure",
            "disclosure",
            Severity::Low,
            "Headers advertise exact software versions",
            "Attackers can match the versions to published vulnerabilities without probing the site.",
            "Hide version numbers: `server_tokens off;` in nginx, `ServerTokens Prod` in Apache, `expose_php = Off` in PHP, and remove `X-Powered-By` and `X-AspNet-Version`.",
            shown,
        );
    }
}

// ─────────────────────────── Exposure ───────────────────────────

/// Services that shouldn't be reachable from the whole internet.
const RISKY_PORTS: &[(u64, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (445, "SMB file sharing"),
    (1433, "Microsoft SQL Server"),
    (1521, "Oracle Database"),
    (2375, "Docker API (no TLS)"),
    (3306, "MySQL"),
    (3389, "Remote Desktop"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (5984, "CouchDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];

fn exposure(f: &SiteFacts, b: &mut Builder) {
    match &f.open_ports {
        None => b.skip("open-ports", "Shodan InternetDB couldn't be reached."),
        Some(ports) => {
            let risky: Vec<String> = RISKY_PORTS
                .iter()
                .filter(|(p, _)| ports.contains(p))
                .map(|(p, name)| format!("{p} ({name})"))
                .collect();
            if risky.is_empty() {
                b.pass("open-ports", "No database or remote-admin ports seen open");
            } else {
                b.find(
                    "risky-ports",
                    "exposure",
                    Severity::High,
                    "Database or remote-admin services are open to the internet",
                    "These services are scanned for constantly; a weak password or an unpatched bug gives direct access to data or the server.",
                    "Close these ports in the firewall or cloud security group, or allow only your own addresses or a VPN.",
                    risky.into_iter().map(|r| format!("Shodan saw port {r} open")).collect(),
                );
            }
        }
    }

    match &f.host_cves {
        None => {}
        Some(cves) if cves.is_empty() => b.pass("host-cves", "No known vulnerabilities linked to the server's address"),
        Some(cves) => b.find(
            "host-cves",
            "exposure",
            Severity::Medium,
            format!("{} published vulnerabilit{} may affect this server", cves.len(), if cves.len() == 1 { "y" } else { "ies" }),
            "Shodan matched the software versions it saw on this address to these CVEs. It's a possible match from version numbers, not a confirmed one.",
            "Check the versions running on the server and update the affected software.",
            cves.clone(),
        ),
    }
}

// ─────────────────────────── Good practice (info) ───────────────────────────

fn extras(f: &SiteFacts, b: &mut Builder) {
    if f.security_txt {
        b.pass(
            "security-txt",
            "security.txt tells researchers how to report issues",
        );
    } else {
        b.find(
            "security-txt-missing",
            "disclosure",
            Severity::Info,
            "No security.txt",
            "People who find a vulnerability have no clear way to tell you.",
            "Publish /.well-known/security.txt with at least `Contact:` and `Expires:` lines (see securitytxt.org).",
            vec![],
        );
    }
    if f.dnssec {
        b.pass("dnssec", "DNSSEC is on");
    }
    if f.caa {
        b.pass("caa", "CAA records limit who can issue certificates");
    } else {
        b.find(
            "caa-missing",
            "transport",
            Severity::Info,
            "No CAA record",
            "Any certificate authority may issue a certificate for the domain.",
            "Add a CAA record naming the CA you use, e.g. `0 issue \"letsencrypt.org\"`.",
            vec![],
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hardened() -> SiteFacts {
        let headers = [
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("content-security-policy", "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'; object-src 'none'"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("permissions-policy", "camera=()"),
            ("cross-origin-opener-policy", "same-origin"),
            ("server", "nginx"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        SiteFacts {
            reachable: true,
            status: 200,
            final_url: "https://example.com/".into(),
            headers,
            cookies: vec!["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax".into()],
            mixed_content: vec![],
            tls: json!({"available": true, "protocol": "TLS 1.3", "issues": []}),
            email: json!({"available": true, "issues": []}),
            open_ports: Some(vec![80, 443]),
            host_cves: Some(vec![]),
            dnssec: true,
            caa: true,
            security_txt: true,
            legacy_tls: json!({"available": true, "accepted": []}),
            cors: json!({"available": true, "anyOrigin": "denied", "nullOrigin": "denied"}),
            source_maps: json!({"checked": 2, "exposed": []}),
            email_extras: json!({"available": true, "dkimSelectors": ["google"], "mtaSts": true, "tlsRpt": true, "bimi": false}),
            has_mx: true,
            components: json!({"available": true, "issues": []}),
            forms: vec![
                json!({"action": "/session", "method": "POST", "passwordInputs": 1, "inputs": [{"type": "hidden", "name": "authenticity_token"}, {"type": "password", "name": "password"}]}),
            ],
        }
    }

    #[test]
    fn new_probe_findings() {
        let mut f = hardened();
        f.legacy_tls = json!({"available": true, "accepted": ["TLS 1.0", "TLS 1.1"]});
        f.cors = json!({"available": true, "anyOrigin": "reflects-with-credentials", "nullOrigin": "denied"});
        f.source_maps = json!({"checked": 1, "exposed": ["https://example.com/app.js.map"]});
        f.email_extras = json!({"available": true, "dkimSelectors": [], "mtaSts": false, "tlsRpt": false, "bimi": false});
        f.forms = vec![
            json!({"action": "http://example.com/login", "method": "GET", "passwordInputs": 1, "inputs": []}),
        ];
        f.components = json!({"available": true, "issues": [
            {"id": "cve:jquery", "severity": "medium", "title": "jQuery 3.4.1 has 2 known vulnerabilities", "detail": "CVE-2020-11022, CVE-2020-11023"}
        ]});
        f.headers.remove("cross-origin-opener-policy");
        let g = grade_site(&f);
        let found = ids(&g);
        for id in [
            "login-form-http",
            "login-form-get",
            "cors-reflects-credentials",
            "legacy-tls-accepted",
            "cve:jquery",
            "mta-sts-missing",
            "source-maps",
            "dkim-not-found",
        ] {
            assert!(found.contains(&id), "{id} missing from {found:?}");
        }
        // highs ×3 (60) + medium ×2 (16) + low ×2 (6) = 82 off.
        assert_eq!(g.score, Some(18));
    }

    #[test]
    fn email_extras_only_matter_for_domains_that_receive_mail() {
        let mut f = hardened();
        f.has_mx = false;
        f.email_extras = json!({"available": true, "dkimSelectors": [], "mtaSts": false});
        assert!(grade_site(&f).findings.is_empty());
    }

    #[test]
    fn unsafe_eval_makes_a_csp_weak() {
        assert!(
            weak_csp_reason("default-src 'self'; script-src 'self' 'unsafe-eval'")
                .unwrap()
                .contains("unsafe-eval")
        );
    }

    fn ids(g: &SiteGrade) -> Vec<&str> {
        g.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn a_hardened_site_gets_an_a_with_nothing_to_fix() {
        let g = grade_site(&hardened());
        assert_eq!((g.grade, g.score), (Some('A'), Some(100)), "{:?}", ids(&g));
        assert!(g.findings.is_empty());
        assert!(g.note.is_none());
        assert!(g.passed.len() >= 10);
    }

    #[test]
    fn a_bare_https_site_loses_points_for_each_missing_protection() {
        let mut f = hardened();
        f.headers = HashMap::new();
        f.headers
            .insert("server".into(), "Apache/2.4.41 (Ubuntu)".into());
        f.headers.insert("x-powered-by".into(), "PHP/7.4.3".into());
        f.cookies = vec!["PHPSESSID=x; path=/".into()];
        f.caa = false;
        f.security_txt = false;
        let g = grade_site(&f);
        let found = ids(&g);
        for id in [
            "hsts-missing",
            "csp-missing",
            "clickjacking",
            "cookie-not-secure",
            "nosniff-missing",
            "cookie-not-httponly",
            "version-disclosure",
        ] {
            assert!(found.contains(&id), "{id} missing from {found:?}");
        }
        // medium ×4 (32) + low ×3 (9) = 41 off → 59, a D.
        assert_eq!((g.score, g.grade), (Some(59), Some('D')));
        // Findings come worst first, and each has a fix.
        assert_eq!(g.findings[0].severity, Severity::Medium);
        assert!(g.findings.iter().all(|f| !f.fix.is_empty()));
    }

    #[test]
    fn no_https_is_always_an_f() {
        let mut f = hardened();
        f.final_url = "http://example.com/".into();
        let g = grade_site(&f);
        assert_eq!(g.grade, Some('F'));
        assert!(g.score.unwrap() < 50);
        assert!(g.note.unwrap().contains("HTTPS"));
        assert_eq!(g.findings[0].id, "no-https");
    }

    #[test]
    fn a_rejected_certificate_is_an_f() {
        let mut f = hardened();
        f.tls = json!({"available": true, "protocol": "TLS 1.3", "issues": [
            {"id": "cert-expired", "severity": "high", "title": "The certificate expired", "detail": "It ended on 2026-01-01."}
        ]});
        let g = grade_site(&f);
        assert_eq!((g.score, g.grade), (Some(49), Some('F')));
        assert!(g.note.unwrap().contains("certificate"));

        // When the certificate stops the page loading at all, the grade comes
        // from the handshake alone.
        let mut down = f.clone();
        down.reachable = false;
        down.status = 0;
        let g = grade_site(&down);
        assert_eq!(g.grade, Some('F'));
        assert_eq!(g.findings[0].id, "cert-expired");
        assert_eq!(g.not_checked[0].id, "page");
        // An expiring certificate is a warning, not a cap.
        f.tls = json!({"available": true, "protocol": "TLS 1.3", "issues": [
            {"id": "cert-expiring", "severity": "medium", "title": "Expires in 5 days", "detail": ""}
        ]});
        let g = grade_site(&f);
        assert_eq!((g.score, g.grade), (Some(92), Some('A')));
        assert!(g.note.is_none());
    }

    #[test]
    fn old_tls_and_exposed_databases_are_high() {
        let mut f = hardened();
        f.tls["protocol"] = json!("TLS 1.1");
        f.open_ports = Some(vec![443, 3306, 6379]);
        let g = grade_site(&f);
        assert_eq!(ids(&g), vec!["old-tls", "risky-ports"]);
        assert_eq!(
            g.findings[1].evidence,
            vec![
                "Shodan saw port 3306 (MySQL) open",
                "Shodan saw port 6379 (Redis) open"
            ]
        );
        // Two highs: 60, a D.
        assert_eq!((g.score, g.grade), (Some(60), Some('D')));
    }

    #[test]
    fn weak_csps_are_recognised() {
        assert!(weak_csp_reason("default-src 'self'").is_none());
        assert!(weak_csp_reason("script-src 'self' 'unsafe-inline' 'nonce-x'").is_none());
        // Google's recommended policy: strong, despite https: and 'unsafe-inline'.
        assert!(weak_csp_reason(
            "script-src 'nonce-x' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'"
        )
        .is_none());
        assert!(weak_csp_reason("script-src 'self' https: 'unsafe-inline'").is_some());
        assert!(
            weak_csp_reason("default-src 'self'; script-src 'self' 'unsafe-inline'")
                .unwrap()
                .contains("unsafe-inline")
        );
        assert!(weak_csp_reason("default-src *")
            .unwrap()
            .contains("any site"));
        assert!(weak_csp_reason("frame-ancestors 'self'")
            .unwrap()
            .contains("no script-src"));
        assert!(weak_csp_reason("upgrade-insecure-requests").is_some());
    }

    #[test]
    fn email_findings_come_from_the_spoofing_check_with_fixes() {
        let mut f = hardened();
        f.email = json!({"available": true, "issues": [
            {"id": "dmarc-missing", "severity": "medium", "title": "No DMARC record for example.com", "detail": "..."},
            {"id": "spf-allow-all", "severity": "high", "title": "SPF allows anyone", "detail": "..."}
        ]});
        let g = grade_site(&f);
        assert_eq!(ids(&g), vec!["spf-allow-all", "dmarc-missing"]);
        assert!(g.findings[1].fix.contains("v=DMARC1"));
        assert_eq!(g.score, Some(72));
    }

    #[test]
    fn checks_that_couldnt_run_are_listed_not_counted() {
        let mut f = hardened();
        f.tls = json!({"available": false, "error": "the TLS handshake timed out"});
        f.email = json!({"available": false, "error": "DNS lookup failed"});
        f.open_ports = None;
        let g = grade_site(&f);
        assert_eq!(g.grade, Some('A'));
        let skipped: Vec<&str> = g.not_checked.iter().map(|n| n.id).collect();
        assert_eq!(skipped, vec!["certificate", "email", "open-ports"]);
    }

    #[test]
    fn unreachable_or_error_pages_are_not_graded() {
        let mut f = hardened();
        f.status = 403;
        let g = grade_site(&f);
        assert_eq!((g.grade, g.score), (None, None));
        assert!(g.note.unwrap().contains("403"));
        f.reachable = false;
        f.status = 0;
        assert_eq!(grade_site(&f).grade, None);
    }

    #[test]
    fn cookie_rules_only_flag_what_matters() {
        let mut f = hardened();
        // A preference cookie readable by scripts is fine; Secure is still needed.
        f.cookies = vec![
            "theme=dark; Path=/; Secure".into(),
            "_ga=GA1.2; Secure".into(),
        ];
        let g = grade_site(&f);
        assert!(g.findings.is_empty(), "{:?}", ids(&g));
        f.cookies = vec!["session_id=x; Path=/; Secure".into()];
        assert_eq!(ids(&grade_site(&f)), vec!["cookie-not-httponly"]);
    }

    #[test]
    fn report_only_csp_is_called_out() {
        let mut f = hardened();
        let csp = f.headers.remove("content-security-policy").unwrap();
        f.headers
            .insert("content-security-policy-report-only".into(), csp);
        f.headers.insert("x-frame-options".into(), "DENY".into());
        let g = grade_site(&f);
        assert_eq!(ids(&g), vec!["csp-missing"]);
        assert!(g.findings[0].evidence[0].contains("report-only"));
    }
}

#[cfg(test)]
mod live_tests {
    /// Grades real sites through the full site check. Needs network:
    /// `GRADE_SITES="https://example.com https://github.com" cargo test -p api-gateway --bin api-gateway grade_real_sites -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn grade_real_sites() {
        let Ok(sites) = std::env::var("GRADE_SITES") else {
            return;
        };
        for site in sites.split_whitespace() {
            match super::super::web_intel::run_full_web_intel(site).await {
                Ok(report) => {
                    if let Ok(dir) = std::env::var("GRADE_DUMP_DIR") {
                        let name = site.replace(['/', ':'], "_");
                        std::fs::write(format!("{dir}/{name}.json"), report.to_string()).unwrap();
                    }
                    let g = &report["securityGrade"];
                    let ids: Vec<String> = g["findings"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|f| {
                                    format!(
                                        "{}:{}",
                                        f["id"].as_str().unwrap_or(""),
                                        &f["severity"].as_str().unwrap_or("")[..1]
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let skipped: Vec<&str> = g["notChecked"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|n| n["id"].as_str()).collect())
                        .unwrap_or_default();
                    println!(
                        "{site:<32} {} {:>3}  {ids:?} skipped={skipped:?} note={}",
                        g["grade"].as_str().unwrap_or("-"),
                        g["score"]
                            .as_u64()
                            .map(|s| s.to_string())
                            .unwrap_or("-".into()),
                        g["note"].as_str().unwrap_or("")
                    );
                    let a = &report["attackSurface"];
                    let leads: Vec<String> = a["leads"]
                        .as_array()
                        .map(|l| {
                            l.iter()
                                .map(|x| {
                                    format!("{}+{}", x["id"].as_str().unwrap_or(""), x["points"])
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    println!(
                        "{:<32}   attack surface {} {}  {leads:?}",
                        "",
                        a["score"],
                        a["priority"].as_str().unwrap_or("")
                    );
                }
                Err(e) => println!("{site:<32} error {e}"),
            }
        }
    }
}
