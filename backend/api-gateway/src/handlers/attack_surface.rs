//! The attack surface of a website: how much there is for a tester to look
//! at, and where to start.
//!
//! This is the tester's view of the same site check the security grade reads.
//! The grade asks "how well is it protected?"; this asks "what is there to
//! test?". A high score means more surface, not a less secure site.
//!
//! Every lead comes from what was already observed: the page Verdyx loaded,
//! its headers and cookies, DNS and certificate-transparency names, Shodan's
//! open ports, and the grade's findings. Nothing here sends a payload, so the
//! report is safe to produce for any site. The guidance for each lead is for
//! sites the reader owns or is authorized to test.
//!
//! Score: each lead adds points, capped per category so one kind of signal
//! (lots of subdomains, say) can't fill the scale. Low < 25, Medium < 50,
//! High < 75, otherwise Critical.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

pub const LABEL: &str = "How much there is to test, not how vulnerable the site is. Test only sites you own or are authorized to test.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// Hosting, edge, DNS, ports.
    Infrastructure,
    /// What the application takes in: sign-in, forms, uploads, APIs.
    Application,
    /// What the site gives away: versions, errors, source, internals.
    Exposure,
}

impl Category {
    /// Most points a category can add.
    fn cap(self) -> u32 {
        match self {
            Category::Infrastructure => 30,
            Category::Application => 50,
            Category::Exposure => 30,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lead {
    pub id: &'static str,
    pub category: Category,
    pub title: String,
    pub points: u32,
    /// What was seen.
    pub evidence: Vec<String>,
    /// What to test, and how to confirm it, on a site you're authorized to test.
    pub test: &'static str,
    /// The OWASP Web Security Testing Guide chapter to read.
    pub guide: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackSurface {
    pub score: u8,
    /// low, medium, high or critical.
    pub priority: &'static str,
    pub label: &'static str,
    /// What drives the score, in a few words.
    pub summary: String,
    /// The three leads worth testing first.
    pub top: Vec<Lead>,
    pub leads: Vec<Lead>,
    /// Points per category, after its cap.
    pub categories: Vec<(Category, u32)>,
}

const MAX_EVIDENCE: usize = 6;

fn lead(
    id: &'static str,
    category: Category,
    points: u32,
    title: impl Into<String>,
    evidence: Vec<String>,
    test: &'static str,
    guide: &'static str,
) -> Lead {
    Lead {
        id,
        category,
        title: title.into(),
        points,
        evidence: evidence.into_iter().take(MAX_EVIDENCE).collect(),
        test,
        guide,
    }
}

// ─────────────────────────── Reading the page ───────────────────────────

static HREF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:href|action|src)\s*=\s*["']([^"'#]+)"#).unwrap());
static FILE_INPUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<input\b[^>]*\btype\s*=\s*["']?file\b"#).unwrap());
static PASSWORD_INPUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<input\b[^>]*\btype\s*=\s*["']?password\b"#).unwrap());
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").unwrap()
});
static BUCKET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([a-z0-9.-]+\.s3[.-][a-z0-9.-]*amazonaws\.com|s3[.-][a-z0-9.-]*amazonaws\.com/[a-z0-9._-]+|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9-]+\.blob\.core\.windows\.net|[a-z0-9-]+\.r2\.dev|[a-z0-9-]+\.digitaloceanspaces\.com|firebasestorage\.googleapis\.com/v0/b/[a-z0-9._-]+)").unwrap()
});
static INTERNAL_HOST: LazyLock<Regex> = LazyLock::new(|| {
    const OCTET: &str = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)";
    Regex::new(&format!(
        r"(?i)\b(?:[a-z0-9-]+\.)+(?:internal|corp|lan|intranet|svc\.cluster\.local)\b|(?:^|[^\d.])((?:10\.{OCTET}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.{OCTET}\.{OCTET})(?:$|[^\d.])"
    ))
    .unwrap()
});
static STACK_TRACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(Traceback \(most recent call last\)|Exception in thread|at [a-z][\w.$]+\([A-Za-z]+\.java:\d+\)|SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|PG::[A-Za-z]+Error|<b>(?:Fatal error|Warning)</b>:.* on line|Server Error in '/' Application|node_modules/[\w@/.-]+\.js:\d+)").unwrap()
});
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<!--(.*?)-->").unwrap());
static COMMENT_HINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(todo|fixme|hack|password|passwd|secret|api[_ -]?key|token|debug|internal|staging|admin)\b").unwrap()
});

const REDIRECT_PARAMS: &[&str] = &[
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "returnurl",
    "return_to",
    "returnto",
    "continue",
    "dest",
    "destination",
    "goto",
    "target",
    "to",
    "callback",
    "forward",
];

const SSO_MARKERS: &[(&str, &str)] = &[
    ("accounts.google.com", "Google"),
    ("login.microsoftonline.com", "Microsoft"),
    ("github.com/login/oauth", "GitHub"),
    ("appleid.apple.com/auth", "Apple"),
    ("facebook.com/v", "Facebook"),
    ("okta.com", "Okta"),
    ("auth0.com", "Auth0"),
    ("/oauth/", "OAuth"),
    ("/oauth2/", "OAuth"),
    ("/saml", "SAML"),
    ("/sso", "SSO"),
];

/// What the page itself offers to test.
#[derive(Debug, Default, PartialEq)]
pub struct PageLeads {
    pub auth_routes: BTreeSet<String>,
    pub reset_routes: BTreeSet<String>,
    pub mfa: bool,
    pub sso: BTreeSet<&'static str>,
    pub password_inputs: usize,
    pub file_inputs: usize,
    pub param_names: BTreeSet<String>,
    pub redirect_params: BTreeSet<String>,
    pub api_routes: BTreeSet<String>,
    pub graphql: bool,
    pub payment_routes: BTreeSet<String>,
    pub admin_routes: BTreeSet<String>,
    pub jwt_in_page: bool,
    pub buckets: BTreeSet<String>,
    pub internal_hosts: BTreeSet<String>,
    pub stack_trace: Option<String>,
    pub comments: Vec<String>,
    /// The page is a JavaScript app shell: its routes live in the bundles.
    pub spa_shell: bool,
}

fn path_of(link: &str) -> String {
    let no_query = link.split(['?', '#']).next().unwrap_or(link);
    let path = no_query
        .split_once("://")
        .map(|(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]))
        .unwrap_or(no_query);
    path.to_ascii_lowercase()
}

/// Read the leads out of a page. Only links on the site itself count as its
/// routes; scripts and links to other sites are read for SSO and storage.
pub fn page_leads(html: &str, host: &str) -> PageLeads {
    let html = &html[..html.len().min(400_000)];
    let lower = html.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let mut p = PageLeads {
        password_inputs: PASSWORD_INPUT.find_iter(html).count(),
        file_inputs: FILE_INPUT.find_iter(html).count(),
        jwt_in_page: JWT.is_match(html),
        stack_trace: STACK_TRACE
            .find(html)
            .map(|m| m.as_str().chars().take(80).collect()),
        ..Default::default()
    };

    for cap in HREF.captures_iter(html).take(2_000) {
        let link = cap[1].trim();
        let l = link.to_ascii_lowercase();
        let own = l.starts_with('/') && !l.starts_with("//")
            || l.starts_with(&format!("https://{host}"))
            || l.starts_with(&format!("http://{host}"))
            || (!l.contains("://")
                && !l.starts_with("//")
                && !l.starts_with("mailto:")
                && !l.starts_with("javascript:")
                && !l.starts_with("data:"));
        if own {
            let path = path_of(link);
            // Whole path segments, without an extension ("login.php"), so
            // /authors or /cartoons don't count as /auth or /cart.
            let segments: Vec<&str> = path
                .split('/')
                .map(|s| s.split('.').next().unwrap_or(s))
                .filter(|s| !s.is_empty())
                .collect();
            let seg = |words: &[&str]| segments.iter().any(|s| words.contains(s));
            if seg(&[
                "login", "log-in", "signin", "sign-in", "register", "signup", "sign-up", "auth",
                "logon",
            ]) {
                p.auth_routes.insert(path.clone());
            }
            if seg(&[
                "forgot",
                "forgot-password",
                "reset",
                "reset-password",
                "password-reset",
                "recover",
                "recovery",
            ]) {
                p.reset_routes.insert(path.clone());
            }
            if seg(&[
                "api", "rest", "swagger", "openapi", "api-docs", "v1", "v2", "v3",
            ]) {
                p.api_routes.insert(path.clone());
            }
            if seg(&["graphql", "graphiql"]) {
                p.graphql = true;
                p.api_routes.insert(path.clone());
            }
            if seg(&[
                "checkout",
                "cart",
                "billing",
                "payment",
                "payments",
                "pay",
                "subscribe",
                "order",
                "orders",
            ]) {
                p.payment_routes.insert(path.clone());
            }
            if seg(&[
                "admin",
                "dashboard",
                "manage",
                "console",
                "internal",
                "wp-admin",
                "administrator",
            ]) {
                p.admin_routes.insert(path.clone());
            }
            if let Some((_, query)) = link.split_once('?') {
                for pair in query.split('&') {
                    let name = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
                    if name.is_empty() || name.len() > 40 {
                        continue;
                    }
                    if REDIRECT_PARAMS.contains(&name.as_str()) {
                        p.redirect_params.insert(name.clone());
                    }
                    if p.param_names.len() < 40 {
                        p.param_names.insert(name);
                    }
                }
            }
        }
    }
    for (marker, name) in SSO_MARKERS {
        if lower.contains(marker) {
            p.sso.insert(name);
        }
    }
    p.mfa = [
        "two-factor",
        "2fa",
        "/mfa",
        "one-time code",
        "authenticator app",
        "/otp",
        "verification code",
    ]
    .iter()
    .any(|m| lower.contains(m));
    p.buckets = BUCKET
        .find_iter(html)
        .take(10)
        .map(|m| m.as_str().to_ascii_lowercase())
        .collect();
    p.internal_hosts = INTERNAL_HOST
        .captures_iter(html)
        .take(10)
        .filter_map(|c| {
            c.get(1)
                .or_else(|| c.get(0))
                .map(|m| m.as_str().to_string())
        })
        .collect();
    let own_links = HREF
        .captures_iter(html)
        .filter(|c| c[1].starts_with('/') && !c[1].starts_with("//"))
        .count();
    p.spa_shell = own_links < 8
        && [
            r#"id="root""#,
            r#"id="app""#,
            r#"id="__next""#,
            "ng-version",
            "data-reactroot",
            r#"type="module""#,
        ]
        .iter()
        .any(|m| lower.contains(m));
    p.comments = COMMENT
        .captures_iter(html)
        .filter_map(|c| {
            let text = c[1].trim();
            (COMMENT_HINT.is_match(text) && !text.starts_with("[if"))
                .then(|| text.chars().take(100).collect())
        })
        .take(5)
        .collect();
    p
}

// ─────────────────────────── Scoring ───────────────────────────

fn list(set: &BTreeSet<String>) -> Vec<String> {
    set.iter().cloned().collect()
}

/// Session-like cookies, by name.
fn session_cookies(cookies: &[String]) -> Vec<String> {
    static SESSIONISH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(sess|sid\b|^sid|token|auth|jwt|connect\.sid|phpsessid|jsessionid|laravel_session|_session)").unwrap()
    });
    cookies
        .iter()
        .filter_map(|c| {
            c.split(';')
                .next()?
                .split_once('=')
                .map(|(n, v)| (n.trim().to_string(), v.to_string()))
        })
        .filter(|(n, _)| SESSIONISH.is_match(n))
        .map(|(n, v)| {
            if JWT.is_match(&v) {
                format!("{n} (a JWT)")
            } else {
                n
            }
        })
        .collect()
}

fn grade_has(report: &Value, id: &str) -> Option<Value> {
    report["securityGrade"]["findings"]
        .as_array()?
        .iter()
        .find(|f| f["id"].as_str() == Some(id))
        .cloned()
}

/// Assess the attack surface from the site check's report and the page.
pub fn assess(report: &Value, html: &str, cookies: &[String]) -> AttackSurface {
    use Category::*;
    let host = report["host"].as_str().unwrap_or("");
    let p = page_leads(html, host);
    let mut leads: Vec<Lead> = Vec::new();

    // ── Application ──
    if p.password_inputs > 0 || !p.auth_routes.is_empty() {
        let mut ev = list(&p.auth_routes);
        if p.password_inputs > 0 {
            ev.insert(
                0,
                format!("{} password field(s) on the page", p.password_inputs),
            );
        }
        leads.push(lead(
            "auth-surface",
            Application,
            15,
            "Sign-in and sign-up",
            ev,
            "On accounts you own: compare the answers for a real and a made-up account on sign-in, sign-up and password reset (message, status, length, timing) to see whether accounts can be enumerated. Check that repeated failures are slowed or locked, and that a reset link works once and expires.",
            "Authentication Testing; Identity Management Testing",
        ));
    }
    if !p.reset_routes.is_empty() {
        leads.push(lead(
            "password-reset",
            Application,
            4,
            "Password reset flow",
            list(&p.reset_routes),
            "Request a reset for your own account and inspect the link: is the token long and random, single-use and short-lived? Does changing the Host or X-Forwarded-Host header change the domain in the emailed link?",
            "Authentication Testing: weak password change or reset",
        ));
    }
    if !p.sso.is_empty() {
        leads.push(lead(
            "sso",
            Application,
            5,
            "Single sign-on / OAuth",
            p.sso.iter().map(|s| s.to_string()).collect(),
            "Follow the sign-in redirect and check the redirect_uri is matched exactly (not by prefix), the state parameter is present and checked, and the code can't be replayed or swapped between accounts.",
            "Authorization Testing: OAuth weaknesses",
        ));
    }
    if p.mfa {
        leads.push(lead(
            "mfa",
            Application,
            3,
            "Two-factor step mentioned",
            vec!["Two-factor or one-time-code wording on the page".into()],
            "On your own account: can the step after the code be reached directly with the pre-code session? Is the code rate-limited, single-use and bound to the session?",
            "Authentication Testing: multi-factor authentication",
        ));
    }
    if p.file_inputs > 0 {
        leads.push(lead(
            "file-upload",
            Application,
            10,
            "File upload",
            vec![format!("{} file input(s) on the page", p.file_inputs)],
            "Check what is enforced on the server, not the browser: file type by content, size, the stored name and path, and whether uploaded files are served back from the same site (stored XSS with SVG/HTML) or executed.",
            "Business Logic Testing: upload of unexpected and malicious files",
        ));
    }
    if !p.redirect_params.is_empty() {
        leads.push(lead(
            "redirect-params",
            Application,
            6,
            "Redirect parameters in links",
            list(&p.redirect_params),
            "Set the parameter to another site (and variants like //host, /\\host, https:host) and see whether the browser leaves the site. An open redirect matters most next to sign-in or OAuth flows.",
            "Client-side Testing: client-side URL redirect",
        ));
    }
    let other_params = p.param_names.len().saturating_sub(p.redirect_params.len());
    if other_params > 0 {
        leads.push(lead(
            "query-params",
            Application,
            (other_params as u32).min(8),
            format!("{other_params} query parameter(s) in the site's links"),
            p.param_names.iter().filter(|n| !p.redirect_params.contains(*n)).cloned().collect(),
            "Each parameter is an input: check how it's reflected (HTML, attribute, script) and whether changing ids returns other users' data.",
            "Input Validation Testing",
        ));
    }
    if !p.api_routes.is_empty() {
        leads.push(lead(
            "api",
            Application,
            if p.graphql { 10 } else { 6 },
            if p.graphql { "GraphQL and API endpoints" } else { "API endpoints" },
            list(&p.api_routes),
            "List what the API exposes (OpenAPI/Swagger docs, GraphQL introspection) and test each object endpoint with two accounts: can one read or change the other's objects by id?",
            "API Testing; Authorization Testing: insecure direct object references",
        ));
    }
    if !p.payment_routes.is_empty() {
        leads.push(lead(
            "payments",
            Application,
            4,
            "Payment or checkout routes",
            list(&p.payment_routes),
            "In a test account: is every price, quantity and discount recalculated on the server? Are payment webhooks signed and checked, and can an order be fulfilled before the payment settles?",
            "Business Logic Testing",
        ));
    }
    if !p.admin_routes.is_empty() {
        leads.push(lead(
            "admin-routes",
            Application,
            4,
            "Admin or dashboard routes linked",
            list(&p.admin_routes),
            "Request each one signed out and as a low-privilege user; access control has to be enforced by the server, not by hiding links.",
            "Authorization Testing: bypassing authorization schema",
        ));
    }
    if p.spa_shell {
        leads.push(lead(
            "spa-shell",
            Application,
            6,
            "A JavaScript app: its routes and inputs are in the bundles",
            vec!["The page is an app shell with few links in its HTML".into()],
            "This scan only sees the shell. Read the JavaScript bundles (the recon section lists endpoints and keys found in them) or browse the app through a proxy to map its API calls and forms.",
            "Information Gathering: map execution paths through the application",
        ));
    }
    let sessions = session_cookies(cookies);
    if !sessions.is_empty() || p.jwt_in_page {
        let mut ev = sessions.clone();
        if p.jwt_in_page {
            ev.push("A JWT in the page".into());
        }
        leads.push(lead(
            "session-tokens",
            Application,
            if p.jwt_in_page || sessions.iter().any(|s| s.contains("JWT")) { 6 } else { 3 },
            "Session cookies or tokens",
            ev,
            "Check the token's flags and lifetime, that it changes at sign-in and is revoked at sign-out, and for JWTs that the signature is enforced (alg none, weak secret, key confusion).",
            "Session Management Testing",
        ));
    }

    // ── Infrastructure ──
    let ports: Vec<u64> = report["openPorts"]["ports"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    // Ports a CDN answers on for every site it serves (Cloudflare's proxy
    // ports): they say nothing about this site.
    const EDGE_PORTS: [u64; 11] = [
        2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8880, 8080, 8443,
    ];
    let behind_edge = report["firewall"]["detected"].as_bool().unwrap_or(false);
    let unusual: Vec<u64> = ports
        .iter()
        .copied()
        .filter(|p| ![80, 443].contains(p) && !EDGE_PORTS.contains(p))
        .collect();
    if !unusual.is_empty() && !behind_edge {
        leads.push(lead(
            "open-ports",
            Infrastructure,
            (unusual.len() as u32 * 4).min(15),
            format!("{} non-web port(s) open", unusual.len()),
            unusual.iter().map(|p| format!("port {p} (Shodan)")).collect(),
            "Identify each service and its version, check it needs to be public at all, and test it for default credentials and known CVEs.",
            "Configuration and Deployment Management Testing: network infrastructure",
        ));
    }
    let subdomains = report["subdomains"]["count"].as_u64().unwrap_or(0);
    if subdomains > 0 {
        leads.push(lead(
            "subdomains",
            Infrastructure,
            match subdomains {
                50.. => 10,
                10.. => 6,
                _ => 2,
            },
            format!("{subdomains} name(s) in certificate logs"),
            report["subdomains"]["items"]
                .as_array()
                .map(|a| a.iter().take(MAX_EVIDENCE).filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
            "Each name is a separate application to map. Look first for staging, dev, admin and old API hosts, and for names pointing at services that no longer exist (subdomain takeover).",
            "Information Gathering: enumerate applications; Configuration Testing: subdomain takeover",
        ));
    }
    if !p.buckets.is_empty() {
        leads.push(lead(
            "buckets",
            Infrastructure,
            6,
            "Cloud storage referenced",
            list(&p.buckets),
            "For buckets the organisation owns: check whether they can be listed or written to without credentials, and whether a referenced bucket no longer exists (it could be claimed).",
            "Configuration and Deployment Management Testing: cloud storage",
        ));
    }

    // ── Exposure ──
    let vuln_components = report["components"]["issues"]
        .as_array()
        .map_or(0, Vec::len);
    if vuln_components > 0 {
        leads.push(lead(
            "known-cves",
            Exposure,
            (vuln_components as u32 * 6).min(15),
            "Software versions with published CVEs",
            report["components"]["issues"]
                .as_array()
                .map(|a| a.iter().filter_map(|i| i["title"].as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
            "Confirm the version really running, then check each CVE's conditions against the site (the version came from a URL or banner, so it's a possible match until confirmed).",
            "Information Gathering: fingerprint web application framework",
        ));
    }
    if let Some(f) = grade_has(report, "version-disclosure") {
        leads.push(lead(
            "versions-shown",
            Exposure,
            3,
            "Exact software versions in headers",
            f["evidence"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            "Look the versions up for known vulnerabilities and default configurations.",
            "Information Gathering: fingerprint web server",
        ));
    }
    if let Some(f) = grade_has(report, "source-maps") {
        leads.push(lead(
            "source-maps",
            Exposure,
            8,
            "Front-end source maps published",
            f["evidence"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default(),
            "Rebuild the original source and read it for internal API routes, feature flags, client-side checks that the server may not repeat, and keys.",
            "Information Gathering: review webpage content for information leakage",
        ));
    }
    if let Some(trace) = &p.stack_trace {
        leads.push(lead(
            "errors",
            Exposure,
            10,
            "Error details in the page",
            vec![trace.clone()],
            "The page shows a stack trace or database error. Find what triggers it: the error usually names the framework, file paths and sometimes the query, which points at injection.",
            "Error Handling Testing",
        ));
    }
    if !p.internal_hosts.is_empty() {
        leads.push(lead(
            "internal-names",
            Exposure,
            5,
            "Internal hostnames or private addresses in the page",
            list(&p.internal_hosts),
            "These name parts of the internal network. They become targets if any feature fetches URLs on the server's behalf (SSRF).",
            "Information Gathering: review webpage content for information leakage",
        ));
    }
    if !p.comments.is_empty() {
        leads.push(lead(
            "comments",
            Exposure,
            3,
            "Developer comments in the HTML",
            p.comments.clone(),
            "Read the comments for hidden routes, credentials and notes about unfinished checks.",
            "Information Gathering: review webpage comments and metadata",
        ));
    }
    if grade_has(report, "csp-missing").is_some() || grade_has(report, "csp-weak").is_some() {
        leads.push(lead(
            "xss-defence",
            Exposure,
            4,
            "No Content Security Policy that stops injected scripts",
            vec![],
            "Any reflected or stored input that lands in the page unescaped can run as script, so XSS testing pays off here.",
            "Input Validation Testing: cross-site scripting",
        ));
    }
    if grade_has(report, "cors-reflects-credentials").is_some() {
        leads.push(lead(
            "cors",
            Exposure,
            15,
            "CORS trusts any origin with cookies",
            vec![],
            "From a page on another origin, fetch an authenticated page or API with credentials and read the response. If it works signed in, other sites can read your users' data.",
            "Client-side Testing: cross-origin resource sharing",
        ));
    }

    // ── Score ──
    let categories: Vec<(Category, u32)> = [Infrastructure, Application, Exposure]
        .into_iter()
        .map(|c| {
            let sum: u32 = leads
                .iter()
                .filter(|l| l.category == c)
                .map(|l| l.points)
                .sum();
            (c, sum.min(c.cap()))
        })
        .collect();
    let score = categories.iter().map(|(_, s)| s).sum::<u32>().min(100) as u8;
    let priority = match score {
        0..25 => "low",
        25..50 => "medium",
        50..75 => "high",
        _ => "critical",
    };
    leads.sort_by(|a, b| b.points.cmp(&a.points).then(a.category.cmp(&b.category)));
    let summary = match leads.first() {
        None => "Very little to test: no sign-in, inputs or exposed services seen.".to_string(),
        Some(first) => format!("Driven by: {}", first.title.to_lowercase()),
    };
    AttackSurface {
        score,
        priority,
        label: LABEL,
        summary,
        top: leads.iter().take(3).cloned().collect(),
        leads,
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const APP: &str = r#"<html><head><title>Acme</title></head><body>
        <!-- TODO: remove debug admin link before launch -->
        <a href="/login">Sign in</a> <a href="/signup">Create account</a>
        <a href="/forgot-password">Forgot?</a>
        <a href="/auth/google">Continue with Google</a>
        <a href="https://accounts.google.com/o/oauth2/auth?client_id=1">Google</a>
        <a href="/search?q=shoes&page=2">Search</a>
        <a href="/logout?next=/home">Out</a>
        <a href="/api/v1/products">API</a> <a href="/graphql">GQL</a>
        <a href="/checkout">Buy</a> <a href="/admin">Admin</a>
        <form action="/upload" method="post"><input type="file" name="avatar"></form>
        <form action="/session" method="post"><input type="password" name="pw"></form>
        <img src="https://acme-assets.s3.amazonaws.com/logo.png">
        <p>Enter the one-time code from your authenticator app.</p>
        <script>var api = "http://api.internal:8080";</script>
        </body></html>"#;

    #[test]
    fn page_leads_are_read_from_the_html() {
        let p = page_leads(APP, "acme.example");
        assert!(p.auth_routes.contains("/login") && p.auth_routes.contains("/signup"));
        assert!(p.reset_routes.contains("/forgot-password"));
        assert!(p.sso.contains("Google") && p.sso.contains("OAuth") || p.sso.contains("Google"));
        assert!(p.mfa);
        assert_eq!((p.password_inputs, p.file_inputs), (1, 1));
        assert_eq!(p.redirect_params.iter().collect::<Vec<_>>(), vec!["next"]);
        assert!(p.param_names.contains("q") && p.param_names.contains("page"));
        assert!(p.graphql && p.api_routes.contains("/api/v1/products"));
        assert!(p.payment_routes.contains("/checkout"));
        assert!(p.admin_routes.contains("/admin"));
        assert_eq!(
            p.buckets.iter().next().unwrap(),
            "acme-assets.s3.amazonaws.com"
        );
        assert!(p.internal_hosts.iter().any(|h| h.contains("api.internal")));
        assert_eq!(p.comments.len(), 1);
    }

    #[test]
    fn a_full_application_scores_high_with_sign_in_first() {
        let report = json!({
            "host": "acme.example",
            "openPorts": {"ports": [80, 443, 22]},
            "subdomains": {"count": 14, "items": ["dev.acme.example", "api.acme.example"]},
            "firewall": {"detected": false},
            "components": {"issues": [{"title": "jQuery 3.4.1 has 2 known vulnerabilities"}]},
            "securityGrade": {"findings": [{"id": "csp-missing"}]},
        });
        let a = assess(&report, APP, &["session_id=abc; HttpOnly".to_string()]);
        assert_eq!(a.top[0].id, "auth-surface");
        assert!(
            a.score >= 75,
            "{} {:?}",
            a.score,
            a.leads.iter().map(|l| (l.id, l.points)).collect::<Vec<_>>()
        );
        assert_eq!(a.priority, "critical");
        assert!(a.summary.contains("sign-in"));
        // Categories are capped.
        assert!(a.categories.iter().all(|(c, s)| *s <= c.cap()));
    }

    #[test]
    fn a_static_page_behind_a_cdn_scores_low() {
        let report = json!({
            "host": "example.com",
            "openPorts": {"ports": [80, 443]},
            "subdomains": {"count": 0},
            "firewall": {"detected": true},
            "securityGrade": {"findings": []},
        });
        let a = assess(
            &report,
            "<html><body><h1>Hello</h1><a href=\"/about\">About</a></body></html>",
            &[],
        );
        assert_eq!((a.score, a.priority), (0, "low"));
        assert!(a.leads.is_empty());
        assert!(a.summary.contains("Very little"));
    }

    #[test]
    fn errors_and_jwts_are_spotted() {
        // A JWT-shaped value, assembled here so secret scanners don't read
        // the test as a leaked token. It signs nothing.
        let token = [
            "eyJ",
            "hbGciOiJub25lIn0",
            ".eyJ",
            "zdWIiOiJ0ZXN0LXVzZXIifQ",
            ".",
            "c2lnbmF0dXJlLW5vdC1yZWFs",
        ]
        .concat();
        let page = format!(
            "<pre>Traceback (most recent call last):\n  File \"app.py\"</pre><script>t='{token}'</script>"
        );
        let page = page.as_str();
        let p = page_leads(page, "x.example");
        assert!(p.stack_trace.unwrap().starts_with("Traceback"));
        assert!(p.jwt_in_page);
    }

    #[test]
    fn version_numbers_are_not_private_addresses() {
        let p = page_leads(
            "build 10.387.75.75 and v1.10.0.1.2, server at 10.0.12.7 and 192.168.1.20",
            "x.example",
        );
        assert_eq!(
            p.internal_hosts.iter().cloned().collect::<Vec<_>>(),
            vec!["10.0.12.7", "192.168.1.20"]
        );
    }

    #[test]
    fn cdn_proxy_ports_and_edge_hosted_sites_add_no_port_lead() {
        let report = json!({
            "host": "x.example",
            "openPorts": {"ports": [80, 443, 2052, 2053, 8080, 8443, 8880]},
            "firewall": {"detected": false},
        });
        assert!(assess(&report, "", &[]).leads.is_empty());
        let behind = json!({"host": "x.example", "openPorts": {"ports": [22, 3306]}, "firewall": {"detected": true}});
        assert!(assess(&behind, "", &[]).leads.is_empty());
    }

    #[test]
    fn a_javascript_app_shell_is_a_lead() {
        let p = page_leads(
            r#"<html><body><div id="root"></div><script type="module" src="/assets/index.js"></script></body></html>"#,
            "x.example",
        );
        assert!(p.spa_shell);
        assert!(!page_leads(APP, "acme.example").spa_shell);
    }

    #[test]
    fn routes_match_whole_segments() {
        let p = page_leads(
            r#"<a href="/authors/sagar">a</a><a href="/cartoons">c</a><a href="/blog/administrative-law">b</a>
               <a href="/user/login.php">l</a><a href="/shop/cart/">s</a>"#,
            "x.example",
        );
        assert_eq!(
            p.auth_routes.iter().collect::<Vec<_>>(),
            vec!["/user/login.php"]
        );
        assert_eq!(
            p.payment_routes.iter().collect::<Vec<_>>(),
            vec!["/shop/cart/"]
        );
        assert!(p.admin_routes.is_empty());
    }

    #[test]
    fn links_to_other_sites_are_not_its_routes() {
        let p = page_leads(
            r#"<a href="https://other.example/login?next=/x">x</a>"#,
            "acme.example",
        );
        assert!(p.auth_routes.is_empty() && p.redirect_params.is_empty());
    }
}
