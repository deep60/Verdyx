//! Reports: one domain's security picture, for the people fixing it and the
//! people they answer to. See `docs/design/reports.md`.
//!
//! - `GET /reports/domains?teamId=` lists the domains you (or a team) can
//!   report on.
//! - `GET /reports/domains/{domain}?teamId=&days=&format=` is the report:
//!   `json` (default; add `download=1` for a file), `md`, `csv`, or `html`
//!   (a printable page, to save as PDF).
//!
//! A report never claims more than the checks that ran could see. It says
//! which checks Verdyx runs, and when the last scan didn't finish, it says so
//! instead of calling the domain clean.

use std::collections::HashMap;
use std::fmt::Write as _;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::AppState;

pub const FORMAT: &str = "verdyx-report/1";
const DEFAULT_DAYS: i64 = 90;
const MAX_DAYS: i64 = 365;
const MAX_FINDINGS: i64 = 500;
const MAX_RUNS: i64 = 100;
const MAX_DOMAINS: i64 = 200;

/// What Verdyx checks today, stated in every report so nobody reads it as
/// a full assessment.
pub const COVERAGE: &str = "Verdyx checks a domain's subdomains for takeover risks \
    (DNS records pointing at unclaimed services), its public JavaScript for exposed keys, and \
    its SPF and DMARC records for email spoofing, and the TLS certificate the site serves \
    (expired, expiring, wrong name or untrusted). On domains verified in Assets it also checks \
    whether a .git folder or .env file can be downloaded. It also looks up published \
    vulnerabilities (CVEs) for software versions the site shows in its headers, generator tag \
    and script URLs; these are possible matches on the version alone, never confirmed. It \
    doesn't test the application itself, its servers or its code.";

/// Statuses that still need work. `fixed` counts: someone says it's fixed,
/// but no retest has confirmed it.
pub const UNRESOLVED: [&str; 4] = ["new", "confirmed", "reopened", "fixed"];

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("reports request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

// ─── The report ───────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub kind: String,
    /// "verdyx", or the person's username ("a former member" once they've
    /// left Verdyx).
    pub by: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub note: Option<String>,
    pub at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: Uuid,
    pub kind: String,
    pub asset: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub status: String,
    pub evidence: Value,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_check_result: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub fix: String,
    pub history: Vec<Event>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub status: String,
    pub incomplete: Vec<String>,
    pub detected: i32,
    pub new: i32,
    pub reopened: i32,
    pub subdomains_live: i32,
    pub subdomains_truncated: bool,
    pub scanner_version: String,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub headline: String,
    /// Unresolved issues by severity, critical first.
    pub unresolved: Vec<(String, usize)>,
    pub unresolved_total: usize,
    pub by_status: Vec<(String, usize)>,
    pub found_in_period: usize,
    pub resolved_in_period: usize,
    pub reopened_in_period: usize,
    /// Median days from first detection to a retest showing it gone, for
    /// issues resolved in the period.
    pub median_days_to_resolve: Option<f64>,
    pub oldest_unresolved_since: Option<DateTime<Utc>>,
    pub scans_in_period: usize,
    pub last_scan_at: Option<DateTime<Utc>>,
    /// The checks the last scan couldn't finish.
    pub last_scan_gaps: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub format: &'static str,
    pub domain: String,
    /// "Personal", or the team's name.
    pub owner: String,
    pub team_id: Option<Uuid>,
    pub verified: bool,
    pub generated_at: DateTime<Utc>,
    pub period_days: i64,
    pub period_start: DateTime<Utc>,
    pub coverage: &'static str,
    pub summary: Summary,
    pub runs: Vec<Run>,
    pub findings: Vec<Finding>,
}

const SEVERITY_ORDER: [&str; 5] = ["critical", "high", "medium", "low", "info"];
const STATUS_ORDER: [&str; 7] = [
    "reopened",
    "new",
    "confirmed",
    "fixed",
    "accepted_risk",
    "false_positive",
    "resolved",
];

fn rank(list: &[&str], v: &str) -> usize {
    list.iter().position(|s| *s == v).unwrap_or(list.len())
}

pub fn status_label(s: &str) -> &str {
    match s {
        "new" => "New",
        "confirmed" => "Confirmed",
        "fixed" => "Fixed, not yet verified",
        "resolved" => "Resolved (verified by retest)",
        "false_positive" => "False positive",
        "accepted_risk" => "Accepted risk",
        "reopened" => "Reopened",
        other => other,
    }
}

fn check_label(c: &str) -> &str {
    match c {
        "subdomains" => "subdomain discovery",
        "javascript" => "the JavaScript check",
        "email" => "the email check",
        "files" => "the exposed-files check (verified domains only)",
        "tls" => "the TLS certificate check",
        "cve" => "the known-vulnerabilities (CVE) check",
        other => other,
    }
}

/// How to fix an issue, by kind. `key_kind` is the key type for exposed keys.
pub fn fix_for(kind: &str, key_kind: Option<&str>) -> String {
    match (kind, key_kind) {
        ("subdomain_takeover", _) => "Delete the DNS record if the service is no longer used, or \
            claim the resource at the service so the name points at something you control. \
            Then retest."
            .into(),
        ("exposed_key", Some("Google API key")) => "Restrict the key in Google Cloud to your \
            sites (HTTP referrers) and to the APIs it needs, or replace it. Then retest."
            .into(),
        ("exposed_key", Some("Firebase database")) => "Check the database's security rules so \
            that nothing can be read or written without signing in. The URL itself isn't a secret."
            .into(),
        ("exposed_key", _) => "Revoke or rotate the key at its provider, remove it from the \
            JavaScript you serve, and move the call that needs it to your server. Then retest."
            .into(),
        ("email_spoofing", _) => "Publish an SPF record listing the services that send your \
            email, ending in -all or ~all, and a DMARC record at _dmarc with p=quarantine or \
            p=reject (start with p=none and reports if you need to find your senders first). A \
            domain that sends no email can publish v=spf1 -all and p=reject. Then retest."
            .into(),
        ("exposed_file", _) => "Block the file at the web server or remove it from the \
            deployed site, then treat everything in it as leaked: rotate the secrets in a .env, \
            and for a .git folder, any credentials in the code or its history. Then retest."
            .into(),
        ("tls_certificate", _) => "Renew or replace the certificate so it covers every name \
            the site is served on, is issued by a public certificate authority, and is served \
            with its intermediate certificates. Automate renewal (for example with ACME) so it \
            can't lapse. Then retest."
            .into(),
        ("vulnerable_component", _) => "Check which version is really installed: Linux \
            distributions often backport fixes without changing the version. If it's affected, \
            update to a fixed release, starting with anything marked known exploited. Hiding the \
            version from headers doesn't fix anything, so update first. Then retest."
            .into(),
        _ => "Review the evidence, fix the cause, then retest.".into(),
    }
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let m = v.len() / 2;
    let mid = if v.len().is_multiple_of(2) {
        (v[m - 1] + v[m]) / 2.0
    } else {
        v[m]
    };
    Some((mid * 10.0).round() / 10.0)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The numbers and the one-line verdict. `runs` is newest first.
pub fn summarize(
    findings: &[Finding],
    runs: &[Run],
    since: DateTime<Utc>,
    domain: &str,
) -> Summary {
    let unresolved: Vec<&Finding> = findings
        .iter()
        .filter(|f| UNRESOLVED.contains(&f.status.as_str()))
        .collect();
    let by_sev = SEVERITY_ORDER
        .iter()
        .map(|s| {
            let n = unresolved.iter().filter(|f| f.severity == *s).count();
            (s.to_string(), n)
        })
        .filter(|(_, n)| *n > 0)
        .collect();
    let by_status = STATUS_ORDER
        .iter()
        .map(|s| {
            (
                s.to_string(),
                findings.iter().filter(|f| f.status == *s).count(),
            )
        })
        .filter(|(_, n)| *n > 0)
        .collect();
    let in_period = |t: &DateTime<Utc>| *t >= since;
    let resolved_now: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.resolved_at.as_ref().is_some_and(in_period))
        .collect();
    let reopened_in_period = findings
        .iter()
        .filter(|f| {
            f.history
                .iter()
                .any(|e| e.to.as_deref() == Some("reopened") && in_period(&e.at))
        })
        .count();
    let days = resolved_now
        .iter()
        .filter_map(|f| {
            f.resolved_at
                .map(|r| (r - f.first_seen).num_minutes() as f64 / 1440.0)
        })
        .collect();
    let last = runs.first();
    let last_scan_gaps = last.map(|r| r.incomplete.clone()).unwrap_or_default();
    let serious = unresolved
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "high")
        .count();
    let headline = match last {
        _ if !unresolved.is_empty() => {
            let mut s = format!(
                "{} on {domain}",
                plural(unresolved.len(), "unresolved issue", "unresolved issues")
            );
            if serious > 0 {
                let _ = write!(s, ", {serious} of them high or critical");
            }
            s.push('.');
            s
        }
        None => format!("{domain} hasn't been scanned in this period, so there's nothing to report on yet."),
        Some(r) if !r.incomplete.is_empty() => format!(
            "No unresolved issues on {domain}, but the last scan couldn't finish {}. This is not an all-clear.",
            r.incomplete.iter().map(|c| check_label(c)).collect::<Vec<_>>().join(" or ")
        ),
        Some(r) => format!(
            "No unresolved issues on {domain} in the checks that ran on {}.",
            r.started_at.format("%-d %B %Y")
        ),
    };
    Summary {
        headline,
        unresolved_total: unresolved.len(),
        unresolved: by_sev,
        by_status,
        found_in_period: findings.iter().filter(|f| in_period(&f.first_seen)).count(),
        resolved_in_period: resolved_now.len(),
        reopened_in_period,
        median_days_to_resolve: median(days),
        oldest_unresolved_since: unresolved.iter().map(|f| f.first_seen).min(),
        scans_in_period: runs.iter().filter(|r| in_period(&r.started_at)).count(),
        last_scan_at: last.map(|r| r.started_at),
        last_scan_gaps,
    }
}

/// Sorts findings for reading: what needs work first, worst first.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let open = |f: &Finding| !UNRESOLVED.contains(&f.status.as_str());
        open(a)
            .cmp(&open(b))
            .then(rank(&SEVERITY_ORDER, &a.severity).cmp(&rank(&SEVERITY_ORDER, &b.severity)))
            .then(rank(&STATUS_ORDER, &a.status).cmp(&rank(&STATUS_ORDER, &b.status)))
            .then(b.last_seen.cmp(&a.last_seen))
    });
}

// ─── Text safety ──────────────────────────────────────────────────────────
//
// Evidence comes from the scanned site (CNAMEs, page URLs, key notes), so
// every format escapes it.

/// One line of Markdown text: no line breaks, markup characters escaped.
pub fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            // Values always sit mid-line, so line-start markup (#, -, 1.)
            // can't start a block.
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '<' | '>' | '|' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' => {}
            c => out.push(c),
        }
    }
    out
}

/// A CSV cell. Cells that a spreadsheet would run as a formula start with a
/// quote mark instead.
pub fn csv(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The evidence worth showing, as label and value pairs.
pub fn evidence_lines(kind: &str, e: &Value) -> Vec<(&'static str, String)> {
    let fields: &[(&str, &'static str)] = match kind {
        "subdomain_takeover" => &[
            ("cname", "Points at"),
            ("service", "Service"),
            ("detail", "What Verdyx saw"),
        ],
        "exposed_key" => &[
            ("masked", "Key (masked)"),
            ("source", "Found in"),
            ("pageUrl", "On page"),
            ("note", "Note"),
        ],
        "email_spoofing" | "exposed_file" => &[("detail", "What Verdyx saw"), ("url", "URL")],
        "tls_certificate" => &[
            ("detail", "What Verdyx saw"),
            ("issuer", "Issued by"),
            ("notAfter", "Valid until"),
            ("names", "Names"),
        ],
        "vulnerable_component" => &[
            ("confidence", "Confidence"),
            ("detail", "What Verdyx saw"),
            ("seen", "Version seen in"),
            ("cveList", "Published vulnerabilities"),
        ],
        _ => &[],
    };
    fields
        .iter()
        .filter_map(|(k, label)| text(&e[*k]).map(|v| (*label, v)))
        .collect()
}

fn day(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

fn event_line(e: &Event) -> String {
    let what = match (e.kind.as_str(), e.to.as_deref()) {
        ("detected", _) => "Detected".to_string(),
        ("seen_again", Some(to)) => format!("Seen again; now {}", status_label(to)),
        ("seen_again", None) => "Seen again".to_string(),
        ("retest", Some(to)) => format!("Retested; now {}", status_label(to)),
        ("retest", None) => "Retested".to_string(),
        (_, Some(to)) => format!("Marked {}", status_label(to)),
        (k, None) => k.to_string(),
    };
    match e.note.as_deref().filter(|n| !n.trim().is_empty()) {
        Some(n) => format!("{what} by {}: {n}", e.by),
        None => format!("{what} by {}", e.by),
    }
}

// ─── Formats ──────────────────────────────────────────────────────────────

pub fn to_markdown(r: &Report) -> String {
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(o, "# Security report: {}\n", md(&r.domain));
    let _ = writeln!(
        o,
        "{} · {} · generated {} · covers the last {} days (since {})\n",
        md(&r.owner),
        if r.verified {
            "domain ownership verified"
        } else {
            "domain ownership not verified"
        },
        r.generated_at.format("%Y-%m-%d %H:%M UTC"),
        r.period_days,
        day(&r.period_start)
    );
    let _ = writeln!(o, "**{}**\n", md(&s.headline));
    let _ = writeln!(o, "## Summary\n");
    let _ = writeln!(o, "| | |\n|---|---|");
    let sev = if s.unresolved.is_empty() {
        "none".to_string()
    } else {
        s.unresolved
            .iter()
            .map(|(k, n)| format!("{n} {k}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(o, "| Unresolved issues | {} ({sev}) |", s.unresolved_total);
    let _ = writeln!(o, "| Found in this period | {} |", s.found_in_period);
    let _ = writeln!(
        o,
        "| Verified fixed in this period | {} |",
        s.resolved_in_period
    );
    let _ = writeln!(o, "| Reopened in this period | {} |", s.reopened_in_period);
    if let Some(d) = s.median_days_to_resolve {
        let _ = writeln!(o, "| Median days to a verified fix | {d} |");
    }
    if let Some(t) = &s.oldest_unresolved_since {
        let _ = writeln!(o, "| Oldest unresolved since | {} |", day(t));
    }
    let _ = writeln!(o, "| Scans in this period | {} |", s.scans_in_period);
    if let Some(t) = &s.last_scan_at {
        let _ = writeln!(o, "| Last scan | {} |", day(t));
    }
    let _ = writeln!(o, "\n## What this report covers\n\n{}", md(r.coverage));
    if !s.last_scan_gaps.is_empty() {
        let _ = writeln!(
            o,
            "\n**The last scan couldn't finish {}.** Issues there may be missing from this report.",
            s.last_scan_gaps
                .iter()
                .map(|c| check_label(c))
                .collect::<Vec<_>>()
                .join(" or ")
        );
    }
    let _ = writeln!(o, "\n## Scans\n");
    if r.runs.is_empty() {
        let _ = writeln!(o, "No scans in this period.");
    } else {
        let _ = writeln!(
            o,
            "| Date | Result | Issues seen | New | Reopened | Live subdomains |\n|---|---|---|---|---|---|"
        );
        for run in &r.runs {
            let result = if run.incomplete.is_empty() {
                "Complete".to_string()
            } else {
                format!(
                    "Incomplete ({})",
                    run.incomplete
                        .iter()
                        .map(|c| check_label(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            let live = if run.subdomains_truncated {
                format!("{}+", run.subdomains_live)
            } else {
                run.subdomains_live.to_string()
            };
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} |",
                run.started_at.format("%Y-%m-%d %H:%M"),
                md(&result),
                run.detected,
                run.new,
                run.reopened,
                md(&live)
            );
        }
    }
    let _ = writeln!(o, "\n## Issues\n");
    if r.findings.is_empty() {
        let _ = writeln!(o, "Verdyx hasn't recorded any issues on this domain.");
    }
    for (i, f) in r.findings.iter().enumerate() {
        let _ = writeln!(o, "### {}. {}\n", i + 1, md(&f.title));
        let _ = writeln!(
            o,
            "- **Severity:** {} · **Status:** {} · **Confidence:** {}",
            md(&f.severity),
            md(status_label(&f.status)),
            md(&f.confidence)
        );
        let _ = writeln!(o, "- **Affected:** {}", md(&f.asset));
        let _ = writeln!(
            o,
            "- **First seen:** {} · **Last seen:** {}",
            day(&f.first_seen),
            day(&f.last_seen)
        );
        if let (Some(at), Some(res)) = (&f.last_checked_at, &f.last_check_result) {
            let _ = writeln!(o, "- **Last retest:** {} ({})", day(at), md(res));
        }
        let ev = evidence_lines(&f.kind, &f.evidence);
        if !ev.is_empty() {
            let _ = writeln!(o, "\n**Evidence**\n");
            for (label, v) in ev {
                let _ = writeln!(o, "- {label}: {}", md(&v));
            }
        }
        let _ = writeln!(o, "\n**How to fix:** {}\n", md(&f.fix));
        if !f.history.is_empty() {
            let _ = writeln!(o, "**History**\n");
            for e in &f.history {
                let _ = writeln!(o, "- {}: {}", day(&e.at), md(&event_line(e)));
            }
            o.push('\n');
        }
    }
    let _ = writeln!(
        o,
        "---\n\nGenerated by Verdyx ({}). Fixed means someone said it's fixed; resolved means a Verdyx retest no longer saw it.",
        FORMAT
    );
    o
}

pub fn to_csv(r: &Report) -> String {
    let mut o = String::from(
        "domain,title,severity,status,confidence,affected,first_seen,last_seen,last_retest,last_retest_result,resolved_at,evidence,how_to_fix,id\r\n",
    );
    for f in &r.findings {
        let evidence = evidence_lines(&f.kind, &f.evidence)
            .into_iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let cells = [
            r.domain.clone(),
            f.title.clone(),
            f.severity.clone(),
            f.status.clone(),
            f.confidence.clone(),
            f.asset.clone(),
            f.first_seen.to_rfc3339(),
            f.last_seen.to_rfc3339(),
            f.last_checked_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            f.last_check_result.clone().unwrap_or_default(),
            f.resolved_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            evidence,
            f.fix.clone(),
            f.id.to_string(),
        ];
        o.push_str(&cells.iter().map(|c| csv(c)).collect::<Vec<_>>().join(","));
        o.push_str("\r\n");
    }
    o
}

const PAGE_STYLE: &str = "body{font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;\
color:#111;max-width:820px;margin:32px auto;padding:0 16px}h1{font-size:24px;margin:0 0 4px}\
h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}\
h3{font-size:15px;margin:20px 0 6px}.meta{color:#555;font-size:12px}\
.headline{font-size:16px;font-weight:600;margin:16px 0;padding:10px 12px;background:#f4f4f5;border-radius:6px}\
table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:4px 8px;border-bottom:1px solid #eee;vertical-align:top}\
.issue{break-inside:avoid;border:1px solid #e4e4e7;border-radius:6px;padding:4px 14px 10px;margin:12px 0}\
.sev{display:inline-block;font-size:11px;font-weight:600;text-transform:uppercase;padding:1px 6px;border-radius:4px;background:#e4e4e7}\
.sev-critical,.sev-high{background:#fee2e2;color:#991b1b}.sev-medium{background:#fef3c7;color:#92400e}\
.warn{color:#92400e}code{font-size:12px;word-break:break-all}ul{margin:4px 0;padding-left:18px}\
footer{margin-top:32px;color:#666;font-size:12px}@media print{body{margin:0}}";

pub fn to_html(r: &Report) -> String {
    let s = &r.summary;
    let mut o = String::new();
    let _ = write!(
        o,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Security report: {}</title><style>{PAGE_STYLE}</style></head><body>",
        html(&r.domain)
    );
    let _ = write!(
        o,
        "<h1>Security report: {}</h1><div class=\"meta\">{} · {} · generated {} · last {} days (since {})</div>",
        html(&r.domain),
        html(&r.owner),
        if r.verified {
            "domain ownership verified"
        } else {
            "domain ownership not verified"
        },
        r.generated_at.format("%Y-%m-%d %H:%M UTC"),
        r.period_days,
        day(&r.period_start)
    );
    let _ = write!(o, "<p class=\"headline\">{}</p>", html(&s.headline));
    let _ = write!(o, "<h2>Summary</h2><table>");
    let sev = if s.unresolved.is_empty() {
        "none".to_string()
    } else {
        s.unresolved
            .iter()
            .map(|(k, n)| format!("{n} {k}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut row = |k: &str, v: String| {
        let _ = write!(o, "<tr><th>{}</th><td>{}</td></tr>", html(k), html(&v));
    };
    row(
        "Unresolved issues",
        format!("{} ({sev})", s.unresolved_total),
    );
    row("Found in this period", s.found_in_period.to_string());
    row(
        "Verified fixed in this period",
        s.resolved_in_period.to_string(),
    );
    row("Reopened in this period", s.reopened_in_period.to_string());
    if let Some(d) = s.median_days_to_resolve {
        row("Median days to a verified fix", d.to_string());
    }
    if let Some(t) = &s.oldest_unresolved_since {
        row("Oldest unresolved since", day(t));
    }
    row("Scans in this period", s.scans_in_period.to_string());
    if let Some(t) = &s.last_scan_at {
        row("Last scan", day(t));
    }
    o.push_str("</table>");
    let _ = write!(
        o,
        "<h2>What this report covers</h2><p>{}</p>",
        html(r.coverage)
    );
    if !s.last_scan_gaps.is_empty() {
        let _ = write!(
            o,
            "<p class=\"warn\"><strong>The last scan couldn't finish {}.</strong> Issues there may be missing from this report.</p>",
            html(
                &s.last_scan_gaps
                    .iter()
                    .map(|c| check_label(c))
                    .collect::<Vec<_>>()
                    .join(" or ")
            )
        );
    }
    o.push_str("<h2>Scans</h2>");
    if r.runs.is_empty() {
        o.push_str("<p>No scans in this period.</p>");
    } else {
        o.push_str("<table><tr><th>Date</th><th>Result</th><th>Issues seen</th><th>New</th><th>Reopened</th><th>Live subdomains</th></tr>");
        for run in &r.runs {
            let result = if run.incomplete.is_empty() {
                "Complete".to_string()
            } else {
                format!(
                    "Incomplete ({})",
                    run.incomplete
                        .iter()
                        .map(|c| check_label(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td></tr>",
                run.started_at.format("%Y-%m-%d %H:%M"),
                html(&result),
                run.detected,
                run.new,
                run.reopened,
                run.subdomains_live,
                if run.subdomains_truncated { "+" } else { "" }
            );
        }
        o.push_str("</table>");
    }
    o.push_str("<h2>Issues</h2>");
    if r.findings.is_empty() {
        o.push_str("<p>Verdyx hasn't recorded any issues on this domain.</p>");
    }
    for (i, f) in r.findings.iter().enumerate() {
        let sev_class = if SEVERITY_ORDER.contains(&f.severity.as_str()) {
            f.severity.as_str()
        } else {
            "info"
        };
        let _ = write!(
            o,
            "<div class=\"issue\"><h3>{}. {}</h3><p><span class=\"sev sev-{sev_class}\">{}</span> {} · confidence: {}</p><ul><li>Affected: <code>{}</code></li><li>First seen {} · last seen {}</li>",
            i + 1,
            html(&f.title),
            html(&f.severity),
            html(status_label(&f.status)),
            html(&f.confidence),
            html(&f.asset),
            day(&f.first_seen),
            day(&f.last_seen)
        );
        if let (Some(at), Some(res)) = (&f.last_checked_at, &f.last_check_result) {
            let _ = write!(o, "<li>Last retest {} ({})</li>", day(at), html(res));
        }
        o.push_str("</ul>");
        let ev = evidence_lines(&f.kind, &f.evidence);
        if !ev.is_empty() {
            o.push_str("<p><strong>Evidence</strong></p><ul>");
            for (label, v) in ev {
                let _ = write!(o, "<li>{label}: <code>{}</code></li>", html(&v));
            }
            o.push_str("</ul>");
        }
        let _ = write!(o, "<p><strong>How to fix:</strong> {}</p>", html(&f.fix));
        if !f.history.is_empty() {
            o.push_str("<p><strong>History</strong></p><ul>");
            for e in &f.history {
                let _ = write!(o, "<li>{}: {}</li>", day(&e.at), html(&event_line(e)));
            }
            o.push_str("</ul>");
        }
        o.push_str("</div>");
    }
    let _ = write!(
        o,
        "<footer>Generated by Verdyx ({FORMAT}). Fixed means someone said it's fixed; resolved means a Verdyx retest no longer saw it.</footer></body></html>"
    );
    o
}

// ─── Storage ──────────────────────────────────────────────────────────────

/// A domain name as typed: trimmed, lowercased, without a trailing dot.
pub fn clean_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    ok.then_some(d)
}

/// The owner a request is for, and how to name it.
async fn owner_for(
    state: &AppState,
    claims: &Claims,
    team: Option<Uuid>,
) -> Result<(Uuid, String), ApiError> {
    match team {
        None => Ok((claims.sub, "Personal".to_string())),
        Some(t) => {
            member_role(state.db.pool(), t, claims.sub)
                .await
                .map_err(db_err)?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM organizations WHERE id = $1")
                    .bind(t)
                    .fetch_optional(state.db.pool())
                    .await
                    .map_err(db_err)?;
            Ok((t, name.unwrap_or_else(|| "Team".to_string())))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainsQuery {
    pub team_id: Option<Uuid>,
}

/// `GET /reports/domains`
pub async fn domains(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DomainsQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, _) = owner_for(&state, &claims, q.team_id).await?;
    let rows: Vec<(String, Option<DateTime<Utc>>, i64, bool)> = sqlx::query_as(
        "WITH d AS (
             SELECT root_domain FROM scan_runs WHERE owner_id = $1
             UNION SELECT root_domain FROM findings WHERE owner_id = $1
         )
         SELECT d.root_domain,
                (SELECT MAX(started_at) FROM scan_runs r
                  WHERE r.owner_id = $1 AND r.root_domain = d.root_domain),
                (SELECT COUNT(*) FROM findings f
                  WHERE f.owner_id = $1 AND f.root_domain = d.root_domain
                    AND f.status = ANY($2)),
                EXISTS (SELECT 1 FROM assets a WHERE a.owner_id = $1
                         AND a.domain = d.root_domain AND a.status = 'verified')
         FROM d
         ORDER BY 2 DESC NULLS LAST, 1
         LIMIT $3",
    )
    .bind(owner)
    .bind(UNRESOLVED.map(String::from).to_vec())
    .bind(MAX_DOMAINS)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "domains": rows.into_iter().map(|(domain, last, open, verified)| json!({
            "domain": domain, "lastScanAt": last, "unresolved": open, "verified": verified,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: Uuid,
    kind: String,
    asset: String,
    title: String,
    severity: String,
    confidence: String,
    status: String,
    evidence: Value,
    recheck: Value,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    last_checked_at: Option<DateTime<Utc>>,
    last_check_result: Option<String>,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    finding_id: Uuid,
    kind: String,
    actor_id: Option<Uuid>,
    username: Option<String>,
    from_status: Option<String>,
    to_status: Option<String>,
    note: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct RunRow {
    id: Uuid,
    started_at: DateTime<Utc>,
    status: String,
    incomplete: Value,
    detected: i32,
    new_count: i32,
    reopened: i32,
    subdomains_live: i32,
    subdomains_truncated: bool,
    scanner_version: String,
}

/// Gathers one domain's report. `None` when the owner has never scanned it
/// and has no findings on it.
pub async fn build(
    pool: &sqlx::PgPool,
    owner: Uuid,
    owner_label: String,
    team: Option<Uuid>,
    domain: &str,
    days: i64,
    now: DateTime<Utc>,
) -> Result<Option<Report>, sqlx::Error> {
    let since = now - Duration::days(days);
    let rows: Vec<FindingRow> = sqlx::query_as(
        "SELECT id, kind, asset, title, severity, confidence, status, evidence, recheck,
                first_seen, last_seen, last_checked_at, last_check_result
         FROM findings WHERE owner_id = $1 AND root_domain = $2
         ORDER BY last_seen DESC LIMIT $3",
    )
    .bind(owner)
    .bind(domain)
    .bind(MAX_FINDINGS)
    .fetch_all(pool)
    .await?;
    let runs: Vec<RunRow> = sqlx::query_as(
        "SELECT id, started_at, status, incomplete, detected, new_count, reopened,
                subdomains_live, subdomains_truncated, scanner_version
         FROM scan_runs WHERE owner_id = $1 AND root_domain = $2 AND started_at >= $3
         ORDER BY started_at DESC LIMIT $4",
    )
    .bind(owner)
    .bind(domain)
    .bind(since)
    .bind(MAX_RUNS)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() && runs.is_empty() {
        let scanned_before: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scan_runs WHERE owner_id = $1 AND root_domain = $2)",
        )
        .bind(owner)
        .bind(domain)
        .fetch_one(pool)
        .await?;
        if !scanned_before {
            return Ok(None);
        }
    }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let events: Vec<EventRow> = sqlx::query_as(
        "SELECT e.finding_id, e.kind, e.actor_id, u.username, e.from_status, e.to_status,
                e.note, e.created_at
         FROM finding_events e LEFT JOIN users u ON u.id = e.actor_id
         WHERE e.finding_id = ANY($1)
         ORDER BY e.created_at, e.id",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    let mut history: HashMap<Uuid, Vec<Event>> = HashMap::new();
    for e in events {
        let by = match (e.actor_id, e.username) {
            (None, _) => "Verdyx".to_string(),
            (Some(_), Some(name)) => name,
            (Some(_), None) => "a former member".to_string(),
        };
        history.entry(e.finding_id).or_default().push(Event {
            kind: e.kind,
            by,
            from: e.from_status,
            to: e.to_status,
            note: e.note,
            at: e.created_at,
        });
    }
    let mut findings: Vec<Finding> = rows
        .into_iter()
        .map(|r| {
            let history = history.remove(&r.id).unwrap_or_default();
            let resolved_at = if r.status == "resolved" {
                history
                    .iter()
                    .rev()
                    .find(|e| e.to.as_deref() == Some("resolved"))
                    .map(|e| e.at)
            } else {
                None
            };
            Finding {
                fix: fix_for(&r.kind, r.recheck["kind"].as_str()),
                id: r.id,
                kind: r.kind,
                asset: r.asset,
                title: r.title,
                severity: r.severity,
                confidence: r.confidence,
                status: r.status,
                evidence: r.evidence,
                first_seen: r.first_seen,
                last_seen: r.last_seen,
                last_checked_at: r.last_checked_at,
                last_check_result: r.last_check_result,
                resolved_at,
                history,
            }
        })
        .collect();
    sort_findings(&mut findings);
    let runs: Vec<Run> = runs
        .into_iter()
        .map(|r| Run {
            id: r.id,
            started_at: r.started_at,
            incomplete: r
                .incomplete
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            status: r.status,
            detected: r.detected,
            new: r.new_count,
            reopened: r.reopened,
            subdomains_live: r.subdomains_live,
            subdomains_truncated: r.subdomains_truncated,
            scanner_version: r.scanner_version,
        })
        .collect();
    let verified: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM assets WHERE owner_id = $1 AND domain = $2
                         AND status = 'verified')",
    )
    .bind(owner)
    .bind(domain)
    .fetch_one(pool)
    .await?;
    let summary = summarize(&findings, &runs, since, domain);
    Ok(Some(Report {
        format: FORMAT,
        domain: domain.to_string(),
        owner: owner_label,
        team_id: team,
        verified,
        generated_at: now,
        period_days: days,
        period_start: since,
        coverage: COVERAGE,
        summary,
        runs,
        findings,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportQuery {
    pub team_id: Option<Uuid>,
    pub days: Option<i64>,
    pub format: Option<String>,
    pub download: Option<bool>,
}

fn with_headers(mut resp: Response, content_type: &str, disposition: Option<String>) -> Response {
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Some(d) = disposition.and_then(|d| HeaderValue::from_str(&d).ok()) {
        h.insert(header::CONTENT_DISPOSITION, d);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// `GET /reports/domains/{domain}`
pub async fn domain_report(
    State(state): State<AppState>,
    claims: Claims,
    Path(domain): Path<String>,
    Query(q): Query<ReportQuery>,
) -> Result<Response, ApiError> {
    let domain =
        clean_domain(&domain).ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid domain"))?;
    let format = q.format.as_deref().unwrap_or("json");
    if !["json", "md", "csv", "html"].contains(&format) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "format must be json, md, csv or html",
        ));
    }
    let days = q.days.unwrap_or(DEFAULT_DAYS).clamp(1, MAX_DAYS);
    let (owner, label) = owner_for(&state, &claims, q.team_id).await?;
    let report = build(
        state.db.pool(),
        owner,
        label,
        q.team_id,
        &domain,
        days,
        Utc::now(),
    )
    .await
    .map_err(db_err)?
    .ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "no scans or findings for this domain",
        )
    })?;
    let download = format != "json" || q.download.unwrap_or(false);
    if download {
        let mut event = audit::Event::by(&claims, "report.downloaded")
            .detail("domain", json!(domain))
            .detail("format", json!(format));
        if let Some(t) = q.team_id {
            event = event.team(t);
        }
        event.record(state.db.pool()).await;
    }
    let stem = format!(
        "verdyx-report-{}-{}",
        domain,
        report.generated_at.format("%Y-%m-%d")
    );
    let attach = |ext: &str| Some(format!("attachment; filename=\"{stem}.{ext}\""));
    Ok(match format {
        "md" => with_headers(
            to_markdown(&report).into_response(),
            "text/markdown; charset=utf-8",
            attach("md"),
        ),
        "csv" => with_headers(
            to_csv(&report).into_response(),
            "text/csv; charset=utf-8",
            attach("csv"),
        ),
        "html" => {
            let mut resp = with_headers(
                to_html(&report).into_response(),
                "text/html; charset=utf-8",
                Some(format!("inline; filename=\"{stem}.html\"")),
            );
            // The page has no scripts; nothing it shows can run.
            resp.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
                ),
            );
            resp
        }
        _ => with_headers(
            Json(&report).into_response(),
            "application/json",
            q.download
                .unwrap_or(false)
                .then(|| attach("json"))
                .flatten(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, d, 12, 0, 0).unwrap()
    }

    fn finding(sev: &str, status: &str, first: u32) -> Finding {
        Finding {
            id: Uuid::new_v4(),
            kind: "subdomain_takeover".into(),
            asset: "old.example.com".into(),
            title: "Possible subdomain takeover of old.example.com (GitHub Pages)".into(),
            severity: sev.into(),
            confidence: "likely".into(),
            status: status.into(),
            evidence: json!({"cname": "x.github.io", "service": "GitHub Pages", "detail": "404"}),
            first_seen: at(first),
            last_seen: at(first),
            last_checked_at: None,
            last_check_result: None,
            resolved_at: None,
            fix: fix_for("subdomain_takeover", None),
            history: vec![],
        }
    }

    fn run(d: u32, incomplete: &[&str]) -> Run {
        Run {
            id: Uuid::new_v4(),
            started_at: at(d),
            status: if incomplete.is_empty() {
                "complete"
            } else {
                "incomplete"
            }
            .into(),
            incomplete: incomplete.iter().map(|s| s.to_string()).collect(),
            detected: 1,
            new: 1,
            reopened: 0,
            subdomains_live: 12,
            subdomains_truncated: false,
            scanner_version: "verdyx-recon/3.0".into(),
        }
    }

    fn report(findings: Vec<Finding>, runs: Vec<Run>) -> Report {
        let since = at(1);
        Report {
            format: FORMAT,
            domain: "example.com".into(),
            owner: "Acme".into(),
            team_id: None,
            verified: true,
            generated_at: at(30),
            period_days: 29,
            period_start: since,
            coverage: COVERAGE,
            summary: summarize(&findings, &runs, since, "example.com"),
            runs,
            findings,
        }
    }

    #[test]
    fn unresolved_counts_fixed_but_not_resolved() {
        let f = vec![
            finding("high", "new", 2),
            finding("medium", "fixed", 3),
            finding("high", "resolved", 4),
            finding("low", "false_positive", 5),
        ];
        let s = summarize(&f, &[run(10, &[])], at(1), "example.com");
        assert_eq!(s.unresolved_total, 2);
        assert_eq!(
            s.unresolved,
            vec![("high".to_string(), 1), ("medium".to_string(), 1)]
        );
        assert_eq!(
            s.headline,
            "2 unresolved issues on example.com, 1 of them high or critical."
        );
        assert_eq!(s.oldest_unresolved_since, Some(at(2)));
    }

    #[test]
    fn no_issues_is_never_an_all_clear_when_a_check_failed() {
        let s = summarize(&[], &[run(10, &["javascript"])], at(1), "example.com");
        assert!(s.headline.contains("not an all-clear"), "{}", s.headline);
        assert!(s.headline.contains("the JavaScript check"));
        assert_eq!(s.last_scan_gaps, vec!["javascript".to_string()]);

        let s = summarize(&[], &[run(10, &[])], at(1), "example.com");
        assert_eq!(
            s.headline,
            "No unresolved issues on example.com in the checks that ran on 10 November 2026."
        );

        let s = summarize(&[], &[], at(1), "example.com");
        assert!(s.headline.contains("hasn't been scanned"));
    }

    #[test]
    fn period_numbers_and_median_time_to_fix() {
        let mut a = finding("high", "resolved", 2);
        a.resolved_at = Some(at(4)); // 2 days
        let mut b = finding("high", "resolved", 2);
        b.resolved_at = Some(at(8)); // 6 days
        let mut c = finding("medium", "reopened", 3);
        c.history.push(Event {
            kind: "seen_again".into(),
            by: "Verdyx".into(),
            from: Some("resolved".into()),
            to: Some("reopened".into()),
            note: None,
            at: at(9),
        });
        let old = finding("low", "new", 1);
        let s = summarize(
            &[a, b, c, old],
            &[run(9, &[]), run(3, &[])],
            at(2),
            "example.com",
        );
        assert_eq!(s.resolved_in_period, 2);
        assert_eq!(s.median_days_to_resolve, Some(4.0));
        assert_eq!(s.reopened_in_period, 1);
        assert_eq!(s.found_in_period, 3);
        assert_eq!(s.scans_in_period, 2);
        assert_eq!(s.last_scan_at, Some(at(9)));
    }

    #[test]
    fn findings_sort_unresolved_and_worst_first() {
        let mut f = vec![
            finding("critical", "resolved", 1),
            finding("low", "new", 1),
            finding("high", "fixed", 1),
            finding("high", "reopened", 1),
        ];
        sort_findings(&mut f);
        let order: Vec<_> = f
            .iter()
            .map(|x| (x.severity.as_str(), x.status.as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("high", "reopened"),
                ("high", "fixed"),
                ("low", "new"),
                ("critical", "resolved")
            ]
        );
    }

    #[test]
    fn fixes_depend_on_the_kind_of_key() {
        assert!(fix_for("exposed_key", Some("Google API key")).contains("HTTP referrers"));
        assert!(fix_for("exposed_key", Some("Firebase database")).contains("security rules"));
        assert!(fix_for("exposed_key", Some("AWS access key")).contains("Revoke or rotate"));
        assert!(fix_for("subdomain_takeover", None).contains("DNS record"));
    }

    #[test]
    fn text_from_the_scanned_site_is_escaped_everywhere() {
        let mut f = finding("high", "new", 2);
        f.asset = "<script>alert(1)</script>".into();
        f.evidence = json!({"cname": "[click](javascript:alert(1))", "detail": "a\n# heading"});
        let r = report(vec![f], vec![run(10, &[])]);

        let page = to_html(&r);
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;"));

        let text = to_markdown(&r);
        assert!(!text.contains("[click](javascript"));
        assert!(text.contains("\\[click\\](javascript:alert(1))"));
        assert!(!text.contains("\n# heading"));
    }

    #[test]
    fn csv_cells_never_start_a_formula() {
        assert_eq!(csv("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv("-1+2"), "\"'-1+2\"");
        assert_eq!(csv("@SUM"), "\"'@SUM\"");
        assert_eq!(csv("plain, text"), "\"plain, text\"");
        let r = report(vec![finding("high", "new", 2)], vec![]);
        let out = to_csv(&r);
        let lines: Vec<_> = out.trim_end().split("\r\n").collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("domain,title,severity,status"));
        assert!(lines[1]
            .contains("\"Points at: x.github.io; Service: GitHub Pages; What Verdyx saw: 404\""));
    }

    #[test]
    fn markdown_has_the_parts_a_reader_needs() {
        let mut f = finding("high", "new", 2);
        f.history.push(Event {
            kind: "status".into(),
            by: "dana".into(),
            from: Some("new".into()),
            to: Some("confirmed".into()),
            note: Some("Checked by hand".into()),
            at: at(3),
        });
        let r = report(vec![f], vec![run(10, &["subdomains"])]);
        let text = to_markdown(&r);
        for part in [
            "# Security report: example.com",
            "## Summary",
            "| Unresolved issues | 1 (1 high) |",
            "## What this report covers",
            "couldn't finish subdomain discovery",
            "Incomplete (subdomain discovery)",
            "**How to fix:**",
            "Marked Confirmed by dana: Checked by hand",
            "Points at: x.github.io",
        ] {
            assert!(text.contains(part), "missing {part:?} in\n{text}");
        }
    }

    #[test]
    fn domains_are_cleaned_or_refused() {
        assert_eq!(clean_domain(" Example.COM. "), Some("example.com".into()));
        assert_eq!(clean_domain("localhost"), None);
        assert_eq!(clean_domain("a b.com"), None);
        assert_eq!(clean_domain("../etc.com"), None);
        assert_eq!(clean_domain("x\"y.com"), None);
    }

    /// Needs a Postgres with the migrations applied: set
    /// `API_GATEWAY_DATABASE_URL`. Skipped otherwise.
    #[tokio::test]
    async fn gathering_a_domain_report() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");
        let me = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')",
        )
        .bind(me)
        .bind(format!("r{}", &me.simple().to_string()[..12]))
        .bind(format!("{me}@example.test"))
        .execute(&pool)
        .await
        .expect("user");
        let domain = format!("r{}.example", &me.simple().to_string()[..8]);
        let now = Utc::now();

        // Never scanned: no report.
        let none = build(&pool, me, "Personal".into(), None, &domain, 90, now)
            .await
            .expect("build");
        assert!(none.is_none());

        let run_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO scan_runs (id, owner_id, created_by, root_domain, target_url,
                                    scanner_version, status, incomplete, detected, new_count,
                                    started_at)
             VALUES ($1, $2, $2, $3, $4, 'verdyx-recon/3.0', 'incomplete', '[\"javascript\"]',
                     2, 2, $5)",
        )
        .bind(run_id)
        .bind(me)
        .bind(&domain)
        .bind(format!("https://{domain}"))
        .bind(now - Duration::days(5))
        .execute(&pool)
        .await
        .expect("run");
        // A scan older than the period doesn't count.
        sqlx::query(
            "INSERT INTO scan_runs (id, owner_id, created_by, root_domain, target_url,
                                    scanner_version, status, started_at)
             VALUES ($1, $2, $2, $3, $4, 'verdyx-recon/3.0', 'complete', $5)",
        )
        .bind(Uuid::new_v4())
        .bind(me)
        .bind(&domain)
        .bind(format!("https://{domain}"))
        .bind(now - Duration::days(200))
        .execute(&pool)
        .await
        .expect("old run");

        let finding = |status: &'static str, severity: &'static str, fp: &'static str| {
            let pool = pool.clone();
            let domain = domain.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO findings (id, owner_id, created_by, kind, fingerprint, root_domain,
                                           asset, title, severity, confidence, status, evidence,
                                           recheck, first_seen)
                     VALUES ($1, $2, $2, 'subdomain_takeover', $3, $4, $5, 'Takeover', $6,
                             'likely', $7, '{\"cname\": \"x.github.io\"}', '{}', $8)",
                )
                .bind(id)
                .bind(me)
                .bind(fp)
                .bind(&domain)
                .bind(format!("a.{domain}"))
                .bind(severity)
                .bind(status)
                .bind(now - Duration::days(10))
                .execute(&pool)
                .await
                .expect("finding");
                id
            }
        };
        let open = finding("new", "high", "takeover:a").await;
        let done = finding("resolved", "medium", "takeover:b").await;
        for (f, actor, kind, to, ago) in [
            (open, None, "detected", Some("new"), 5),
            (done, None, "detected", Some("new"), 10),
            (done, Some(me), "retest", Some("resolved"), 4),
        ] {
            sqlx::query(
                "INSERT INTO finding_events (id, finding_id, actor_id, kind, to_status, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(Uuid::new_v4())
            .bind(f)
            .bind(actor)
            .bind(kind)
            .bind(to)
            .bind(now - Duration::days(ago))
            .execute(&pool)
            .await
            .expect("event");
        }

        let r = build(&pool, me, "Personal".into(), None, &domain, 90, now)
            .await
            .expect("build")
            .expect("report");
        assert_eq!(r.runs.len(), 1, "only scans in the period");
        assert_eq!(r.runs[0].incomplete, vec!["javascript".to_string()]);
        assert_eq!(r.findings.len(), 2);
        assert_eq!(r.findings[0].id, open, "unresolved first");
        assert_eq!(r.summary.unresolved_total, 1);
        assert_eq!(r.summary.resolved_in_period, 1);
        assert_eq!(r.summary.median_days_to_resolve, Some(6.0));
        assert_eq!(r.summary.last_scan_gaps, vec!["javascript".to_string()]);
        let resolved = &r.findings[1];
        assert!(resolved.resolved_at.is_some());
        assert_eq!(resolved.history.len(), 2);
        assert_eq!(resolved.history[0].by, "Verdyx");
        assert!(
            resolved.history[1].by.starts_with('r'),
            "the person's username"
        );
        assert!(!r.verified);

        // Someone else's owner id sees nothing.
        let other = build(
            &pool,
            Uuid::new_v4(),
            "Personal".into(),
            None,
            &domain,
            90,
            now,
        )
        .await
        .expect("build");
        assert!(other.is_none());
    }
}
