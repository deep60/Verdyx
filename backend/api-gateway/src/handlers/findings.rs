//! Findings: a security issue Verdyx detected, tracked from detection until a
//! retest shows it's gone. See `docs/design/findings.md`.
//!
//! - `POST /findings/scan {"url", "teamId"?}` runs recon on the URL and records
//!   each takeover risk, exposed key, email spoofing gap and (on verified
//!   domains) exposed file as a finding.
//! - `GET /findings?status=&teamId=` lists your findings, or a team's.
//! - `GET /findings/{id}` returns one, with its history.
//! - `PATCH /findings/{id} {"status", "note"?}` changes its state.
//! - `POST /findings/{id}/retest` checks it again.
//!
//! The rules that make findings trustworthy:
//!
//! - Nobody sets `resolved` by hand. Only a retest that no longer sees the
//!   issue does.
//! - A check that couldn't run is inconclusive. It never counts as fixed.
//! - A scan that doesn't mention an old finding changes nothing.

#![allow(clippy::type_complexity)]

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::cve;
use crate::handlers::exposure;
use crate::handlers::organization::member_role;
use crate::handlers::relationships;
use crate::handlers::scan_runs;
use crate::handlers::tls;
use crate::handlers::web_recon::{self, Recheck};
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::AppState;

/// Seconds between retests of one finding.
const RETEST_COOLDOWN_SECS: i64 = 60;
const MAX_NOTE_CHARS: usize = 2000;
const LIST_LIMIT: i64 = 500;

pub const STATUSES: [&str; 7] = [
    "new",
    "confirmed",
    "fixed",
    "resolved",
    "false_positive",
    "accepted_risk",
    "reopened",
];

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("findings request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

// ─── From a recon report to findings ──────────────────────────────────────

/// A finding as a scan sees it, before it's stored.
#[derive(Clone, Debug, PartialEq)]
pub struct Detected {
    pub kind: &'static str,
    pub fingerprint: String,
    pub asset: String,
    pub title: String,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub evidence: Value,
    pub recheck: Value,
}

/// How bad a key in public JavaScript is, by what kind of key it is.
pub fn severity_for_key(kind: &str) -> &'static str {
    match kind {
        // Often public by design; worth checking its restrictions.
        "Google API key" => "low",
        // A URL, not a secret. Its rules decide whether it matters.
        "Firebase database" => "info",
        // Lets anyone post to a channel.
        "Slack webhook" => "medium",
        _ => "high",
    }
}

/// The issues in a recon report: takeover risks and exposed keys. Everything
/// else in a report is information, not an issue.
pub fn findings_from_report(report: &Value) -> Vec<Detected> {
    let root = report["rootDomain"].as_str().unwrap_or_default();
    let mut out = Vec::new();
    for t in report["takeovers"]["candidates"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let Some(sub) = t["subdomain"].as_str() else {
            continue;
        };
        let likely = t["level"] == "likely";
        let service = t["service"].as_str();
        out.push(Detected {
            kind: "subdomain_takeover",
            fingerprint: format!("takeover:{sub}"),
            asset: sub.to_string(),
            title: match service {
                Some(s) => format!("Possible subdomain takeover of {sub} ({s})"),
                None => format!("Dangling CNAME on {sub}"),
            },
            severity: if likely { "high" } else { "medium" },
            confidence: if likely { "likely" } else { "needs-check" },
            evidence: json!({ "detail": t["evidence"], "cname": t["cname"], "service": t["service"] }),
            recheck: json!({ "subdomain": sub }),
        });
    }
    let js = &report["javascript"];
    let page = js["pageUrl"]
        .as_str()
        .or(report["targetUrl"].as_str())
        .unwrap_or_default();
    for k in js["exposedKeys"].as_array().into_iter().flatten() {
        let (Some(kind), Some(masked)) = (k["kind"].as_str(), k["masked"].as_str()) else {
            continue;
        };
        let source = k["source"].as_str().unwrap_or("inline");
        let asset = if source == "inline" { page } else { source };
        out.push(Detected {
            kind: "exposed_key",
            fingerprint: format!("key:{root}:{kind}:{masked}"),
            asset: asset.to_string(),
            title: format!("{kind} in public JavaScript"),
            severity: severity_for_key(kind),
            confidence: "pattern-match",
            evidence: json!({ "masked": masked, "source": source, "pageUrl": page, "note": k["note"] }),
            recheck: json!({ "pageUrl": page, "root": root, "kind": kind, "masked": masked }),
        });
    }
    for i in report["email"]["issues"].as_array().into_iter().flatten() {
        let (Some(id), Some(title)) = (i["id"].as_str(), i["title"].as_str()) else {
            continue;
        };
        out.push(Detected {
            kind: "email_spoofing",
            fingerprint: format!("email:{root}:{id}"),
            asset: root.to_string(),
            title: title.to_string(),
            severity: severity(i["severity"].as_str()),
            confidence: "confirmed",
            evidence: json!({
                "detail": i["detail"], "spf": report["email"]["spf"], "dmarc": report["email"]["dmarc"],
            }),
            recheck: json!({ "root": root, "issue": id }),
        });
    }
    let host = report["files"]["host"].as_str().unwrap_or_default();
    for i in report["files"]["issues"].as_array().into_iter().flatten() {
        let (Some(path), Some(title)) = (i["id"].as_str(), i["title"].as_str()) else {
            continue;
        };
        out.push(Detected {
            kind: "exposed_file",
            fingerprint: format!("file:{host}{path}"),
            asset: format!("https://{host}{path}"),
            title: title.to_string(),
            severity: severity(i["severity"].as_str()),
            confidence: "confirmed",
            evidence: json!({ "detail": i["detail"], "url": format!("https://{host}{path}") }),
            recheck: json!({ "host": host, "path": path }),
        });
    }
    let tls = &report["tls"];
    let tls_host = tls["host"].as_str().unwrap_or_default();
    for i in tls["issues"].as_array().into_iter().flatten() {
        let (Some(id), Some(title)) = (i["id"].as_str(), i["title"].as_str()) else {
            continue;
        };
        out.push(Detected {
            kind: "tls_certificate",
            fingerprint: format!("tls:{tls_host}:{id}"),
            asset: tls_host.to_string(),
            title: title.to_string(),
            severity: severity(i["severity"].as_str()),
            confidence: "confirmed",
            evidence: json!({
                "detail": i["detail"],
                "issuer": tls["certificate"]["issuer"],
                "notAfter": tls["certificate"]["notAfter"],
                "names": tls["certificate"]["names"].as_array().map(|n| {
                    n.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
                }),
            }),
            recheck: json!({ "host": tls_host, "issue": id }),
        });
    }
    // Software versions with published vulnerabilities. Only ever possible:
    // the version is all Verdyx saw (see `cve.rs`).
    let cve = &report["cve"];
    let (cve_host, cve_page) = (
        cve["host"].as_str().unwrap_or_default(),
        cve["pageUrl"].as_str().unwrap_or_default(),
    );
    for i in cve["issues"].as_array().into_iter().flatten() {
        let (Some(id), Some(title), Some(key), Some(version)) = (
            i["id"].as_str(),
            i["title"].as_str(),
            i["key"].as_str(),
            i["version"].as_str(),
        ) else {
            continue;
        };
        out.push(Detected {
            kind: "vulnerable_component",
            fingerprint: format!("cve:{cve_host}:{id}"),
            asset: i["asset"].as_str().unwrap_or(cve_page).to_string(),
            title: title.to_string(),
            severity: severity(i["severity"].as_str()),
            confidence: if i["confidence"] == "version-match" {
                "version-match"
            } else {
                "banner-match"
            },
            evidence: json!({
                "detail": i["detail"], "component": i["component"], "version": version,
                "seen": i["seen"], "database": i["database"], "cveList": i["cveList"],
                "vulnerabilityCount": i["vulnerabilityCount"], "knownExploited": i["knownExploited"],
                "vulnerabilities": i["vulnerabilities"],
                "confidence": if i["confidence"] == "version-match" {
                    "Unconfirmed: the version in the script's URL matches published vulnerabilities"
                } else {
                    "Unconfirmed: the version the server reports matches published vulnerabilities"
                },
            }),
            recheck: json!({ "pageUrl": cve_page, "key": key, "version": version }),
        });
    }
    out
}

/// A severity from a report, as one of the five the database allows.
fn severity(s: Option<&str>) -> &'static str {
    match s {
        Some("critical") => "critical",
        Some("high") => "high",
        Some("medium") => "medium",
        Some("low") => "low",
        _ => "info",
    }
}

// ─── The lifecycle ────────────────────────────────────────────────────────

/// Whether a person may move a finding from `from` to `to`. `role` is their
/// team role, or "owner" for their own findings.
pub fn manual_transition(
    from: &str,
    to: &str,
    note: Option<&str>,
    role: &str,
) -> Result<(), &'static str> {
    if !STATUSES.contains(&to) {
        return Err("unknown status");
    }
    if role == "viewer" {
        return Err("viewers can't change findings");
    }
    if from == to {
        return Err("the finding is already in that state");
    }
    let has_note = note.is_some_and(|n| !n.trim().is_empty());
    let open = matches!(from, "new" | "confirmed" | "reopened");
    match to {
        "resolved" => Err("only a retest can resolve a finding: mark it fixed, then retest it"),
        "new" => Err("a finding can't go back to new"),
        "confirmed" if open => Ok(()),
        "fixed" if open => Ok(()),
        "false_positive" if open && has_note => Ok(()),
        "false_positive" if open => Err("say why it's a false positive"),
        "accepted_risk" if open && !matches!(role, "owner" | "admin") => {
            Err("only a team owner or admin can accept a risk")
        }
        "accepted_risk" if open && has_note => Ok(()),
        "accepted_risk" if open => Err("say why the risk is accepted"),
        "reopened"
            if matches!(
                from,
                "resolved" | "false_positive" | "accepted_risk" | "fixed"
            ) =>
        {
            Ok(())
        }
        _ => Err("that change isn't allowed from this state"),
    }
}

/// The state after a retest, or `None` to leave it.
pub fn after_retest(status: &str, result: &Recheck) -> Option<&'static str> {
    match (status, result) {
        (_, Recheck::Inconclusive(_)) => None,
        // Closed by a person; the result is recorded but doesn't move it.
        ("false_positive" | "accepted_risk", _) => None,
        ("resolved", Recheck::Present(_)) => Some("reopened"),
        ("resolved", Recheck::Absent(_)) => None,
        // The fix didn't work.
        ("fixed", Recheck::Present(_)) => Some("reopened"),
        (_, Recheck::Present(_)) => None,
        (_, Recheck::Absent(_)) => Some("resolved"),
    }
}

/// The state when a new scan sees an existing finding again, or `None`.
pub fn after_seen_again(status: &str) -> Option<&'static str> {
    match status {
        "resolved" | "fixed" => Some("reopened"),
        _ => None,
    }
}

fn recheck_label(r: &Recheck) -> &'static str {
    match r {
        Recheck::Present(_) => "present",
        Recheck::Absent(_) => "absent",
        Recheck::Inconclusive(_) => "inconclusive",
    }
}

fn recheck_evidence(r: &Recheck) -> Value {
    match r {
        Recheck::Present(v) | Recheck::Absent(v) => v.clone(),
        Recheck::Inconclusive(reason) => json!({ "reason": reason }),
    }
}

// ─── Storage ──────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    owner_id: Uuid,
    organization_id: Option<Uuid>,
    team_name: Option<String>,
    kind: String,
    root_domain: String,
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
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    /// The owner has a verified asset for the domain.
    verified: bool,
    first_scan_id: Option<Uuid>,
    last_scan_id: Option<Uuid>,
}

const COLUMNS: &str = "f.id, f.owner_id, f.organization_id, o.name AS team_name, f.kind, \
    f.root_domain, f.asset, f.title, f.severity, f.confidence, f.status, f.evidence, f.recheck, \
    f.first_seen, f.last_seen, f.last_checked_at, f.last_check_result, f.created_at, f.updated_at, \
    EXISTS (SELECT 1 FROM assets a WHERE a.owner_id = f.owner_id AND a.domain = f.root_domain \
            AND a.status = 'verified') AS verified, f.first_scan_id, f.last_scan_id";

fn row_json(r: &Row) -> Value {
    json!({
        "id": r.id, "teamId": r.organization_id, "teamName": r.team_name,
        "kind": r.kind, "rootDomain": r.root_domain, "asset": r.asset, "title": r.title,
        "severity": r.severity, "confidence": r.confidence, "status": r.status,
        "evidence": r.evidence, "firstSeen": r.first_seen, "lastSeen": r.last_seen,
        "lastCheckedAt": r.last_checked_at, "lastCheckResult": r.last_check_result,
        "createdAt": r.created_at, "updatedAt": r.updated_at, "verified": r.verified,
        "firstScanId": r.first_scan_id, "lastScanId": r.last_scan_id,
    })
}

/// A finding and the caller's role over it ("owner" for their own).
async fn load(state: &AppState, claims: &Claims, id: Uuid) -> Result<(Row, String), ApiError> {
    let not_found = || err(StatusCode::NOT_FOUND, "finding not found");
    let row: Row = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM findings f LEFT JOIN organizations o ON o.id = f.organization_id
         WHERE f.id = $1"
    ))
    .bind(id)
    .fetch_optional(state.db.pool())
    .await
    .map_err(db_err)?
    .ok_or_else(not_found)?;
    let role = match row.organization_id {
        None if row.owner_id == claims.sub => "owner".to_string(),
        None => return Err(not_found()),
        Some(team) => member_role(state.db.pool(), team, claims.sub)
            .await
            .map_err(db_err)?
            .ok_or_else(not_found)?,
    };
    Ok((row, role))
}

/// Records one entry in a finding's history.
#[allow(clippy::too_many_arguments)]
async fn add_event(
    pool: &sqlx::PgPool,
    finding: Uuid,
    actor: Option<Uuid>,
    kind: &str,
    from: Option<&str>,
    to: Option<&str>,
    note: Option<&str>,
    evidence: Option<&Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO finding_events (id, finding_id, actor_id, kind, from_status, to_status, note, evidence)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::new_v4())
    .bind(finding)
    .bind(actor)
    .bind(kind)
    .bind(from)
    .bind(to)
    .bind(note)
    .bind(evidence)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Stores what a scan found for one owner. Returns (new, seen again, reopened).
pub async fn record_detected(
    pool: &sqlx::PgPool,
    owner: Uuid,
    team: Option<Uuid>,
    created_by: Uuid,
    root: &str,
    detected: &[Detected],
    scan: Option<Uuid>,
) -> Result<(usize, usize, usize), sqlx::Error> {
    let (mut added, mut again, mut reopened) = (0, 0, 0);
    for d in detected {
        let existing: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, status FROM findings WHERE owner_id = $1 AND fingerprint = $2",
        )
        .bind(owner)
        .bind(&d.fingerprint)
        .fetch_optional(pool)
        .await?;
        match existing {
            None => {
                let id = Uuid::new_v4();
                let inserted = sqlx::query(
                    "INSERT INTO findings (id, owner_id, created_by, organization_id, kind, fingerprint,
                        root_domain, asset, title, severity, confidence, evidence, recheck,
                        first_scan_id, last_scan_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)
                     ON CONFLICT (owner_id, fingerprint) DO NOTHING",
                )
                .bind(id)
                .bind(owner)
                .bind(created_by)
                .bind(team)
                .bind(d.kind)
                .bind(&d.fingerprint)
                .bind(root)
                .bind(&d.asset)
                .bind(&d.title)
                .bind(d.severity)
                .bind(d.confidence)
                .bind(&d.evidence)
                .bind(&d.recheck)
                .bind(scan)
                .execute(pool)
                .await?
                .rows_affected();
                if inserted == 1 {
                    added += 1;
                    add_event(
                        pool,
                        id,
                        None,
                        "detected",
                        None,
                        Some("new"),
                        None,
                        Some(&d.evidence),
                    )
                    .await?;
                }
            }
            Some((id, status)) => {
                again += 1;
                let next = after_seen_again(&status);
                sqlx::query(
                    "UPDATE findings SET last_seen = NOW(), evidence = $2,
                        status = COALESCE($3, status), last_scan_id = COALESCE($4, last_scan_id),
                        updated_at = NOW() WHERE id = $1",
                )
                .bind(id)
                .bind(&d.evidence)
                .bind(next)
                .bind(scan)
                .execute(pool)
                .await?;
                if let Some(to) = next {
                    reopened += 1;
                    add_event(
                        pool,
                        id,
                        None,
                        "seen_again",
                        Some(&status),
                        Some(to),
                        Some("A new scan found it again."),
                        Some(&d.evidence),
                    )
                    .await?;
                }
            }
        }
    }
    Ok((added, again, reopened))
}

// ─── Handlers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    pub url: String,
    pub team_id: Option<Uuid>,
}

/// The owner a request acts for: the team (which the caller must be able to
/// edit), or the caller.
async fn owner_for(
    state: &AppState,
    claims: &Claims,
    team: Option<Uuid>,
) -> Result<Uuid, ApiError> {
    let Some(team) = team else {
        return Ok(claims.sub);
    };
    let role = member_role(state.db.pool(), team, claims.sub)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    if role == "viewer" {
        return Err(err(StatusCode::FORBIDDEN, "viewers can't add findings"));
    }
    Ok(team)
}

/// What one findings scan did: its run, its counts and what changed since
/// the run before.
pub struct ScanOutcome {
    pub scan_id: Uuid,
    pub root: String,
    pub detected: usize,
    pub new: usize,
    pub seen_again: usize,
    pub reopened: usize,
    pub incomplete: Vec<&'static str>,
    pub changes: Value,
}

pub enum ScanError {
    /// The URL couldn't be scanned; the status says why.
    Recon(StatusCode),
    Db(sqlx::Error),
}

/// Scans a URL for `owner` and records the run and its findings. Used by
/// `POST /findings/scan` and by scheduled monitoring
/// (`services::monitoring`).
pub async fn run_scan(
    pool: &sqlx::PgPool,
    owner: Uuid,
    team: Option<Uuid>,
    actor: Uuid,
    url: &str,
) -> Result<ScanOutcome, ScanError> {
    let started = Utc::now();
    let mut report = web_recon::run_recon(url).await.map_err(ScanError::Recon)?;
    let root = report["rootDomain"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    // Exposed files are only looked for on a domain the owner has proved
    // is theirs.
    let verified: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM assets WHERE owner_id = $1 AND domain = $2
                         AND status = 'verified')",
    )
    .bind(owner)
    .bind(&root)
    .fetch_one(pool)
    .await
    .map_err(ScanError::Db)?;
    // Known-vulnerable versions, alongside the other checks.
    let (cve_page, cve_host) = (
        report["targetUrl"].as_str().unwrap_or(url).to_string(),
        report["host"].as_str().unwrap_or_default().to_string(),
    );
    let ((), cve) = tokio::join!(
        exposure::add_checks(&mut report, verified),
        cve::cve_section(&cve_page, &cve_host)
    );
    report["cve"] = cve;
    let detected = findings_from_report(&report);

    // The run first, so its findings can point at it. Its `incomplete` lists
    // the checks that didn't finish, so "no findings" isn't read as "clean".
    let seen = scan_runs::observed(&report);
    let fingerprints: Vec<String> = detected.iter().map(|d| d.fingerprint.clone()).collect();
    let target = report["targetUrl"].as_str().unwrap_or(url).to_string();
    let scan_id = scan_runs::start(
        pool,
        owner,
        team,
        actor,
        &root,
        &target,
        &seen,
        &fingerprints,
        started,
    )
    .await
    .map_err(ScanError::Db)?;
    let (new, seen_again, reopened) =
        record_detected(pool, owner, team, actor, &root, &detected, Some(scan_id))
            .await
            .map_err(ScanError::Db)?;
    scan_runs::finish(pool, scan_id, new, seen_again, reopened)
        .await
        .map_err(ScanError::Db)?;
    // What the domain is made of, kept as asset relationships.
    let recorded =
        relationships::record(pool, owner, team, scan_id, &relationships::extract(&report))
            .await
            .map_err(ScanError::Db)?;
    let mut changes = scan_runs::changes(pool, scan_id)
        .await
        .map_err(ScanError::Db)?;
    // A first scan has nothing to compare with, so nothing is new.
    if changes.is_object() {
        changes["newThirdParties"] = json!(recorded.new_third_parties);
    }
    Ok(ScanOutcome {
        scan_id,
        root,
        detected: detected.len(),
        new,
        seen_again,
        reopened,
        incomplete: seen.incomplete,
        changes,
    })
}

/// `POST /findings/scan`
pub async fn scan(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<ScanRequest>,
) -> Result<Json<Value>, ApiError> {
    let owner = owner_for(&state, &claims, req.team_id).await?;
    let pool = state.db.pool();
    let out = match run_scan(pool, owner, req.team_id, claims.sub, &req.url).await {
        Ok(out) => out,
        Err(ScanError::Recon(s)) => return Err(err(s, "that URL can't be scanned")),
        Err(ScanError::Db(e)) => return Err(db_err(e)),
    };

    let mut event = audit::Event::by(&claims, "findings.scanned")
        .target("scan", out.scan_id)
        .detail("rootDomain", out.root.clone())
        .detail("new", out.new)
        .detail("reopened", out.reopened);
    if let Some(t) = req.team_id {
        event = event.team(t);
    }
    event.record(pool).await;

    Ok(Json(json!({
        "scanId": out.scan_id,
        "status": if out.incomplete.is_empty() { "complete" } else { "incomplete" },
        "rootDomain": out.root,
        "detected": out.detected,
        "new": out.new,
        "seenAgain": out.seen_again,
        "reopened": out.reopened,
        "incomplete": out.incomplete,
        "changes": out.changes,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub status: Option<String>,
    pub team_id: Option<Uuid>,
}

/// `GET /findings`
pub async fn list(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if let Some(s) = q.status.as_deref() {
        if !STATUSES.contains(&s) {
            return Err(err(StatusCode::BAD_REQUEST, "unknown status"));
        }
    }
    let owner = match q.team_id {
        None => claims.sub,
        Some(team) => {
            member_role(state.db.pool(), team, claims.sub)
                .await
                .map_err(db_err)?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
            team
        }
    };
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM findings f LEFT JOIN organizations o ON o.id = f.organization_id
         WHERE f.owner_id = $1 AND ($2::text IS NULL OR f.status = $2)
         ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                                  WHEN 'low' THEN 3 ELSE 4 END,
                  f.last_seen DESC
         LIMIT $3"
    ))
    .bind(owner)
    .bind(q.status.as_deref())
    .bind(LIST_LIMIT)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    let counts: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, COUNT(*) FROM findings WHERE owner_id = $1 GROUP BY status")
            .bind(owner)
            .fetch_all(state.db.pool())
            .await
            .map_err(db_err)?;
    let by_status: serde_json::Map<String, Value> =
        counts.into_iter().map(|(s, n)| (s, json!(n))).collect();
    Ok(Json(json!({
        "findings": rows.iter().map(row_json).collect::<Vec<_>>(),
        "counts": by_status,
    })))
}

async fn history(state: &AppState, id: Uuid) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(
        String,
        Option<Uuid>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Value>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT kind, actor_id, from_status, to_status, note, evidence, created_at
         FROM finding_events WHERE finding_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            json!({
                "kind": r.0, "by": if r.1.is_some() { "person" } else { "verdyx" }, "actorId": r.1,
                "from": r.2, "to": r.3, "note": r.4, "evidence": r.5, "at": r.6,
            })
        })
        .collect())
}

async fn detail(state: &AppState, row: &Row, role: &str) -> Result<Value, ApiError> {
    let mut v = row_json(row);
    v["history"] = json!(history(state, row.id).await?);
    v["yourRole"] = json!(role);
    Ok(v)
}

/// `GET /findings/{id}`
pub async fn get(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    Ok(Json(detail(&state, &row, &role).await?))
}

#[derive(Deserialize)]
pub struct UpdateRequest {
    pub status: String,
    pub note: Option<String>,
}

/// `PATCH /findings/{id}`
pub async fn update(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    let note = req.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "the note is longer than 2000 characters",
        ));
    }
    manual_transition(&row.status, &req.status, note, &role).map_err(|m| {
        let code = if role == "viewer" || m.starts_with("only a team") {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::BAD_REQUEST
        };
        err(code, m)
    })?;
    // Only move it if nobody else changed it meanwhile.
    let moved = sqlx::query(
        "UPDATE findings SET status = $3, updated_at = NOW() WHERE id = $1 AND status = $2",
    )
    .bind(id)
    .bind(&row.status)
    .bind(&req.status)
    .execute(state.db.pool())
    .await
    .map_err(db_err)?
    .rows_affected();
    if moved == 0 {
        return Err(err(StatusCode::CONFLICT, "the finding changed; reload it"));
    }
    add_event(
        state.db.pool(),
        id,
        Some(claims.sub),
        "status",
        Some(&row.status),
        Some(&req.status),
        note,
        None,
    )
    .await
    .map_err(db_err)?;
    let mut event = audit::Event::by(&claims, "finding.status_changed")
        .target("finding", id)
        .detail("from", row.status.clone())
        .detail("to", req.status.clone());
    if let Some(t) = row.organization_id {
        event = event.team(t);
    }
    event.record(state.db.pool()).await;
    let (row, role) = load(&state, &claims, id).await?;
    Ok(Json(detail(&state, &row, &role).await?))
}

/// Runs the check a finding's kind calls for.
async fn run_recheck(kind: &str, recheck: &Value) -> Recheck {
    let s = |k: &str| recheck[k].as_str().unwrap_or_default();
    match kind {
        "subdomain_takeover" => web_recon::recheck_takeover(s("subdomain")).await,
        "exposed_key" => {
            web_recon::recheck_key(s("pageUrl"), s("root"), s("kind"), s("masked")).await
        }
        "email_spoofing" => exposure::recheck_email(s("root"), s("issue")).await,
        "exposed_file" => exposure::recheck_file(s("host"), s("path")).await,
        "tls_certificate" => tls::recheck_tls(s("host"), s("issue")).await,
        "vulnerable_component" => {
            cve::recheck_component(s("pageUrl"), s("key"), s("version")).await
        }
        _ => Recheck::Inconclusive("Verdyx can't retest this kind of finding yet.".into()),
    }
}

/// `POST /findings/{id}/retest`
pub async fn retest(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    if role == "viewer" {
        return Err(err(StatusCode::FORBIDDEN, "viewers can't retest findings"));
    }
    if row
        .last_checked_at
        .is_some_and(|t| (Utc::now() - t).num_seconds() < RETEST_COOLDOWN_SECS)
    {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "this finding was checked less than a minute ago",
        ));
    }
    // Claim the slot first, so two clicks don't both run the check.
    let claimed = sqlx::query(
        "UPDATE findings SET last_checked_at = NOW() WHERE id = $1
         AND (last_checked_at IS NULL OR last_checked_at < NOW() - make_interval(secs => $2))",
    )
    .bind(id)
    .bind(RETEST_COOLDOWN_SECS as f64)
    .execute(state.db.pool())
    .await
    .map_err(db_err)?
    .rows_affected();
    if claimed == 0 {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "this finding was checked less than a minute ago",
        ));
    }

    let result = run_recheck(&row.kind, &row.recheck).await;
    let label = recheck_label(&result);
    let evidence = recheck_evidence(&result);

    // The state may have changed while the check ran; decide from the current one.
    let current: String = sqlx::query_scalar("SELECT status FROM findings WHERE id = $1")
        .bind(id)
        .fetch_one(state.db.pool())
        .await
        .map_err(db_err)?;
    let next = after_retest(&current, &result);
    sqlx::query(
        "UPDATE findings SET last_check_result = $2, status = COALESCE($3, status),
            last_seen = CASE WHEN $2 = 'present' THEN NOW() ELSE last_seen END,
            updated_at = NOW()
         WHERE id = $1",
    )
    .bind(id)
    .bind(label)
    .bind(next)
    .execute(state.db.pool())
    .await
    .map_err(db_err)?;
    add_event(
        state.db.pool(),
        id,
        Some(claims.sub),
        "retest",
        Some(&current),
        next,
        Some(match &result {
            Recheck::Present(_) => "Still there.",
            Recheck::Absent(_) => "Gone.",
            Recheck::Inconclusive(_) => "The check couldn't run, so nothing changed.",
        }),
        Some(&evidence),
    )
    .await
    .map_err(db_err)?;
    let mut event = audit::Event::by(&claims, "finding.retested")
        .target("finding", id)
        .detail("result", label);
    if let Some(t) = row.organization_id {
        event = event.team(t);
    }
    event.record(state.db.pool()).await;

    let (row, role) = load(&state, &claims, id).await?;
    let mut v = detail(&state, &row, &role).await?;
    v["retest"] = json!({ "result": label, "evidence": evidence });
    Ok(Json(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        json!({
            "targetUrl": "https://example.com/",
            "rootDomain": "example.com",
            "takeovers": {"candidates": [
                {"subdomain": "old.example.com", "cname": "x.herokuapp.com", "service": "Heroku", "level": "likely", "evidence": "gone"},
                {"subdomain": "cdn.example.com", "cname": "lost.example.net", "service": null, "level": "check", "evidence": "no resolve"}
            ]},
            "javascript": {"available": true, "pageUrl": "https://example.com/", "exposedKeys": [
                {"kind": "GitHub token", "masked": "ghp_…abcd", "source": "https://example.com/app.js", "note": "n"},
                {"kind": "Google API key", "masked": "AIza…wxyz", "source": "inline", "note": "n"}
            ]}
        })
    }

    #[test]
    fn email_file_and_tls_issues_become_findings() {
        let mut r = report();
        r["host"] = json!("www.example.com");
        r["email"] = json!({"available": true, "spf": [], "dmarc": [], "issues": [
            {"id": "dmarc-missing", "severity": "medium", "title": "No DMARC record for example.com", "detail": "d"}
        ]});
        r["files"] = json!({"available": true, "host": "www.example.com", "issues": [
            {"id": "/.env", "severity": "critical", "title": ".env file exposed on www.example.com", "detail": "d"}
        ]});
        let found = findings_from_report(&r);
        let email = found
            .iter()
            .find(|d| d.kind == "email_spoofing")
            .expect("email");
        assert_eq!(email.fingerprint, "email:example.com:dmarc-missing");
        assert_eq!(email.asset, "example.com");
        assert_eq!(email.severity, "medium");
        assert_eq!(
            email.recheck,
            json!({"root": "example.com", "issue": "dmarc-missing"})
        );
        let file = found
            .iter()
            .find(|d| d.kind == "exposed_file")
            .expect("file");
        assert_eq!(file.fingerprint, "file:www.example.com/.env");
        assert_eq!(file.asset, "https://www.example.com/.env");
        assert_eq!(file.severity, "critical");
        assert_eq!(
            file.recheck,
            json!({"host": "www.example.com", "path": "/.env"})
        );
        r["tls"] = json!({"available": true, "host": "www.example.com",
            "certificate": {"issuer": "R11", "notAfter": "2026-12-10T00:00:00+00:00",
                            "names": ["example.com", "www.example.com"]},
            "issues": [{"id": "cert-expiring", "severity": "medium",
                        "title": "The TLS certificate for www.example.com expires soon", "detail": "d"}]});
        let found = findings_from_report(&r);
        let tls = found
            .iter()
            .find(|d| d.kind == "tls_certificate")
            .expect("tls");
        assert_eq!(tls.fingerprint, "tls:www.example.com:cert-expiring");
        assert_eq!(tls.asset, "www.example.com");
        assert_eq!(tls.severity, "medium");
        assert_eq!(tls.evidence["issuer"], "R11");
        assert_eq!(tls.evidence["names"], "example.com, www.example.com");
        assert_eq!(
            tls.recheck,
            json!({"host": "www.example.com", "issue": "cert-expiring"})
        );
        // An unknown severity never reaches the database's check.
        assert_eq!(severity(Some("urgent")), "info");
    }

    #[test]
    fn cve_issues_become_possible_findings() {
        let mut r = report();
        r["cve"] = json!({"available": true, "host": "www.example.com", "pageUrl": "https://www.example.com/",
        "issues": [
            {"id": "jquery@3.4.1", "key": "jquery", "version": "3.4.1", "severity": "medium",
             "title": "Possibly vulnerable: jQuery 3.4.1 (2 published vulnerabilities)",
             "detail": "d", "component": "jQuery", "seen": "https://www.example.com/jquery-3.4.1.js",
             "asset": "https://www.example.com/jquery-3.4.1.js", "database": "OSV.dev",
             "confidence": "version-match", "cveList": "CVE-2020-11022 (medium)",
             "vulnerabilityCount": 2, "knownExploited": 0, "vulnerabilities": []},
            {"id": "nginx@1.18.0", "key": "nginx", "version": "1.18.0", "severity": "high",
             "title": "Possibly vulnerable: nginx 1.18.0", "confidence": "anything-else",
             "asset": "https://www.example.com/"},
            {"id": "broken"}
        ]});
        let found: Vec<Detected> = findings_from_report(&r)
            .into_iter()
            .filter(|d| d.kind == "vulnerable_component")
            .collect();
        assert_eq!(found.len(), 2);
        let jq = &found[0];
        assert_eq!(jq.fingerprint, "cve:www.example.com:jquery@3.4.1");
        assert_eq!(jq.asset, "https://www.example.com/jquery-3.4.1.js");
        assert_eq!(jq.confidence, "version-match");
        assert_ne!(jq.confidence, "confirmed");
        assert!(jq.evidence["confidence"]
            .as_str()
            .unwrap()
            .starts_with("Unconfirmed"));
        assert_eq!(
            jq.recheck,
            json!({"pageUrl": "https://www.example.com/", "key": "jquery", "version": "3.4.1"})
        );
        // Anything but an exact library version is a banner match.
        assert_eq!(found[1].confidence, "banner-match");
        assert_eq!(found[1].severity, "high");
    }

    #[test]
    fn a_report_becomes_takeover_and_key_findings() {
        let found = findings_from_report(&report());
        assert_eq!(found.len(), 4);
        assert_eq!(found[0].fingerprint, "takeover:old.example.com");
        assert_eq!(found[0].severity, "high");
        assert_eq!(found[0].confidence, "likely");
        assert_eq!(found[1].severity, "medium");
        assert_eq!(found[1].title, "Dangling CNAME on cdn.example.com");
        assert_eq!(found[2].severity, "high");
        assert_eq!(found[2].asset, "https://example.com/app.js");
        assert_eq!(found[2].recheck["masked"], "ghp_…abcd");
        // An inline key belongs to the page.
        assert_eq!(found[3].asset, "https://example.com/");
        assert_eq!(found[3].severity, "low");
        // The same report gives the same fingerprints, so scans don't duplicate.
        assert_eq!(found, findings_from_report(&report()));
    }

    #[test]
    fn nobody_resolves_a_finding_by_hand() {
        for from in STATUSES {
            assert!(manual_transition(from, "resolved", Some("done"), "owner").is_err());
        }
    }

    #[test]
    fn closing_without_a_fix_needs_a_reason_and_the_right_role() {
        assert!(manual_transition("new", "false_positive", None, "owner").is_err());
        assert!(manual_transition("new", "false_positive", Some("  "), "owner").is_err());
        assert!(manual_transition("new", "false_positive", Some("test host"), "member").is_ok());
        assert!(manual_transition("new", "accepted_risk", Some("legacy"), "member").is_err());
        assert!(manual_transition("new", "accepted_risk", Some("legacy"), "admin").is_ok());
        assert!(manual_transition("confirmed", "fixed", None, "viewer").is_err());
    }

    #[test]
    fn the_usual_path_and_reopening() {
        assert!(manual_transition("new", "confirmed", None, "member").is_ok());
        assert!(manual_transition("confirmed", "fixed", None, "member").is_ok());
        assert!(manual_transition("fixed", "confirmed", None, "member").is_err());
        assert!(manual_transition("resolved", "reopened", None, "member").is_ok());
        assert!(manual_transition("false_positive", "reopened", None, "member").is_ok());
        assert!(manual_transition("new", "reopened", None, "member").is_err());
        assert!(manual_transition("new", "nonsense", None, "owner").is_err());
    }

    #[test]
    fn retests_decide_from_evidence_and_never_from_a_failed_check() {
        let present = Recheck::Present(json!({}));
        let absent = Recheck::Absent(json!({}));
        let failed = Recheck::Inconclusive("dns".into());
        for s in STATUSES {
            assert_eq!(after_retest(s, &failed), None, "{s}");
        }
        assert_eq!(after_retest("fixed", &absent), Some("resolved"));
        assert_eq!(after_retest("new", &absent), Some("resolved"));
        assert_eq!(after_retest("fixed", &present), Some("reopened"));
        assert_eq!(after_retest("confirmed", &present), None);
        assert_eq!(after_retest("resolved", &present), Some("reopened"));
        assert_eq!(after_retest("false_positive", &absent), None);
        assert_eq!(after_retest("accepted_risk", &present), None);
    }

    #[test]
    fn a_scan_reopens_what_was_closed_as_fixed() {
        assert_eq!(after_seen_again("resolved"), Some("reopened"));
        assert_eq!(after_seen_again("fixed"), Some("reopened"));
        assert_eq!(after_seen_again("confirmed"), None);
        assert_eq!(after_seen_again("false_positive"), None);
    }

    /// Against a real database: `API_GATEWAY_DATABASE_URL=… cargo test findings`.
    #[tokio::test]
    async fn findings_against_a_database() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return;
        };
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        let found = findings_from_report(&report());

        assert_eq!(
            record_detected(&db, alice, None, alice, "example.com", &found, None)
                .await
                .unwrap(),
            (4, 0, 0)
        );
        // Scanning again doesn't duplicate.
        assert_eq!(
            record_detected(&db, alice, None, alice, "example.com", &found, None)
                .await
                .unwrap(),
            (0, 4, 0)
        );
        // Another owner gets their own copies.
        assert_eq!(
            record_detected(&db, bob, None, bob, "example.com", &found, None)
                .await
                .unwrap(),
            (4, 0, 0)
        );

        // A resolved finding that a scan sees again is reopened, with a record of it.
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM findings WHERE owner_id = $1 AND fingerprint = 'takeover:old.example.com'",
        )
        .bind(alice)
        .fetch_one(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE findings SET status = 'resolved' WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            record_detected(&db, alice, None, alice, "example.com", &found[..1], None)
                .await
                .unwrap(),
            (0, 1, 1)
        );
        let (status,): (String,) = sqlx::query_as("SELECT status FROM findings WHERE id = $1")
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(status, "reopened");
        let kinds: Vec<String> = sqlx::query_scalar(
            "SELECT kind FROM finding_events WHERE finding_id = $1 ORDER BY created_at, id",
        )
        .bind(id)
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(kinds, vec!["detected", "seen_again"]);

        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM findings WHERE owner_id = $1")
            .bind(alice)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 4);
    }
}
