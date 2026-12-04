//! Scan history: each findings scan, kept and compared with the one before.
//! See `docs/design/scan-history.md`.
//!
//! - `GET /findings/scans?teamId=&domain=` lists runs, newest first.
//! - `GET /findings/scans/{id}` returns one, compared with the run before.
//!
//! A comparison only reports what both runs could see: a check that didn't
//! finish is never reported as "gone".

use std::collections::BTreeSet;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::middleware::auth::Claims;
use crate::AppState;

/// The version of the checks a run used. Bump it when the checks change in a
/// way that changes what they find.
pub const SCANNER_VERSION: &str = "verdyx-recon/3.0";
/// Runs kept per owner and domain.
const KEEP_RUNS: i64 = 100;
const LIST_LIMIT: i64 = 100;

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("scan history request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

// ─── What a run saw ───────────────────────────────────────────────────────

/// The parts of a recon report a run keeps.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Observed {
    pub incomplete: Vec<&'static str>,
    pub subdomains_total: i32,
    pub subdomains_live: i32,
    pub subdomains_truncated: bool,
    pub live_subdomains: Vec<String>,
}

/// What a recon report says about completeness and subdomains.
pub fn observed(report: &Value) -> Observed {
    let mut incomplete = Vec::new();
    if report["subdomains"]["available"] != json!(true) {
        incomplete.push("subdomains");
    }
    for check in ["javascript", "email", "files", "tls", "cve"] {
        if report[check]["available"] != json!(true) {
            incomplete.push(check);
        }
    }
    let subs = &report["subdomains"];
    let live: BTreeSet<String> = subs["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["status"] == "live")
        .filter_map(|i| i["name"].as_str().map(str::to_string))
        .collect();
    Observed {
        incomplete,
        subdomains_total: subs["total"].as_i64().unwrap_or(0) as i32,
        subdomains_live: subs["live"].as_i64().unwrap_or(live.len() as i64) as i32,
        subdomains_truncated: subs["truncated"] == json!(true),
        live_subdomains: live.into_iter().collect(),
    }
}

/// One side of a comparison.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub incomplete: Vec<String>,
    pub subdomains_truncated: bool,
    pub live_subdomains: Vec<String>,
    pub fingerprints: Vec<String>,
}

impl Snapshot {
    fn saw(&self, check: &str) -> bool {
        !self.incomplete.iter().any(|c| c == check)
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect()
}

/// Which check a finding's fingerprint depends on.
fn check_for(fingerprint: &str) -> &'static str {
    match fingerprint.split(':').next() {
        Some("key") => "javascript",
        Some("email") => "email",
        Some("file") => "files",
        Some("tls") => "tls",
        Some("cve") => "cve",
        _ => "subdomains",
    }
}

/// What changed from `before` to `after`. A change is only listed when both
/// runs could see it.
pub fn compare(before: &Snapshot, after: &Snapshot) -> Value {
    let both_saw = |check: &str| before.saw(check) && after.saw(check);
    let set = |v: &[String]| v.iter().cloned().collect::<BTreeSet<String>>();

    let subdomains = both_saw("subdomains");
    // A cut-short list can't show that a subdomain is gone, but what it does
    // list is real.
    let gone_trusted = subdomains && !before.subdomains_truncated && !after.subdomains_truncated;
    let (b_live, a_live) = (set(&before.live_subdomains), set(&after.live_subdomains));
    let new_subdomains: Vec<&String> = if subdomains {
        a_live.difference(&b_live).collect()
    } else {
        Vec::new()
    };
    let gone_subdomains: Vec<&String> = if gone_trusted {
        b_live.difference(&a_live).collect()
    } else {
        Vec::new()
    };

    let (b_fp, a_fp) = (set(&before.fingerprints), set(&after.fingerprints));
    let new_findings: Vec<&String> = a_fp
        .difference(&b_fp)
        .filter(|f| both_saw(check_for(f)))
        .collect();
    let not_seen: Vec<&String> = b_fp
        .difference(&a_fp)
        .filter(|f| both_saw(check_for(f)) && (check_for(f) != "subdomains" || gone_trusted))
        .collect();

    let mut not_compared = Vec::new();
    if !subdomains {
        not_compared.push("subdomains");
    } else if !gone_trusted {
        not_compared.push("subdomains no longer seen");
    }
    for check in ["javascript", "email", "files", "tls", "cve"] {
        if !both_saw(check) {
            not_compared.push(check);
        }
    }

    json!({
        "newSubdomains": new_subdomains,
        "goneSubdomains": gone_subdomains,
        "newFindings": new_findings,
        "notSeenFindings": not_seen,
        "notCompared": not_compared,
    })
}

// ─── Storage ──────────────────────────────────────────────────────────────

/// Saves a run before its findings are recorded, so they can point at it.
#[allow(clippy::too_many_arguments)]
pub async fn start(
    pool: &sqlx::PgPool,
    owner: Uuid,
    team: Option<Uuid>,
    created_by: Uuid,
    root: &str,
    target_url: &str,
    seen: &Observed,
    fingerprints: &[String],
    started_at: DateTime<Utc>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    let status = if seen.incomplete.is_empty() {
        "complete"
    } else {
        "incomplete"
    };
    let mut fps: Vec<&String> = fingerprints.iter().collect();
    fps.sort();
    fps.dedup();
    let duration = (Utc::now() - started_at)
        .num_milliseconds()
        .clamp(0, i32::MAX as i64) as i32;
    sqlx::query(
        "INSERT INTO scan_runs (id, owner_id, created_by, organization_id, root_domain, target_url,
            scanner_version, status, incomplete, detected, subdomains_total, subdomains_live,
            subdomains_truncated, live_subdomains, fingerprints, started_at, duration_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
    )
    .bind(id)
    .bind(owner)
    .bind(created_by)
    .bind(team)
    .bind(root)
    .bind(target_url.chars().take(2048).collect::<String>())
    .bind(SCANNER_VERSION)
    .bind(status)
    .bind(json!(seen.incomplete))
    .bind(fps.len() as i32)
    .bind(seen.subdomains_total)
    .bind(seen.subdomains_live)
    .bind(seen.subdomains_truncated)
    .bind(json!(seen.live_subdomains))
    .bind(json!(fps))
    .bind(started_at)
    .bind(duration)
    .execute(pool)
    .await?;

    // Keep the latest runs for this owner and domain.
    sqlx::query(
        "DELETE FROM scan_runs WHERE owner_id = $1 AND root_domain = $2 AND id NOT IN (
            SELECT id FROM scan_runs WHERE owner_id = $1 AND root_domain = $2
            ORDER BY started_at DESC LIMIT $3)",
    )
    .bind(owner)
    .bind(root)
    .bind(KEEP_RUNS)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Records how the run's issues were stored.
pub async fn finish(
    pool: &sqlx::PgPool,
    id: Uuid,
    new: usize,
    seen_again: usize,
    reopened: usize,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE scan_runs SET new_count = $2, seen_again = $3, reopened = $4 WHERE id = $1")
        .bind(id)
        .bind(new as i32)
        .bind(seen_again as i32)
        .bind(reopened as i32)
        .execute(pool)
        .await
        .map(|_| ())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    owner_id: Uuid,
    organization_id: Option<Uuid>,
    team_name: Option<String>,
    root_domain: String,
    target_url: String,
    scanner_version: String,
    status: String,
    incomplete: Value,
    detected: i32,
    new_count: i32,
    seen_again: i32,
    reopened: i32,
    subdomains_total: i32,
    subdomains_live: i32,
    subdomains_truncated: bool,
    live_subdomains: Value,
    fingerprints: Value,
    started_at: DateTime<Utc>,
    duration_ms: i32,
}

const COLUMNS: &str = "r.id, r.owner_id, r.organization_id, o.name AS team_name, r.root_domain, \
    r.target_url, r.scanner_version, r.status, r.incomplete, r.detected, r.new_count, \
    r.seen_again, r.reopened, r.subdomains_total, r.subdomains_live, r.subdomains_truncated, \
    r.live_subdomains, r.fingerprints, r.started_at, r.duration_ms";

impl Row {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            incomplete: strings(&self.incomplete),
            subdomains_truncated: self.subdomains_truncated,
            live_subdomains: strings(&self.live_subdomains),
            fingerprints: strings(&self.fingerprints),
        }
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id, "teamId": self.organization_id, "teamName": self.team_name,
            "rootDomain": self.root_domain, "targetUrl": self.target_url,
            "scannerVersion": self.scanner_version, "status": self.status,
            "incomplete": self.incomplete, "detected": self.detected, "new": self.new_count,
            "seenAgain": self.seen_again, "reopened": self.reopened,
            "subdomainsTotal": self.subdomains_total, "subdomainsLive": self.subdomains_live,
            "subdomainsTruncated": self.subdomains_truncated,
            "startedAt": self.started_at, "durationMs": self.duration_ms,
        })
    }
}

async fn fetch(pool: &sqlx::PgPool, id: Uuid) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM scan_runs r LEFT JOIN organizations o ON o.id = r.organization_id
         WHERE r.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The run before `row`: same owner, same domain.
async fn previous(pool: &sqlx::PgPool, row: &Row) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM scan_runs r LEFT JOIN organizations o ON o.id = r.organization_id
         WHERE r.owner_id = $1 AND r.root_domain = $2 AND r.started_at < $3
         ORDER BY r.started_at DESC LIMIT 1"
    ))
    .bind(row.owner_id)
    .bind(&row.root_domain)
    .bind(row.started_at)
    .fetch_optional(pool)
    .await
}

/// A run's comparison with the one before, or `null` for a first run.
pub async fn changes(pool: &sqlx::PgPool, id: Uuid) -> Result<Value, sqlx::Error> {
    let Some(row) = fetch(pool, id).await? else {
        return Ok(Value::Null);
    };
    changes_for(pool, &row).await
}

async fn changes_for(pool: &sqlx::PgPool, row: &Row) -> Result<Value, sqlx::Error> {
    let Some(prev) = previous(pool, row).await? else {
        return Ok(Value::Null);
    };
    let mut c = compare(&prev.snapshot(), &row.snapshot());
    c["previousScanId"] = json!(prev.id);
    c["previousStartedAt"] = json!(prev.started_at);
    c["sameScanner"] = json!(prev.scanner_version == row.scanner_version);
    Ok(c)
}

// ─── Handlers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub team_id: Option<Uuid>,
    pub domain: Option<String>,
}

/// `GET /findings/scans`
pub async fn list(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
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
    let domain = q
        .domain
        .as_deref()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM scan_runs r LEFT JOIN organizations o ON o.id = r.organization_id
         WHERE r.owner_id = $1 AND ($2::text IS NULL OR r.root_domain = $2)
         ORDER BY r.started_at DESC LIMIT $3"
    ))
    .bind(owner)
    .bind(domain)
    .bind(LIST_LIMIT)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "scans": rows.iter().map(Row::json).collect::<Vec<_>>(),
    })))
}

/// `GET /findings/scans/{id}`
pub async fn get(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let pool = state.db.pool();
    let not_found = || err(StatusCode::NOT_FOUND, "scan not found");
    let row = fetch(pool, id)
        .await
        .map_err(db_err)?
        .ok_or_else(not_found)?;
    match row.organization_id {
        None if row.owner_id == claims.sub => {}
        None => return Err(not_found()),
        Some(team) => {
            member_role(pool, team, claims.sub)
                .await
                .map_err(db_err)?
                .ok_or_else(not_found)?;
        }
    }
    let mut out = row.json();
    out["liveSubdomains"] = row.live_subdomains.clone();
    out["changes"] = changes_for(pool, &row).await.map_err(db_err)?;
    // The findings this run detected, with where they stand now.
    let found: Vec<(Uuid, String, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, title, severity, status, first_scan_id FROM findings
         WHERE owner_id = $1 AND fingerprint = ANY($2)
         ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                                WHEN 'low' THEN 3 ELSE 4 END",
    )
    .bind(row.owner_id)
    .bind(strings(&row.fingerprints))
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    out["findings"] = json!(found
        .iter()
        .map(|(id, title, severity, status, first)| json!({
            "id": id, "title": title, "severity": severity, "status": status,
            "firstFoundHere": *first == Some(row.id),
        }))
        .collect::<Vec<_>>());
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(incomplete: &[&str], truncated: bool, live: &[&str], fps: &[&str]) -> Snapshot {
        Snapshot {
            incomplete: incomplete.iter().map(|s| s.to_string()).collect(),
            subdomains_truncated: truncated,
            live_subdomains: live.iter().map(|s| s.to_string()).collect(),
            fingerprints: fps.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn reads_completeness_and_live_subdomains_from_a_report() {
        let report = json!({
            "subdomains": { "available": true, "total": 3, "live": 2, "truncated": false, "items": [
                { "name": "b.example.com", "status": "live" },
                { "name": "a.example.com", "status": "live" },
                { "name": "c.example.com", "status": "nxdomain" },
            ]},
            "javascript": { "available": false },
            "email": { "available": true },
            "files": { "available": false, "skipped": true },
            "tls": { "available": true },
            "cve": { "available": true },
        });
        let o = observed(&report);
        assert_eq!(o.incomplete, vec!["javascript", "files"]);
        assert_eq!(o.live_subdomains, vec!["a.example.com", "b.example.com"]);
        assert_eq!((o.subdomains_total, o.subdomains_live), (3, 2));
        assert!(!o.subdomains_truncated);
        assert_eq!(
            observed(&json!({})).incomplete,
            vec!["subdomains", "javascript", "email", "files", "tls", "cve"]
        );
    }

    #[test]
    fn email_and_file_findings_are_only_compared_when_both_runs_checked() {
        let before = snap(
            &[],
            false,
            &[],
            &["email:x.com:spf-missing", "file:x.com/.git/HEAD"],
        );
        // The email check failed and files were skipped this time.
        let after = snap(&["email", "files"], false, &[], &[]);
        let c = compare(&before, &after);
        assert_eq!(c["notSeenFindings"], json!([]));
        assert_eq!(c["notCompared"], json!(["email", "files"]));
        let after = snap(&[], false, &[], &["email:x.com:dmarc-none"]);
        let c = compare(&before, &after);
        assert_eq!(c["newFindings"], json!(["email:x.com:dmarc-none"]));
        assert_eq!(
            c["notSeenFindings"],
            json!(["email:x.com:spf-missing", "file:x.com/.git/HEAD"])
        );
    }

    #[test]
    fn cve_findings_are_only_compared_when_both_lookups_finished() {
        let before = snap(&[], false, &[], &["cve:x.com:jquery@3.4.1"]);
        // A lookup failed this time: the finding isn't called gone.
        let after = snap(&["cve"], false, &[], &[]);
        let c = compare(&before, &after);
        assert_eq!(c["notSeenFindings"], json!([]));
        assert_eq!(c["notCompared"], json!(["cve"]));
        let after = snap(&[], false, &[], &["cve:x.com:jquery@3.7.1"]);
        let c = compare(&before, &after);
        assert_eq!(c["newFindings"], json!(["cve:x.com:jquery@3.7.1"]));
        assert_eq!(c["notSeenFindings"], json!(["cve:x.com:jquery@3.4.1"]));
    }

    #[test]
    fn lists_what_changed_between_two_complete_runs() {
        let before = snap(
            &[],
            false,
            &["a.x.com", "b.x.com"],
            &["takeover:b.x.com", "key:x.com:k:1"],
        );
        let after = snap(
            &[],
            false,
            &["a.x.com", "c.x.com"],
            &["key:x.com:k:1", "key:x.com:k:2"],
        );
        let c = compare(&before, &after);
        assert_eq!(c["newSubdomains"], json!(["c.x.com"]));
        assert_eq!(c["goneSubdomains"], json!(["b.x.com"]));
        assert_eq!(c["newFindings"], json!(["key:x.com:k:2"]));
        assert_eq!(c["notSeenFindings"], json!(["takeover:b.x.com"]));
        assert_eq!(c["notCompared"], json!([]));
    }

    #[test]
    fn a_check_that_didnt_finish_is_never_reported_as_gone() {
        let before = snap(
            &[],
            false,
            &["a.x.com"],
            &["takeover:a.x.com", "key:x.com:k:1"],
        );
        // This run couldn't read the JavaScript or list subdomains.
        let after = snap(&["subdomains", "javascript"], false, &[], &[]);
        let c = compare(&before, &after);
        assert_eq!(c["goneSubdomains"], json!([]));
        assert_eq!(c["notSeenFindings"], json!([]));
        assert_eq!(c["notCompared"], json!(["subdomains", "javascript"]));

        // Only the JavaScript failed: subdomain changes still count.
        let after = snap(&["javascript"], false, &[], &[]);
        let c = compare(&before, &after);
        assert_eq!(c["goneSubdomains"], json!(["a.x.com"]));
        assert_eq!(c["notSeenFindings"], json!(["takeover:a.x.com"]));
        assert_eq!(c["notCompared"], json!(["javascript"]));

        // The other way round: the earlier run missed something, so it isn't new.
        let c = compare(
            &snap(&["javascript"], false, &[], &[]),
            &snap(&[], false, &[], &["key:x.com:k:1"]),
        );
        assert_eq!(c["newFindings"], json!([]));
    }

    #[test]
    fn a_cut_short_list_shows_new_subdomains_but_not_gone_ones() {
        let before = snap(&[], false, &["a.x.com", "b.x.com"], &["takeover:b.x.com"]);
        let after = snap(&[], true, &["a.x.com", "c.x.com"], &[]);
        let c = compare(&before, &after);
        assert_eq!(c["newSubdomains"], json!(["c.x.com"]));
        assert_eq!(c["goneSubdomains"], json!([]));
        assert_eq!(c["notSeenFindings"], json!([]));
        assert_eq!(c["notCompared"], json!(["subdomains no longer seen"]));
    }

    /// Needs `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn scan_runs_against_a_database() {
        use crate::handlers::findings::{record_detected, Detected};
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let owner = Uuid::new_v4();
        let issue = |sub: &str| Detected {
            kind: "subdomain_takeover",
            fingerprint: format!("takeover:{sub}"),
            asset: sub.to_string(),
            title: format!("Dangling CNAME on {sub}"),
            severity: "medium",
            confidence: "needs-check",
            evidence: json!({}),
            recheck: json!({ "subdomain": sub }),
        };
        let run = |live: &[&str], found: Vec<Detected>, at: DateTime<Utc>| {
            let pool = pool.clone();
            let seen = Observed {
                live_subdomains: live.iter().map(|s| s.to_string()).collect(),
                ..Observed::default()
            };
            async move {
                let fps: Vec<String> = found.iter().map(|d| d.fingerprint.clone()).collect();
                let id = start(
                    &pool,
                    owner,
                    None,
                    owner,
                    "runs.test",
                    "https://runs.test/",
                    &seen,
                    &fps,
                    at,
                )
                .await
                .unwrap();
                let (n, a, r) =
                    record_detected(&pool, owner, None, owner, "runs.test", &found, Some(id))
                        .await
                        .unwrap();
                finish(&pool, id, n, a, r).await.unwrap();
                id
            }
        };

        let t0 = Utc::now() - chrono::Duration::hours(1);
        let first = run(
            &["a.runs.test", "old.runs.test"],
            vec![issue("old.runs.test")],
            t0,
        )
        .await;
        assert_eq!(changes(&pool, first).await.unwrap(), Value::Null);
        let second = run(
            &["a.runs.test", "new.runs.test"],
            vec![issue("new.runs.test")],
            t0 + chrono::Duration::minutes(5),
        )
        .await;

        let c = changes(&pool, second).await.unwrap();
        assert_eq!(c["newSubdomains"], json!(["new.runs.test"]));
        assert_eq!(c["goneSubdomains"], json!(["old.runs.test"]));
        assert_eq!(c["newFindings"], json!(["takeover:new.runs.test"]));
        assert_eq!(c["notSeenFindings"], json!(["takeover:old.runs.test"]));
        assert_eq!(c["previousScanId"], json!(first));
        assert_eq!(c["sameScanner"], json!(true));

        // Each finding points at the run that found it; not being seen again
        // changes nothing about it.
        let rows: Vec<(String, Option<Uuid>, Option<Uuid>, String)> = sqlx::query_as(
            "SELECT fingerprint, first_scan_id, last_scan_id, status FROM findings
             WHERE owner_id = $1 ORDER BY fingerprint",
        )
        .bind(owner)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                (
                    "takeover:new.runs.test".to_string(),
                    Some(second),
                    Some(second),
                    "new".to_string()
                ),
                (
                    "takeover:old.runs.test".to_string(),
                    Some(first),
                    Some(first),
                    "new".to_string()
                ),
            ]
        );
        let (new_count, status): (i32, String) =
            sqlx::query_as("SELECT new_count, status FROM scan_runs WHERE id = $1")
                .bind(second)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((new_count, status.as_str()), (1, "complete"));

        // Only the latest runs are kept.
        for i in 0..KEEP_RUNS {
            run(&[], vec![], t0 + chrono::Duration::minutes(10 + i)).await;
        }
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_runs WHERE owner_id = $1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, KEEP_RUNS);
        let first_left: Option<Uuid> =
            sqlx::query_scalar("SELECT first_scan_id FROM findings WHERE fingerprint = 'takeover:old.runs.test' AND owner_id = $1")
                .bind(owner)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(first_left, None);

        sqlx::query("DELETE FROM findings WHERE owner_id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM scan_runs WHERE owner_id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
    }
}
