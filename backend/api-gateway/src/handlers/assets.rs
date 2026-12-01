//! Assets: domains a person or team has proved they control. See
//! `docs/design/assets.md`.
//!
//! - `GET /assets?teamId=` lists them, with what to publish to verify.
//! - `POST /assets {"domain", "teamId"?}` adds one.
//! - `POST /assets/{id}/verify` checks the DNS record and the file now.
//! - `DELETE /assets/{id}` removes one.
//!
//! The rules:
//!
//! - A check that couldn't run is inconclusive. It never grants a
//!   verification and never takes one away.
//! - Verified assets are checked again daily. Proof that's gone, or that
//!   can't be confirmed for 30 days, lapses.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use futures_util::{stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::handlers::web_intel::normalize_target_url;
use crate::handlers::web_recon::{fetch_proof_file, lookup_txt, registrable_domain};
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::AppState;

pub const DNS_PREFIX: &str = "_verdyx-challenge";
pub const TXT_PREFIX: &str = "verdyx-site-verification=";
pub const FILE_PATH: &str = "/.well-known/verdyx-verification.txt";

const MAX_ASSETS: i64 = 100;
const VERIFY_COOLDOWN_SECS: i64 = 30;
/// A verification that can't be confirmed for this long lapses.
const MAX_UNCONFIRMED_DAYS: i64 = 30;
/// How often a verified asset is checked again.
const RECHECK_HOURS: i64 = 24;
const RECHECK_BATCH: i64 = 50;

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("assets request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

// ─── The rules ────────────────────────────────────────────────────────────

/// The registrable domain to keep for what someone typed: a domain, a host
/// or a URL. IP addresses, bare suffixes and private names are refused.
pub fn asset_domain(raw: &str) -> Result<String, &'static str> {
    let (_, host, _) =
        normalize_target_url(raw).map_err(|_| "enter a public domain, like example.com")?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err("enter a domain, not an IP address");
    }
    let domain = registrable_domain(&host);
    if psl::domain_str(&domain).is_none() || domain.len() > 253 {
        return Err("enter a domain you can register, like example.com");
    }
    Ok(domain)
}

/// What one check showed.
#[derive(Clone, Debug, PartialEq)]
pub enum Proof {
    Found,
    /// The check ran and the proof isn't there.
    Missing(String),
    /// The check couldn't run.
    Inconclusive(String),
}

impl Proof {
    fn label(&self) -> &'static str {
        match self {
            Proof::Found => "found",
            Proof::Missing(_) => "missing",
            Proof::Inconclusive(_) => "inconclusive",
        }
    }
}

/// The DNS check: a TXT record with the token.
pub fn dns_proof(answer: Result<Vec<String>, String>, token: &str) -> Proof {
    let expected = format!("{TXT_PREFIX}{token}");
    match answer {
        Err(e) => Proof::Inconclusive(e),
        Ok(records) if records.iter().any(|r| r.trim() == expected) => Proof::Found,
        Ok(_) => Proof::Missing("no TXT record with the token".to_string()),
    }
}

/// The HTTP check: the file contains the token.
pub fn http_proof(response: Result<(u16, String), String>, token: &str) -> Proof {
    match response {
        Err(e) => Proof::Inconclusive(format!("the file couldn't be fetched: {e}")),
        Ok((200, body)) if body.lines().any(|l| l.trim() == token) => Proof::Found,
        Ok((200, _)) => Proof::Missing("the file doesn't contain the token".to_string()),
        Ok((s @ (300..=399), _)) => {
            Proof::Missing(format!("HTTP {s}: the file redirects off the domain"))
        }
        Ok((s @ (404 | 410), _)) => Proof::Missing(format!("HTTP {s}: no file")),
        Ok((s, _)) => Proof::Inconclusive(format!("HTTP {s}")),
    }
}

/// Both checks together: found if either found it, inconclusive if either
/// couldn't run, missing only if both ran and neither found it.
pub fn combine(dns: Proof, http: Proof) -> (Proof, Option<&'static str>) {
    match (dns, http) {
        (Proof::Found, _) => (Proof::Found, Some("dns")),
        (_, Proof::Found) => (Proof::Found, Some("http")),
        (Proof::Inconclusive(d), _) => (Proof::Inconclusive(format!("DNS: {d}")), None),
        (_, Proof::Inconclusive(h)) => (Proof::Inconclusive(format!("HTTP: {h}")), None),
        (Proof::Missing(d), Proof::Missing(h)) => {
            (Proof::Missing(format!("DNS: {d}. HTTP: {h}.")), None)
        }
    }
}

/// The new status after a check, or `None` to leave it.
pub fn next_status(
    status: &str,
    proof: &Proof,
    verified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<&'static str> {
    match proof {
        Proof::Found if status != "verified" => Some("verified"),
        Proof::Found => None,
        Proof::Missing(_) if status == "verified" => Some("lapsed"),
        Proof::Inconclusive(_)
            if status == "verified"
                && verified_at
                    .is_none_or(|at| now - at > chrono::Duration::days(MAX_UNCONFIRMED_DAYS)) =>
        {
            Some("lapsed")
        }
        _ => None,
    }
}

fn new_token() -> String {
    Uuid::new_v4().simple().to_string()
}

// ─── Storage ──────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    owner_id: Uuid,
    organization_id: Option<Uuid>,
    team_name: Option<String>,
    domain: String,
    token: String,
    status: String,
    method: Option<String>,
    verified_at: Option<DateTime<Utc>>,
    last_checked_at: Option<DateTime<Utc>>,
    last_check_result: Option<String>,
    last_check_detail: Option<String>,
    created_at: DateTime<Utc>,
    monitor_enabled: bool,
    monitor_interval_hours: i32,
    monitor_next_at: Option<DateTime<Utc>>,
    monitor_last_at: Option<DateTime<Utc>>,
    monitor_last_scan_id: Option<Uuid>,
    monitor_last_error: Option<String>,
}

const COLUMNS: &str = "a.id, a.owner_id, a.organization_id, o.name AS team_name, a.domain, \
    a.token, a.status, a.method, a.verified_at, a.last_checked_at, a.last_check_result, \
    a.last_check_detail, a.created_at, a.monitor_enabled, a.monitor_interval_hours, \
    a.monitor_next_at, a.monitor_last_at, a.monitor_last_scan_id, a.monitor_last_error";

fn row_json(r: &Row) -> Value {
    json!({
        "id": r.id, "teamId": r.organization_id, "teamName": r.team_name,
        "domain": r.domain, "status": r.status, "method": r.method,
        "verifiedAt": r.verified_at, "lastCheckedAt": r.last_checked_at,
        "lastCheckResult": r.last_check_result, "lastCheckDetail": r.last_check_detail,
        "createdAt": r.created_at,
        "dns": {
            "name": format!("{DNS_PREFIX}.{}", r.domain),
            "type": "TXT",
            "value": format!("{TXT_PREFIX}{}", r.token),
        },
        "http": {
            "url": format!("https://{}{FILE_PATH}", r.domain),
            "body": r.token,
        },
        "monitoring": monitoring_json(r),
    })
}

/// Monitoring of an asset: on or off, and when on, whether it's running or
/// paused (the domain isn't verified) and how its last run went.
fn monitoring_json(r: &Row) -> Value {
    let state = match (r.monitor_enabled, r.status.as_str()) {
        (false, _) => "off",
        (true, "verified") => "active",
        (true, _) => "paused",
    };
    json!({
        "enabled": r.monitor_enabled,
        "state": state,
        "pausedReason": (state == "paused").then_some(
            "the domain isn't verified, so scheduled scans are paused until it is"
        ),
        "intervalHours": r.monitor_interval_hours,
        "nextScanAt": if state == "active" { r.monitor_next_at } else { None },
        "lastScanAt": r.monitor_last_at,
        "lastScanId": r.monitor_last_scan_id,
        "lastError": r.monitor_last_error,
    })
}

async fn fetch(pool: &sqlx::PgPool, id: Uuid) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM assets a LEFT JOIN organizations o ON o.id = a.organization_id
         WHERE a.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// An asset and the caller's role over it ("owner" for their own).
async fn load(state: &AppState, claims: &Claims, id: Uuid) -> Result<(Row, String), ApiError> {
    let not_found = || err(StatusCode::NOT_FOUND, "asset not found");
    let row = fetch(state.db.pool(), id)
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

/// The owner a request acts for (the team, or the caller) and the caller's
/// role there.
async fn scope(
    state: &AppState,
    claims: &Claims,
    team: Option<Uuid>,
) -> Result<(Uuid, String), ApiError> {
    let Some(team) = team else {
        return Ok((claims.sub, "owner".to_string()));
    };
    let role = member_role(state.db.pool(), team, claims.sub)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    Ok((team, role))
}

/// Saves a check's result and returns the new status if it changed.
async fn save_check(
    pool: &sqlx::PgPool,
    row: &Row,
    proof: &Proof,
    method: Option<&str>,
) -> Result<Option<&'static str>, sqlx::Error> {
    let now = Utc::now();
    let next = next_status(&row.status, proof, row.verified_at, now);
    let detail = match proof {
        Proof::Found => None,
        Proof::Missing(d) | Proof::Inconclusive(d) => Some(d.chars().take(500).collect::<String>()),
    };
    let found = *proof == Proof::Found;
    sqlx::query(
        "UPDATE assets SET
            status = COALESCE($2, status),
            method = CASE WHEN $3 THEN $4 ELSE method END,
            verified_at = CASE WHEN $3 THEN $5 ELSE verified_at END,
            last_checked_at = $5,
            last_check_result = $6,
            last_check_detail = $7,
            updated_at = $5
         WHERE id = $1",
    )
    .bind(row.id)
    .bind(next)
    .bind(found)
    .bind(method)
    .bind(now)
    .bind(proof.label())
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(next)
}

async fn check_dns(domain: &str, token: &str) -> Proof {
    dns_proof(lookup_txt(&format!("{DNS_PREFIX}.{domain}")).await, token)
}

async fn check_http(domain: &str, token: &str) -> Proof {
    http_proof(fetch_proof_file(domain, FILE_PATH).await, token)
}

// ─── Handlers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub team_id: Option<Uuid>,
}

/// `GET /assets`
pub async fn list(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, q.team_id).await?;
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM assets a LEFT JOIN organizations o ON o.id = a.organization_id
         WHERE a.owner_id = $1 ORDER BY a.domain LIMIT $2"
    ))
    .bind(owner)
    .bind(MAX_ASSETS)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "assets": rows.iter().map(row_json).collect::<Vec<_>>(),
        "yourRole": role,
        "limit": MAX_ASSETS,
        "monitorLimit": MAX_MONITORED,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRequest {
    pub domain: String,
    pub team_id: Option<Uuid>,
}

/// `POST /assets`
pub async fn create(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<CreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (owner, role) = scope(&state, &claims, req.team_id).await?;
    if role == "viewer" {
        return Err(err(StatusCode::FORBIDDEN, "viewers can't add assets"));
    }
    let domain = asset_domain(&req.domain).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let pool = state.db.pool();

    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM assets WHERE owner_id = $1 AND domain = $2")
            .bind(owner)
            .bind(&domain)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
    if let Some(id) = existing {
        let row = fetch(pool, id).await.map_err(db_err)?.ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "that asset was just removed; try again",
            )
        })?;
        return Ok((StatusCode::OK, Json(row_json(&row))));
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM assets WHERE owner_id = $1")
        .bind(owner)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    if count >= MAX_ASSETS {
        return Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "you've reached 100 assets; remove one first",
        ));
    }

    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO assets (id, owner_id, created_by, organization_id, domain, token)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (owner_id, domain) DO NOTHING",
    )
    .bind(id)
    .bind(owner)
    .bind(claims.sub)
    .bind(req.team_id)
    .bind(&domain)
    .bind(new_token())
    .execute(pool)
    .await
    .map_err(db_err)?
    .rows_affected();
    if inserted == 0 {
        return Err(err(StatusCode::CONFLICT, "that domain was just added"));
    }

    let mut event = audit::Event::by(&claims, "assets.added")
        .target("asset", id)
        .detail("domain", domain.clone());
    if let Some(t) = req.team_id {
        event = event.team(t);
    }
    event.record(pool).await;

    let row = fetch(pool, id)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "asset not found"))?;
    Ok((StatusCode::CREATED, Json(row_json(&row))))
}

/// `POST /assets/{id}/verify`: checks the DNS record and the file now.
pub async fn verify(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    if role == "viewer" {
        return Err(err(StatusCode::FORBIDDEN, "viewers can't verify assets"));
    }
    let pool = state.db.pool();

    // Claim the slot first, so two clicks can't both run a check.
    let claimed = sqlx::query(
        "UPDATE assets SET last_checked_at = NOW()
         WHERE id = $1 AND (last_checked_at IS NULL
                            OR last_checked_at < NOW() - make_interval(secs => $2))",
    )
    .bind(id)
    .bind(VERIFY_COOLDOWN_SECS as f64)
    .execute(pool)
    .await
    .map_err(db_err)?
    .rows_affected();
    if claimed == 0 {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "checked a moment ago; wait 30 seconds",
        ));
    }

    let (dns, http) = tokio::join!(
        check_dns(&row.domain, &row.token),
        check_http(&row.domain, &row.token)
    );
    let (proof, method) = combine(dns.clone(), http.clone());
    let changed = save_check(pool, &row, &proof, method)
        .await
        .map_err(db_err)?;

    let mut event = audit::Event::by(&claims, "assets.checked")
        .target("asset", id)
        .detail("domain", row.domain.clone())
        .detail("result", proof.label());
    if let Some(s) = changed {
        event = event.detail("status", s);
    }
    if let Some(t) = row.organization_id {
        event = event.team(t);
    }
    event.record(pool).await;

    let fresh = fetch(pool, id)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "asset not found"))?;
    let describe = |p: &Proof| match p {
        Proof::Found => json!({ "result": "found" }),
        Proof::Missing(d) => json!({ "result": "missing", "detail": d }),
        Proof::Inconclusive(d) => json!({ "result": "inconclusive", "detail": d }),
    };
    Ok(Json(json!({
        "asset": row_json(&fresh),
        "result": proof.label(),
        "checks": { "dns": describe(&dns), "http": describe(&http) },
    })))
}

/// `DELETE /assets/{id}`
pub async fn remove(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    if role != "owner" && role != "admin" {
        return Err(err(
            StatusCode::FORBIDDEN,
            "only team owners and admins can remove assets",
        ));
    }
    sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(id)
        .execute(state.db.pool())
        .await
        .map_err(db_err)?;
    let mut event = audit::Event::by(&claims, "assets.removed")
        .target("asset", id)
        .detail("domain", row.domain.clone());
    if let Some(t) = row.organization_id {
        event = event.team(t);
    }
    event.record(state.db.pool()).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Monitoring ───────────────────────────────────────────────────────────

/// Most monitored domains per owner (a person or a team).
pub const MAX_MONITORED: i64 = 20;
pub const MONITOR_INTERVALS: [i32; 2] = [24, 168];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorRequest {
    pub enabled: bool,
    pub interval_hours: Option<i32>,
}

/// `PUT /assets/{id}/monitor`: scheduled scans on or off. See
/// docs/design/monitoring.md.
pub async fn set_monitor(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
    Json(req): Json<MonitorRequest>,
) -> Result<Json<Value>, ApiError> {
    let (row, role) = load(&state, &claims, id).await?;
    if role == "viewer" {
        return Err(err(
            StatusCode::FORBIDDEN,
            "viewers can't change monitoring",
        ));
    }
    let interval = req.interval_hours.unwrap_or(row.monitor_interval_hours);
    if !MONITOR_INTERVALS.contains(&interval) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "intervalHours must be 24 (daily) or 168 (weekly)",
        ));
    }
    let pool = state.db.pool();

    if !req.enabled {
        sqlx::query(
            "UPDATE assets SET monitor_enabled = FALSE, monitor_next_at = NULL,
                    monitor_interval_hours = $2, updated_at = NOW()
             WHERE id = $1",
        )
        .bind(id)
        .bind(interval)
        .execute(pool)
        .await
        .map_err(db_err)?;
    } else if row.monitor_enabled {
        // Already on: a new interval counts from the last run.
        sqlx::query(
            "UPDATE assets SET monitor_interval_hours = $2,
                    monitor_next_at = COALESCE(monitor_last_at + make_interval(hours => $2), NOW()),
                    updated_at = NOW()
             WHERE id = $1",
        )
        .bind(id)
        .bind(interval)
        .execute(pool)
        .await
        .map_err(db_err)?;
    } else {
        if row.status != "verified" {
            return Err(err(
                StatusCode::CONFLICT,
                "verify you own this domain before monitoring it",
            ));
        }
        // The cap is checked in the update itself, so two requests at once
        // can't both get past it.
        let on = sqlx::query(
            "UPDATE assets SET monitor_enabled = TRUE, monitor_interval_hours = $2,
                    monitor_enabled_by = $3, monitor_next_at = NOW(),
                    monitor_last_error = NULL, monitor_failures = 0, updated_at = NOW()
             WHERE id = $1 AND NOT monitor_enabled
               AND (SELECT COUNT(*) FROM assets m
                    WHERE m.owner_id = $4 AND m.monitor_enabled) < $5",
        )
        .bind(id)
        .bind(interval)
        .bind(claims.sub)
        .bind(row.owner_id)
        .bind(MAX_MONITORED)
        .execute(pool)
        .await
        .map_err(db_err)?;
        if on.rows_affected() == 0 {
            let now_on: bool =
                sqlx::query_scalar("SELECT monitor_enabled FROM assets WHERE id = $1")
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .map_err(db_err)?
                    .unwrap_or(false);
            if !now_on {
                return Err(err(
                    StatusCode::CONFLICT,
                    &format!("you can monitor at most {MAX_MONITORED} domains"),
                ));
            }
        }
    }

    if req.enabled != row.monitor_enabled {
        let mut event = audit::Event::by(
            &claims,
            if req.enabled {
                "monitoring.enabled"
            } else {
                "monitoring.disabled"
            },
        )
        .target("asset", id)
        .detail("domain", row.domain.clone())
        .detail("intervalHours", interval);
        if let Some(t) = row.organization_id {
            event = event.team(t);
        }
        event.record(pool).await;
    }

    let updated = fetch(pool, id)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "asset not found"))?;
    Ok(Json(row_json(&updated)))
}

// ─── Daily recheck ────────────────────────────────────────────────────────

/// Checks verified assets that haven't been checked for a day, with the
/// method that verified them. Returns how many lapsed.
pub async fn recheck_due(pool: &sqlx::PgPool) -> Result<usize, sqlx::Error> {
    let due: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM assets a LEFT JOIN organizations o ON o.id = a.organization_id
         WHERE a.status = 'verified'
           AND (a.last_checked_at IS NULL
                OR a.last_checked_at < NOW() - make_interval(hours => $1::INT))
         ORDER BY a.last_checked_at NULLS FIRST LIMIT $2"
    ))
    .bind(RECHECK_HOURS as i32)
    .bind(RECHECK_BATCH)
    .fetch_all(pool)
    .await?;

    let results: Vec<(Row, Proof, Option<&'static str>)> = stream::iter(due)
        .map(|row| async move {
            let (proof, method) = match row.method.as_deref() {
                Some("dns") => (check_dns(&row.domain, &row.token).await, Some("dns")),
                Some("http") => (check_http(&row.domain, &row.token).await, Some("http")),
                _ => {
                    let (d, h) = tokio::join!(
                        check_dns(&row.domain, &row.token),
                        check_http(&row.domain, &row.token)
                    );
                    combine(d, h)
                }
            };
            (row, proof, method)
        })
        .buffer_unordered(4)
        .collect()
        .await;

    let mut lapsed = 0;
    for (row, proof, method) in results {
        if save_check(pool, &row, &proof, method).await? == Some("lapsed") {
            lapsed += 1;
            let mut event = audit::Event::system("assets.lapsed")
                .target("asset", row.id)
                .detail("domain", row.domain.clone())
                .detail("result", proof.label());
            event = match row.organization_id {
                Some(t) => event.team(t),
                None => event.subject(row.owner_id),
            };
            event.record(pool).await;
        }
    }
    Ok(lapsed)
}

/// Runs [`recheck_due`] every hour.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let mut hourly = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            hourly.tick().await;
            match recheck_due(state.db.pool()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(lapsed = n, "assets: verifications lapsed"),
                Err(e) => tracing::error!("asset recheck failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::web_recon::parse_txt;

    #[test]
    fn keeps_the_registrable_domain_and_refuses_the_rest() {
        assert_eq!(asset_domain("example.com").unwrap(), "example.com");
        assert_eq!(
            asset_domain("https://www.Shop.Example.co.uk/x?y").unwrap(),
            "example.co.uk"
        );
        assert_eq!(asset_domain("me.github.io").unwrap(), "me.github.io");
        assert!(asset_domain("8.8.8.8").is_err());
        assert!(asset_domain("co.uk").is_err());
        assert!(asset_domain("localhost").is_err());
        assert!(asset_domain("").is_err());
    }

    #[test]
    fn reads_txt_records_and_tells_no_answer_from_no_record() {
        let v = json!({ "Status": 0, "Answer": [
            { "type": 16, "data": "\"verdyx-site-verification=\" \"abc\"" },
            { "type": 16, "data": "\"v=spf1 -all\"" },
            { "type": 5, "data": "x.example.net." },
        ]});
        assert_eq!(
            parse_txt(&v).unwrap(),
            vec!["verdyx-site-verification=abc", "v=spf1 -all"]
        );
        assert_eq!(
            parse_txt(&json!({ "Status": 3 })).unwrap(),
            Vec::<String>::new()
        );
        assert!(parse_txt(&json!({ "Status": 2 })).is_err());
        assert!(parse_txt(&json!({})).is_err());
    }

    #[test]
    fn a_check_that_couldnt_run_proves_nothing() {
        let t = "tok";
        assert_eq!(
            dns_proof(Ok(vec!["verdyx-site-verification=tok".into()]), t),
            Proof::Found
        );
        assert!(matches!(dns_proof(Ok(vec![]), t), Proof::Missing(_)));
        assert!(matches!(
            dns_proof(Ok(vec!["verdyx-site-verification=other".into()]), t),
            Proof::Missing(_)
        ));
        assert!(matches!(
            dns_proof(Err("x".into()), t),
            Proof::Inconclusive(_)
        ));

        assert_eq!(http_proof(Ok((200, "tok\n".into())), t), Proof::Found);
        assert!(matches!(
            http_proof(Ok((200, "nope".into())), t),
            Proof::Missing(_)
        ));
        assert!(matches!(
            http_proof(Ok((200, "xtokx".into())), t),
            Proof::Missing(_)
        ));
        assert!(matches!(
            http_proof(Ok((404, String::new())), t),
            Proof::Missing(_)
        ));
        assert!(matches!(
            http_proof(Ok((302, String::new())), t),
            Proof::Missing(_)
        ));
        assert!(matches!(
            http_proof(Ok((503, String::new())), t),
            Proof::Inconclusive(_)
        ));
        assert!(matches!(
            http_proof(Err("timed out".into()), t),
            Proof::Inconclusive(_)
        ));
    }

    #[test]
    fn either_method_verifies_but_both_must_run_to_say_missing() {
        let miss = || Proof::Missing("m".into());
        let inc = || Proof::Inconclusive("i".into());
        assert_eq!(combine(Proof::Found, inc()), (Proof::Found, Some("dns")));
        assert_eq!(combine(inc(), Proof::Found), (Proof::Found, Some("http")));
        assert!(matches!(combine(miss(), inc()).0, Proof::Inconclusive(_)));
        assert!(matches!(combine(inc(), miss()).0, Proof::Inconclusive(_)));
        assert!(matches!(combine(miss(), miss()).0, Proof::Missing(_)));
    }

    #[test]
    fn only_a_definite_answer_or_a_month_without_one_moves_the_state() {
        let now = Utc::now();
        let recent = Some(now - chrono::Duration::days(2));
        let old = Some(now - chrono::Duration::days(31));
        let miss = Proof::Missing("m".into());
        let inc = Proof::Inconclusive("i".into());

        assert_eq!(
            next_status("pending", &Proof::Found, None, now),
            Some("verified")
        );
        assert_eq!(
            next_status("lapsed", &Proof::Found, old, now),
            Some("verified")
        );
        assert_eq!(next_status("verified", &Proof::Found, recent, now), None);
        assert_eq!(next_status("verified", &miss, recent, now), Some("lapsed"));
        assert_eq!(next_status("pending", &miss, None, now), None);
        assert_eq!(next_status("verified", &inc, recent, now), None);
        assert_eq!(next_status("verified", &inc, old, now), Some("lapsed"));
        assert_eq!(next_status("pending", &inc, None, now), None);
    }

    #[test]
    fn tokens_are_long_and_different() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }

    /// Needs `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn assets_against_a_database() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        let owner = Uuid::new_v4();
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO assets (id, owner_id, created_by, domain, token, status, method, verified_at)
             VALUES ($1, $2, $2, 'example.com', 'tok', 'verified', 'dns', NOW() - INTERVAL '40 days')",
        )
        .bind(id)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
        // The same domain for another owner is a separate asset.
        let other = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO assets (id, owner_id, created_by, domain, token) VALUES ($1, $2, $2, 'example.com', 'x')",
        )
        .bind(Uuid::new_v4())
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
        // But not twice for one owner.
        assert!(sqlx::query(
            "INSERT INTO assets (id, owner_id, created_by, domain, token) VALUES ($1, $2, $2, 'example.com', 'y')",
        )
        .bind(Uuid::new_v4())
        .bind(owner)
        .execute(&pool)
        .await
        .is_err());

        let row = fetch(&pool, id).await.unwrap().unwrap();
        // Inconclusive for over a month: it lapses, and keeps its method.
        let changed = save_check(&pool, &row, &Proof::Inconclusive("down".into()), None)
            .await
            .unwrap();
        assert_eq!(changed, Some("lapsed"));
        let row = fetch(&pool, id).await.unwrap().unwrap();
        assert_eq!(row.status, "lapsed");
        assert_eq!(row.method.as_deref(), Some("dns"));
        assert_eq!(row.last_check_result.as_deref(), Some("inconclusive"));

        // Found again: verified, with a fresh date and the new method.
        let changed = save_check(&pool, &row, &Proof::Found, Some("http"))
            .await
            .unwrap();
        assert_eq!(changed, Some("verified"));
        let row = fetch(&pool, id).await.unwrap().unwrap();
        assert_eq!(row.status, "verified");
        assert_eq!(row.method.as_deref(), Some("http"));
        assert!(row.verified_at.unwrap() > Utc::now() - chrono::Duration::minutes(1));
        assert_eq!(row.last_check_detail, None);

        sqlx::query("DELETE FROM assets WHERE owner_id = ANY($1)")
            .bind(vec![owner, other])
            .execute(&pool)
            .await
            .unwrap();
    }
}
