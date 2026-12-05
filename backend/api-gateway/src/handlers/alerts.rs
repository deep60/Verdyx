//! Alerts: an inbox for monitoring runs that found something, and per-owner
//! rules for what counts. See docs/design/alerts.md.
//!
//! - `GET /alerts?teamId=&unread=true`
//! - `POST /alerts/{id}/read`, `POST /alerts/read-all`
//! - `GET /alerts/rules?teamId=`, `PUT /alerts/rules`

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::middleware::auth::Claims;
use crate::services::alert_email::{self, MODES};
use crate::services::audit;
use crate::services::mailer::Mailer;
use crate::AppState;

/// Alerts kept per owner; older ones are removed as new ones arrive.
pub const KEEP_ALERTS: i64 = 500;
const LIST_LIMIT: i64 = 200;
/// Lowest first, so a higher index is more severe.
pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("alerts request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

pub fn severity_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(0)
}

// ─── Rules ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Rules {
    pub new_subdomains: bool,
    pub new_issues: bool,
    pub reopened: bool,
    pub min_severity: String,
    /// A provider or outside host the domain never used before.
    pub new_third_parties: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            new_subdomains: true,
            new_issues: true,
            reopened: true,
            min_severity: "info".to_string(),
            new_third_parties: true,
        }
    }
}

/// An issue in an alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, sqlx::FromRow)]
pub struct Item {
    pub id: Uuid,
    pub fingerprint: String,
    pub title: String,
    pub severity: String,
    /// `new` or `reopened`.
    pub reason: String,
}

/// What's left of a run's changes after the rules: the new subdomains and
/// the issues that still count. `None` when nothing is left.
pub fn apply_rules(
    rules: &Rules,
    subdomains: Vec<String>,
    items: Vec<Item>,
) -> Option<(Vec<String>, Vec<Item>)> {
    let subdomains = if rules.new_subdomains {
        subdomains
    } else {
        Vec::new()
    };
    let floor = severity_rank(&rules.min_severity);
    let items: Vec<Item> = items
        .into_iter()
        .filter(|i| match i.reason.as_str() {
            "new" => rules.new_issues,
            "reopened" => rules.reopened,
            _ => false,
        })
        .filter(|i| severity_rank(&i.severity) >= floor)
        .collect();
    if subdomains.is_empty() && items.is_empty() {
        None
    } else {
        Some((subdomains, items))
    }
}

/// A run's new third parties, if the rules want them.
pub fn third_parties_for(rules: &Rules, third_parties: Vec<Value>) -> Vec<Value> {
    if rules.new_third_parties {
        third_parties
    } else {
        Vec::new()
    }
}

/// The most severe of the issues, if any.
pub fn top_severity(items: &[Item]) -> Option<&'static str> {
    items
        .iter()
        .map(|i| severity_rank(&i.severity))
        .max()
        .map(|r| SEVERITIES[r])
}

pub async fn rules_for(pool: &sqlx::PgPool, owner: Uuid) -> Result<Rules, sqlx::Error> {
    let r: Option<Rules> = sqlx::query_as(
        "SELECT new_subdomains, new_issues, reopened, min_severity, new_third_parties
         FROM alert_rules WHERE owner_id = $1",
    )
    .bind(owner)
    .fetch_optional(pool)
    .await?;
    Ok(r.unwrap_or_default())
}

// ─── Recording an alert ───────────────────────────────────────────────────

/// The issues behind a run's changes: the new ones (by fingerprint) and the
/// ones this run reopened.
pub async fn items_for_run(
    pool: &sqlx::PgPool,
    owner: Uuid,
    scan: Uuid,
    new_fingerprints: &[String],
) -> Result<Vec<Item>, sqlx::Error> {
    let mut items: Vec<Item> = sqlx::query_as(
        "SELECT id, fingerprint, title, severity, 'new' AS reason
         FROM findings WHERE owner_id = $1 AND fingerprint = ANY($2)
         ORDER BY fingerprint",
    )
    .bind(owner)
    .bind(new_fingerprints)
    .fetch_all(pool)
    .await?;
    let reopened: Vec<Item> = sqlx::query_as(
        "SELECT f.id, f.fingerprint, f.title, f.severity, 'reopened' AS reason
         FROM findings f JOIN scan_runs r ON r.id = $2
         WHERE f.owner_id = $1 AND f.last_scan_id = $2
           AND EXISTS (SELECT 1 FROM finding_events e
                       WHERE e.finding_id = f.id AND e.kind = 'seen_again'
                         AND e.to_status = 'reopened' AND e.created_at >= r.started_at)
         ORDER BY f.fingerprint",
    )
    .bind(owner)
    .bind(scan)
    .fetch_all(pool)
    .await?;
    for r in reopened {
        if !items.iter().any(|i| i.id == r.id) {
            items.push(r);
        }
    }
    Ok(items)
}

pub struct NewAlert<'a> {
    pub owner: Uuid,
    pub team: Option<Uuid>,
    pub asset: Option<Uuid>,
    pub scan: Uuid,
    pub domain: &'a str,
    pub subdomains: Vec<String>,
    pub items: Vec<Item>,
    pub not_compared: Vec<String>,
    /// `[{kind, name, label, type, via}]` from asset relationships.
    pub third_parties: Vec<Value>,
}

/// Saves an alert and keeps only the newest [`KEEP_ALERTS`] for its owner.
pub async fn record(pool: &sqlx::PgPool, a: &NewAlert<'_>) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO alerts (id, owner_id, organization_id, asset_id, scan_id, domain,
                             new_subdomains, findings, not_compared, top_severity,
                             new_third_parties)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(id)
    .bind(a.owner)
    .bind(a.team)
    .bind(a.asset)
    .bind(a.scan)
    .bind(a.domain)
    .bind(json!(a.subdomains))
    .bind(json!(a.items))
    .bind(json!(a.not_compared))
    .bind(top_severity(&a.items))
    .bind(json!(a.third_parties))
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM alerts WHERE owner_id = $1 AND id NOT IN
           (SELECT id FROM alerts WHERE owner_id = $1 ORDER BY created_at DESC LIMIT $2)",
    )
    .bind(a.owner)
    .bind(KEEP_ALERTS)
    .execute(pool)
    .await?;
    alert_email::enqueue(pool, id, a.owner, a.team).await?;
    Ok(id)
}

// ─── Handlers ─────────────────────────────────────────────────────────────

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

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    organization_id: Option<Uuid>,
    team_name: Option<String>,
    asset_id: Option<Uuid>,
    scan_id: Option<Uuid>,
    domain: String,
    new_subdomains: Value,
    findings: Value,
    not_compared: Value,
    new_third_parties: Value,
    top_severity: Option<String>,
    read_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

fn row_json(r: &Row) -> Value {
    json!({
        "id": r.id, "teamId": r.organization_id, "teamName": r.team_name,
        "assetId": r.asset_id, "scanId": r.scan_id, "domain": r.domain,
        "newSubdomains": r.new_subdomains, "findings": r.findings,
        "notCompared": r.not_compared, "newThirdParties": r.new_third_parties,
        "topSeverity": r.top_severity,
        "read": r.read_at.is_some(), "readAt": r.read_at, "createdAt": r.created_at,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub team_id: Option<Uuid>,
    pub unread: Option<bool>,
}

/// `GET /alerts`
pub async fn list(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, q.team_id).await?;
    let pool = state.db.pool();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, a.organization_id, o.name AS team_name, a.asset_id, a.scan_id, a.domain,
                a.new_subdomains, a.findings, a.not_compared, a.new_third_parties,
                a.top_severity, a.read_at,
                a.created_at
         FROM alerts a LEFT JOIN organizations o ON o.id = a.organization_id
         WHERE a.owner_id = $1 AND (NOT $2 OR a.read_at IS NULL)
         ORDER BY a.created_at DESC LIMIT $3",
    )
    .bind(owner)
    .bind(q.unread.unwrap_or(false))
    .bind(LIST_LIMIT)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let unread: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE owner_id = $1 AND read_at IS NULL")
            .bind(owner)
            .fetch_one(pool)
            .await
            .map_err(db_err)?;
    Ok(Json(json!({
        "alerts": rows.iter().map(row_json).collect::<Vec<_>>(),
        "unread": unread,
        "yourRole": role,
    })))
}

/// `POST /alerts/{id}/read`
pub async fn mark_read(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let pool = state.db.pool();
    let not_found = || err(StatusCode::NOT_FOUND, "alert not found");
    let (owner, team): (Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT owner_id, organization_id FROM alerts WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
            .ok_or_else(not_found)?;
    match team {
        None if owner == claims.sub => {}
        None => return Err(not_found()),
        Some(t) => {
            member_role(pool, t, claims.sub)
                .await
                .map_err(db_err)?
                .ok_or_else(not_found)?;
        }
    }
    sqlx::query(
        "UPDATE alerts SET read_at = NOW(), read_by = $2 WHERE id = $1 AND read_at IS NULL",
    )
    .bind(id)
    .bind(claims.sub)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadAllRequest {
    pub team_id: Option<Uuid>,
}

/// `POST /alerts/read-all`
pub async fn read_all(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<ReadAllRequest>,
) -> Result<Json<Value>, ApiError> {
    let (owner, _) = scope(&state, &claims, req.team_id).await?;
    let done = sqlx::query(
        "UPDATE alerts SET read_at = NOW(), read_by = $2 WHERE owner_id = $1 AND read_at IS NULL",
    )
    .bind(owner)
    .bind(claims.sub)
    .execute(state.db.pool())
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "marked": done.rows_affected() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesQuery {
    pub team_id: Option<Uuid>,
}

/// `GET /alerts/rules`
pub async fn get_rules(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<RulesQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, q.team_id).await?;
    let rules = rules_for(state.db.pool(), owner).await.map_err(db_err)?;
    Ok(Json(json!({
        "rules": rules,
        "canEdit": can_edit_rules(&role),
        "severities": SEVERITIES,
    })))
}

pub fn can_edit_rules(role: &str) -> bool {
    role == "owner" || role == "admin"
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesRequest {
    pub team_id: Option<Uuid>,
    pub new_subdomains: bool,
    pub new_issues: bool,
    pub reopened: bool,
    pub min_severity: String,
    /// Older clients don't send it; they leave it on.
    #[serde(default = "on")]
    pub new_third_parties: bool,
}

fn on() -> bool {
    true
}

/// `PUT /alerts/rules`
pub async fn put_rules(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<RulesRequest>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, req.team_id).await?;
    if !can_edit_rules(&role) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "only team owners and admins can change alert rules",
        ));
    }
    if !SEVERITIES.contains(&req.min_severity.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "minSeverity must be info, low, medium, high or critical",
        ));
    }
    let pool = state.db.pool();
    sqlx::query(
        "INSERT INTO alert_rules (owner_id, organization_id, new_subdomains, new_issues, reopened,
                                  min_severity, updated_by, updated_at, new_third_parties)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), $8)
         ON CONFLICT (owner_id) DO UPDATE SET
           new_subdomains = EXCLUDED.new_subdomains, new_issues = EXCLUDED.new_issues,
           reopened = EXCLUDED.reopened, min_severity = EXCLUDED.min_severity,
           new_third_parties = EXCLUDED.new_third_parties,
           updated_by = EXCLUDED.updated_by, updated_at = NOW()",
    )
    .bind(owner)
    .bind(req.team_id)
    .bind(req.new_subdomains)
    .bind(req.new_issues)
    .bind(req.reopened)
    .bind(&req.min_severity)
    .bind(claims.sub)
    .bind(req.new_third_parties)
    .execute(pool)
    .await
    .map_err(db_err)?;
    let rules = rules_for(pool, owner).await.map_err(db_err)?;
    let mut event = audit::Event::by(&claims, "alerts.rules_changed").detail("rules", json!(rules));
    if let Some(t) = req.team_id {
        event = event.team(t);
    }
    event.record(pool).await;
    Ok(Json(
        json!({ "rules": rules, "canEdit": true, "severities": SEVERITIES }),
    ))
}

// ─── Email settings ───────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct EmailRow {
    mode: String,
    digest_hour: i32,
    quiet_start: Option<i32>,
    quiet_end: Option<i32>,
    timezone: String,
    last_sent_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

async fn email_json(pool: &sqlx::PgPool, user: Uuid) -> Result<Value, sqlx::Error> {
    let row: Option<EmailRow> = sqlx::query_as(
        "SELECT mode, digest_hour, quiet_start, quiet_end, timezone, last_sent_at, last_error
         FROM alert_email_settings WHERE user_id = $1",
    )
    .bind(user)
    .fetch_optional(pool)
    .await?;
    let address: Option<(String, Option<bool>)> =
        sqlx::query_as("SELECT email, is_verified FROM users WHERE id = $1")
            .bind(user)
            .fetch_optional(pool)
            .await?;
    let r = row.unwrap_or(EmailRow {
        mode: "daily".into(),
        digest_hour: 8,
        quiet_start: None,
        quiet_end: None,
        timezone: "UTC".into(),
        last_sent_at: None,
        last_error: None,
    });
    Ok(json!({
        "settings": {
            "mode": r.mode, "digestHour": r.digest_hour,
            "quietStart": r.quiet_start, "quietEnd": r.quiet_end, "timezone": r.timezone,
        },
        "address": address.as_ref().map(|a| a.0.clone()),
        "addressVerified": address.and_then(|a| a.1).unwrap_or(false),
        "emailAvailable": Mailer::available(),
        "lastSentAt": r.last_sent_at,
        "lastError": r.last_error,
    }))
}

/// `GET /alerts/email`: the caller's alert email settings.
pub async fn get_email(
    State(state): State<AppState>,
    claims: Claims,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        email_json(state.db.pool(), claims.sub)
            .await
            .map_err(db_err)?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailRequest {
    pub mode: String,
    pub digest_hour: i32,
    pub quiet_start: Option<i32>,
    pub quiet_end: Option<i32>,
    pub timezone: String,
}

/// What's wrong with requested email settings, if anything.
pub fn email_problem(r: &EmailRequest) -> Option<&'static str> {
    let hour = |h: i32| (0..=23).contains(&h);
    if !MODES.contains(&r.mode.as_str()) {
        return Some("mode must be off, instant or daily");
    }
    if !hour(r.digest_hour) {
        return Some("digestHour must be 0 to 23");
    }
    match (r.quiet_start, r.quiet_end) {
        (None, None) => {}
        (Some(s), Some(e)) if hour(s) && hour(e) => {}
        _ => return Some("quietStart and quietEnd must both be set, 0 to 23, or both empty"),
    }
    if alert_email::parse_tz(&r.timezone).is_none() {
        return Some("timezone must be an IANA name such as Europe/Berlin");
    }
    None
}

/// `PUT /alerts/email`
pub async fn put_email(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<EmailRequest>,
) -> Result<Json<Value>, ApiError> {
    if let Some(problem) = email_problem(&req) {
        return Err(err(StatusCode::BAD_REQUEST, problem));
    }
    let pool = state.db.pool();
    sqlx::query(
        "INSERT INTO alert_email_settings (user_id, mode, digest_hour, quiet_start, quiet_end,
                                           timezone, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW())
         ON CONFLICT (user_id) DO UPDATE SET
           mode = EXCLUDED.mode, digest_hour = EXCLUDED.digest_hour,
           quiet_start = EXCLUDED.quiet_start, quiet_end = EXCLUDED.quiet_end,
           timezone = EXCLUDED.timezone, failures = 0, next_try_at = NULL,
           last_error = NULL, updated_at = NOW()",
    )
    .bind(claims.sub)
    .bind(&req.mode)
    .bind(req.digest_hour)
    .bind(req.quiet_start)
    .bind(req.quiet_end)
    .bind(&req.timezone)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if req.mode == "off" {
        sqlx::query("DELETE FROM alert_email_queue WHERE user_id = $1")
            .bind(claims.sub)
            .execute(pool)
            .await
            .map_err(db_err)?;
    }
    audit::Event::by(&claims, "alerts.email_changed")
        .detail("mode", req.mode.clone())
        .record(pool)
        .await;
    Ok(Json(email_json(pool, claims.sub).await.map_err(db_err)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(reason: &str, severity: &str) -> Item {
        Item {
            id: Uuid::new_v4(),
            fingerprint: format!("{reason}:{severity}"),
            title: format!("{severity} issue"),
            severity: severity.to_string(),
            reason: reason.to_string(),
        }
    }

    #[test]
    fn by_default_everything_counts() {
        let (subs, items) = apply_rules(
            &Rules::default(),
            vec!["new.example.com".into()],
            vec![item("new", "info"), item("reopened", "low")],
        )
        .expect("an alert");
        assert_eq!(subs, vec!["new.example.com".to_string()]);
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn third_parties_follow_their_rule() {
        let list = vec![json!({"name": "heroku"})];
        assert_eq!(third_parties_for(&Rules::default(), list.clone()), list);
        let off = Rules {
            new_third_parties: false,
            ..Rules::default()
        };
        assert!(third_parties_for(&off, list).is_empty());
    }

    #[test]
    fn severity_floor_applies_to_issues_not_subdomains() {
        let rules = Rules {
            min_severity: "high".into(),
            ..Rules::default()
        };
        let (subs, items) = apply_rules(
            &rules,
            vec!["new.example.com".into()],
            vec![
                item("new", "medium"),
                item("new", "critical"),
                item("reopened", "high"),
            ],
        )
        .expect("an alert");
        assert_eq!(subs.len(), 1, "subdomains have no severity");
        assert_eq!(
            items
                .iter()
                .map(|i| i.severity.as_str())
                .collect::<Vec<_>>(),
            vec!["critical", "high"]
        );
        assert_eq!(top_severity(&items), Some("critical"));
    }

    #[test]
    fn turned_off_kinds_are_dropped_and_nothing_left_means_no_alert() {
        let rules = Rules {
            new_subdomains: false,
            reopened: false,
            ..Rules::default()
        };
        assert_eq!(
            apply_rules(
                &rules,
                vec!["a.example.com".into()],
                vec![item("reopened", "critical")]
            ),
            None
        );
        let (_, items) = apply_rules(
            &rules,
            vec![],
            vec![item("new", "low"), item("reopened", "high")],
        )
        .expect("the new issue still counts");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].reason, "new");
        assert_eq!(top_severity(&[]), None);
    }

    #[test]
    fn email_settings_are_checked() {
        let ok = EmailRequest {
            mode: "instant".into(),
            digest_hour: 8,
            quiet_start: Some(22),
            quiet_end: Some(7),
            timezone: "Europe/Berlin".into(),
        };
        assert_eq!(email_problem(&ok), None);
        let bad = |f: fn(&mut EmailRequest)| {
            let mut r = EmailRequest {
                mode: ok.mode.clone(),
                timezone: ok.timezone.clone(),
                ..ok
            };
            f(&mut r);
            email_problem(&r)
        };
        assert!(bad(|r| r.mode = "weekly".into()).is_some());
        assert!(bad(|r| r.digest_hour = 24).is_some());
        assert!(bad(|r| r.quiet_end = None).is_some(), "both or neither");
        assert!(bad(|r| r.timezone = "Mars/Olympus".into()).is_some());
        assert_eq!(
            bad(|r| {
                r.quiet_start = None;
                r.quiet_end = None;
            }),
            None
        );
    }

    #[test]
    fn only_owners_and_admins_edit_rules() {
        assert!(can_edit_rules("owner"));
        assert!(can_edit_rules("admin"));
        assert!(!can_edit_rules("member"));
        assert!(!can_edit_rules("viewer"));
    }

    /// Needs a Postgres with the migrations applied: set
    /// `API_GATEWAY_DATABASE_URL`. Skipped otherwise.
    #[tokio::test]
    async fn alerts_against_a_database() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.expect("connect");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");
        let owner = Uuid::new_v4();

        // Defaults until rules are saved.
        assert_eq!(rules_for(&pool, owner).await.unwrap(), Rules::default());

        let scan = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO scan_runs (id, owner_id, created_by, root_domain, target_url,
                                    scanner_version, status, started_at)
             VALUES ($1, $2, $2, 'example.com', 'https://example.com/', 'v', 'complete',
                     NOW() - INTERVAL '1 minute')",
        )
        .bind(scan)
        .bind(owner)
        .execute(&pool)
        .await
        .expect("insert run");
        let finding = |fp: &'static str, severity: &'static str, status: &'static str| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO findings (id, owner_id, created_by, kind, fingerprint, root_domain,
                                           asset, title, severity, confidence, status, evidence,
                                           recheck, last_scan_id)
                     VALUES ($1, $2, $2, 'subdomain_takeover', $3, 'example.com', $3, $3, $4,
                             'high', $5, '{}', '{}', $6)",
                )
                .bind(id)
                .bind(owner)
                .bind(fp)
                .bind(severity)
                .bind(status)
                .bind(scan)
                .execute(&pool)
                .await
                .expect("insert finding");
                id
            }
        };
        let _new = finding("takeover:new.example.com", "high", "new").await;
        let back = finding("takeover:back.example.com", "critical", "reopened").await;
        // Reopened earlier, before this run: not this run's doing.
        let earlier = finding("takeover:earlier.example.com", "low", "reopened").await;
        for (id, when) in [(back, "NOW()"), (earlier, "NOW() - INTERVAL '1 day'")] {
            sqlx::query(&format!(
                "INSERT INTO finding_events (id, finding_id, kind, from_status, to_status, created_at)
                 VALUES ($1, $2, 'seen_again', 'resolved', 'reopened', {when})"
            ))
            .bind(Uuid::new_v4())
            .bind(id)
            .execute(&pool)
            .await
            .expect("insert event");
        }

        let items = items_for_run(
            &pool,
            owner,
            scan,
            &["takeover:new.example.com".to_string()],
        )
        .await
        .expect("items");
        let got: Vec<(&str, &str)> = items
            .iter()
            .map(|i| (i.fingerprint.as_str(), i.reason.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("takeover:new.example.com", "new"),
                ("takeover:back.example.com", "reopened"),
            ]
        );

        // Saved alerts carry the top severity, and only the newest are kept.
        let alert = NewAlert {
            owner,
            team: None,
            asset: None,
            scan,
            domain: "example.com",
            subdomains: vec!["new.example.com".into()],
            items,
            not_compared: vec![],
            third_parties: vec![],
        };
        let first = record(&pool, &alert).await.expect("record");
        let top: Option<String> =
            sqlx::query_scalar("SELECT top_severity FROM alerts WHERE id = $1")
                .bind(first)
                .fetch_one(&pool)
                .await
                .expect("read");
        assert_eq!(top.as_deref(), Some("critical"));
        sqlx::query(
            "INSERT INTO alerts (id, owner_id, domain, created_at)
             SELECT gen_random_uuid(), $1, 'example.com', NOW() + make_interval(secs => g)
             FROM generate_series(1, $2::INT) g",
        )
        .bind(owner)
        .bind(KEEP_ALERTS as i32)
        .execute(&pool)
        .await
        .expect("fill");
        record(&pool, &alert).await.expect("record again");
        let (count, first_left): (i64, bool) =
            sqlx::query_as("SELECT COUNT(*), BOOL_OR(id = $2) FROM alerts WHERE owner_id = $1")
                .bind(owner)
                .bind(first)
                .fetch_one(&pool)
                .await
                .expect("count");
        assert_eq!(count, KEEP_ALERTS);
        assert!(!first_left, "the oldest alert was removed");

        for q in [
            "DELETE FROM alerts WHERE owner_id = $1",
            "DELETE FROM findings WHERE owner_id = $1",
            "DELETE FROM scan_runs WHERE owner_id = $1",
        ] {
            sqlx::query(q)
                .bind(owner)
                .execute(&pool)
                .await
                .expect("clean up");
        }
    }
}
