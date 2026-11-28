//! The status page's routes: `GET /status` for everyone, and the
//! administrator's routes that post and update incidents
//! ([`crate::services::status`]).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::middleware::auth::Claims;
use crate::services::{audit, status};
use crate::AppState;

type ApiError = (StatusCode, Json<Value>);
type ApiResult<T> = Result<T, ApiError>;

fn err(code: StatusCode, message: &str) -> ApiError {
    (
        code,
        Json(json!({ "error": message, "status": code.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("status query failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

/// The public page is read often and changes once a minute.
const CACHE_FOR: Duration = Duration::from_secs(30);
static CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

fn forget_cached() {
    if let Ok(mut c) = CACHE.lock() {
        *c = None;
    }
}

/// `GET /status`: components, 90 days of uptime, and incidents. No sign-in.
pub async fn public_status(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    if let Ok(c) = CACHE.lock() {
        if let Some((at, v)) = c.as_ref() {
            if at.elapsed() < CACHE_FOR {
                return Ok(Json(v.clone()));
            }
        }
    }
    let v = status::summary(state.db.pool(), Utc::now())
        .await
        .map_err(db_err)?;
    if let Ok(mut c) = CACHE.lock() {
        *c = Some((Instant::now(), v.clone()));
    }
    Ok(Json(v))
}

fn require_admin(claims: &Claims) -> ApiResult<()> {
    if claims.org_id.is_none() && (claims.is_admin || claims.role == "admin") {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "only Verdyx administrators can post incidents",
        ))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewIncident {
    pub title: String,
    pub impact: String,
    pub status: String,
    #[serde(default)]
    pub components: Vec<String>,
    pub message: String,
    /// When scheduled maintenance begins; now if left out.
    pub starts_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
pub struct NewUpdate {
    pub status: String,
    pub message: String,
}

fn check_message(message: &str) -> Result<(), &'static str> {
    let m = message.trim();
    if m.is_empty() {
        return Err("write a message for the update");
    }
    if m.chars().count() > 5000 {
        return Err("the message can be at most 5,000 characters");
    }
    Ok(())
}

pub fn check_incident(i: &NewIncident, now: DateTime<Utc>) -> Result<(), &'static str> {
    let title = i.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err("the title must be 1 to 200 characters");
    }
    if !status::IMPACTS.contains(&i.impact.as_str()) {
        return Err("impact must be minor, major or maintenance");
    }
    if !status::INCIDENT_STATUSES.contains(&i.status.as_str()) || i.status == "resolved" {
        return Err("status must be scheduled, investigating, identified or monitoring");
    }
    if i.status == "scheduled" {
        if i.impact != "maintenance" {
            return Err("only maintenance can be scheduled");
        }
        if !i.starts_at.is_some_and(|s| s > now) {
            return Err("scheduled maintenance needs a start time in the future");
        }
    }
    if i.components
        .iter()
        .any(|c| !status::component_ids().any(|id| id == c.as_str()))
    {
        return Err("unknown component");
    }
    check_message(&i.message)
}

pub fn check_update(u: &NewUpdate) -> Result<(), &'static str> {
    if !status::INCIDENT_STATUSES.contains(&u.status.as_str()) {
        return Err("status must be scheduled, investigating, identified, monitoring or resolved");
    }
    check_message(&u.message)
}

/// `GET /admin/status/incidents`: open incidents and those resolved in the
/// last 90 days.
pub async fn admin_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Json<Value>> {
    require_admin(&claims)?;
    let list = status::incidents(state.db.pool(), status::HISTORY_DAYS)
        .await
        .map_err(db_err)?;
    let components: Vec<Value> = status::COMPONENTS
        .iter()
        .map(|c| json!({ "id": c.id, "name": c.name }))
        .collect();
    Ok(Json(json!({
        "incidents": list.into_iter().map(|(_, j)| j).collect::<Vec<_>>(),
        "components": components,
    })))
}

/// `POST /admin/status/incidents`: post an incident or scheduled maintenance,
/// with its first update.
pub async fn admin_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(body): Json<NewIncident>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    require_admin(&claims)?;
    check_incident(&body, Utc::now()).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let pool = state.db.pool();
    let mut tx = pool.begin().await.map_err(db_err)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO status_incidents (title, impact, status, components, starts_at, created_by)
         VALUES ($1, $2, $3, $4, COALESCE($5, NOW()), $6) RETURNING id",
    )
    .bind(body.title.trim())
    .bind(&body.impact)
    .bind(&body.status)
    .bind(&body.components)
    .bind(body.starts_at)
    .bind(claims.sub)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO status_incident_updates (incident_id, status, message, created_by)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(&body.status)
    .bind(body.message.trim())
    .bind(claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    forget_cached();
    audit::Event::by(&claims, "status.incident_posted")
        .target("incident", id)
        .detail("title", body.title.trim())
        .detail("impact", body.impact.clone())
        .detail("status", body.status.clone())
        .record(pool)
        .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

/// `POST /admin/status/incidents/{id}/updates`: a new update. Resolving it
/// sets when it ended; a later update reopens it.
pub async fn admin_update(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
    Json(body): Json<NewUpdate>,
) -> ApiResult<Json<Value>> {
    require_admin(&claims)?;
    check_update(&body).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let pool = state.db.pool();
    let mut tx = pool.begin().await.map_err(db_err)?;
    let updated = sqlx::query(
        "UPDATE status_incidents
         SET status = $2,
             resolved_at = CASE WHEN $2 = 'resolved' THEN COALESCE(resolved_at, NOW()) END
         WHERE id = $1",
    )
    .bind(id)
    .bind(&body.status)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if updated.rows_affected() == 0 {
        return Err(err(StatusCode::NOT_FOUND, "incident not found"));
    }
    sqlx::query(
        "INSERT INTO status_incident_updates (incident_id, status, message, created_by)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(&body.status)
    .bind(body.message.trim())
    .bind(claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    forget_cached();
    audit::Event::by(&claims, "status.incident_updated")
        .target("incident", id)
        .detail("status", body.status.clone())
        .record(pool)
        .await;
    Ok(Json(json!({ "id": id, "status": body.status })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incident(patch: Value) -> NewIncident {
        let mut base = json!({
            "title": "Scans are slow",
            "impact": "minor",
            "status": "investigating",
            "components": ["scanning"],
            "message": "We're looking into it.",
        });
        for (k, v) in patch.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn incidents_are_checked_before_saving() {
        let now: DateTime<Utc> = "2026-11-28T12:00:00Z".parse().unwrap();
        assert!(check_incident(&incident(json!({})), now).is_ok());
        let bad = |p: Value| check_incident(&incident(p), now).is_err();
        assert!(bad(json!({ "title": "  " })));
        assert!(bad(json!({ "title": "x".repeat(201) })));
        assert!(bad(json!({ "impact": "catastrophic" })));
        assert!(bad(json!({ "status": "resolved" })));
        assert!(bad(json!({ "components": ["website"] })));
        assert!(bad(json!({ "message": "" })));
        // Only maintenance can be scheduled, and only for later.
        assert!(bad(json!({ "status": "scheduled" })));
        assert!(bad(
            json!({ "status": "scheduled", "impact": "maintenance" })
        ));
        assert!(bad(
            json!({ "status": "scheduled", "impact": "maintenance", "startsAt": "2026-11-28T11:00:00Z" })
        ));
        assert!(!bad(
            json!({ "status": "scheduled", "impact": "maintenance", "startsAt": "2026-11-29T02:00:00Z" })
        ));
        // Platform-wide: no components.
        assert!(!bad(json!({ "components": [] })));

        let up = |s: &str, m: &str| {
            check_update(&NewUpdate {
                status: s.into(),
                message: m.into(),
            })
        };
        assert!(up("resolved", "Fixed.").is_ok());
        assert!(up("done", "Fixed.").is_err());
        assert!(up("monitoring", " ").is_err());
    }
}
