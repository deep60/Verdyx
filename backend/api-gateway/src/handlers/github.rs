//! The GitHub Issues connection: where an owner's findings become issues.
//! See `docs/design/github-issues.md`; the syncing is in
//! [`crate::services::github_issues`].
//!
//! - `GET /integrations/github?teamId=`
//! - `PUT /integrations/github`
//! - `DELETE /integrations/github?teamId=`
//!
//! A person manages their own; for a team, owners and admins do, and any
//! member can see it. The token is checked against the repository before
//! it's saved, stored sealed, and never returned.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::alerts::SEVERITIES;
use crate::handlers::organization::{can_manage, member_role};
use crate::middleware::auth::Claims;
use crate::services::github_issues::{self, check_access, check_repo, token_ok, GhError};
use crate::services::{audit, siem::CredentialKey};
use crate::AppState;

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("github connection request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

fn key(state: &AppState) -> CredentialKey {
    CredentialKey::from_config(&state.config.security.jwt_secret)
}

/// The owner (the person, or the team) and the caller's role.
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
    repo: String,
    token_sealed: String,
    min_severity: String,
    enabled: bool,
    last_sync_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

async fn current(pool: &sqlx::PgPool, owner: Uuid) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(
        "SELECT repo, token_sealed, min_severity, enabled, last_sync_at, last_error
         FROM github_connections WHERE owner_id = $1",
    )
    .bind(owner)
    .fetch_optional(pool)
    .await
}

async fn view(pool: &sqlx::PgPool, owner: Uuid, can_edit: bool) -> Result<Value, sqlx::Error> {
    let connection = match current(pool, owner).await? {
        None => Value::Null,
        Some(r) => {
            let open: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM finding_issues i JOIN findings f ON f.id = i.finding_id
                 WHERE f.owner_id = $1 AND i.repo = $2 AND i.state = 'open'",
            )
            .bind(owner)
            .bind(&r.repo)
            .fetch_one(pool)
            .await?;
            json!({
                "repo": r.repo,
                "repoUrl": format!("https://github.com/{}", r.repo),
                "minSeverity": r.min_severity,
                "enabled": r.enabled,
                "lastSyncAt": r.last_sync_at,
                "lastError": r.last_error,
                "openIssues": open,
            })
        }
    };
    Ok(json!({
        "connection": connection,
        "canEdit": can_edit,
        "severities": SEVERITIES,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeQuery {
    pub team_id: Option<Uuid>,
}

/// `GET /integrations/github`
pub async fn get(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ScopeQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, q.team_id).await?;
    Ok(Json(
        view(state.db.pool(), owner, can_manage(&role))
            .await
            .map_err(db_err)?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub team_id: Option<Uuid>,
    pub repo: Option<String>,
    /// Only when connecting, or to replace the saved one.
    pub token: Option<String>,
    pub min_severity: Option<String>,
    pub enabled: Option<bool>,
}

/// `PUT /integrations/github`
pub async fn put(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<ConnectRequest>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, req.team_id).await?;
    if !can_manage(&role) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "only team owners and admins can change the GitHub connection",
        ));
    }
    let pool = state.db.pool();
    let existing = current(pool, owner).await.map_err(db_err)?;
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m);

    let repo = match (req.repo.as_deref(), &existing) {
        (Some(r), _) => check_repo(r).map_err(bad)?,
        (None, Some(e)) => e.repo.clone(),
        (None, None) => return Err(bad("repo is required")),
    };
    let min_severity = req
        .min_severity
        .clone()
        .or_else(|| existing.as_ref().map(|e| e.min_severity.clone()))
        .unwrap_or_else(|| "high".to_string());
    if !SEVERITIES.contains(&min_severity.as_str()) {
        return Err(bad(
            "minSeverity must be info, low, medium, high or critical",
        ));
    }
    let enabled = req.enabled.unwrap_or(true);
    let key = key(&state);
    let token = match req
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        Some(t) if token_ok(t) => t.to_string(),
        Some(_) => return Err(bad("that doesn't look like a GitHub token")),
        None => match &existing {
            Some(e) => key
                .open(&e.token_sealed)
                .ok_or_else(|| bad("the saved token can't be read any more; enter it again"))?,
            None => return Err(bad("a token is required to connect")),
        },
    };
    if enabled {
        match check_access(&github_issues::client(), github_issues::API, &token, &repo).await {
            Ok(()) => {}
            Err(GhError::Refused(m)) => return Err(bad(&m)),
            Err(GhError::Failed(m)) => {
                return Err(err(StatusCode::BAD_GATEWAY, &m));
            }
        }
    }

    sqlx::query(
        "INSERT INTO github_connections (owner_id, organization_id, repo, token_sealed,
                                         min_severity, enabled, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
         ON CONFLICT (owner_id) DO UPDATE SET
           repo = EXCLUDED.repo, token_sealed = EXCLUDED.token_sealed,
           min_severity = EXCLUDED.min_severity, enabled = EXCLUDED.enabled,
           updated_by = EXCLUDED.updated_by, updated_at = NOW(),
           next_sync_at = NOW(), last_error = NULL",
    )
    .bind(owner)
    .bind(req.team_id)
    .bind(&repo)
    .bind(key.seal(&token))
    .bind(&min_severity)
    .bind(enabled)
    .bind(claims.sub)
    .execute(pool)
    .await
    .map_err(db_err)?;

    let action = if existing.is_some() {
        "github.changed"
    } else {
        "github.connected"
    };
    let mut event = audit::Event::by(&claims, action)
        .detail("repo", repo.as_str())
        .detail("minSeverity", min_severity.as_str())
        .detail("enabled", enabled)
        .detail("tokenReplaced", req.token.is_some());
    if let Some(t) = req.team_id {
        event = event.team(t);
    }
    event.record(pool).await;
    Ok(Json(view(pool, owner, true).await.map_err(db_err)?))
}

/// `DELETE /integrations/github`. Issues already opened stay as they are.
pub async fn delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ScopeQuery>,
) -> Result<Json<Value>, ApiError> {
    let (owner, role) = scope(&state, &claims, q.team_id).await?;
    if !can_manage(&role) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "only team owners and admins can change the GitHub connection",
        ));
    }
    let pool = state.db.pool();
    let removed: Option<String> =
        sqlx::query_scalar("DELETE FROM github_connections WHERE owner_id = $1 RETURNING repo")
            .bind(owner)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?;
    if let Some(repo) = removed {
        let mut event = audit::Event::by(&claims, "github.disconnected").detail("repo", repo);
        if let Some(t) = q.team_id {
            event = event.team(t);
        }
        event.record(pool).await;
    }
    Ok(Json(view(pool, owner, true).await.map_err(db_err)?))
}
