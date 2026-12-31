use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::services::siem;
use crate::AppState;

/// A refusal with a reason the website can show.
type ApiError = (StatusCode, Json<serde_json::Value>);

fn bad(msg: impl Into<String>) -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg.into() })),
    )
}

fn internal(e: sqlx::Error) -> ApiError {
    tracing::error!("DB error in webhooks: {}", e);
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": "something went wrong" })),
    )
}

fn not_found() -> ApiError {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "no such destination" })),
    )
}

/// Webhook configuration
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Webhook {
    pub id: Uuid,
    pub user_id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub secret: Option<String>,
    pub is_active: bool,
    pub description: Option<String>,
    pub headers: Option<serde_json::Value>,
    pub retry_max_attempts: Option<i32>,
    pub retry_interval_seconds: Option<i32>,
    pub exponential_backoff: Option<bool>,
    pub last_triggered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// `webhook`, `splunk` or `sentinel`.
    pub kind: String,
    /// Destination settings (see `services::siem::validate`).
    pub config: serde_json::Value,
    /// Sealed; never sent back.
    #[serde(skip_serializing)]
    pub credential: Option<String>,
    pub has_credential: bool,
    /// Set for a team destination (Slack or Teams only): it gets the team's
    /// events, and only the team's owners and admins may change it.
    pub organization_id: Option<Uuid>,
}

/// Register webhook request
#[derive(Debug, Deserialize)]
pub struct RegisterWebhookRequest {
    pub url: String,
    pub events: Vec<String>,
    pub description: Option<String>,
    pub headers: Option<serde_json::Value>,
    /// `webhook` (default), `splunk` or `sentinel`.
    pub kind: Option<String>,
    pub config: Option<serde_json::Value>,
    /// The HEC token (Splunk) or the app's client key (Sentinel).
    pub credential: Option<String>,
    /// Make it a team destination (Slack or Teams; owners and admins only).
    pub team_id: Option<Uuid>,
}

/// Update webhook request
#[derive(Debug, Deserialize)]
pub struct UpdateWebhookRequest {
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub is_active: Option<bool>,
    pub description: Option<String>,
    pub headers: Option<serde_json::Value>,
    /// Replaces the settings when given.
    pub config: Option<serde_json::Value>,
    /// Replaces the stored credential when given and not empty.
    pub credential: Option<String>,
}

/// Webhook delivery log
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub status_code: Option<i16>,
    pub response_body: Option<String>,
    pub error_message: Option<String>,
    pub attempt_number: Option<i32>,
    pub triggered_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Webhook list query
#[derive(Debug, Deserialize)]
pub struct WebhookQuery {
    pub page: Option<u32>,
    pub limit: Option<u32>,
}

/// Webhook list response
#[derive(Debug, Serialize)]
pub struct WebhookListResponse {
    pub webhooks: Vec<Webhook>,
    pub total: i64,
    pub page: u32,
    pub limit: u32,
}

/// Delivery list response
#[derive(Debug, Serialize)]
pub struct DeliveryListResponse {
    pub deliveries: Vec<WebhookDelivery>,
    pub total: i64,
    pub page: u32,
    pub limit: u32,
}

/// Delivery query
#[derive(Debug, Deserialize)]
pub struct DeliveryQuery {
    pub page: Option<u32>,
    pub limit: Option<u32>,
}

/// Test webhook request
#[derive(Debug, Deserialize)]
pub struct TestWebhookRequest {
    pub event_type: String,
    pub sample_payload: Option<serde_json::Value>,
}

/// Available webhook events
#[derive(Debug, Serialize)]
pub struct WebhookEvent {
    pub name: String,
    pub description: String,
    pub category: String,
}

/// See `services::webhook_delivery::check_url`; hosts are checked again,
/// by resolved address, when a delivery connects.
fn is_safe_webhook_url(raw_url: &str) -> bool {
    crate::services::webhook_delivery::check_url(raw_url).is_ok()
}

/// Every event must be one that's delivered (or `*` for all).
fn events_ok(events: &[String]) -> bool {
    !events.is_empty()
        && events.len() <= 20
        && events.iter().all(|e| shared::webhooks::is_known_event(e))
}

/// The events a destination of `kind` may subscribe to: known ones, and no
/// audit log for Slack or Teams.
fn check_events(kind: &str, events: &[String]) -> Result<(), &'static str> {
    if !events_ok(events) {
        return Err("choose at least one event");
    }
    if shared::webhooks::is_chat_kind(kind) && !shared::webhooks::chat_events_ok(events) {
        return Err("Slack and Teams can't receive the audit log");
    }
    Ok(())
}

fn forbidden(msg: &str) -> ApiError {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": msg })),
    )
}

/// May `user` change, test or delete this destination? `team_role` is their
/// role in its team, if it has one and they're in it.
fn can_manage(w: &Webhook, user: Uuid, team_role: Option<&str>) -> bool {
    match w.organization_id {
        None => w.user_id == user,
        Some(_) => matches!(team_role, Some("owner" | "admin")),
    }
}

/// May `user` see this destination and its deliveries? Every member sees a
/// team's Slack and Teams channels; only owners and admins see its webhook,
/// Splunk and Sentinel destinations, which can carry the team's audit log.
fn can_view(w: &Webhook, user: Uuid, team_role: Option<&str>) -> bool {
    match w.organization_id {
        None => w.user_id == user,
        Some(_) if shared::webhooks::is_chat_kind(&w.kind) => team_role.is_some(),
        Some(_) => matches!(team_role, Some("owner" | "admin")),
    }
}

/// A Slack or Teams link checked, as (how it's shown, sealed for storage).
fn store_link(
    kind: &str,
    link: &str,
    key: &siem::CredentialKey,
) -> Result<(String, String), String> {
    let url = crate::services::chat::check_link(kind, link.trim())?;
    Ok((
        crate::services::chat::display_link(&url),
        key.seal(url.as_str()),
    ))
}

/// What the Test button sends: Slack and Teams get the plain test message,
/// never a realistic sample alert in a live channel.
fn test_event<'a>(kind: &str, requested: &'a str) -> &'a str {
    if shared::webhooks::is_chat_kind(kind) {
        shared::webhooks::TEST
    } else {
        requested
    }
}

/// A destination the caller can see, with their role in its team. `None`
/// when it doesn't exist or isn't theirs to see.
async fn visible(
    state: &AppState,
    id: Uuid,
    claims: &crate::middleware::auth::Claims,
) -> Result<Option<(Webhook, Option<String>)>, sqlx::Error> {
    let Some(w) = sqlx::query_as::<_, Webhook>("SELECT * FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_optional(state.db.pool())
        .await?
    else {
        return Ok(None);
    };
    let role = match w.organization_id {
        Some(org) => {
            crate::handlers::organization::member_role(state.db.pool(), org, claims).await?
        }
        None => None,
    };
    Ok(can_view(&w, claims.sub, role.as_deref()).then_some((w, role)))
}

/// Switches off the webhook, Splunk and Sentinel destinations a person added
/// for a team (`$1` team, `$2` person) when they leave it, are removed or
/// lose admin rights, so the team's audit log and scans stop going where they
/// chose. Owners still see them and can switch them back on. Slack and Teams
/// channels carry only alerts and keep working, as before.
pub const PAUSE_TEAM_DESTINATIONS_SQL: &str =
    "UPDATE webhooks SET is_active = FALSE, updated_at = NOW() \
     WHERE organization_id = $1 AND user_id = $2 AND kind NOT IN ('slack', 'teams')";

/// The same for every team (`$1` person), when they leave them all.
pub const PAUSE_ALL_TEAM_DESTINATIONS_SQL: &str =
    "UPDATE webhooks SET is_active = FALSE, updated_at = NOW() \
     WHERE user_id = $1 AND organization_id IS NOT NULL AND kind NOT IN ('slack', 'teams')";

/// Personal destinations, the Slack and Teams channels of every team the
/// user is in, and the other team destinations where they're owner or admin
/// (the same rule as [`can_view`]). `$2` is the teams locked for them.
const VISIBLE_SQL: &str = "(organization_id IS NULL AND user_id = $1) \
     OR organization_id IN (SELECT m.organization_id FROM organization_members m \
         WHERE m.user_id = $1 AND m.organization_id <> ALL($2) \
           AND (webhooks.kind IN ('slack', 'teams') OR m.role IN ('owner', 'admin')))";

// ─── Handlers ───

/// Create a webhook
pub async fn create_webhook(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Json(payload): Json<RegisterWebhookRequest>,
) -> Result<Json<Webhook>, ApiError> {
    let kind = payload.kind.as_deref().unwrap_or(siem::KIND_WEBHOOK);
    if !siem::is_kind(kind) {
        return Err(bad("unknown destination type"));
    }
    check_events(kind, &payload.events).map_err(bad)?;
    let credential = payload
        .credential
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if credential.is_some_and(|c| !siem::credential_ok(c)) {
        return Err(bad("that credential doesn't look right"));
    }
    let chat = shared::webhooks::is_chat_kind(kind);
    if let Some(team) = payload.team_id {
        let role = crate::handlers::organization::member_role(state.db.pool(), team, &claims)
            .await
            .map_err(internal)?;
        if !matches!(role.as_deref(), Some("owner" | "admin")) {
            return Err(forbidden(
                "only the team's owners and admins can add a team destination",
            ));
        }
    }
    let config = siem::validate(
        kind,
        &payload.url,
        payload.config.as_ref().unwrap_or(&serde_json::Value::Null),
        credential.is_some(),
    )
    .map_err(bad)?;
    let key = siem::CredentialKey::from_config(&state.config.security.jwt_secret);
    // Slack and Teams: the link is the secret. Store it sealed and keep only
    // how it's shown in `url`.
    let (url, sealed) = if chat {
        let (display, sealed) = store_link(kind, &payload.url, &key).map_err(bad)?;
        (display, Some(sealed))
    } else {
        let sealed = match kind {
            siem::KIND_WEBHOOK => None,
            _ => credential.map(|c| key.seal(c)),
        };
        (payload.url.clone(), sealed)
    };

    // Generate a random secret for HMAC signing
    let secret = format!(
        "whsec_{}",
        uuid::Uuid::new_v4().to_string().replace("-", "")
    );
    let webhook_id = Uuid::new_v4();
    let user_id = claims.sub;

    let webhook = sqlx::query_as::<_, Webhook>(
        "INSERT INTO webhooks (id, user_id, url, events, secret, description, headers, kind, config, credential, organization_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING *",
    )
    .bind(webhook_id)
    .bind(user_id)
    .bind(&url)
    .bind(&payload.events)
    .bind(if chat { None } else { Some(&secret) })
    .bind(&payload.description)
    .bind(if kind == siem::KIND_WEBHOOK {
        payload.headers.clone()
    } else {
        None
    })
    .bind(kind)
    .bind(&config)
    .bind(&sealed)
    .bind(payload.team_id)
    .fetch_one(state.db.pool())
    .await
    .map_err(internal)?;

    Ok(Json(webhook))
}

/// List user's webhooks
pub async fn list_webhooks(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Query(params): Query<WebhookQuery>,
) -> Result<Json<WebhookListResponse>, StatusCode> {
    let page = params.page.unwrap_or(1);
    let limit = params.limit.unwrap_or(20).min(100);
    let offset = (page.saturating_sub(1)) * limit;

    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM webhooks WHERE {VISIBLE_SQL}"
    ))
    .bind(claims.sub)
    .bind(&claims.locked_teams)
    .fetch_one(state.db.pool())
    .await
    .unwrap_or(0);

    let webhooks = sqlx::query_as::<_, Webhook>(&format!(
        "SELECT * FROM webhooks WHERE {VISIBLE_SQL} ORDER BY created_at DESC LIMIT $3 OFFSET $4"
    ))
    .bind(claims.sub)
    .bind(&claims.locked_teams)
    .bind(limit as i64)
    .bind(offset as i64)
    .fetch_all(state.db.pool())
    .await
    .map_err(|e| {
        tracing::error!("DB error listing webhooks: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(WebhookListResponse {
        webhooks,
        total,
        page,
        limit,
    }))
}

/// Get webhook by ID
pub async fn get_webhook(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Path(webhook_id): Path<Uuid>,
) -> Result<Json<Webhook>, StatusCode> {
    let (webhook, _) = visible(&state, webhook_id, &claims)
        .await
        .map_err(|e| {
            tracing::error!("DB error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(webhook))
}

/// Update webhook
pub async fn update_webhook(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Path(webhook_id): Path<Uuid>,
    Json(payload): Json<UpdateWebhookRequest>,
) -> Result<Json<Webhook>, ApiError> {
    let (current, role) = visible(&state, webhook_id, &claims)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    if !can_manage(&current, claims.sub, role.as_deref()) {
        return Err(forbidden(
            "only the team's owners and admins can change a team destination",
        ));
    }
    if let Some(ref events) = payload.events {
        check_events(&current.kind, events).map_err(bad)?;
    }
    let credential = payload
        .credential
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if credential.is_some_and(|c| !siem::credential_ok(c)) {
        return Err(bad("that credential doesn't look right"));
    }
    let key = siem::CredentialKey::from_config(&state.config.security.jwt_secret);
    let (new_url, config, sealed) = if shared::webhooks::is_chat_kind(&current.kind) {
        // A new link is checked and sealed again; without one the stored
        // link stays (the shown `url` isn't a link to check).
        match payload.url.as_deref() {
            Some(link) => {
                let (display, sealed) = store_link(&current.kind, link, &key).map_err(bad)?;
                (Some(display), serde_json::json!({}), Some(sealed))
            }
            None => (None, current.config.clone(), None),
        }
    } else {
        // Check the destination as it will be after the change.
        let url = payload.url.clone().unwrap_or_else(|| current.url.clone());
        let config = siem::validate(
            &current.kind,
            &url,
            payload.config.as_ref().unwrap_or(&current.config),
            credential.is_some() || current.has_credential,
        )
        .map_err(bad)?;
        let sealed = match current.kind.as_str() {
            siem::KIND_WEBHOOK => None,
            _ => credential.map(|c| key.seal(c)),
        };
        (payload.url.clone(), config, sealed)
    };

    // Build dynamic UPDATE query
    let webhook = sqlx::query_as::<_, Webhook>(
        "UPDATE webhooks SET
            url = COALESCE($2, url),
            events = COALESCE($3, events),
            is_active = COALESCE($4, is_active),
            description = COALESCE($5, description),
            headers = COALESCE($6, headers),
            config = $8,
            credential = COALESCE($9, credential),
            updated_at = NOW()
         WHERE id = $1 AND (user_id = $7 OR organization_id IS NOT NULL)
         RETURNING *",
    )
    .bind(webhook_id)
    .bind(&new_url)
    .bind(&payload.events)
    .bind(payload.is_active)
    .bind(&payload.description)
    .bind(if current.kind == siem::KIND_WEBHOOK {
        payload.headers.clone()
    } else {
        None
    })
    .bind(claims.sub)
    .bind(&config)
    .bind(&sealed)
    .fetch_optional(state.db.pool())
    .await
    .map_err(internal)?
    .ok_or_else(not_found)?;

    Ok(Json(webhook))
}

/// Delete webhook
pub async fn delete_webhook(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Path(webhook_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let (current, role) = visible(&state, webhook_id, &claims)
        .await
        .map_err(|e| {
            tracing::error!("DB error deleting webhook: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::NOT_FOUND)?;
    if !can_manage(&current, claims.sub, role.as_deref()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let result = sqlx::query("DELETE FROM webhooks WHERE id = $1")
        .bind(webhook_id)
        .execute(state.db.pool())
        .await
        .map_err(|e| {
            tracing::error!("DB error deleting webhook: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Test webhook by sending a sample event
pub async fn test_webhook(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Path(webhook_id): Path<Uuid>,
    Json(payload): Json<TestWebhookRequest>,
) -> Result<Json<WebhookDelivery>, StatusCode> {
    let (webhook, role) = visible(&state, webhook_id, &claims)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if !can_manage(&webhook, claims.sub, role.as_deref()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let chat = shared::webhooks::is_chat_kind(&webhook.kind);
    // Slack and Teams keep their link sealed; it's checked when sent.
    if !chat && !is_safe_webhook_url(&webhook.url) {
        return Err(StatusCode::BAD_REQUEST);
    }

    if payload.event_type == shared::webhooks::ALL
        || !shared::webhooks::is_known_event(&payload.event_type)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let event_type = test_event(&webhook.kind, &payload.event_type).to_string();
    let data = if chat {
        serde_json::json!({})
    } else {
        payload.sample_payload.unwrap_or(serde_json::json!({
            "test": true,
            "message": "This is a test delivery from Verdyx."
        }))
    };

    use crate::services::webhook_delivery as wd;
    let id = Uuid::new_v4();
    let now = chrono::Utc::now();
    let key = siem::CredentialKey::from_config(&state.config.security.jwt_secret);
    let target = wd::Target {
        url: webhook.url.clone(),
        secret: webhook.secret.clone(),
        headers: webhook.headers.clone(),
        kind: webhook.kind.clone(),
        config: webhook.config.clone(),
        credential: webhook.credential.as_deref().and_then(|c| key.open(c)),
        sentinel_login: None,
    };
    let result = wd::send(
        &wd::client(false),
        &target,
        id,
        &event_type,
        now,
        &data,
        &wd::web_url(),
    )
    .await;

    // Record delivery
    let delivery = sqlx::query_as::<_, WebhookDelivery>(
        "INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, status_code, response_body, error_message, attempt_number, triggered_at, completed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, NOW())
         RETURNING *"
    )
    .bind(id)
    .bind(webhook_id)
    .bind(&event_type)
    .bind(&data)
    .bind(if result.ok { "success" } else { "failed" })
    .bind(result.status_code)
    .bind(&result.response_body)
    .bind(&result.error)
    .bind(now)
    .fetch_one(state.db.pool())
    .await
    .map_err(|e| {
        tracing::error!("DB error recording delivery: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(delivery))
}

/// Get webhook deliveries
pub async fn get_webhook_deliveries(
    State(state): State<AppState>,
    claims: crate::middleware::auth::Claims,
    Path(webhook_id): Path<Uuid>,
    Query(params): Query<DeliveryQuery>,
) -> Result<Json<DeliveryListResponse>, StatusCode> {
    // Its owner, or anyone in its team, may read the log.
    if visible(&state, webhook_id, &claims)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }

    let page = params.page.unwrap_or(1);
    let limit = params.limit.unwrap_or(20).min(100);
    let offset = (page.saturating_sub(1)) * limit;

    // A personal destination also got events about teams' scans: leave out
    // the teams (`$2`) locked for this person.
    const NOT_LOCKED: &str = "NOT EXISTS (SELECT 1 FROM unnest($2::uuid[]) t
         WHERE t::text = payload->>'teamId'
            OR EXISTS (SELECT 1 FROM submissions s
                       WHERE s.id::text = payload->>'submissionId' AND s.organization_id = t))";
    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = $1 AND {NOT_LOCKED}"
    ))
    .bind(webhook_id)
    .bind(&claims.locked_teams)
    .fetch_one(state.db.pool())
    .await
    .unwrap_or(0);

    let deliveries = sqlx::query_as::<_, WebhookDelivery>(&format!(
        "SELECT * FROM webhook_deliveries WHERE webhook_id = $1 AND {NOT_LOCKED}
         ORDER BY triggered_at DESC LIMIT $3 OFFSET $4"
    ))
    .bind(webhook_id)
    .bind(&claims.locked_teams)
    .bind(limit as i64)
    .bind(offset as i64)
    .fetch_all(state.db.pool())
    .await
    .map_err(|e| {
        tracing::error!("DB error: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(DeliveryListResponse {
        deliveries,
        total,
        page,
        limit,
    }))
}

/// List available webhook events
pub async fn list_available_events(
    State(_state): State<AppState>,
) -> Result<Json<Vec<WebhookEvent>>, StatusCode> {
    Ok(Json(
        shared::webhooks::EVENTS
            .iter()
            .map(|(name, description)| WebhookEvent {
                name: (*name).into(),
                description: (*description).into(),
                category: name.split('.').next().unwrap_or("other").into(),
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_destinations_cant_take_the_audit_log() {
        let audit = vec!["audit.event".to_string()];
        assert_eq!(
            check_events("slack", &audit),
            Err("Slack and Teams can't receive the audit log")
        );
        assert!(check_events("teams", &audit).is_err());
        assert!(check_events("splunk", &audit).is_ok());
        assert!(check_events("webhook", &["*".into()]).is_ok());
        assert_eq!(
            check_events("webhook", &[]),
            Err("choose at least one event")
        );
    }

    #[test]
    fn the_stored_credential_is_never_serialised() {
        let now = Utc::now();
        let w = Webhook {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            url: "https://splunk.example.com:8088".into(),
            events: vec!["*".into()],
            secret: None,
            is_active: true,
            description: None,
            headers: None,
            retry_max_attempts: None,
            retry_interval_seconds: None,
            exponential_backoff: None,
            last_triggered_at: None,
            created_at: now,
            updated_at: now,
            kind: "splunk".into(),
            config: serde_json::json!({"index": "sec"}),
            credential: Some("v1:sealed".into()),
            has_credential: true,
            organization_id: None,
        };
        let v = serde_json::to_value(&w).unwrap();
        assert!(v.get("credential").is_none());
        assert_eq!(v["has_credential"], true);
        assert_eq!(v["kind"], "splunk");
        assert!(!v.to_string().contains("v1:sealed"));
    }

    fn hook(owner: Uuid, team: Option<Uuid>) -> Webhook {
        let now = Utc::now();
        Webhook {
            id: Uuid::new_v4(),
            user_id: owner,
            url: "https://hooks.slack.com/services/…".into(),
            events: vec!["*".into()],
            secret: None,
            is_active: true,
            description: None,
            headers: None,
            retry_max_attempts: None,
            retry_interval_seconds: None,
            exponential_backoff: None,
            last_triggered_at: None,
            created_at: now,
            updated_at: now,
            kind: "slack".into(),
            config: serde_json::json!({}),
            credential: None,
            has_credential: true,
            organization_id: team,
        }
    }

    #[test]
    fn team_destinations_need_owner_or_admin() {
        let (alice, bob, team) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let shared = hook(alice, Some(team));
        for role in ["owner", "admin"] {
            assert!(can_manage(&shared, bob, Some(role)) && can_view(&shared, bob, Some(role)));
        }
        for role in ["member", "viewer"] {
            assert!(!can_manage(&shared, bob, Some(role)), "{role}");
            assert!(can_view(&shared, bob, Some(role)), "{role}");
        }
        // Its creator has no say once they're out of the team.
        assert!(!can_manage(&shared, alice, None) && !can_view(&shared, alice, None));

        let mine = hook(alice, None);
        assert!(can_manage(&mine, alice, None) && can_view(&mine, alice, None));
        assert!(!can_manage(&mine, bob, Some("owner")) && !can_view(&mine, bob, Some("owner")));
    }

    #[test]
    fn team_siem_destinations_are_for_owners_and_admins() {
        let (alice, bob, team) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for kind in ["splunk", "sentinel", "webhook"] {
            let w = Webhook {
                kind: kind.into(),
                ..hook(alice, Some(team))
            };
            for role in ["owner", "admin"] {
                assert!(can_view(&w, bob, Some(role)), "{kind} {role}");
            }
            for role in ["member", "viewer"] {
                assert!(!can_view(&w, bob, Some(role)), "{kind} {role}");
            }
        }
        assert!(can_view(&hook(alice, Some(team)), bob, Some("member")));
    }

    #[test]
    fn chat_link_is_sealed_and_shown_masked() {
        let key = siem::CredentialKey::derive(b"test key material");
        let link = "https://hooks.slack.com/services/T1/B2/abcdef";
        let (display, sealed) = store_link("slack", link, &key).unwrap();
        assert_eq!(display, "https://hooks.slack.com/services/…");
        assert!(!sealed.contains("abcdef"));
        assert_eq!(key.open(&sealed).as_deref(), Some(link));
        assert!(store_link("slack", "https://example.com/x", &key).is_err());
    }

    #[test]
    fn chat_test_sends_the_plain_test_message() {
        assert_eq!(test_event("slack", "analysis.completed"), "webhook.test");
        assert_eq!(test_event("teams", "livehunt.match"), "webhook.test");
        assert_eq!(
            test_event("splunk", "analysis.completed"),
            "analysis.completed"
        );
        assert_eq!(test_event("webhook", "livehunt.match"), "livehunt.match");
    }

    /// Needs `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn leaving_admins_team_siem_destinations_are_switched_off() {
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
        let (alice, bob, team, other) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        for t in [team, other] {
            sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, $2, $3)")
                .bind(t)
                .bind(format!("team-{t}"))
                .bind(alice)
                .execute(&db)
                .await
                .unwrap();
        }
        let add = |user: Uuid, kind: &'static str, org: Option<Uuid>| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO webhooks (user_id, url, events, kind, organization_id)
                     VALUES ($1, 'https://example.test/h', '{audit.event}', $2, $3) RETURNING id",
                )
                .bind(user)
                .bind(kind)
                .bind(org)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        let a_splunk = add(alice, "splunk", Some(team)).await;
        let a_slack = add(alice, "slack", Some(team)).await;
        let a_other = add(alice, "webhook", Some(other)).await;
        let a_mine = add(alice, "webhook", None).await;
        let b_splunk = add(bob, "splunk", Some(team)).await;
        let active = |id: Uuid| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Option<bool>>(
                    "SELECT is_active FROM webhooks WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
                .unwrap_or(true)
            }
        };

        // Removed from, or demoted in, one team.
        sqlx::query(PAUSE_TEAM_DESTINATIONS_SQL)
            .bind(team)
            .bind(alice)
            .execute(&db)
            .await
            .unwrap();
        assert!(!active(a_splunk).await);
        for still in [a_slack, a_other, a_mine, b_splunk] {
            assert!(active(still).await);
        }

        // Leaving every team (account deletion).
        sqlx::query(PAUSE_ALL_TEAM_DESTINATIONS_SQL)
            .bind(alice)
            .execute(&db)
            .await
            .unwrap();
        assert!(!active(a_other).await);
        for still in [a_slack, a_mine, b_splunk] {
            assert!(active(still).await);
        }
    }
}
