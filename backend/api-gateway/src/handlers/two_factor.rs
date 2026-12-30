//! Two-factor settings, forwarded to user-service.
//!
//! Only a signed-in session can change them, never an API key. A change
//! returns a fresh session (user-service rotates the refresh token): the
//! web app gets it as cookies, API clients in the body.

use axum::{extract::State, http::HeaderMap, response::Json};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::handlers::auth::UsAuthResponse;
use crate::handlers::identity::bearer_map;
use crate::middleware::auth::Claims;
use crate::services::{audit, team_lock};
use crate::utils::{ApiError, ApiResult};
use crate::{ApiResponse, AppState};

type Reply = ApiResult<(HeaderMap, Json<ApiResponse<Value>>)>;

/// Refuses API keys.
pub fn session_only(claims: &Claims) -> ApiResult<()> {
    if claims.token_type == "api_key" {
        return Err(ApiError::Refused(
            "Two-factor settings need a signed-in session".into(),
        ));
    }
    Ok(())
}

/// user-service's answer as the gateway's error. A wrong code or password
/// is a 422 here, not a 401, so the site doesn't take it as a signed-out
/// session.
async fn read(resp: reqwest::Response) -> ApiResult<Value> {
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        return Ok(body);
    }
    let msg = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Request failed")
        .to_string();
    Err(match status {
        400 | 422 => ApiError::Validation(msg),
        401 if msg == "Wrong password" || msg == crate::handlers::auth::INVALID_TWO_FACTOR => {
            ApiError::Validation(msg)
        }
        401 => ApiError::Unauthorized,
        403 => ApiError::Refused(msg),
        404 => ApiError::NotFound(msg),
        409 => ApiError::Conflict(msg),
        429 => ApiError::TooManyRequests("Too many attempts. Try again in 15 minutes.".into()),
        _ => ApiError::Internal(format!("user-service answered {status}")),
    })
}

async fn call(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    body: Option<Value>,
) -> ApiResult<Value> {
    let hm = bearer_map(headers).ok_or(ApiError::Unauthorized)?;
    let resp = match body {
        Some(b) => state.proxy.post("user-service", path, b, Some(hm)).await,
        None => state.proxy.get("user-service", path, Some(hm)).await,
    }
    .map_err(|e| ApiError::Internal(format!("user-service unreachable: {e}")))?;
    read(resp).await
}

/// A call that turns `person`'s two-factor off. Teams that require it lock
/// first; only a clear refusal opens them again. After any other failure it
/// may be off, so they stay locked until user-service next says it's on.
async fn call_off(
    state: &AppState,
    headers: &HeaderMap,
    person: uuid::Uuid,
    path: &str,
    body: Value,
) -> ApiResult<Value> {
    let pool = state.db.pool();
    let before = team_lock::turning_off(pool, person)
        .await
        .map_err(|e| ApiError::Internal(format!("couldn't record two-factor: {e}")))?;
    let result = call(state, headers, path, Some(body)).await;
    if result
        .as_ref()
        .is_err_and(|e| !matches!(e, ApiError::Internal(_)))
    {
        team_lock::still_on(pool, person, before).await;
    }
    result
}

/// Moves the fresh session out of the body: cookies for the web app,
/// tokens in the body for API clients.
fn with_session(headers: &HeaderMap, mut body: Value) -> (HeaderMap, Value) {
    let session = body
        .as_object_mut()
        .and_then(|o| o.remove("session"))
        .and_then(|s| serde_json::from_value::<UsAuthResponse>(s).ok());
    let Some(s) = session else {
        return (HeaderMap::new(), body);
    };
    let expires_in = if s.expires_in > 0 { s.expires_in } else { 3600 };
    if crate::middleware::auth::is_web_client(headers) {
        let cookies =
            crate::middleware::auth::session_cookies(&s.access_token, &s.refresh_token, expires_in);
        (cookies, body)
    } else {
        body["accessToken"] = json!(s.access_token);
        body["refreshToken"] = json!(s.refresh_token);
        body["expiresIn"] = json!(expires_in);
        (HeaderMap::new(), body)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupRequest {
    pub password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeRequest {
    pub code: Option<String>,
    pub recovery_code: Option<String>,
}

impl CodeRequest {
    fn body(&self) -> Value {
        json!({ "code": self.code, "recovery_code": self.recovery_code })
    }
}

/// GET /api/v1/users/me/two-factor
pub async fn status(State(state): State<AppState>, headers: HeaderMap, claims: Claims) -> Reply {
    session_only(&claims)?;
    let body = call(&state, &headers, "/api/v1/settings/2fa", None).await?;
    Ok((HeaderMap::new(), Json(ApiResponse::success(body))))
}

/// POST /api/v1/users/me/two-factor/setup {password}
pub async fn setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    claims: Claims,
    Json(req): Json<SetupRequest>,
) -> Reply {
    session_only(&claims)?;
    let body = call(
        &state,
        &headers,
        "/api/v1/settings/2fa/setup",
        Some(json!({ "password": req.password })),
    )
    .await?;
    Ok((HeaderMap::new(), Json(ApiResponse::success(body))))
}

/// POST /api/v1/users/me/two-factor/enable {code}
pub async fn enable(
    State(state): State<AppState>,
    headers: HeaderMap,
    claims: Claims,
    Json(req): Json<CodeRequest>,
) -> Reply {
    session_only(&claims)?;
    let body = call(
        &state,
        &headers,
        "/api/v1/settings/2fa/enable",
        Some(req.body()),
    )
    .await?;
    team_lock::turned_on(state.db.pool(), claims.sub).await;
    audit::Event::by(&claims, "account.two_factor_enabled")
        .record(state.db.pool())
        .await;
    let (cookies, body) = with_session(&headers, body);
    Ok((cookies, Json(ApiResponse::success(body))))
}

/// POST /api/v1/users/me/two-factor/disable {code | recoveryCode}
pub async fn disable(
    State(state): State<AppState>,
    headers: HeaderMap,
    claims: Claims,
    Json(req): Json<CodeRequest>,
) -> Reply {
    session_only(&claims)?;
    let body = call_off(
        &state,
        &headers,
        claims.sub,
        "/api/v1/settings/2fa/disable",
        req.body(),
    )
    .await?;
    let used = body
        .get("used")
        .and_then(Value::as_str)
        .unwrap_or("code")
        .to_string();
    audit::Event::by(&claims, "account.two_factor_disabled")
        .detail("used", used)
        .record(state.db.pool())
        .await;
    let (cookies, body) = with_session(&headers, body);
    Ok((cookies, Json(ApiResponse::success(body))))
}

/// POST /api/v1/users/me/two-factor/recovery-codes {code | recoveryCode}
pub async fn recovery_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    claims: Claims,
    Json(req): Json<CodeRequest>,
) -> Reply {
    session_only(&claims)?;
    let body = call(
        &state,
        &headers,
        "/api/v1/settings/2fa/recovery-codes",
        Some(req.body()),
    )
    .await?;
    audit::Event::by(&claims, "account.recovery_codes_regenerated")
        .record(state.db.pool())
        .await;
    let (cookies, body) = with_session(&headers, body);
    Ok((cookies, Json(ApiResponse::success(body))))
}

#[derive(Debug, Deserialize)]
pub struct ResetRequest {
    pub identifier: String,
}

/// POST /api/v1/admin/users/two-factor-reset {identifier}: for someone who
/// lost their phone and recovery codes. Signs them out and emails them.
pub async fn admin_reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    claims: Claims,
    Json(req): Json<ResetRequest>,
) -> Reply {
    session_only(&claims)?;
    if claims.org_id.is_some() || !(claims.is_admin || claims.role == "admin") {
        return Err(ApiError::Refused(
            "Only Verdyx administrators can reset two-factor".into(),
        ));
    }
    let person = audit::user_for_identifier(state.db.pool(), &req.identifier)
        .await
        .ok_or_else(|| ApiError::NotFound("No account with that username or email".into()))?;
    if person == claims.sub {
        return Err(ApiError::BadRequest(
            "Turn off your own two-factor from your profile".into(),
        ));
    }
    call_off(
        &state,
        &headers,
        person,
        &format!("/api/v1/admin/users/{person}/2fa/reset"),
        json!({}),
    )
    .await?;
    audit::Event::by(&claims, "account.two_factor_reset")
        .subject(person)
        .record(state.db.pool())
        .await;
    Ok((
        HeaderMap::new(),
        Json(ApiResponse::success_with_message(
            json!({ "userId": person }),
            "Two-factor sign-in reset".to_string(),
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::auth::Claims;

    #[test]
    fn api_keys_cant_change_two_factor() {
        let mut claims = Claims::new(uuid::Uuid::new_v4(), "a@b.c".into(), "user".into(), 1);
        assert!(session_only(&claims).is_ok());
        claims.token_type = "api_key".into();
        let err = session_only(&claims).unwrap_err();
        assert!(
            matches!(err, ApiError::Refused(m) if m == "Two-factor settings need a signed-in session")
        );
    }
}
