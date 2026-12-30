use alloy::primitives::{Address, Signature};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::handlers::identity::{bearer_map, fetch_identity, UserIdentity};
use crate::models::user::User;
use crate::services::audit;
use crate::utils::{ApiError, ApiResult};
use crate::{ApiResponse, AppState};

pub fn auth_routes() -> Router<AppState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/refresh", post(refresh_token))
        .route("/verify", get(verify_token))
        .route("/profile", get(get_profile))
        .route("/wallet/connect", post(collect_wallet))
        .route("/wallet/disconnect", post(disconnect_wallet))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // user_id
    pub wallet_address: Option<String>,
    pub exp: usize,
    pub iat: usize,
    pub role: String,
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    pub wallet_address: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub identifier: String, // username or email
    pub password: String,
    /// The authenticator-app code, on the second step of a two-factor sign-in.
    #[serde(default, rename = "twoFactorCode")]
    pub two_factor_code: Option<String>,
    /// A one-time recovery code, in place of the app code.
    #[serde(default, rename = "recoveryCode")]
    pub recovery_code: Option<String>,
}

/// user-service's login messages for the two-factor step.
pub(crate) const TWO_FACTOR_REQUIRED: &str = "two_factor_required";
pub(crate) const INVALID_TWO_FACTOR: &str = "Invalid two-factor code";

/// What user-service's login takes. It accepts an email or a username in
/// its `email` field (no '@' => username lookup).
fn login_body(req: &LoginRequest) -> serde_json::Value {
    serde_json::json!({
        "email": req.identifier,
        "password": req.password,
        "two_factor_code": req.two_factor_code,
        "recovery_code": req.recovery_code,
    })
}

/// The password was right and the account needs a code: the site shows the
/// code step. Not a failed sign-in.
fn two_factor_required_response() -> Response {
    (
        axum::http::StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "success": false,
            "error": TWO_FACTOR_REQUIRED,
            "code": TWO_FACTOR_REQUIRED,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct WalletConnectRequest {
    pub wallet_address: String,
    pub signature: String,
    pub message: String,
}

#[derive(Deserialize, Default)]
pub struct RefreshTokenRequest {
    /// API clients send it here; the web app's comes from its cookie.
    pub refresh_token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthResponse {
    pub user: UserResponse,
    /// Left out for the web app, which gets HttpOnly cookies instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub expires_in: i64,
}

type AuthResult = ApiResult<(HeaderMap, Json<ApiResponse<AuthResponse>>)>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub wallet_address: Option<String>,
    pub reputation_score: i32,
    pub total_earnings: String, // BigDecimal as string
    pub created_at: DateTime<Utc>,
    pub is_verified: bool,
    /// A Verdyx administrator: the website shows the admin console. The
    /// gateway checks the session itself on every admin route.
    pub is_admin: bool,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            username: user.username,
            email: user.email,
            wallet_address: user.wallet_address,
            reputation_score: user.reputation_score,
            total_earnings: user.total_stakes.to_string(),
            created_at: user.created_at,
            is_verified: user.is_verified,
            is_admin: false,
        }
    }
}

pub async fn register(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> ApiResult<Response> {
    // Validate input
    if payload.username.is_empty() || payload.email.is_empty() {
        return Err(ApiError::Validation(
            "Username and email are required".to_string(),
        ));
    }

    // Validate password strength
    if let Some(reason) = shared::password_policy::password_policy_error(&payload.password) {
        return Err(ApiError::Validation(reason.to_string()));
    }

    // Validate username format (alphanumeric and underscores only)
    if !payload
        .username
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
    {
        return Err(ApiError::Validation(
            "Username can only contain letters, numbers, and underscores".to_string(),
        ));
    }

    // Validate username length
    if payload.username.len() < 3 || payload.username.len() > 30 {
        return Err(ApiError::Validation(
            "Username must be between 3 and 30 characters".to_string(),
        ));
    }

    // A team that requires single sign-on owns this address.
    if let Some(team) =
        crate::handlers::sso::required_for(state.db.pool(), Uuid::nil(), &payload.email).await
    {
        return Ok(sso_required(&team));
    }

    // Auth is owned by user-service. The gateway validates input shape, then
    // forwards to user-service and adapts the response to its public
    // (camelCase) contract so the frontend is unaffected.
    let body = serde_json::json!({
        "username": payload.username,
        "email": payload.email,
        "password": payload.password,
        "ethereum_address": payload.wallet_address,
    });
    forward_auth(&state, &headers, "/api/v1/auth/register", body)
        .await
        .map(IntoResponse::into_response)
}

/// 403 for someone whose team requires single sign-on. The site switches to
/// "Sign in with SSO" when it sees `sso: true`.
fn sso_required(team: &str) -> Response {
    (
        axum::http::StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": crate::handlers::sso::required_message(team),
            "sso": true,
            "status": 403,
        })),
    )
        .into_response()
}

pub async fn login(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> ApiResult<Response> {
    let body = login_body(&payload);
    let result = forward_auth(&state, &headers, "/api/v1/auth/login", body).await;
    if matches!(&result, Err(ApiError::Rejected(m)) if m == TWO_FACTOR_REQUIRED) {
        // Send them to their team's SSO before any code is asked for or spent.
        if let Some(team) =
            crate::handlers::sso::required_for_identifier(state.db.pool(), &payload.identifier)
                .await
        {
            return Ok(sso_required(&team));
        }
        return Ok(two_factor_required_response());
    }
    if let Ok((_, Json(resp))) = &result {
        if let Some(user) = resp.data.as_ref().map(|d| &d.user) {
            if let Some(team) =
                crate::handlers::sso::required_for(state.db.pool(), user.id, &user.email).await
            {
                // The tokens user-service just made are dropped, not sent.
                audit::Event::anonymous("auth.login_failed")
                    .subject(user.id)
                    .detail("reason", "sso_required")
                    .record(state.db.pool())
                    .await;
                return Ok(sso_required(&team));
            }
        }
    }
    let wrong_code = matches!(&result, Err(ApiError::Rejected(m)) if m == INVALID_TWO_FACTOR);
    if wrong_code || matches!(result, Err(ApiError::Unauthorized)) {
        // Shown to the account's owner; unknown identifiers aren't recorded.
        if let Some(owner) = audit::user_for_identifier(state.db.pool(), &payload.identifier).await
        {
            let mut event = audit::Event::anonymous("auth.login_failed").subject(owner);
            if wrong_code {
                event = event.detail("reason", "invalid_two_factor");
            }
            event.record(state.db.pool()).await;
        }
    }
    result.map(IntoResponse::into_response)
}

pub async fn logout(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> ApiResult<(HeaderMap, Json<ApiResponse<()>>)> {
    // Forward to user-service, which blacklists the token and clears the
    // session. Logout is best-effort for UX, so failures are swallowed.
    if let Some(hm) = bearer_map(&headers) {
        let _ = state
            .proxy
            .post(
                "user-service",
                "/api/v1/auth/logout",
                serde_json::json!({}),
                Some(hm),
            )
            .await;
    }

    Ok((
        crate::middleware::auth::clear_session_cookies(),
        Json(ApiResponse::success_with_message(
            (),
            "Successfully logged out".to_string(),
        )),
    ))
}

pub async fn refresh_token(
    headers: HeaderMap,
    State(state): State<AppState>,
    payload: Option<Json<RefreshTokenRequest>>,
) -> AuthResult {
    let refresh_token = payload
        .and_then(|Json(p)| p.refresh_token)
        .or_else(|| crate::middleware::auth::request_refresh_token(&headers))
        .ok_or(ApiError::Unauthorized)?;
    let body = serde_json::json!({ "refresh_token": refresh_token });
    forward_auth(&state, &headers, "/api/v1/auth/refresh", body).await
}

pub async fn verify_token(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> ApiResult<Json<ApiResponse<UserResponse>>> {
    identity_as_user_response(&state, &headers).await
}

pub async fn get_profile(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> ApiResult<Json<ApiResponse<UserResponse>>> {
    identity_as_user_response(&state, &headers).await
}

pub async fn collect_wallet(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(payload): Json<WalletConnectRequest>,
) -> ApiResult<Json<ApiResponse<UserResponse>>> {
    // Wallet linking is owned by user-service (it verifies the signature and
    // stores the address). Forward, then return the refreshed identity.
    let hm = bearer_map(&headers).ok_or(ApiError::Unauthorized)?;
    let body = serde_json::json!({
        "address": payload.wallet_address,
        "signature": payload.signature,
        "message": payload.message,
    });
    let resp = state
        .proxy
        .post(
            "user-service",
            "/api/v1/wallet/link",
            body,
            Some(hm.clone()),
        )
        .await
        .map_err(|e| ApiError::Internal(format!("user-service unreachable: {e}")))?;
    if !resp.status().is_success() {
        return Err(map_auth_status(resp.status().as_u16()));
    }

    match fetch_identity(&state, hm).await {
        Ok(u) => Ok(Json(ApiResponse::success(to_user_response(u)))),
        Err(code) => Err(map_auth_status(code)),
    }
}

pub async fn disconnect_wallet(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> ApiResult<Json<ApiResponse<UserResponse>>> {
    let hm = bearer_map(&headers).ok_or(ApiError::Unauthorized)?;
    let resp = state
        .proxy
        .delete("user-service", "/api/v1/wallet/unlink", Some(hm.clone()))
        .await
        .map_err(|e| ApiError::Internal(format!("user-service unreachable: {e}")))?;
    if !resp.status().is_success() {
        return Err(map_auth_status(resp.status().as_u16()));
    }

    match fetch_identity(&state, hm).await {
        Ok(u) => Ok(Json(ApiResponse::success(to_user_response(u)))),
        Err(code) => Err(map_auth_status(code)),
    }
}

// Helper function
fn generate_tokens(user: &User, secret: &str) -> ApiResult<(String, String)> {
    let now = Utc::now();
    let exp_access = (now + Duration::hours(1)).timestamp() as usize;
    let exp_refresh = (now + Duration::days(30)).timestamp() as usize;

    let claims_access = Claims {
        sub: user.id.to_string(),
        wallet_address: user.wallet_address.clone(),
        exp: exp_access,
        iat: now.timestamp() as usize,
        role: "user".to_string(),
    };

    let claims_refresh = Claims {
        sub: user.id.to_string(),
        wallet_address: user.wallet_address.clone(),
        exp: exp_refresh,
        iat: now.timestamp() as usize,
        role: "refresh".to_string(),
    };

    let encoding_key = EncodingKey::from_secret(secret.as_ref());
    let access_token = encode(&Header::default(), &claims_access, &encoding_key)
        .map_err(|e| ApiError::Internal(format!("Token generation failed: {e}")))?;

    let refresh_token = encode(&Header::default(), &claims_refresh, &encoding_key)
        .map_err(|e| ApiError::Internal(format!("Token generation failed: {e}")))?;

    Ok((access_token, refresh_token))
}

fn decode_token(token: &str, secret: &str) -> ApiResult<Claims> {
    let decoding_key = DecodingKey::from_secret(secret.as_ref());
    let validation = Validation::default();

    decode::<Claims>(token, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(|_| ApiError::Unauthorized)
}

fn extract_token_from_header(headers: &HeaderMap) -> ApiResult<String> {
    crate::middleware::auth::request_token(headers).ok_or(ApiError::Unauthorized)
}

async fn authenticate_user(headers: &HeaderMap, state: &AppState) -> ApiResult<User> {
    let token = extract_token_from_header(headers)?;
    let claims = decode_token(&token, &state.config.security.jwt_secret)?;

    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::BadRequest("Invalid user ID in token".to_string()))?;

    sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(state.db.pool())
        .await?
        .ok_or(ApiError::Unauthorized)
}

fn verify_wallet_signature(address: &str, signature: &str, message: &str) -> bool {
    // Parse the hex signature
    let sig = match signature.parse::<Signature>() {
        Ok(s) => s,
        Err(_) => return false,
    };

    // Recover the signer address from the signature
    // This uses EIP-191 personal_sign recovery (prefix "\x19Ethereum Signed Message:\n")
    let recovered = match sig.recover_address_from_msg(message) {
        Ok(addr) => addr,
        Err(_) => return false,
    };

    // Compare as addresses, so checksum casing doesn't matter
    address
        .trim()
        .parse::<Address>()
        .is_ok_and(|claimed| claimed == recovered)
}

/// Verify email address — proxy to user-service
pub async fn verify_email(
    headers: HeaderMap,
    State(state): State<AppState>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if let Some(hm) = bearer_map(&headers) {
        if let Ok(resp) = state
            .proxy
            .post(
                "user-service",
                "/api/v1/auth/verify-email",
                payload.clone(),
                Some(hm),
            )
            .await
        {
            if resp.status().is_success() {
                return Ok(Json(serde_json::json!({
                    "success": true,
                    "message": "Email verified successfully"
                })));
            }
        }
    }

    let token = payload
        .get("token")
        .and_then(|t| t.as_str())
        .ok_or(StatusCode::BAD_REQUEST)?;

    let user_id_str = state
        .redis
        .get_raw(format!("email_verify:{token}"))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::BAD_REQUEST)?;

    let user_id = Uuid::parse_str(&user_id_str).map_err(|_| StatusCode::BAD_REQUEST)?;

    sqlx::query("UPDATE users SET is_verified = true WHERE id = $1")
        .bind(user_id)
        .execute(state.db.pool())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let _ = state
        .redis
        .delete_raw(format!("email_verify:{token}"))
        .await;

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "Email verified successfully"
    })))
}

/// Forgot password — delegate to user-service
pub async fn forgot_password(
    State(state): State<AppState>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let email = payload
        .get("email")
        .and_then(|e| e.as_str())
        .ok_or(StatusCode::BAD_REQUEST)?;

    // user-service emails the link. Nothing token-related may be returned here:
    // the caller only has to know an email address, not own it.
    let resp = state
        .proxy
        .post(
            "user-service",
            "/api/v1/auth/forgot-password",
            serde_json::json!({ "email": email }),
            None,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    if resp.status().is_server_error() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if let Some(owner) = audit::user_for_identifier(state.db.pool(), email).await {
        audit::Event::anonymous("auth.password_reset_requested")
            .subject(owner)
            .record(state.db.pool())
            .await;
    }

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "If an account with that email exists, a password reset link has been sent",
    })))
}

/// Reset password — delegate to user-service
pub async fn reset_password(
    State(state): State<AppState>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let token = payload
        .get("token")
        .and_then(|t| t.as_str())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let new_password = payload
        .get("password")
        .or_else(|| payload.get("new_password"))
        .and_then(|p| p.as_str())
        .ok_or(StatusCode::BAD_REQUEST)?;

    if shared::password_policy::password_policy_error(new_password).is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let resp = state
        .proxy
        .post(
            "user-service",
            "/api/v1/auth/reset-password",
            serde_json::json!({
                "token": token,
                "new_password": new_password,
            }),
            None,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    if resp.status().is_server_error() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if !resp.status().is_success() {
        return Err(StatusCode::BAD_REQUEST);
    }

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "Password reset successfully"
    })))
}

/// Generate API key (validates JWT via claims or user-service identity)
pub async fn generate_api_key(
    headers: HeaderMap,
    State(state): State<AppState>,
    payload: Option<Json<serde_json::Value>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let token = extract_token_from_header(&headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let user_id =
        match crate::utils::crypto::validate_jwt(&token, &state.config.security.jwt_secret) {
            Ok(claims) => Uuid::parse_str(&claims.sub).map_err(|_| StatusCode::UNAUTHORIZED)?,
            Err(_) => {
                let hm = bearer_map(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
                let identity = fetch_identity(&state, hm)
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;
                sync_user_to_gateway_db(&state, &identity).await;
                identity.id
            }
        };

    use crate::middleware::api_key;
    // A key made in a team's SSO session counts as that sign-in.
    let sso_team = crate::middleware::auth::JwtService::new(&state.config.security.jwt_secret)
        .validate_token(&token)
        .ok()
        .and_then(|c| c.sso_team);

    let body = payload.as_ref().map(|p| &p.0);
    let key_name: String = body
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or("Default API Key")
        .chars()
        .take(100)
        .collect();
    let scopes = api_key::parse_scopes(body.and_then(|p| p.get("scopes")))
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let expires_at = match body.and_then(|p| p.get("expires_in_days")) {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let days = v.as_i64().filter(|d| (1..=365).contains(d));
            Some(Utc::now() + chrono::Duration::days(days.ok_or(StatusCode::BAD_REQUEST)?))
        }
    };

    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_keys WHERE user_id = $1 AND organization_id IS NULL
           AND is_active = TRUE AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(user_id)
    .fetch_one(state.db.pool())
    .await
    .map_err(|e| {
        tracing::error!("Failed to count API keys: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    if active >= api_key::MAX_ACTIVE_KEYS {
        return Err(StatusCode::CONFLICT);
    }

    // Only the SHA-256 is stored; the key is shown once, here.
    let raw_key = api_key::generate();
    let key_id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO api_keys (id, user_id, key_hash, key_prefix, name, permissions, created_at, expires_at, sso_organization_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, (SELECT id FROM organizations WHERE id = $9))",
    )
    .bind(key_id)
    .bind(user_id)
    .bind(api_key::hash(&raw_key))
    .bind(api_key::display_prefix(&raw_key))
    .bind(&key_name)
    .bind(&scopes)
    .bind(now)
    .bind(expires_at)
    .bind(sso_team)
    .execute(state.db.pool())
    .await
    .map_err(|e| {
        tracing::error!("Failed to store API key: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    audit::Event::by_user(user_id, "api_key.created")
        .target("api_key", key_id)
        .detail("name", key_name.clone())
        .detail("scopes", scopes.clone())
        .detail("prefix", api_key::display_prefix(&raw_key))
        .record(state.db.pool())
        .await;

    Ok(Json(serde_json::json!({
        "success": true,
        "api_key": raw_key,
        "key_id": key_id,
        "name": key_name,
        "prefix": api_key::display_prefix(&raw_key),
        "scopes": scopes,
        "created_at": now,
        "expires_at": expires_at,
        "message": "Store this key securely — it will not be shown again"
    })))
}

// ===== user-service auth proxy helpers =====
//
// Auth/identity is owned by user-service. These helpers forward requests via
// the gateway's ProxyService and translate user-service's snake_case contract
// into the gateway's public camelCase contract, so the frontend is unaffected.

/// Sync user-service identity into the gateway's local `users` table so foreign
/// keys (`bounties`, `webhooks`, `reputation_history`, `api_keys`) and the
/// leaderboard always have the user row. Returns the user's reputation_score.
pub async fn sync_user_to_gateway_db(state: &AppState, u: &UserIdentity) -> i32 {
    let score: Option<i32> = sqlx::query_scalar(
        r#"
        INSERT INTO users (id, username, email, password_hash, wallet_address, reputation_score, is_verified, is_active, created_at, updated_at)
        VALUES ($1, $2, $3, 'managed_by_user_service', $4, 100, $5, true, $6, NOW())
        ON CONFLICT (id) DO UPDATE SET
            username = EXCLUDED.username,
            email = EXCLUDED.email,
            wallet_address = COALESCE(EXCLUDED.wallet_address, users.wallet_address),
            is_verified = EXCLUDED.is_verified,
            updated_at = NOW()
        RETURNING reputation_score
        "#,
    )
    .bind(u.id)
    .bind(&u.username)
    .bind(&u.email)
    .bind(&u.ethereum_address)
    .bind(u.email_verified)
    .bind(u.created_at)
    .fetch_optional(state.db.pool())
    .await
    .ok()
    .flatten();
    if let Some(on) = u.two_factor_enabled {
        crate::services::team_lock::set_two_factor(state.db.pool(), u.id, on).await;
    }

    score.unwrap_or(100)
}

/// Adapt a user-service identity into the gateway's public `UserResponse`.
fn to_user_response_with_rep(u: UserIdentity, reputation_score: i32) -> UserResponse {
    UserResponse {
        id: u.id,
        username: u.username,
        email: u.email,
        wallet_address: u.ethereum_address,
        reputation_score,
        total_earnings: "0".to_string(),
        created_at: u.created_at,
        is_verified: u.email_verified,
        is_admin: u.is_admin,
    }
}

fn to_user_response(u: UserIdentity) -> UserResponse {
    to_user_response_with_rep(u, 100)
}

/// user-service's auth response shape (snake_case).
#[derive(Debug, Deserialize)]
pub(crate) struct UsAuthResponse {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) user: UserIdentity,
    #[serde(default)]
    pub(crate) expires_in: i64,
    /// How two-factor was passed at sign-in: `code` or `recovery`.
    #[serde(default)]
    pub(crate) two_factor: Option<String>,
}

/// Map a downstream auth error status code to the gateway's ApiError.
/// Takes a raw `u16` to avoid the reqwest/axum `http` StatusCode type split.
fn map_auth_status(code: u16) -> ApiError {
    match code {
        401 | 403 => ApiError::Unauthorized,
        409 => ApiError::BadRequest("User already exists".to_string()),
        429 => ApiError::TooManyRequests(
            "Too many failed attempts. Please try again in 15 minutes.".to_string(),
        ),
        400..=499 => ApiError::Validation("Invalid request".to_string()),
        _ => ApiError::Internal("Authentication service error".to_string()),
    }
}

/// Forward an auth request to user-service and adapt the response to the
/// gateway's public `AuthResponse` contract.
async fn forward_auth(
    state: &AppState,
    request_headers: &HeaderMap,
    path: &str,
    body: serde_json::Value,
) -> AuthResult {
    let resp = state
        .proxy
        .post("user-service", path, body, None)
        .await
        .map_err(|e| ApiError::Internal(format!("user-service unreachable: {e}")))?;

    let status = resp.status();
    if status.is_success() {
        let ua: UsAuthResponse = resp
            .json()
            .await
            .map_err(|e| ApiError::Internal(format!("invalid user-service response: {e}")))?;
        let rep = sync_user_to_gateway_db(state, &ua.user).await;
        let action = if path.ends_with("/register") {
            "auth.register"
        } else {
            "auth.login"
        };
        let mut event = audit::Event::by_user(ua.user.id, action).detail("method", "password");
        if let Some(used) = &ua.two_factor {
            event = event.detail("twoFactor", used.as_str());
        }
        event.record(state.db.pool()).await;
        let expires_in = if ua.expires_in > 0 {
            ua.expires_in
        } else {
            3600
        };
        // The web app gets the tokens as HttpOnly cookies so page scripts can't
        // read them; API clients get them in the body as before.
        let (cookies, access_token, refresh_token) =
            if crate::middleware::auth::is_web_client(request_headers) {
                (
                    crate::middleware::auth::session_cookies(
                        &ua.access_token,
                        &ua.refresh_token,
                        expires_in,
                    ),
                    None,
                    None,
                )
            } else {
                (
                    HeaderMap::new(),
                    Some(ua.access_token),
                    Some(ua.refresh_token),
                )
            };
        let auth_resp = AuthResponse {
            user: to_user_response_with_rep(ua.user, rep),
            access_token,
            refresh_token,
            expires_in,
        };
        Ok((cookies, Json(ApiResponse::success(auth_resp))))
    } else {
        // Prefer the downstream error message when present.
        let msg = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string));
        Err(match (status.as_u16(), msg) {
            (400, Some(m)) | (422, Some(m)) => ApiError::Validation(m),
            (409, Some(m)) => ApiError::BadRequest(m),
            (401, Some(m)) if m == TWO_FACTOR_REQUIRED || m == INVALID_TWO_FACTOR => {
                ApiError::Rejected(m)
            }
            (c, _) => map_auth_status(c),
        })
    }
}

/// Fetch the current identity from user-service and return it as the gateway's
/// public `UserResponse`.
async fn identity_as_user_response(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<Json<ApiResponse<UserResponse>>> {
    let hm = bearer_map(headers).ok_or(ApiError::Unauthorized)?;
    match fetch_identity(state, hm).await {
        Ok(u) => {
            let rep = sync_user_to_gateway_db(state, &u).await;
            Ok(Json(ApiResponse::success(to_user_response_with_rep(
                u, rep,
            ))))
        }
        Err(code) => Err(map_auth_status(code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_body_passes_codes_through() {
        let req: LoginRequest = serde_json::from_value(serde_json::json!({
            "identifier": "ana", "password": "pw", "twoFactorCode": "123 456"
        }))
        .unwrap();
        let body = login_body(&req);
        assert_eq!(body["email"], "ana");
        assert_eq!(body["two_factor_code"], "123 456");
        assert!(body["recovery_code"].is_null());
        let req: LoginRequest = serde_json::from_value(serde_json::json!({
            "identifier": "ana", "password": "pw", "recoveryCode": "ab3cd-ef4gh"
        }))
        .unwrap();
        assert_eq!(login_body(&req)["recovery_code"], "ab3cd-ef4gh");
    }

    #[tokio::test]
    async fn two_factor_required_is_a_401_with_a_code() {
        let resp = two_factor_required_response();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "two_factor_required");
        assert_eq!(v["code"], "two_factor_required");
        assert_eq!(v["success"], false);
    }

    const JWT_TEST_SECRET: &str = "test_secret_key_for_testing_only";

    // Minted by the `Claims` encoding on jsonwebtoken 9.3.1, signed with
    // JWT_TEST_SECRET and expiring in 2126. Do not regenerate them: they prove that
    // tokens issued before the upgrade to 10.x stay valid.
    const ACCESS_TOKEN_9_3: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEiLCJ3YWxsZXRfYWRkcmVzcyI6bnVsbCwiZXhwIjo0OTQ3MTQ0OTE0LCJpYXQiOjE3OTM1NDQ5MTQsInJvbGUiOiJ1c2VyIn0.5yBuWn32zIH2306ScumEZmcrCmmUA_vnQWwXs7XxNLU"; // gitleaks:allow

    fn sign(claims: &serde_json::Value, secret: &str) -> String {
        encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn valid_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": "11111111-1111-4111-8111-111111111111",
            "wallet_address": null,
            "exp": (Utc::now() + Duration::hours(1)).timestamp(),
            "iat": Utc::now().timestamp(),
            "role": "user",
        })
    }

    // personal_sign over WALLET_MESSAGE by Hardhat's public test account #0,
    // made with ethers.js (what the website uses), not with this crate.
    const WALLET: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const WALLET_MESSAGE: &str = "Sign in to Verdyx\nNonce: 7f3c2a";
    const WALLET_SIGNATURE: &str = "0x9753acf3f78921f0e8c38a80e9bf10e27f739d6cf759ed32b2d52e4e6c62ee5b43826cbbc15b125e5e476887801e927a016cad3ab42d6d6aaf609385e33896d81b";

    #[test]
    fn wallet_signature_recovers_the_signer() {
        assert!(verify_wallet_signature(
            WALLET,
            WALLET_SIGNATURE,
            WALLET_MESSAGE
        ));
        // Checksum casing doesn't matter.
        assert!(verify_wallet_signature(
            &WALLET.to_lowercase(),
            WALLET_SIGNATURE,
            WALLET_MESSAGE
        ));
        // Without the 0x prefix, as some wallets send it.
        assert!(verify_wallet_signature(
            WALLET,
            WALLET_SIGNATURE.trim_start_matches("0x"),
            WALLET_MESSAGE
        ));
    }

    #[test]
    fn wallet_signature_rejects_anything_else() {
        let other = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
        assert!(!verify_wallet_signature(
            other,
            WALLET_SIGNATURE,
            WALLET_MESSAGE
        ));
        assert!(!verify_wallet_signature(
            WALLET,
            WALLET_SIGNATURE,
            "Sign in to Verdyx"
        ));
        assert!(!verify_wallet_signature(WALLET, "0x1234", WALLET_MESSAGE));
        assert!(!verify_wallet_signature(
            "not-an-address",
            WALLET_SIGNATURE,
            WALLET_MESSAGE
        ));
    }

    #[test]
    fn test_decode_token_accepts_token_issued_before_upgrade() {
        let claims = decode_token(ACCESS_TOKEN_9_3, JWT_TEST_SECRET).unwrap();
        assert_eq!(claims.sub, "11111111-1111-4111-8111-111111111111");
        assert_eq!(claims.role, "user");
    }

    #[test]
    fn test_decode_token_rejects_invalid_tokens() {
        assert!(decode_token(&sign(&valid_claims(), JWT_TEST_SECRET), JWT_TEST_SECRET).is_ok());

        for (claim, bad_value) in [
            ("exp", serde_json::json!("99999999999")),
            ("iat", serde_json::json!("now")),
            ("role", serde_json::json!(1)),
        ] {
            let mut claims = valid_claims();
            claims[claim] = bad_value.clone();
            assert!(
                decode_token(&sign(&claims, JWT_TEST_SECRET), JWT_TEST_SECRET).is_err(),
                "accepted {claim} = {bad_value}"
            );
        }

        let mut expired = valid_claims();
        expired["exp"] = (Utc::now() - Duration::hours(1)).timestamp().into();
        assert!(decode_token(&sign(&expired, JWT_TEST_SECRET), JWT_TEST_SECRET).is_err());

        let other_key = sign(&valid_claims(), "another_secret_key_of_the_same_size");
        assert!(decode_token(&other_key, JWT_TEST_SECRET).is_err());
    }
}
