use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::auth::Claims;
use crate::handlers::auth::{AppError, MessageResponse};
use crate::models::*;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct UpdateSettingsRequest {
    pub email_notifications: Option<bool>,
    pub push_notifications: Option<bool>,
    pub webhook_notifications: Option<bool>,
    pub privacy_public_profile: Option<bool>,
    pub privacy_show_email: Option<bool>,
    pub privacy_show_stats: Option<bool>,
    pub language: Option<String>,
    pub timezone: Option<String>,
}

/// Get user settings
pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<UserSettings>, AppError> {
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Unauthorized("Invalid token".to_string()))?;

    let settings = state.user_service.get_settings(user_id).await?;

    Ok(Json(settings))
}

/// Update user settings
pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<UserSettings>, AppError> {
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Unauthorized("Invalid token".to_string()))?;

    // Build SQL update query dynamically
    let settings = sqlx::query_as::<_, UserSettings>(
        r#"
        UPDATE user_settings
        SET email_notifications = COALESCE($1, email_notifications),
            push_notifications = COALESCE($2, push_notifications),
            webhook_notifications = COALESCE($3, webhook_notifications),
            privacy_public_profile = COALESCE($4, privacy_public_profile),
            privacy_show_email = COALESCE($5, privacy_show_email),
            privacy_show_stats = COALESCE($6, privacy_show_stats),
            language = COALESCE($7, language),
            timezone = COALESCE($8, timezone),
            updated_at = NOW()
        WHERE user_id = $9
        RETURNING *
        "#,
    )
    .bind(req.email_notifications)
    .bind(req.push_notifications)
    .bind(req.webhook_notifications)
    .bind(req.privacy_public_profile)
    .bind(req.privacy_show_email)
    .bind(req.privacy_show_stats)
    .bind(&req.language)
    .bind(&req.timezone)
    .bind(user_id)
    .fetch_one(&state.db_pool)
    .await
    .map_err(|e| AppError::InternalError(e.to_string()))?;

    Ok(Json(settings))
}

/// Change password
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<MessageResponse>, AppError> {
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Unauthorized("Invalid token".to_string()))?;

    state.user_service.change_password(user_id, req).await?;

    Ok(Json(MessageResponse {
        message: "Password changed successfully".to_string(),
    }))
}

// ─── Two-factor sign-in ──────────────────────────────────────────────────

use crate::services::mailer::{self, Notice};
use crate::services::two_factor::{self, Proof};

/// Wrong codes or passwords allowed on the settings pages per 15 minutes.
pub fn over_limit(failures: i64) -> bool {
    failures >= 5
}

#[derive(Debug, Deserialize)]
pub struct SetupRequest {
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct CodeRequest {
    pub code: Option<String>,
    #[serde(alias = "recoveryCode")]
    pub recovery_code: Option<String>,
}

fn me(claims: &Claims) -> Result<Uuid, AppError> {
    Uuid::parse_str(&claims.sub).map_err(|_| AppError::Unauthorized("Invalid token".to_string()))
}

async fn guard(state: &AppState, user: Uuid) -> Result<(), AppError> {
    if over_limit(state.user_service.two_factor_failures(user).await) {
        return Err(UserError::TooManyAttempts.into());
    }
    Ok(())
}

/// Counts a wrong code or password against the limit, then passes the error on.
async fn counted<T>(state: &AppState, user: Uuid, r: UserResult<T>) -> Result<T, AppError> {
    if let Err(UserError::AuthenticationError(_)) = &r {
        state.user_service.two_factor_failed(user).await;
    }
    Ok(r?)
}

fn proof(req: CodeRequest) -> Result<Proof, AppError> {
    two_factor::login_proof(req.code, req.recovery_code)
        .ok_or_else(|| UserError::ValidationError("Enter a code or a recovery code".into()).into())
}

/// A fresh session for this browser, replacing the stored one, then the email.
async fn after_change(
    state: &AppState,
    user: Uuid,
    notice: Option<Notice>,
) -> Result<Value, AppError> {
    let u = state.user_service.get_user_by_id(user).await?;
    let session = state.user_service.issue_session(&u).await?;
    if let Some(n) = notice {
        if let Err(e) = mailer::send_two_factor_notice(&state.config.email, &u.email, n).await {
            tracing::warn!("two-factor email not sent: {e}");
        }
    }
    Ok(serde_json::to_value(session).unwrap_or(Value::Null))
}

/// GET /api/v1/settings/2fa
pub async fn two_factor_status(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<Value>, AppError> {
    let user = me(&claims)?;
    let (enabled, left) = two_factor::status(&state.db_pool, user).await?;
    Ok(Json(
        json!({ "enabled": enabled, "recoveryCodesLeft": left }),
    ))
}

/// POST /api/v1/settings/2fa/setup {password}
pub async fn two_factor_setup(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<Value>, AppError> {
    let user = me(&claims)?;
    guard(&state, user).await?;
    let u = state.user_service.get_user_by_id(user).await?;
    let right = state
        .user_service
        .auth()
        .verify_password(&req.password, &u.password_hash)
        .unwrap_or(false);
    if !right {
        state.user_service.two_factor_failed(user).await;
        return Err(UserError::AuthenticationError("Wrong password".into()).into());
    }
    let secret =
        two_factor::begin_setup(&state.db_pool, state.user_service.two_factor_key(), user).await?;
    let url = two_factor::otpauth_url(&u.email, &secret);
    Ok(Json(json!({
        "secret": secret,
        "otpauthUrl": url,
        "qrSvg": two_factor::qr_svg(&url),
    })))
}

/// POST /api/v1/settings/2fa/enable {code}
pub async fn two_factor_enable(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CodeRequest>,
) -> Result<Json<Value>, AppError> {
    let user = me(&claims)?;
    guard(&state, user).await?;
    let code = req.code.unwrap_or_default();
    let codes = counted(
        &state,
        user,
        two_factor::finish_setup(
            &state.db_pool,
            state.user_service.two_factor_key(),
            user,
            &code,
        )
        .await,
    )
    .await?;
    let session = after_change(&state, user, Some(Notice::On)).await?;
    Ok(Json(json!({ "recoveryCodes": codes, "session": session })))
}

/// POST /api/v1/settings/2fa/disable {code | recoveryCode}
pub async fn two_factor_disable(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CodeRequest>,
) -> Result<Json<Value>, AppError> {
    let user = me(&claims)?;
    guard(&state, user).await?;
    let used = counted(
        &state,
        user,
        two_factor::turn_off(
            &state.db_pool,
            state.user_service.two_factor_key(),
            user,
            proof(req)?,
        )
        .await,
    )
    .await?;
    let session = after_change(&state, user, Some(Notice::Off)).await?;
    Ok(Json(json!({ "used": used.as_str(), "session": session })))
}

/// POST /api/v1/settings/2fa/recovery-codes {code | recoveryCode}
pub async fn two_factor_recovery_codes(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CodeRequest>,
) -> Result<Json<Value>, AppError> {
    let user = me(&claims)?;
    guard(&state, user).await?;
    let codes = counted(
        &state,
        user,
        two_factor::regenerate(
            &state.db_pool,
            state.user_service.two_factor_key(),
            user,
            proof(req)?,
        )
        .await,
    )
    .await?;
    let session = after_change(&state, user, None).await?;
    Ok(Json(json!({ "recoveryCodes": codes, "session": session })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn over_limit_after_five_failures() {
        assert!(!over_limit(0));
        assert!(!over_limit(4));
        assert!(over_limit(5));
        assert!(over_limit(9));
    }
}
