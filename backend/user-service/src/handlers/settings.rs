use axum::{extract::State, Extension, Json};
use serde::Deserialize;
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
