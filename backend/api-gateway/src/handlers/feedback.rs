//! Reports of wrong verdicts (analyst feedback).
//!
//! - `POST /submissions/{id}/report {"shouldBe", "reason"}`: report a scan's
//!   verdict as wrong. Signed-in sessions only, on scans you may open that
//!   were made while signed in. One report per scan per account, and at most
//!   20 open at once.
//! - `GET /submissions/{id}/report`: your report on a scan and its status.
//!
//! Only the site owner decides reports (see `services::feedback`).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::submission::load_visible_submission;
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::services::feedback::{self, ReportError, MAX_OPEN_REPORTS};
use crate::AppState;

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("feedback request failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

/// `POST /submissions/{id}/report`
pub async fn report_scan(
    State(state): State<AppState>,
    claims: Option<Claims>,
    Path(submission_id): Path<Uuid>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let claims = claims.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "sign in first"))?;
    if claims.org_id.is_some() {
        return Err(err(StatusCode::FORBIDDEN, "a team key can't report scans"));
    }
    let scan = load_visible_submission(&state, submission_id, Some(&claims))
        .await
        .map_err(|s| match s {
            StatusCode::NOT_FOUND => err(StatusCode::NOT_FOUND, "scan not found"),
            _ => err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong"),
        })?;
    if scan.submitter_id.is_nil() {
        return Err(err(
            StatusCode::CONFLICT,
            "scans made while signed out can't be reported",
        ));
    }
    let (should_be, reason) =
        feedback::validate_report(&body).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let pool = state.db.pool();
    if feedback::open_report_count(pool, claims.sub)
        .await
        .map_err(db_err)?
        >= MAX_OPEN_REPORTS
    {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "you have 20 open reports; wait for them to be reviewed",
        ));
    }
    let id = match feedback::insert_report(
        pool,
        submission_id,
        claims.sub,
        scan.submitter_id,
        scan.organization_id,
        should_be,
        &reason,
    )
    .await
    {
        Ok(id) => id,
        Err(ReportError::AlreadyReported) => {
            return Err(err(
                StatusCode::CONFLICT,
                "you've already reported this scan",
            ))
        }
        Err(ReportError::Db(e)) => return Err(db_err(e)),
    };
    let mut event = audit::Event::by(&claims, "feedback.reported")
        .target("submission", submission_id)
        .detail("shouldBe", json!(should_be.as_str()));
    if let Some(t) = scan.organization_id {
        event = event.team(t);
    }
    event.record(pool).await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "status": "open" })),
    ))
}

/// `GET /submissions/{id}/report`
pub async fn my_report(
    State(state): State<AppState>,
    claims: Option<Claims>,
    Path(submission_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let claims = claims.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "sign in first"))?;
    type Row = (
        Uuid,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    );
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT id, should_be, status, created_at, decided_at FROM verdict_reports
           WHERE submission_id = $1 AND reporter_id = $2"#,
    )
    .bind(submission_id)
    .bind(claims.sub)
    .fetch_optional(state.db.pool())
    .await
    .map_err(db_err)?;
    let (id, should_be, status, created_at, decided_at) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "no report"))?;
    Ok(Json(json!({
        "id": id,
        "shouldBe": should_be,
        "status": status,
        "createdAt": created_at,
        "decidedAt": decided_at,
    })))
}
