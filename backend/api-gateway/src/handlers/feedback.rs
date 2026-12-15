//! Reports of wrong verdicts (analyst feedback).
//!
//! - `POST /submissions/{id}/report {"shouldBe", "reason"}`: report a scan's
//!   verdict as wrong. Signed-in sessions only, on scans you may open that
//!   were made while signed in. One report per scan per account, and at most
//!   20 open at once.
//! - `GET /submissions/{id}/report`: your report on a scan and its status.
//!
//! The site owner (an admin session; never a moderator or a team key):
//!
//! - `GET /admin/verdict-reports?status=open|confirmed|rejected`: newest
//!   first, at most 100, with the scan's verdict and engine votes.
//! - `GET /admin/verdict-reports/{id}/evidence`: what MalwareBazaar or Safe
//!   Browsing and URLhaus say now (asked through the analysis engine).
//! - `POST /admin/verdict-reports/{id}/decision {"decision": "confirm"|"reject"}`:
//!   on confirm, saves the training example first; if that fails the report
//!   stays open (502). The reporter is emailed either way.
//! - `GET /admin/verdict-reports/export?model=pe|url`: every confirmed
//!   example of that model, oldest first, as gzip JSON lines for the trainers'
//!   `--feedback` flag.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use serde::Deserialize;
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

// ─── The owner's review ────────────────────────────────────────────────────

fn owner_only(claims: &Claims) -> Result<(), ApiError> {
    if feedback::is_owner(claims) {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "only the site owner can review reports",
        ))
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
}

/// `GET /admin/verdict-reports`
pub async fn admin_list(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    owner_only(&claims)?;
    let status = q.status.unwrap_or_else(|| "open".into());
    if !["open", "confirmed", "rejected"].contains(&status.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "status is open, confirmed or rejected",
        ));
    }
    let pool = state.db.pool();
    type Row = (
        Uuid,
        Uuid,
        String,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<f64>,
        Option<String>,
        bool,
        bool,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        r#"SELECT r.id, r.submission_id, r.should_be, r.reason, r.status, r.created_at,
                  s.submission_type, s.url, s.original_filename,
                  s.metadata ->> 'consensus_verdict', s.confidence_score::float8,
                  u.username, COALESCE(s.may_train, FALSE), s.file_purged_at IS NOT NULL,
                  r.example_note
           FROM verdict_reports r
           JOIN submissions s ON s.id = r.submission_id
           LEFT JOIN users u ON u.id = r.reporter_id
           WHERE r.status = $1
           ORDER BY r.created_at DESC
           LIMIT 100"#,
    )
    .bind(&status)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.1).collect();
    let votes: Vec<(Uuid, String, String, Option<f64>)> = sqlx::query_as(
        r#"SELECT submission_id, engine_name, verdict, confidence::float8
           FROM analysis_results WHERE submission_id = ANY($1)
           ORDER BY engine_name"#,
    )
    .bind(&ids)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let reports: Vec<Value> = rows
        .into_iter()
        .map(
            |(
                id,
                sub,
                should_be,
                reason,
                status,
                created,
                kind,
                url,
                name,
                verdict,
                conf,
                who,
                train,
                purged,
                note,
            )| {
                let preview = match status.as_str() {
                    "open" => match feedback::plan_example(&kind, train, purged) {
                        feedback::ExamplePlan::None(n) => Some(n.to_string()),
                        _ => None,
                    },
                    _ => note,
                };
                let engines: Vec<Value> = votes
                    .iter()
                    .filter(|v| v.0 == sub)
                    .map(|v| json!({"name": v.1, "verdict": v.2, "confidence": v.3}))
                    .collect();
                json!({
                    "id": id,
                    "submissionId": sub,
                    "shouldBe": should_be,
                    "reason": reason,
                    "status": status,
                    "createdAt": created,
                    "scan": {
                        "type": kind,
                        "target": url.or(name).unwrap_or_default(),
                        "verdict": verdict,
                        "confidence": conf,
                    },
                    "engines": engines,
                    "reporter": who.filter(|u| !u.starts_with("deleted_")),
                    "preview": preview,
                })
            },
        )
        .collect();
    Ok(Json(json!({ "reports": reports })))
}

async fn report_scan_id(state: &AppState, id: Uuid) -> Result<Uuid, ApiError> {
    sqlx::query_scalar("SELECT submission_id FROM verdict_reports WHERE id = $1")
        .bind(id)
        .fetch_optional(state.db.pool())
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "report not found"))
}

/// Ask the analysis engine; answers its status and JSON body.
async fn ask_engine(
    state: &AppState,
    path: &str,
    submission: Uuid,
) -> Result<(u16, Value), String> {
    let resp = state
        .proxy
        .post(
            "analysis-engine",
            path,
            json!({ "submissionId": submission }),
            None,
        )
        .await
        .map_err(|e| format!("analysis engine unreachable: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// `GET /admin/verdict-reports/{id}/evidence`
pub async fn admin_evidence(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    owner_only(&claims)?;
    let scan = report_scan_id(&state, id).await?;
    match ask_engine(&state, "/feedback/evidence", scan).await {
        Ok((200, body)) => Ok(Json(body)),
        Ok((s, _)) => Err(err(
            StatusCode::BAD_GATEWAY,
            &format!("the analysis engine answered {s}"),
        )),
        Err(e) => Err(err(StatusCode::BAD_GATEWAY, &e)),
    }
}

/// The training example for a confirmed report.
async fn build_example(
    state: &AppState,
    facts: feedback::ReportFacts,
    plan: feedback::ExamplePlan,
) -> Result<feedback::Example, String> {
    match plan {
        feedback::ExamplePlan::Pe => {
            let (status, body) =
                ask_engine(state, "/feedback/pe-features", facts.submission_id).await?;
            match status {
                200 => Ok(feedback::Example {
                    kind: "pe",
                    value: Some(
                        json!({"featureset": body["featureset"], "vector": body["vector"]}),
                    ),
                    note: None,
                }),
                404 => Ok(feedback::Example::none(feedback::NOTE_PURGED)),
                422 => Ok(feedback::Example::none(feedback::NOTE_FILE_TYPE)),
                s => Err(body["error"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("the analysis engine answered {s}"))),
            }
        }
        feedback::ExamplePlan::Url => {
            let url = facts.url.clone().unwrap_or_default();
            let reports: Vec<Value> = sqlx::query_scalar(
                "SELECT metadata FROM analysis_results WHERE submission_id = $1 AND metadata IS NOT NULL",
            )
            .bind(facts.submission_id)
            .fetch_all(state.db.pool())
            .await
            .map_err(|e| format!("couldn't read the scan's results: {e}"))?;
            let r = feedback::link_route(&url, &reports);
            Ok(feedback::Example {
                kind: "url",
                value: Some(
                    json!({"url": r.url, "final_url": r.final_url, "redirects": r.redirects}),
                ),
                note: None,
            })
        }
        feedback::ExamplePlan::None(note) => Ok(feedback::Example::none(note)),
    }
}

#[derive(Deserialize)]
pub struct DecisionBody {
    decision: String,
}

/// `POST /admin/verdict-reports/{id}/decision`
pub async fn admin_decide(
    State(state): State<AppState>,
    claims: Claims,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionBody>,
) -> Result<Json<Value>, ApiError> {
    owner_only(&claims)?;
    let decision = match body.decision.as_str() {
        "confirm" => feedback::Decision::Confirm,
        "reject" => feedback::Decision::Reject,
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "decision is confirm or reject",
            ))
        }
    };
    let pool = state.db.pool();
    let done = feedback::decide(pool, id, decision, claims.sub, |facts, plan| {
        build_example(&state, facts, plan)
    })
    .await
    .map_err(|e| match e {
        feedback::DecideError::NotFound => err(StatusCode::NOT_FOUND, "report not found"),
        feedback::DecideError::NotOpen => {
            err(StatusCode::CONFLICT, "this report was already decided")
        }
        feedback::DecideError::Example(m) => {
            tracing::warn!("feedback: no example for report {id}: {m}");
            err(
                StatusCode::BAD_GATEWAY,
                &format!("couldn't save the training example, so nothing changed: {m}"),
            )
        }
        feedback::DecideError::Db(e) => db_err(e),
    })?;
    audit::Event::by(&claims, "feedback.decided")
        .target("submission", done.facts.submission_id)
        .detail("status", json!(done.status))
        .detail("exampleKind", json!(done.example.as_ref().map(|e| e.kind)))
        .record(pool)
        .await;
    notify_reporter(&state, &done).await;
    Ok(Json(json!({
        "status": done.status,
        "exampleKind": done.example.as_ref().map(|e| e.kind),
        "exampleNote": done.example.as_ref().and_then(|e| e.note.clone()),
    })))
}

/// Email the reporter. A failure is logged; the decision stands.
async fn notify_reporter(state: &AppState, done: &feedback::Decided) {
    let email: Option<String> =
        sqlx::query_scalar("SELECT email FROM users WHERE id = $1 AND is_active IS NOT FALSE")
            .bind(done.facts.reporter_id)
            .fetch_optional(state.db.pool())
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("feedback: couldn't read the reporter's address: {e}");
                None
            })
            .filter(|e: &String| !e.ends_with("@removed.invalid"));
    let link = format!(
        "{}/analysis/{}",
        crate::services::webhook_delivery::web_url(),
        done.facts.submission_id
    );
    let Some((to, subject, body)) = feedback::decision_email(
        done.facts.should_be,
        done.status == "confirmed",
        &link,
        email.as_deref(),
    ) else {
        return;
    };
    let Some(mailer) = crate::services::mailer::Mailer::from_env() else {
        tracing::info!("feedback: SMTP isn't configured; the reporter isn't emailed");
        return;
    };
    if let Err(e) = mailer.send_text(&to, &subject, body).await {
        tracing::warn!("feedback: emailing the reporter failed: {e}");
    }
}

#[derive(Deserialize)]
pub struct ExportQuery {
    model: Option<String>,
}

/// `GET /admin/verdict-reports/export?model=pe|url`
pub async fn admin_export(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<ExportQuery>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    use std::io::Write;

    owner_only(&claims)?;
    let model = q.model.unwrap_or_default();
    if model != "pe" && model != "url" {
        return Err(err(StatusCode::BAD_REQUEST, "model is pe or url"));
    }
    type Row = (Uuid, String, String, chrono::DateTime<chrono::Utc>, Value);
    let rows: Vec<Row> = sqlx::query_as(
        r#"SELECT id, should_be, example_kind, decided_at, example FROM verdict_reports
           WHERE status = 'confirmed' AND example_kind = $1 AND example IS NOT NULL
             AND decided_at IS NOT NULL
           ORDER BY decided_at, id"#,
    )
    .bind(&model)
    .fetch_all(state.db.pool())
    .await
    .map_err(db_err)?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let write_failed = |e: std::io::Error| {
        tracing::error!("feedback export: compressing failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
    };
    for (id, should_be, kind, at, example) in rows {
        let label = feedback::ShouldBe::parse(&should_be)
            .map(|s| s.label())
            .unwrap_or(0);
        if let Some(line) = feedback::export_line(&model, &kind, id, label, at, &example) {
            gz.write_all(line.as_bytes()).map_err(write_failed)?;
            gz.write_all(b"\n").map_err(write_failed)?;
        }
    }
    let body = gz.finish().map_err(write_failed)?;
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/gzip".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"verdyx-feedback-{model}.jsonl.gz\""),
            ),
        ],
        body,
    )
        .into_response())
}
