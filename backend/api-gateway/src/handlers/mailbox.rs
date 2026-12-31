//! The hosted phishing mailbox ([`crate::services::mailbox`]):
//!
//! - `GET /orgs/{id}/mailbox`: the address and recent reports, for any member
//! - `PUT /orgs/{id}/mailbox`: turn it, or its replies, on or off
//! - `POST /orgs/{id}/mailbox/rotate`: a new address; the old one stops
//! - `POST /mailbox/inbound`: an email, from Verdyx's own Email Worker
//!
//! Intake answers `200` when the email is taken (or was before), `422` when
//! it never will be, and anything else when the sender should try again.

// Query rows are read as plain tuples.
#![allow(clippy::type_complexity)]

use std::time::Duration;

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, Request, StatusCode},
    response::Json,
};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;

use crate::handlers::organization::{can_manage, member_role};
use crate::handlers::submission::{
    email_filename, insert_and_queue, team_quota_left, write_upload, ScanRow,
};
use crate::middleware::auth::Claims;
use crate::services::mailbox::{self, Claim, Config, Mailbox, Report};
use crate::services::{audit, mailer::Mailer};
use crate::utils::crypto::calculate_file_hash;
use crate::AppState;

const RECENT: i64 = 25;

/// One email at a time: each takes up to three times its size in memory, and
/// the gateway's container is small.
static INTAKE: Semaphore = Semaphore::const_new(1);
const INTAKE_WAIT: Duration = Duration::from_secs(10);
const BODY_WAIT: Duration = Duration::from_secs(30);

type ApiError = (StatusCode, Json<Value>);
type ApiResult<T> = Result<T, ApiError>;

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("mailbox query failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

/// The caller's role in the team.
async fn role(state: &AppState, org_id: Uuid, claims: &Claims) -> ApiResult<String> {
    member_role(state.db.pool(), org_id, claims.sub)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))
}

async fn require_manager(state: &AppState, org_id: Uuid, claims: &Claims) -> ApiResult<()> {
    if can_manage(&role(state, org_id, claims).await?) {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "only owners and admins can change the phishing mailbox",
        ))
    }
}

fn config() -> ApiResult<Config> {
    Config::from_env().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "the phishing mailbox isn't set up on this server",
        )
    })
}

// ─── Settings ─────────────────────────────────────────────────────────────

/// `GET /orgs/{id}/mailbox`
pub async fn get_mailbox(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    role(&state, org_id, &claims).await?;
    let pool = state.db.pool();
    let config = Config::from_env();
    let row: Option<(String, bool, bool)> = sqlx::query_as(
        "SELECT address_key, enabled, replies FROM team_mailboxes WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let domains = crate::handlers::sso::verified_domains(pool, org_id)
        .await
        .map_err(db_err)?;
    let reports: Vec<(
        Uuid,
        String,
        bool,
        String,
        DateTime<Utc>,
        Option<String>,
        String,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT s.id, r.reporter, r.sender_verified, r.reply_state, r.created_at,
                s.original_filename, s.analysis_status::text,
                COALESCE(s.metadata ->> 'consensus_verdict',
                         CASE WHEN s.is_malicious THEN 'malicious' END)
         FROM mailbox_reports r JOIN submissions s ON s.id = r.submission_id
         WHERE r.organization_id = $1
         ORDER BY r.created_at DESC LIMIT $2",
    )
    .bind(org_id)
    .bind(RECENT)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let (tag, enabled, replies) = match row {
        Some((tag, enabled, replies)) => (Some(tag), enabled, replies),
        None => (None, false, true),
    };
    Ok(Json(json!({
        "available": config.is_some(),
        "canReply": Mailer::available(),
        "address": tag.zip(config).map(|(t, c)| c.address_of(&t)),
        "enabled": enabled,
        "replies": replies,
        "domains": domains,
        "reports": reports.into_iter().map(|r| json!({
            "submissionId": r.0,
            "reporter": r.1,
            "senderVerified": r.2,
            "reply": r.3,
            "receivedAt": r.4,
            "name": r.5,
            "status": r.6,
            "verdict": r.7,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct MailboxInput {
    pub enabled: Option<bool>,
    pub replies: Option<bool>,
}

/// `PUT /orgs/{id}/mailbox`. Turning it on the first time makes the address.
pub async fn put_mailbox(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
    Json(body): Json<MailboxInput>,
) -> ApiResult<Json<Value>> {
    require_manager(&state, org_id, &claims).await?;
    if body.enabled != Some(false) {
        config()?;
    }
    let pool = state.db.pool();
    let name: String = sqlx::query_scalar("SELECT name FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    // Whoever turns it on answers for its scans.
    let (enabled, replies): (bool, bool) = sqlx::query_as(
        "INSERT INTO team_mailboxes (organization_id, address_key, enabled, replies, created_by)
         VALUES ($1, $2, COALESCE($3, FALSE), COALESCE($4, TRUE), $5)
         ON CONFLICT (organization_id) DO UPDATE SET
             created_by = CASE WHEN $3 AND NOT team_mailboxes.enabled
                               THEN EXCLUDED.created_by ELSE team_mailboxes.created_by END,
             enabled = COALESCE($3, team_mailboxes.enabled),
             replies = COALESCE($4, team_mailboxes.replies),
             updated_at = NOW()
         RETURNING enabled, replies",
    )
    .bind(org_id)
    .bind(mailbox::new_tag(&name))
    .bind(body.enabled)
    .bind(body.replies)
    .bind(claims.sub)
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    audit::Event::by(&claims, "team.mailbox_changed")
        .team(org_id)
        .detail("enabled", enabled)
        .detail("replies", replies)
        .record(pool)
        .await;
    get_mailbox(State(state), claims, Path(org_id)).await
}

/// `POST /orgs/{id}/mailbox/rotate`
pub async fn rotate(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    require_manager(&state, org_id, &claims).await?;
    config()?;
    let pool = state.db.pool();
    let name: String = sqlx::query_scalar("SELECT name FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    let changed = sqlx::query(
        "UPDATE team_mailboxes SET address_key = $2, updated_at = NOW() WHERE organization_id = $1",
    )
    .bind(org_id)
    .bind(mailbox::new_tag(&name))
    .execute(pool)
    .await
    .map_err(db_err)?;
    if changed.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "turn the phishing mailbox on first",
        ));
    }
    audit::Event::by(&claims, "team.mailbox_rotated")
        .team(org_id)
        .record(pool)
        .await;
    get_mailbox(State(state), claims, Path(org_id)).await
}

// ─── Intake ───────────────────────────────────────────────────────────────

/// One answer for an unknown address and for a sender the team doesn't take
/// reports from, so addresses can't be probed.
fn not_accepted() -> ApiError {
    err(
        StatusCode::UNPROCESSABLE_ENTITY,
        "this address doesn't take mail from you",
    )
}

/// A header the Email Worker percent-encoded.
fn sent(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| urlencoding::decode(v).ok())
        .map(|v| v.into_owned())
        .unwrap_or_default()
}

/// The email, in one buffer of the right size: growing one as it arrives can
/// take twice the memory.
async fn read_body(body: Body, length: usize) -> ApiResult<Vec<u8>> {
    let mut raw = Vec::with_capacity(length.min(mailbox::MAX_EMAIL_BYTES));
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the email didn't arrive whole",
            )
        })?;
        if raw.len() + chunk.len() > mailbox::MAX_EMAIL_BYTES {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "the email is too large",
            ));
        }
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

/// `POST /mailbox/inbound`: the raw email, with the envelope's addresses in
/// `X-Verdyx-Recipient` and `X-Verdyx-Sender`.
pub async fn inbound(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request<Body>,
) -> ApiResult<Json<Value>> {
    let config = config()?;
    // Before the body is read, so only the Worker can make us hold one.
    let given = headers
        .get("x-verdyx-mailbox-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !config.key_matches(given) {
        return Err(err(StatusCode::UNAUTHORIZED, "wrong key"));
    }
    let pool = state.db.pool();
    // Also before the body: strangers can write to addresses nobody has.
    let tag = config
        .tag_of(&sent(&headers, "x-verdyx-recipient"))
        .ok_or_else(not_accepted)?;
    let team = mailbox::find(pool, &tag)
        .await
        .map_err(db_err)?
        .ok_or_else(not_accepted)?;
    let busy = || err(StatusCode::SERVICE_UNAVAILABLE, "busy; try again shortly");
    let _turn = timeout(INTAKE_WAIT, INTAKE.acquire())
        .await
        .map_err(|_| busy())?
        .map_err(|_| busy())?;
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let raw = timeout(BODY_WAIT, read_body(request.into_body(), length))
        .await
        .map_err(|_| busy())??;
    let report =
        mailbox::read(&raw, &sent(&headers, "x-verdyx-sender")).ok_or_else(not_accepted)?;
    if !mailbox::sender_allowed(pool, team.organization_id, &report.from)
        .await
        .map_err(db_err)?
    {
        return Err(not_accepted());
    }
    let org = team.organization_id;
    if mailbox::too_many(pool, org, &report.from)
        .await
        .map_err(db_err)?
    {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many reports this hour; try again later",
        ));
    }
    let id = match mailbox::claim(pool, org, &report).await.map_err(db_err)? {
        Claim::New(id) => id,
        Claim::Repeat => return Ok(Json(json!({ "accepted": true, "repeat": true }))),
        Claim::Busy => {
            return Err(err(
                StatusCode::SERVICE_UNAVAILABLE,
                "this message is being saved",
            ))
        }
    };
    match save(&state, &team, &report, id, raw).await {
        Ok(submission) => Ok(Json(json!({ "accepted": true, "id": submission }))),
        Err(e) => {
            if let Err(e) = mailbox::release(pool, id).await {
                tracing::warn!("mailbox: couldn't give a message back: {e}");
            }
            Err(e)
        }
    }
}

/// Makes the scan.
async fn save(
    state: &AppState,
    team: &Mailbox,
    report: &Report,
    report_id: Uuid,
    raw: Vec<u8>,
) -> ApiResult<Uuid> {
    let pool = state.db.pool();
    let org = team.organization_id;
    // The scan has its report's id, so a delivery that takes over after a
    // crash finds the scan already saved.
    let id = report_id;
    let reply = team.replies && report.verified && !report.automatic && Mailer::available();
    let saved: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM submissions WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    if saved {
        mailbox::attach(pool, report_id, id, reply)
            .await
            .map_err(db_err)?;
        return Ok(id);
    }
    // Trying again won't help until next month.
    team_quota_left(state, Some(org)).await.map_err(|_| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "your team has used its scans for this month",
        )
    })?;
    let data = mailbox::original(raw);
    let submitter = mailbox::submitter(pool, team).await.map_err(db_err)?;
    let filename = email_filename(&data);
    let path = write_upload(state, id, &data)
        .await
        .map_err(|s| err(s, "couldn't store the email"))?;
    // The scan's own text doesn't name the reporter; the team's list does.
    let metadata = json!({
        "analysisType": "full",
        "priority": false,
        "description": "Reported to the team's phishing mailbox",
        "source": { "kind": "mailbox" },
    });
    let may_upload_file =
        crate::handlers::privacy::may_upload_file(pool, submitter, Some(org)).await;
    let may_train = crate::services::feedback::may_train(pool, submitter, Some(org)).await;
    insert_and_queue(
        state,
        ScanRow {
            id,
            submitter_id: submitter,
            filename: &filename,
            file_hash: &calculate_file_hash(&data),
            url: None,
            file_size: data.len() as i64,
            mime_type: "message/rfc822",
            file_path: Some(&path),
            submission_type: "email",
            metadata: &metadata,
            created_at: Utc::now(),
            organization_id: Some(org),
            may_upload_file,
            may_train,
            priority: false,
        },
    )
    .await
    .map_err(db_err)?;
    // The scan is saved: refusing now would only make a second one.
    if let Err(e) = mailbox::attach(pool, report_id, id, reply).await {
        tracing::error!("mailbox: scan {id} lost its report: {e}");
    }
    audit::Event::system("scan.created")
        .team(org)
        .target("submission", id)
        .detail("type", "email")
        // The reporter's address stays out: the log can't be edited, so it
        // would outlive the scan.
        .detail("reported", true)
        .detail("senderVerified", report.verified)
        .record(pool)
        .await;
    Ok(id)
}
