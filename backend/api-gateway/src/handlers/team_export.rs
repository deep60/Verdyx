//! `GET /orgs/{id}/export`: everything a team has in Verdyx, as one JSON file.
//! Owners and admins, signed in (API keys can't use `/orgs`).
//!
//! Left out: uploaded files (their hashes are in), anything secret (keys,
//! signing secrets, destination addresses that work like a password, storage
//! and sign-in credentials, domain verification codes, the mailbox address),
//! and members' IP addresses and browsers, which admins can't see either.
//!
//! The file is written a page at a time, so a big team doesn't fill the
//! gateway's memory, and a slow download doesn't hold a database connection.
//! If a query fails part-way the download breaks off, rather than ending as a
//! file that looks complete.

use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{Json, Response},
};
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::organization::{can_manage, member_role};
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::AppState;

const PAGE: i64 = 200;

/// Long lists, read by `id` a page at a time: `$1` team, `$2` last id seen,
/// `$3` page size.
const PAGED: &[(&str, &str)] = &[
    (
        "scans",
        r#"SELECT s.id, s.created_at, s.submitter_id, s.submission_type, s.original_filename, s.url,
                  s.file_hash, s.file_size, s.mime_type, s.analysis_status, s.is_malicious,
                  s.file_purged_at, s.metadata ->> 'description' AS description,
                  s.metadata ->> 'consensus_verdict' AS verdict,
                  (SELECT COALESCE(json_agg(json_build_object(
                       'engine', COALESCE(r.engine_name, r.engine_id::text), 'verdict', r.verdict,
                       'confidence', COALESCE(r.confidence, r.confidence_score::float8),
                       'severity', r.severity, 'categories', r.categories, 'at', r.created_at)
                     ORDER BY r.created_at), '[]'::json)
                   FROM analysis_results r WHERE r.submission_id = s.id) AS results
           FROM submissions s
           WHERE s.organization_id = $1 AND s.id > $2 ORDER BY s.id LIMIT $3"#,
    ),
    (
        "reportedEmails",
        r#"SELECT id, submission_id, reporter, sender_verified, reply_state, created_at
           FROM mailbox_reports WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "verdictReports",
        // Who reported, and why, was written for Verdyx's reviewers only.
        r#"SELECT id, submission_id, should_be, status, created_at, decided_at
           FROM verdict_reports WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "findings",
        r#"SELECT f.id, f.kind, f.root_domain, f.asset, f.title, f.severity, f.confidence, f.status,
                  f.evidence, f.first_seen, f.last_seen, f.last_checked_at, f.last_check_result,
                  f.created_by, f.created_at, f.updated_at,
                  (SELECT COALESCE(json_agg(json_build_object(
                       'kind', e.kind, 'by', e.actor_id, 'from', e.from_status, 'to', e.to_status,
                       'note', e.note, 'at', e.created_at) ORDER BY e.created_at), '[]'::json)
                   FROM finding_events e WHERE e.finding_id = f.id) AS history,
                  (SELECT i.issue_url FROM finding_issues i WHERE i.finding_id = f.id LIMIT 1) AS issue_url
           FROM findings f
           WHERE f.organization_id = $1 AND f.id > $2 ORDER BY f.id LIMIT $3"#,
    ),
    (
        "domainScans",
        r#"SELECT id, created_by, root_domain, target_url, status, incomplete, detected, new_count,
                  seen_again, reopened, subdomains_total, subdomains_live, live_subdomains, started_at,
                  duration_ms
           FROM scan_runs WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "alerts",
        r#"SELECT id, domain, new_subdomains, findings, new_third_parties, top_severity, read_at,
                  read_by, created_at
           FROM alerts WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "relatedAssets",
        r#"SELECT id, kind, name, label, first_seen, last_seen
           FROM asset_entities WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "assetRelationships",
        r#"SELECT id, root_domain, source_id, type, target_id, confidence, source, first_seen,
                  last_seen, ended_at
           FROM asset_relationships WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
    (
        "retrohunts",
        // Rules are left out: teammates can't see each other's.
        r#"SELECT id, user_id, status, files_total, files_scanned, matches, created_at,
                  finished_at
           FROM retrohunt_jobs WHERE organization_id = $1 AND id > $2 ORDER BY id LIMIT $3"#,
    ),
];

/// Short lists, read at once: `$1` team.
const WHOLE: &[(&str, &str)] = &[
    (
        "members",
        r#"SELECT m.user_id, u.username, u.email, m.role, m.joined_at
           FROM organization_members m LEFT JOIN users u ON u.id = m.user_id
           WHERE m.organization_id = $1 ORDER BY m.joined_at"#,
    ),
    (
        "invitations",
        r#"SELECT email, role, invited_by, created_at, expires_at, accepted_at
           FROM organization_invitations WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "apiKeys",
        r#"SELECT id, name, key_prefix AS prefix, permissions AS scopes, user_id AS created_by,
                  is_active, created_at, last_used_at, expires_at
           FROM api_keys WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "destinations",
        r#"SELECT id, kind, description, events, is_active, created_at, last_triggered_at
           FROM webhooks WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "domains",
        r#"SELECT id, domain, status, method, verified_at, monitor_enabled, monitor_interval_hours,
                  created_by, created_at
           FROM assets WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "alertRules",
        r#"SELECT new_subdomains, new_issues, reopened, new_third_parties, min_severity, updated_at
           FROM alert_rules WHERE organization_id = $1"#,
    ),
    (
        "liveHunts",
        r#"SELECT id, user_id, name, enabled, matches, last_match_at, created_at
           FROM live_hunts WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "storageConnections",
        r#"SELECT id, name, provider, endpoint, region, bucket, prefix, analysis_type,
                  interval_minutes, enabled, last_run_at, created_by, created_at
           FROM storage_connections WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "github",
        r#"SELECT repo, min_severity, enabled, last_sync_at, created_at
           FROM github_connections WHERE organization_id = $1"#,
    ),
    (
        "mailbox",
        r#"SELECT enabled, replies, created_at FROM team_mailboxes WHERE organization_id = $1"#,
    ),
    (
        "singleSignOn",
        r#"SELECT issuer, client_id, enabled, required, join_role, created_at
           FROM team_sso WHERE organization_id = $1"#,
    ),
    (
        "signInDomains",
        r#"SELECT domain, verified_at, created_at FROM team_domains
           WHERE organization_id = $1 ORDER BY domain"#,
    ),
    (
        "directoryUsers",
        r#"SELECT user_id, external_id, user_name, given_name, family_name, display_name, active,
                  created_at
           FROM scim_users WHERE organization_id = $1 ORDER BY created_at"#,
    ),
    (
        "activity",
        r#"SELECT e.id, e.occurred_at, e.action, e.actor_id, e.via, e.subject_user_id, e.target_type,
                  e.target_id, e.details - 'reportedBy' AS details
           FROM audit_events e WHERE e.organization_id = $1 ORDER BY e.id DESC LIMIT 10000"#,
    ),
];

const TEAM_SQL: &str = r#"SELECT row_to_json(t) FROM (
    SELECT id, name, created_by, created_at, scan_retention_days, share_files_with_virustotal,
           train_on_files, plan, billing_status, billing_interval, billing_period_end,
           require_two_factor
    FROM organizations WHERE id = $1) t"#;

fn err(status: StatusCode, message: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> (StatusCode, Json<Value>) {
    tracing::error!("team export failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

/// `GET /orgs/{id}/export`
pub async fn export_team(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let pool = state.db.pool().clone();
    match member_role(&pool, org_id, &claims).await.map_err(db_err)? {
        Some(role) if can_manage(&role) => {}
        Some(_) => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "only owners and admins can do this",
            ))
        }
        None => return Err(err(StatusCode::NOT_FOUND, "team not found")),
    }
    let team: Value = sqlx::query_scalar(TEAM_SQL)
        .bind(org_id)
        .fetch_optional(&pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    audit::Event::by(&claims, "team.exported")
        .team(org_id)
        .record(&pool)
        .await;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    tokio::spawn(async move {
        if let Err(Stop::Failed(e)) = write(&pool, org_id, &team, &tx).await {
            tracing::error!("team export of {org_id} broke off: {e}");
            let _ = tx.send(Err(std::io::Error::other("export failed"))).await;
        }
    });
    let body = Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|chunk| (chunk, rx))
    }));
    let mut resp = Response::new(body);
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let name = format!(
        "attachment; filename=\"verdyx-team-export-{}.json\"",
        Utc::now().format("%Y-%m-%d")
    );
    if let Ok(v) = HeaderValue::from_str(&name) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

enum Stop {
    Failed(sqlx::Error),
    /// The person closed the download.
    Gone,
}

impl From<sqlx::Error> for Stop {
    fn from(e: sqlx::Error) -> Self {
        Stop::Failed(e)
    }
}

type Out = tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>;

async fn write(pool: &PgPool, org: Uuid, team: &Value, out: &Out) -> Result<(), Stop> {
    let send = |text: String| async move {
        out.send(Ok(Bytes::from(text)))
            .await
            .map_err(|_| Stop::Gone)
    };
    let head = json!({
        "format": "verdyx-team-export/1",
        "generatedAt": Utc::now(),
        "note": "Uploaded files aren't included; their hashes are. Secrets (API keys, passwords, destination addresses, the mailbox address) are never exported. Activity is the latest 10,000 events.",
        "team": team,
    })
    .to_string();
    // Reopen the object, to add the lists.
    send(head[..head.len() - 1].to_string()).await?;
    for (name, sql) in WHOLE {
        let rows: Vec<Value> = sqlx::query_scalar(&format!("SELECT row_to_json(t) FROM ({sql}) t"))
            .bind(org)
            .fetch_all(pool)
            .await?;
        send(format!(",\n\"{name}\":{}", Value::Array(rows))).await?;
    }
    for (name, sql) in PAGED {
        send(format!(",\n\"{name}\":[")).await?;
        let sql = format!("SELECT t.id, row_to_json(t) FROM ({sql}) t ORDER BY t.id");
        let mut last = Uuid::nil();
        let mut first = true;
        loop {
            let rows: Vec<(Uuid, Value)> = sqlx::query_as(&sql)
                .bind(org)
                .bind(last)
                .bind(PAGE)
                .fetch_all(pool)
                .await?;
            let Some((id, _)) = rows.last() else { break };
            last = *id;
            let full = rows.len() as i64 == PAGE;
            let mut text = String::new();
            for (_, row) in &rows {
                text.push_str(if first { "\n" } else { ",\n" });
                first = false;
                text.push_str(&row.to_string());
            }
            send(text).await?;
            if !full {
                break;
            }
        }
        send("]".to_string()).await?;
    }
    send("}\n".to_string()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a real database; runs only when API_GATEWAY_DATABASE_URL is set.
    #[tokio::test]
    async fn a_team_gets_all_its_scans_and_no_secrets() {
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
        let (org, other, user) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let run = |sql: String| {
            let db = db.clone();
            async move { sqlx::raw_sql(&sql).execute(&db).await.unwrap() }
        };
        for o in [org, other] {
            run(format!(
                "INSERT INTO organizations (id, name, created_by) VALUES ('{o}', 'T', '{user}');
                 INSERT INTO submissions (id, submitter_id, organization_id, submission_type, analysis_status, file_hash, file_path)
                 SELECT gen_random_uuid(), '{user}', '{o}', 'file', 'completed', '{o}', 'path-SEEKRIT'
                 FROM generate_series(1, 401);"
            ))
            .await;
        }
        run(format!(
            "INSERT INTO webhooks (user_id, url, events, secret, kind, organization_id, credential)
               VALUES ('{user}', 'https://hooks.example/SEEKRIT', '{{}}', 'SEEKRIT', 'slack', '{org}', 'SEEKRIT');
             INSERT INTO api_keys (user_id, key_hash, name, organization_id) VALUES ('{user}', 'SEEKRIT-{org}', 'ci', '{org}');
             INSERT INTO team_mailboxes (organization_id, address_key, created_by) VALUES ('{org}', 'SEEKRIT{}', '{user}');
             INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, invited_by, expires_at)
               VALUES (gen_random_uuid(), '{org}', 'x@corp.example', 'member', 'SEEKRIT-{org}', '{user}', NOW());
             INSERT INTO audit_events (action, organization_id, ip, user_agent) VALUES ('team.renamed', '{org}', '203.0.113.9', 'SEEKRIT');
             INSERT INTO live_hunts (id, user_id, organization_id, name, rule_text) VALUES (gen_random_uuid(), '{user}', '{org}', 'h', 'SEEKRIT');
             INSERT INTO verdict_reports (id, submission_id, reporter_id, scan_owner_id, organization_id, should_be, reason)
               SELECT gen_random_uuid(), id, '{user}', '{user}', '{org}', 'safe', 'SEEKRIT reason' FROM submissions WHERE organization_id = '{org}' LIMIT 1;",
            &org.simple().to_string()[..12]
        ))
        .await;

        let team: Value = sqlx::query_scalar(TEAM_SQL)
            .bind(org)
            .fetch_one(&db)
            .await
            .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let pool = db.clone();
        let writer = tokio::spawn(async move { write(&pool, org, &team, &tx).await.is_ok() });
        let mut text = String::new();
        while let Some(chunk) = rx.recv().await {
            text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        }
        assert!(writer.await.unwrap());
        let v: Value = serde_json::from_str(&text).unwrap();
        let scans = v["scans"].as_array().unwrap();
        let ids: std::collections::HashSet<_> = scans.iter().map(|s| s["id"].to_string()).collect();
        assert_eq!(
            (scans.len(), ids.len()),
            (401, 401),
            "every page, no repeats"
        );
        assert!(scans.iter().all(|s| s["file_hash"] == org.to_string()));
        assert_eq!(v["team"]["id"], org.to_string());
        assert_eq!(v["destinations"][0]["kind"], "slack");
        assert_eq!(v["activity"][0]["action"], "team.renamed");
        for (name, _) in PAGED.iter().chain(WHOLE) {
            assert!(v[name].is_array(), "{name}");
        }
        for leak in ["SEEKRIT", "203.0.113.9"] {
            assert!(!text.contains(leak), "{leak}");
        }
        run(format!(
            "DELETE FROM submissions WHERE submitter_id = '{user}'; DELETE FROM organizations WHERE created_by = '{user}'"
        ))
        .await;
    }
}
