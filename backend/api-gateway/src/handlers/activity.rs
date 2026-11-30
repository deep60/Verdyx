//! `GET /api/v1/analysis/activity`: the numbers behind the console's
//! Analytics tab, all from one place and one scope, so the cards and the
//! charts describe the same scans.
//!
//! - `scope=mine` (the default) counts the signed-in user's scans;
//!   `scope=all` counts every scan on Verdyx.
//! - `tz` is the viewer's IANA time zone, so "today" and the days in the
//!   chart are theirs. An unknown zone falls back to UTC.
//!
//! A scan's outcome is its consensus verdict once finished, `pending` while
//! it runs, and `failed` if it stopped. Suspicious stays suspicious; it is
//! never counted as clean.

use std::collections::HashMap;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Json,
};
use chrono::{Duration, NaiveDate, NaiveDateTime, Timelike, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::middleware::auth::Claims;
use crate::AppState;

/// Days in the verdict chart, today included.
pub const DAYS: i64 = 14;
/// Hours in the volume chart, the current hour included.
pub const HOURS: i64 = 24;

#[derive(Debug, Deserialize)]
pub struct ActivityQuery {
    pub scope: Option<String>,
    pub tz: Option<String>,
}

/// Outcomes, in the order the charts stack them.
pub const OUTCOMES: [&str; 6] = [
    "malicious",
    "suspicious",
    "benign",
    "unknown",
    "pending",
    "failed",
];

/// One outcome per scan, from its status and stored verdict.
const OUTCOME_SQL: &str = r#"
    CASE
        WHEN COALESCE(analysis_status, 'pending') IN ('pending', 'queued', 'analyzing', 'processing') THEN 'pending'
        WHEN analysis_status = 'completed' THEN
            CASE LOWER(COALESCE(NULLIF(metadata ->> 'consensus_verdict', ''),
                                CASE WHEN is_malicious THEN 'malicious'
                                     WHEN is_malicious = false THEN 'benign' END,
                                'unknown'))
                WHEN 'malicious' THEN 'malicious'
                WHEN 'suspicious' THEN 'suspicious'
                WHEN 'benign' THEN 'benign'
                WHEN 'clean' THEN 'benign'
                ELSE 'unknown'
            END
        ELSE 'failed'
    END
"#;

pub async fn get_activity(
    State(state): State<AppState>,
    claims: Option<Claims>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<Value>, StatusCode> {
    let owner = match query.scope.as_deref() {
        Some("all") => None,
        None | Some("mine") => Some(claims.ok_or(StatusCode::UNAUTHORIZED)?.sub),
        Some(_) => return Err(StatusCode::BAD_REQUEST),
    };
    let pool = state.db.pool();
    let tz = timezone(pool, query.tz.as_deref()).await;
    activity(pool, owner, &tz).await.map(Json).map_err(|e| {
        tracing::error!("activity query failed: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// The zone if Postgres knows it, else UTC.
async fn timezone(pool: &PgPool, requested: Option<&str>) -> String {
    let Some(tz) = requested.filter(|t| !t.is_empty() && t.len() <= 64) else {
        return "UTC".to_string();
    };
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)")
            .bind(tz)
            .fetch_one(pool)
            .await
            .unwrap_or(false);
    if known {
        tz.to_string()
    } else {
        "UTC".to_string()
    }
}

pub async fn activity(pool: &PgPool, owner: Option<Uuid>, tz: &str) -> Result<Value, sqlx::Error> {
    let today: NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE $1)::date")
        .bind(tz)
        .fetch_one(pool)
        .await?;

    let totals: Vec<(String, i64, i64)> = sqlx::query_as(&format!(
        "SELECT outcome, COUNT(*)::bigint, COUNT(*) FILTER (WHERE day = $3)::bigint
         FROM (SELECT {OUTCOME_SQL} AS outcome, (created_at AT TIME ZONE $2)::date AS day
               FROM submissions WHERE ($1::uuid IS NULL OR submitter_id = $1)) s
         GROUP BY outcome"
    ))
    .bind(owner)
    .bind(tz)
    .bind(today)
    .fetch_all(pool)
    .await?;

    let first_day = today - Duration::days(DAYS - 1);
    let daily: Vec<(NaiveDate, String, i64)> = sqlx::query_as(&format!(
        "SELECT day, outcome, COUNT(*)::bigint
         FROM (SELECT {OUTCOME_SQL} AS outcome, (created_at AT TIME ZONE $2)::date AS day
               FROM submissions
               WHERE ($1::uuid IS NULL OR submitter_id = $1)
                 AND created_at >= now() - interval '16 days') s
         WHERE day >= $3
         GROUP BY day, outcome"
    ))
    .bind(owner)
    .bind(tz)
    .bind(first_day)
    .fetch_all(pool)
    .await?;

    // Hours are whole UTC hours; the browser labels them in local time.
    let hourly: Vec<(NaiveDateTime, i64)> = sqlx::query_as(
        "SELECT date_trunc('hour', created_at AT TIME ZONE 'UTC') AS hour, COUNT(*)::bigint
         FROM submissions
         WHERE ($1::uuid IS NULL OR submitter_id = $1)
           AND created_at >= date_trunc('hour', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '23 hours'
         GROUP BY 1",
    )
    .bind(owner)
    .fetch_all(pool)
    .await?;

    let kinds: Vec<(String, i64)> = sqlx::query_as(
        "SELECT COALESCE(NULLIF(LOWER(submission_type), ''), 'file'), COUNT(*)::bigint
         FROM submissions WHERE ($1::uuid IS NULL OR submitter_id = $1)
         GROUP BY 1 ORDER BY 2 DESC",
    )
    .bind(owner)
    .fetch_all(pool)
    .await?;

    let avg_engine_ms: Option<f64> = sqlx::query_scalar(
        "SELECT AVG(ar.processing_time_ms)::float8
         FROM analysis_results ar JOIN submissions s ON s.id = ar.submission_id
         WHERE ar.processing_time_ms > 0 AND ($1::uuid IS NULL OR s.submitter_id = $1)",
    )
    .bind(owner)
    .fetch_one(pool)
    .await?;

    let now_hour = Utc::now()
        .naive_utc()
        .with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or_else(|| Utc::now().naive_utc());

    Ok(json!({
        "scope": if owner.is_some() { "mine" } else { "all" },
        "timezone": tz,
        "totals": totals_json(&totals),
        "avgEngineMs": avg_engine_ms,
        "daily": fill_daily(today, &daily),
        "hourly": fill_hourly(now_hour, &hourly),
        "kinds": kinds.iter().map(|(kind, count)| json!({ "kind": kind, "count": count })).collect::<Vec<_>>(),
    }))
}

pub fn totals_json(rows: &[(String, i64, i64)]) -> Value {
    let get = |name: &str| rows.iter().find(|r| r.0 == name).map(|r| r.1).unwrap_or(0);
    let scans: i64 = rows.iter().map(|r| r.1).sum();
    let today: i64 = rows.iter().map(|r| r.2).sum();
    let (malicious, suspicious, benign, unknown) = (
        get("malicious"),
        get("suspicious"),
        get("benign"),
        get("unknown"),
    );
    json!({
        "scans": scans,
        "today": today,
        "finished": malicious + suspicious + benign + unknown,
        "malicious": malicious,
        "suspicious": suspicious,
        "benign": benign,
        "unknown": unknown,
        "pending": get("pending"),
        "failed": get("failed"),
    })
}

/// Every day from `today - DAYS + 1` to `today`, oldest first, with zeros
/// for days without scans.
pub fn fill_daily(today: NaiveDate, rows: &[(NaiveDate, String, i64)]) -> Vec<Value> {
    let mut by_day: HashMap<NaiveDate, HashMap<&str, i64>> = HashMap::new();
    for (day, outcome, count) in rows {
        *by_day
            .entry(*day)
            .or_default()
            .entry(outcome.as_str())
            .or_default() += count;
    }
    (0..DAYS)
        .rev()
        .map(|back| {
            let day = today - Duration::days(back);
            let counts = by_day.get(&day);
            let mut entry = json!({ "date": day.format("%Y-%m-%d").to_string() });
            for outcome in OUTCOMES {
                entry[outcome] = json!(counts.and_then(|c| c.get(outcome)).copied().unwrap_or(0));
            }
            entry
        })
        .collect()
}

/// Every hour from `now_hour - HOURS + 1` to `now_hour`, oldest first, as
/// UTC timestamps.
pub fn fill_hourly(now_hour: NaiveDateTime, rows: &[(NaiveDateTime, i64)]) -> Vec<Value> {
    let by_hour: HashMap<NaiveDateTime, i64> = rows.iter().copied().collect();
    (0..HOURS)
        .rev()
        .map(|back| {
            let hour = now_hour - Duration::hours(back);
            json!({
                "hour": format!("{}Z", hour.format("%Y-%m-%dT%H:%M:%S")),
                "scans": by_hour.get(&hour).copied().unwrap_or(0),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn totals_keep_suspicious_apart_from_clean() {
        let rows = vec![
            ("malicious".to_string(), 3, 1),
            ("suspicious".to_string(), 2, 0),
            ("benign".to_string(), 10, 2),
            ("pending".to_string(), 4, 4),
            ("failed".to_string(), 1, 0),
        ];
        let t = totals_json(&rows);
        assert_eq!(t["scans"], 20);
        assert_eq!(t["finished"], 15);
        assert_eq!(t["suspicious"], 2);
        assert_eq!(t["benign"], 10);
        assert_eq!(t["pending"], 4);
        assert_eq!(t["today"], 7);
        assert_eq!(t["unknown"], 0);
    }

    #[test]
    fn days_run_oldest_first_with_empty_days_filled() {
        let rows = vec![
            (day("2026-11-28"), "malicious".to_string(), 2),
            (day("2026-11-28"), "suspicious".to_string(), 1),
            (day("2026-11-20"), "benign".to_string(), 5),
        ];
        let days = fill_daily(day("2026-11-28"), &rows);
        assert_eq!(days.len(), DAYS as usize);
        assert_eq!(days[0]["date"], "2026-11-15");
        assert_eq!(days[13]["date"], "2026-11-28");
        assert_eq!(days[13]["malicious"], 2);
        assert_eq!(days[13]["suspicious"], 1);
        assert_eq!(days[5]["date"], "2026-11-20");
        assert_eq!(days[5]["benign"], 5);
        assert_eq!(days[1]["benign"], 0);
    }

    #[test]
    fn hours_cover_the_last_day_only() {
        let now = day("2026-11-28").and_hms_opt(18, 0, 0).unwrap();
        let rows = vec![
            (now, 3),
            (now - Duration::hours(23), 1),
            // A day old: outside the window.
            (now - Duration::hours(24), 9),
        ];
        let hours = fill_hourly(now, &rows);
        assert_eq!(hours.len(), HOURS as usize);
        assert_eq!(hours[0]["hour"], "2026-11-27T19:00:00Z");
        assert_eq!(hours[0]["scans"], 1);
        assert_eq!(hours[23]["hour"], "2026-11-28T18:00:00Z");
        assert_eq!(hours[23]["scans"], 3);
        let total: i64 = hours.iter().map(|h| h["scans"].as_i64().unwrap()).sum();
        assert_eq!(total, 4);
    }

    /// Against a real database: `API_GATEWAY_DATABASE_URL=… cargo test activity`.
    #[tokio::test]
    async fn activity_against_a_database() {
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

        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, name) in [(alice, "alice"), (bob, "bob")] {
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')",
            )
            .bind(id)
            .bind(format!("{name}-{id}"))
            .bind(format!("{name}-{id}@example.test"))
            .execute(&db)
            .await
            .unwrap();
        }
        let scan = |owner: Uuid,
                    status: &'static str,
                    verdict: Option<&'static str>,
                    kind: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(
                    "INSERT INTO submissions (id, submitter_id, submission_type, analysis_status, metadata, file_hash)
                     VALUES ($1, $2, $3, $4, jsonb_build_object('consensus_verdict', $5::text), $6)",
                )
                .bind(Uuid::new_v4())
                .bind(owner)
                .bind(kind)
                .bind(status)
                .bind(verdict)
                .bind(format!("{:064x}", rand_hash()))
                .execute(&db)
                .await
                .unwrap();
            }
        };
        scan(alice, "completed", Some("malicious"), "file").await;
        scan(alice, "completed", Some("suspicious"), "url").await;
        scan(alice, "completed", Some("clean"), "file").await;
        scan(alice, "analyzing", None, "file").await;
        scan(bob, "completed", Some("benign"), "email").await;

        let mine = activity(&db, Some(alice), "Asia/Kolkata").await.unwrap();
        assert_eq!(mine["scope"], "mine");
        assert_eq!(mine["totals"]["scans"], 4);
        assert_eq!(mine["totals"]["malicious"], 1);
        assert_eq!(mine["totals"]["suspicious"], 1);
        assert_eq!(mine["totals"]["benign"], 1);
        assert_eq!(mine["totals"]["pending"], 1);
        assert_eq!(mine["totals"]["today"], 4);
        let last = &mine["daily"][(DAYS - 1) as usize];
        assert_eq!(last["suspicious"], 1);
        assert_eq!(last["pending"], 1);
        let hourly_total: i64 = mine["hourly"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["scans"].as_i64().unwrap())
            .sum();
        assert_eq!(hourly_total, 4);

        let all = activity(&db, None, "UTC").await.unwrap();
        assert!(all["totals"]["scans"].as_i64().unwrap() >= 5);
    }

    fn rand_hash() -> u128 {
        Uuid::new_v4().as_u128()
    }
}
