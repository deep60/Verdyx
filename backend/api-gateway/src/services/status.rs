//! The public status page: whether each part of Verdyx is up now, 90 days of
//! daily uptime, and incidents.
//!
//! Every minute [`spawn`]'s loop checks each component: the API (this
//! gateway's database and Redis) in-process, and the services behind it by
//! their `/health`. A component counts as down only after two failed checks
//! in a row, so one dropped request doesn't show an outage; both checks then
//! count as down. Each check is added to that day's totals (`status_daily`),
//! so history is a few hundred rows.
//!
//! Uptime is `up checks / expected checks`. A minute with no check at all (the
//! gateway itself was down) counts against uptime, because the API was down
//! too. Uptime is what the SLA (verdyx.dev/sla) is measured by.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use uuid::Uuid;

use crate::AppState;

/// One part of Verdyx shown on the page.
pub struct Component {
    pub id: &'static str,
    pub name: &'static str,
    /// The service's base URL setting; `None` for the API, checked in-process.
    pub url_env: Option<&'static str>,
}

pub const COMPONENTS: &[Component] = &[
    Component {
        id: "api",
        name: "API",
        url_env: None,
    },
    Component {
        id: "scanning",
        name: "File and URL scanning",
        url_env: Some("ANALYSIS_ENGINE_URL"),
    },
    Component {
        id: "submissions",
        name: "Scan submissions and reports",
        url_env: Some("SUBMISSION_SERVICE_URL"),
    },
    Component {
        id: "accounts",
        name: "Sign-in and accounts",
        url_env: Some("USER_SERVICE_URL"),
    },
    Component {
        id: "notifications",
        name: "Alerts, email and webhooks",
        url_env: Some("NOTIFICATION_SERVICE_URL"),
    },
];

/// The monthly uptime the SLA promises Enterprise customers, in percent.
pub const SLA_TARGET: f64 = 99.9;
/// Days of history on the page.
pub const HISTORY_DAYS: i64 = 90;
/// Resolved incidents stay on the page this long.
pub const RECENT_INCIDENT_DAYS: i64 = 14;
/// A component last checked longer ago than this shows as unknown.
const STALE_AFTER: i64 = 5;

pub const IMPACTS: &[&str] = &["minor", "major", "maintenance"];
pub const INCIDENT_STATUSES: &[&str] = &[
    "scheduled",
    "investigating",
    "identified",
    "monitoring",
    "resolved",
];

pub fn component_ids() -> impl Iterator<Item = &'static str> {
    COMPONENTS.iter().map(|c| c.id)
}

/// The components set up here, with their base URL (none for the API).
fn configured() -> Vec<(&'static str, Option<String>)> {
    COMPONENTS
        .iter()
        .filter_map(|c| match c.url_env {
            None => Some((c.id, None)),
            Some(env) => std::env::var(env)
                .ok()
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty())
                .map(|u| (c.id, Some(u))),
        })
        .collect()
}

/// Start checking every minute. `STATUS_CHECKS=off` turns it off.
pub fn spawn(state: AppState) {
    if std::env::var("STATUS_CHECKS").is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
        tracing::info!("status checks are off (STATUS_CHECKS=off)");
        return;
    }
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("status check client");
        let components = configured();
        let mut failures_in_a_row: HashMap<&str, u32> = HashMap::new();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            for (id, url) in &components {
                let up = match url {
                    None => {
                        state.db.health_check().await.is_ok()
                            && state.redis.health_check().await.unwrap_or(false)
                    }
                    Some(base) => client
                        .get(format!("{base}/health"))
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success()),
                };
                let in_a_row = failures_in_a_row.entry(id).or_default();
                let check = Check::next(in_a_row, up);
                if let Err(e) = record(state.db.pool(), id, check, Utc::now()).await {
                    tracing::warn!("status check for {id} not recorded: {e}");
                }
            }
        }
    });
}

/// One check's effect on the totals.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Check {
    /// Checks this one marks as down: 0, 1, or 2 when a second failure in a
    /// row confirms the first.
    pub failures: i32,
    pub down: bool,
}

impl Check {
    pub fn next(failures_in_a_row: &mut u32, up: bool) -> Check {
        if up {
            *failures_in_a_row = 0;
            return Check {
                failures: 0,
                down: false,
            };
        }
        *failures_in_a_row += 1;
        match *failures_in_a_row {
            1 => Check {
                failures: 0,
                down: false,
            },
            2 => Check {
                failures: 2,
                down: true,
            },
            _ => Check {
                failures: 1,
                down: true,
            },
        }
    }
}

/// Two gateways can run at once (production keeps two replicas so a deploy
/// never takes the API down), and each runs this loop. A component's check is
/// recorded only if no gateway recorded one in the last `DEDUPE_SECS`, so the
/// pair still adds one check a minute between them, and a minute is only
/// missed when both are down.
const DEDUPE_SECS: i64 = 45;

/// Add one check to the day's totals and the component's current state.
/// Returns false, changing nothing, when another gateway already recorded
/// this component's check for the minute.
pub async fn record(
    pool: &PgPool,
    component: &str,
    check: Check,
    at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let status = if check.down { "outage" } else { "operational" };
    let mut tx = pool.begin().await?;
    // The row lock taken here also makes a second gateway checking at the
    // same moment wait, then see this check and skip.
    let claimed: Option<String> = sqlx::query_scalar(
        "INSERT INTO status_components (component, status, since, checked_at)
         VALUES ($1, $2, $3, $3)
         ON CONFLICT (component) DO UPDATE
         SET since = CASE WHEN status_components.status = EXCLUDED.status
                          THEN status_components.since ELSE EXCLUDED.since END,
             status = EXCLUDED.status,
             checked_at = EXCLUDED.checked_at
         WHERE status_components.checked_at <= EXCLUDED.checked_at - make_interval(secs => $4)
         RETURNING component",
    )
    .bind(component)
    .bind(status)
    .bind(at)
    .bind(DEDUPE_SECS as f64)
    .fetch_optional(&mut *tx)
    .await?;
    if claimed.is_none() {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO status_daily (component, day, checks, failures, first_at)
         VALUES ($1, $2, 1, $3, $4)
         ON CONFLICT (component, day) DO UPDATE
         SET checks = status_daily.checks + 1,
             failures = status_daily.failures + EXCLUDED.failures",
    )
    .bind(component)
    .bind(at.date_naive())
    .bind(check.failures)
    .bind(at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Checks expected on `day`: one a minute from when checking started (or the
/// day's start) until the day's end (or now).
pub fn expected_checks(day: NaiveDate, tracking_since: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    let start = day.and_hms_opt(0, 0, 0).unwrap().and_utc();
    let from = start.max(tracking_since);
    let to = (start + Duration::days(1)).min(now);
    ((to - from).num_seconds() / 60).max(0)
}

/// Percent up, from checks and failures against the checks expected. `None`
/// when nothing was expected or checked (before tracking began).
pub fn uptime(checks: i64, failures: i64, expected: i64) -> Option<f64> {
    let out_of = checks.max(expected);
    (out_of > 0).then(|| ((checks - failures).max(0) as f64 / out_of as f64 * 100.0).min(100.0))
}

/// Uptime rounded the way the page shows it: two decimals, never rounded up
/// to 100 unless nothing was missed.
pub fn round_uptime(u: f64) -> f64 {
    let r = (u * 100.0).floor() / 100.0;
    if u < 100.0 && r >= 100.0 {
        99.99
    } else {
        r
    }
}

/// An incident as stored, for working out what the page says.
#[derive(Debug, Clone)]
pub struct Incident {
    pub impact: String,
    pub status: String,
    pub components: Vec<String>,
    pub starts_at: DateTime<Utc>,
}

impl Incident {
    /// Under way now: not resolved and started (scheduled maintenance that
    /// hasn't begun isn't).
    pub fn active(&self, now: DateTime<Utc>) -> bool {
        self.status != "resolved" && self.starts_at <= now
    }
}

/// A component's status: what the checks found, unless an active incident
/// says more.
pub fn component_status(
    id: &str,
    checked: Option<(&str, DateTime<Utc>)>,
    incidents: &[Incident],
    now: DateTime<Utc>,
) -> &'static str {
    if checked.is_some_and(|(s, _)| s == "outage") {
        return "outage";
    }
    let mut worst = None;
    for i in incidents
        .iter()
        .filter(|i| i.active(now) && i.components.iter().any(|c| c == id))
    {
        let s = match i.impact.as_str() {
            "major" => "outage",
            "minor" => "degraded",
            _ => "maintenance",
        };
        worst = match (worst, s) {
            (Some("outage"), _) | (_, "outage") => Some("outage"),
            (Some("degraded"), _) | (_, "degraded") => Some("degraded"),
            _ => Some(s),
        };
    }
    if let Some(s) = worst {
        return s;
    }
    match checked {
        Some((_, at)) if now - at <= Duration::minutes(STALE_AFTER) => "operational",
        _ => "unknown",
    }
}

/// The headline: the worst of the components and active incidents.
pub fn overall(
    components: &[(&str, &str)],
    incidents: &[Incident],
    now: DateTime<Utc>,
) -> &'static str {
    let active: Vec<&Incident> = incidents.iter().filter(|i| i.active(now)).collect();
    let api_down = components
        .iter()
        .any(|(id, s)| *id == "api" && *s == "outage");
    if api_down || active.iter().any(|i| i.impact == "major") {
        "major_outage"
    } else if components.iter().any(|(_, s)| *s == "outage") {
        "partial_outage"
    } else if components.iter().any(|(_, s)| *s == "degraded")
        || active.iter().any(|i| i.impact == "minor")
    {
        "degraded"
    } else if active.iter().any(|i| i.impact == "maintenance") {
        "maintenance"
    } else {
        "operational"
    }
}

#[derive(sqlx::FromRow)]
struct IncidentRow {
    id: Uuid,
    title: String,
    impact: String,
    status: String,
    components: Vec<String>,
    starts_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct UpdateRow {
    incident_id: Uuid,
    status: String,
    message: String,
    created_at: DateTime<Utc>,
}

/// Incidents to show (open ones, and those resolved within `recent_days`),
/// newest first, each with its updates, newest first.
pub async fn incidents(
    pool: &PgPool,
    recent_days: i64,
) -> Result<Vec<(Incident, Value)>, sqlx::Error> {
    let rows: Vec<IncidentRow> = sqlx::query_as(
        "SELECT id, title, impact, status, components, starts_at, resolved_at
         FROM status_incidents
         WHERE status <> 'resolved' OR resolved_at > NOW() - make_interval(days => $1)
         ORDER BY starts_at DESC
         LIMIT 100",
    )
    .bind(recent_days as i32)
    .fetch_all(pool)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let updates: Vec<UpdateRow> = sqlx::query_as(
        "SELECT incident_id, status, message, created_at FROM status_incident_updates
         WHERE incident_id = ANY($1) ORDER BY created_at DESC",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let ups: Vec<Value> = updates
                .iter()
                .filter(|u| u.incident_id == r.id)
                .map(|u| json!({ "status": u.status, "message": u.message, "at": u.created_at }))
                .collect();
            let json = json!({
                "id": r.id,
                "title": r.title,
                "impact": r.impact,
                "status": r.status,
                "components": r.components,
                "startsAt": r.starts_at,
                "resolvedAt": r.resolved_at,
                "updates": ups,
            });
            (
                Incident {
                    impact: r.impact,
                    status: r.status,
                    components: r.components,
                    starts_at: r.starts_at,
                },
                json,
            )
        })
        .collect())
}

/// Everything the public page shows.
pub async fn summary(pool: &PgPool, now: DateTime<Utc>) -> Result<Value, sqlx::Error> {
    let checked: Vec<(String, String, DateTime<Utc>, DateTime<Utc>)> =
        sqlx::query_as("SELECT component, status, since, checked_at FROM status_components")
            .fetch_all(pool)
            .await?;
    let first_day = now.date_naive() - Duration::days(HISTORY_DAYS - 1);
    let daily: Vec<(String, NaiveDate, i32, i32)> =
        sqlx::query_as("SELECT component, day, checks, failures FROM status_daily WHERE day >= $1")
            .bind(first_day)
            .fetch_all(pool)
            .await?;
    let since: Vec<(String, DateTime<Utc>)> =
        sqlx::query_as("SELECT component, MIN(first_at) FROM status_daily GROUP BY component")
            .fetch_all(pool)
            .await?;
    let incidents = incidents(pool, RECENT_INCIDENT_DAYS).await?;
    let plain: Vec<Incident> = incidents.iter().map(|(i, _)| i.clone()).collect();

    let month_start = NaiveDate::from_ymd_opt(
        chrono::Datelike::year(&now),
        chrono::Datelike::month(&now),
        1,
    )
    .unwrap();
    let mut components = Vec::new();
    let mut statuses = Vec::new();
    for c in COMPONENTS {
        let current = checked.iter().find(|(id, ..)| id == c.id);
        let tracking = since.iter().find(|(id, _)| id == c.id).map(|(_, t)| *t);
        // Components never checked (not set up here) aren't shown.
        let (Some(current), Some(tracking)) = (current, tracking) else {
            continue;
        };
        let status = component_status(c.id, Some((current.1.as_str(), current.3)), &plain, now);
        statuses.push((c.id, status));
        let (mut up90, mut of90, mut up_month, mut of_month) = (0i64, 0i64, 0i64, 0i64);
        let mut days = Vec::new();
        for n in 0..HISTORY_DAYS {
            let day = first_day + Duration::days(n);
            let (checks, failures) = daily
                .iter()
                .find(|(id, d, ..)| id == c.id && *d == day)
                .map_or((0, 0), |(.., ch, f)| (*ch as i64, *f as i64));
            let expected = expected_checks(day, tracking, now);
            let u = uptime(checks, failures, expected);
            if u.is_some() {
                let out_of = checks.max(expected);
                up90 += (checks - failures).max(0);
                of90 += out_of;
                if day >= month_start {
                    up_month += (checks - failures).max(0);
                    of_month += out_of;
                }
            }
            days.push(json!({ "date": day, "uptime": u.map(round_uptime) }));
        }
        let pct = |up: i64, of: i64| (of > 0).then(|| round_uptime(up as f64 / of as f64 * 100.0));
        components.push(json!({
            "id": c.id,
            "name": c.name,
            "status": status,
            "since": current.2,
            "uptime90": pct(up90, of90),
            "uptimeMonth": pct(up_month, of_month),
            "days": days,
        }));
    }

    let (active, rest): (Vec<_>, Vec<_>) = incidents.iter().partition(|(i, _)| i.active(now));
    let (scheduled, recent): (Vec<_>, Vec<_>) =
        rest.into_iter().partition(|(i, _)| i.status != "resolved");
    let list =
        |v: Vec<&(Incident, Value)>| v.into_iter().map(|(_, j)| j.clone()).collect::<Vec<_>>();
    Ok(json!({
        "status": overall(&statuses, &plain, now),
        "updatedAt": now,
        "components": components,
        "incidents": {
            "active": list(active),
            "scheduled": list(scheduled),
            "recent": list(recent),
        },
        "sla": { "target": SLA_TARGET },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn a_component_is_down_only_after_two_failed_checks() {
        let mut n = 0;
        let seq: Vec<Check> = [true, false, true, false, false, false, true]
            .into_iter()
            .map(|up| Check::next(&mut n, up))
            .collect();
        let failures: Vec<i32> = seq.iter().map(|c| c.failures).collect();
        let down: Vec<bool> = seq.iter().map(|c| c.down).collect();
        // A lone failure is forgiven; the second in a row counts both.
        assert_eq!(failures, [0, 0, 0, 0, 2, 1, 0]);
        assert_eq!(down, [false, false, false, false, true, true, false]);
    }

    #[test]
    fn uptime_counts_missing_checks_as_down() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();
        let start = at("2026-11-01T00:00:00Z");
        let now = at("2026-11-28T12:00:00Z");
        assert_eq!(expected_checks(day, start, now), 1440);
        // Tracking began mid-day: only from then.
        assert_eq!(expected_checks(day, at("2026-11-20T12:00:00Z"), now), 720);
        // Today: only until now.
        let today = now.date_naive();
        assert_eq!(expected_checks(today, start, now), 720);
        // Before tracking: nothing expected.
        assert_eq!(expected_checks(day, at("2026-11-25T00:00:00Z"), now), 0);

        assert_eq!(uptime(1440, 0, 1440), Some(100.0));
        assert_eq!(uptime(1440, 144, 1440), Some(90.0));
        // The gateway was down for 144 minutes: no checks, still down.
        assert_eq!(uptime(1296, 0, 1440), Some(90.0));
        // Two gateways checking: never over 100%.
        assert_eq!(uptime(2880, 0, 1440), Some(100.0));
        assert_eq!(uptime(0, 0, 0), None);
    }

    #[test]
    fn uptime_is_never_rounded_up_to_100() {
        assert_eq!(round_uptime(100.0), 100.0);
        assert_eq!(round_uptime(99.9999), 99.99);
        assert_eq!(round_uptime(99.957), 99.95);
    }

    fn incident(impact: &str, status: &str, components: &[&str], starts: &str) -> Incident {
        Incident {
            impact: impact.into(),
            status: status.into(),
            components: components.iter().map(|c| c.to_string()).collect(),
            starts_at: at(starts),
        }
    }

    #[test]
    fn components_and_the_headline_follow_checks_and_incidents() {
        let now = at("2026-11-28T12:00:00Z");
        let fresh = Some(("operational", at("2026-11-28T11:59:00Z")));
        assert_eq!(component_status("api", fresh, &[], now), "operational");
        assert_eq!(
            component_status("api", Some(("outage", now)), &[], now),
            "outage"
        );
        // Not checked for a while: unknown, not operational.
        let stale = Some(("operational", at("2026-11-28T11:00:00Z")));
        assert_eq!(component_status("api", stale, &[], now), "unknown");

        let minor = incident(
            "minor",
            "investigating",
            &["scanning"],
            "2026-11-28T11:00:00Z",
        );
        let later = incident("maintenance", "scheduled", &["api"], "2026-11-29T02:00:00Z");
        let maint = incident(
            "maintenance",
            "identified",
            &["accounts"],
            "2026-11-28T11:30:00Z",
        );
        let all = [minor.clone(), later.clone(), maint.clone()];
        assert_eq!(component_status("scanning", fresh, &all, now), "degraded");
        assert_eq!(
            component_status("accounts", fresh, &all, now),
            "maintenance"
        );
        // Scheduled for tomorrow: not yet.
        assert_eq!(component_status("api", fresh, &all, now), "operational");

        assert_eq!(overall(&[("api", "operational")], &[], now), "operational");
        assert_eq!(overall(&[("api", "outage")], &[], now), "major_outage");
        assert_eq!(
            overall(&[("api", "operational"), ("scanning", "outage")], &[], now),
            "partial_outage"
        );
        assert_eq!(overall(&[("api", "operational")], &all, now), "degraded");
        assert_eq!(
            overall(&[("api", "operational")], &[maint, later.clone()], now),
            "maintenance"
        );
        assert_eq!(
            overall(&[("api", "operational")], &[later], now),
            "operational"
        );
        let major = incident("major", "identified", &[], "2026-11-28T11:00:00Z");
        assert_eq!(
            overall(&[("api", "operational")], &[major], now),
            "major_outage"
        );
        let resolved = incident("major", "resolved", &["api"], "2026-11-28T10:00:00Z");
        assert_eq!(
            overall(&[("api", "operational")], &[resolved], now),
            "operational"
        );
    }

    /// Against a real database; runs only when API_GATEWAY_DATABASE_URL is
    /// set, and removes what it adds.
    #[tokio::test]
    async fn checks_and_incidents_hold_in_the_database() {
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
        // The page reads every component, so start from a clean slate.
        sqlx::query("DELETE FROM status_daily")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM status_components")
            .execute(&db)
            .await
            .unwrap();

        let now = Utc::now();
        let t0 = now - Duration::minutes(10);
        let mut n = 0;
        for (i, up) in [true, true, false, false, true].into_iter().enumerate() {
            let c = Check::next(&mut n, up);
            record(&db, "api", c, t0 + Duration::minutes(i as i64))
                .await
                .unwrap();
        }
        let (checks, failures): (i32, i32) = sqlx::query_as(
            "SELECT checks, failures FROM status_daily WHERE component = 'api' AND day = $1",
        )
        .bind(t0.date_naive())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((checks, failures), (5, 2));
        // A second gateway checking 20 seconds later adds nothing.
        let mut other = 0;
        let late = Check::next(&mut other, false);
        assert!(
            !record(&db, "api", late, t0 + Duration::seconds(4 * 60 + 20))
                .await
                .unwrap()
        );
        let (checks, failures): (i32, i32) = sqlx::query_as(
            "SELECT checks, failures FROM status_daily WHERE component = 'api' AND day = $1",
        )
        .bind(t0.date_naive())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((checks, failures), (5, 2));
        let (status, since): (String, DateTime<Utc>) =
            sqlx::query_as("SELECT status, since FROM status_components WHERE component = 'api'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(status, "operational");
        assert_eq!(since.timestamp(), (t0 + Duration::minutes(4)).timestamp());

        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO status_incidents (title, impact, status, components)
             VALUES ('Slow scans', 'minor', 'investigating', '{api}') RETURNING id",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO status_incident_updates (incident_id, status, message)
             VALUES ($1, 'investigating', 'Looking into it')",
        )
        .bind(id)
        .execute(&db)
        .await
        .unwrap();

        let s = summary(&db, Utc::now()).await.unwrap();
        let api = &s["components"][0];
        assert_eq!(api["id"], "api");
        assert_eq!(api["status"], "degraded");
        assert_eq!(api["days"].as_array().unwrap().len(), HISTORY_DAYS as usize);
        assert!(api["uptime90"].as_f64().unwrap() < 100.0);
        assert_eq!(s["status"], "degraded");
        let active = s["incidents"]["active"].as_array().unwrap();
        assert!(active
            .iter()
            .any(|i| i["id"] == id.to_string() && i["updates"][0]["message"] == "Looking into it"));
        // Other components were never checked here, so they aren't shown.
        assert_eq!(s["components"].as_array().unwrap().len(), 1);

        sqlx::query("DELETE FROM status_incidents WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM status_daily")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM status_components")
            .execute(&db)
            .await
            .unwrap();
    }
}
