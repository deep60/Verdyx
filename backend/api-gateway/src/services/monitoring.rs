//! Monitoring: scheduled findings scans of verified assets, with a
//! `monitor.changed` webhook when a run finds something new. See
//! docs/design/monitoring.md.
//!
//! Every few minutes the job reserves a few due assets (moving their next
//! scan time ahead, so another gateway skips them), scans each with
//! [`findings::run_scan`], records the outcome on the asset and alerts the
//! person who turned monitoring on.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::alerts;
use crate::handlers::findings::{self, ScanError};
use crate::handlers::organization::member_role;
use crate::services::{audit, webhook_delivery};
use crate::AppState;

/// How often to look for due assets.
const TICK: Duration = Duration::from_secs(300);
/// Assets scanned per tick. Scans are heavy, so they run one at a time.
const BATCH: i64 = 3;
/// How long a reserved asset is skipped by other gateways while it's scanned.
const LEASE_MINUTES: i32 = 120;
/// Failed runs in a row that are retried an hour later; after that the asset
/// waits for its next regular slot.
const MAX_RETRIES: i32 = 3;
const RETRY_HOURS: i64 = 1;

// ─── Pure rules ───────────────────────────────────────────────────────────

/// What a run's comparison with the run before is worth alerting on: new
/// live subdomains, new issues, reopened issues and new third parties. `None` for a first run
/// (the baseline) or when nothing new turned up. Things that went away are
/// never alerted on, and "not seen" isn't "fixed".
pub fn alert_for(changes: &Value, reopened: usize) -> Option<Value> {
    if changes.is_null() {
        return None;
    }
    let list = |key: &str| changes[key].as_array().cloned().unwrap_or_default();
    let new_subdomains = list("newSubdomains");
    let new_findings = list("newFindings");
    let third_parties = list("newThirdParties");
    if new_subdomains.is_empty()
        && new_findings.is_empty()
        && third_parties.is_empty()
        && reopened == 0
    {
        return None;
    }
    Some(json!({
        "newSubdomains": new_subdomains,
        "newFindings": new_findings,
        "newThirdParties": third_parties,
        "reopened": reopened,
        "notCompared": list("notCompared"),
    }))
}

/// When to scan next: an hour later after a failure (up to [`MAX_RETRIES`] in
/// a row), otherwise after the asset's interval.
pub fn next_scan(now: DateTime<Utc>, interval_hours: i32, failures: i32) -> DateTime<Utc> {
    if (1..=MAX_RETRIES).contains(&failures) {
        now + chrono::Duration::hours(RETRY_HOURS)
    } else {
        now + chrono::Duration::hours(interval_hours.into())
    }
}

/// A failed run, said plainly for the asset page.
pub fn failure_message(status: StatusCode) -> String {
    match status {
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            "the scan refused this address".to_string()
        }
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT | StatusCode::SERVICE_UNAVAILABLE => {
            "the site couldn't be reached".to_string()
        }
        StatusCode::TOO_MANY_REQUESTS => "the scanner was busy".to_string(),
        s => format!("the scan failed ({})", s.as_u16()),
    }
}

// ─── Storage ──────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow, Debug)]
pub struct Due {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Option<Uuid>,
    pub domain: String,
    pub monitor_interval_hours: i32,
    pub monitor_enabled_by: Option<Uuid>,
    pub monitor_failures: i32,
}

/// Reserves up to `limit` due assets: monitored, verified, and past their
/// next scan time. Their next scan time moves ahead by the lease, so another
/// gateway doesn't take them while they're scanned.
pub async fn claim_due(pool: &PgPool, limit: i64) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE assets a SET monitor_next_at = NOW() + make_interval(mins => $2)
         FROM (SELECT id FROM assets
               WHERE monitor_enabled AND status = 'verified' AND monitor_next_at <= NOW()
               ORDER BY monitor_next_at LIMIT $1
               FOR UPDATE SKIP LOCKED) due
         WHERE a.id = due.id
         RETURNING a.id, a.owner_id, a.organization_id, a.domain, a.monitor_interval_hours,
                   a.monitor_enabled_by, a.monitor_failures",
    )
    .bind(limit)
    .bind(LEASE_MINUTES)
    .fetch_all(pool)
    .await
}

/// Switches monitoring off with a reason, e.g. its owner left the team.
async fn switch_off(pool: &PgPool, due: &Due, reason: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE assets SET monitor_enabled = FALSE, monitor_next_at = NULL,
                monitor_last_error = $2, updated_at = NOW()
         WHERE id = $1",
    )
    .bind(due.id)
    .bind(reason)
    .execute(pool)
    .await?;
    let mut event = audit::Event::system("monitoring.disabled")
        .target("asset", due.id)
        .detail("domain", due.domain.clone())
        .detail("reason", reason.to_string());
    event = match due.organization_id {
        Some(t) => event.team(t),
        None => event.subject(due.owner_id),
    };
    event.record(pool).await;
    Ok(())
}

/// Records a run on the asset. The next scan time is only set if monitoring
/// is still on: it may have been turned off while the scan ran.
async fn save_run(
    pool: &PgPool,
    due: &Due,
    scan: Option<Uuid>,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    let failures = if error.is_some() {
        due.monitor_failures + 1
    } else {
        0
    };
    let next = next_scan(Utc::now(), due.monitor_interval_hours, failures);
    sqlx::query(
        "UPDATE assets SET monitor_last_at = NOW(),
                monitor_last_scan_id = COALESCE($2, monitor_last_scan_id),
                monitor_last_error = $3, monitor_failures = $4,
                monitor_next_at = CASE WHEN monitor_enabled THEN $5 ELSE NULL END,
                updated_at = NOW()
         WHERE id = $1",
    )
    .bind(due.id)
    .bind(scan)
    .bind(error)
    .bind(failures)
    .bind(next)
    .execute(pool)
    .await?;
    Ok(())
}

// ─── The job ──────────────────────────────────────────────────────────────

/// Scans one reserved asset and alerts if something new turned up.
pub async fn run_one(pool: &PgPool, due: &Due) -> Result<(), sqlx::Error> {
    let Some(actor) = due.monitor_enabled_by else {
        return switch_off(
            pool,
            due,
            "nobody is recorded as having turned monitoring on",
        )
        .await;
    };
    // Runs are made in the name of the person who turned monitoring on, so
    // they must still be able to scan for the team.
    if let Some(team) = due.organization_id {
        match member_role(pool, team, actor).await?.as_deref() {
            None => {
                return switch_off(
                    pool,
                    due,
                    "the person who turned monitoring on left the team",
                )
                .await
            }
            Some("viewer") => {
                return switch_off(
                    pool,
                    due,
                    "the person who turned monitoring on is now a viewer",
                )
                .await
            }
            Some(_) => {}
        }
    }

    let url = format!("https://{}/", due.domain);
    let out = match findings::run_scan(pool, due.owner_id, due.organization_id, actor, &url).await {
        Ok(out) => out,
        Err(ScanError::Recon(status)) => {
            let message = failure_message(status);
            tracing::info!(domain = %due.domain, %status, "monitoring: scan failed");
            return save_run(pool, due, None, Some(&message)).await;
        }
        // The lease runs out and the asset is tried again.
        Err(ScanError::Db(e)) => return Err(e),
    };
    save_run(pool, due, Some(out.scan_id), None).await?;

    let status = if out.incomplete.is_empty() {
        "complete"
    } else {
        "incomplete"
    };
    let tag = |event: audit::Event| match due.organization_id {
        Some(t) => event.team(t),
        None => event.subject(due.owner_id),
    };
    tag(audit::Event::system("monitoring.scanned")
        .target("scan", out.scan_id)
        .detail("domain", due.domain.clone())
        .detail("new", out.new)
        .detail("reopened", out.reopened))
    .record(pool)
    .await;

    let Some(raw) = alert_for(&out.changes, out.reopened) else {
        return Ok(());
    };
    // The issues behind the changes, then the owner's rules on top.
    let new_fingerprints = strings(&raw["newFindings"]);
    let items = alerts::items_for_run(pool, due.owner_id, out.scan_id, &new_fingerprints).await?;
    let rules = alerts::rules_for(pool, due.owner_id).await?;
    let third_parties = alerts::third_parties_for(
        &rules,
        raw["newThirdParties"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    );
    let (subdomains, items) =
        alerts::apply_rules(&rules, strings(&raw["newSubdomains"]), items).unwrap_or_default();
    if subdomains.is_empty() && items.is_empty() && third_parties.is_empty() {
        return Ok(());
    }
    let not_compared = strings(&raw["notCompared"]);
    let alert_id = alerts::record(
        pool,
        &alerts::NewAlert {
            owner: due.owner_id,
            team: due.organization_id,
            asset: Some(due.id),
            scan: out.scan_id,
            domain: &due.domain,
            subdomains: subdomains.clone(),
            items: items.clone(),
            not_compared: not_compared.clone(),
            third_parties: third_parties.clone(),
        },
    )
    .await?;

    let payload = webhook_payload(WebhookAlert {
        alert_id,
        asset_id: due.id,
        domain: &due.domain,
        team_id: due.organization_id,
        scan_id: out.scan_id,
        status,
        subdomains: &subdomains,
        items: &items,
        not_compared: &not_compared,
        third_parties: &third_parties,
    });
    sqlx::query(shared::webhooks::ENQUEUE_SQL)
        .bind(actor)
        .bind(shared::webhooks::MONITOR_CHANGED)
        .bind(&payload)
        .execute(pool)
        .await?;
    tag(audit::Event::system("monitoring.changed")
        .target("alert", alert_id)
        .detail("domain", due.domain.clone())
        .detail("scanId", out.scan_id.to_string())
        .detail("newSubdomains", subdomains.len())
        .detail("issues", items.len())
        .detail("newThirdParties", third_parties.len()))
    .record(pool)
    .await;
    Ok(())
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

pub struct WebhookAlert<'a> {
    pub alert_id: Uuid,
    pub asset_id: Uuid,
    pub domain: &'a str,
    pub team_id: Option<Uuid>,
    pub scan_id: Uuid,
    pub status: &'a str,
    pub subdomains: &'a [String],
    pub items: &'a [alerts::Item],
    pub not_compared: &'a [String],
    pub third_parties: &'a [Value],
}

/// The `monitor.changed` event: only what passed the rules.
pub fn webhook_payload(a: WebhookAlert<'_>) -> Value {
    let new_findings: Vec<&str> = a
        .items
        .iter()
        .filter(|i| i.reason == "new")
        .map(|i| i.fingerprint.as_str())
        .collect();
    let reopened = a.items.iter().filter(|i| i.reason == "reopened").count();
    json!({
        "alertId": a.alert_id,
        "assetId": a.asset_id,
        "domain": a.domain,
        "teamId": a.team_id,
        "scanId": a.scan_id,
        "status": a.status,
        "newSubdomains": a.subdomains,
        "newFindings": new_findings,
        "reopened": reopened,
        "findings": a.items,
        "topSeverity": alerts::top_severity(a.items),
        "notCompared": a.not_compared,
        "newThirdParties": a.third_parties,
        "url": format!("{}/dashboard#alerts", webhook_delivery::web_url()),
    })
}

/// One round: reserve due assets and scan them one at a time.
pub async fn run_due(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let due = claim_due(pool, BATCH).await?;
    for d in &due {
        if let Err(e) = run_one(pool, d).await {
            tracing::error!(domain = %d.domain, "monitoring run failed: {e}");
        }
    }
    Ok(due.len())
}

/// Runs [`run_due`] every five minutes.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(180)).await;
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            match run_due(state.db.pool()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(scanned = n, "monitoring: scheduled scans ran"),
                Err(e) => tracing::error!("monitoring: couldn't claim due assets: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn first_runs_and_quiet_runs_dont_alert() {
        assert_eq!(alert_for(&Value::Null, 0), None);
        let quiet = json!({
            "newSubdomains": [], "goneSubdomains": ["old.example.com"],
            "newFindings": [], "notSeenFindings": ["takeover:old.example.com"],
            "notCompared": [],
        });
        assert_eq!(alert_for(&quiet, 0), None, "gone and not seen never alert");
    }

    #[test]
    fn new_things_and_reopened_issues_alert() {
        let changes = json!({
            "newSubdomains": ["new.example.com"], "goneSubdomains": [],
            "newFindings": [], "notSeenFindings": [], "notCompared": ["javascript"],
        });
        let a = alert_for(&changes, 0).expect("a new live subdomain alerts");
        assert_eq!(a["newSubdomains"], json!(["new.example.com"]));
        assert_eq!(a["notCompared"], json!(["javascript"]));

        let third = json!({
            "newSubdomains": [], "newFindings": [], "notCompared": [],
            "newThirdParties": [{"name": "cdn.example.net", "type": "loads_script_from"}],
        });
        let a = alert_for(&third, 0).expect("a new third party alerts");
        assert_eq!(a["newThirdParties"][0]["name"], "cdn.example.net");
        let quiet = json!({ "newSubdomains": [], "newFindings": [], "notCompared": [] });
        let a = alert_for(&quiet, 2).expect("reopened issues alert");
        assert_eq!(a["reopened"], 2);
    }

    #[test]
    fn failures_retry_hourly_then_wait_for_the_schedule() {
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        let h = |n: i64| now + chrono::Duration::hours(n);
        assert_eq!(next_scan(now, 24, 0), h(24));
        assert_eq!(next_scan(now, 168, 0), h(168));
        assert_eq!(next_scan(now, 24, 1), h(1));
        assert_eq!(next_scan(now, 24, 3), h(1));
        assert_eq!(next_scan(now, 24, 4), h(24));
    }

    #[test]
    fn the_webhook_carries_only_what_passed_the_rules() {
        let item = |reason: &str, fp: &str, severity: &str| alerts::Item {
            id: Uuid::nil(),
            fingerprint: fp.into(),
            title: "t".into(),
            severity: severity.into(),
            reason: reason.into(),
        };
        let items = [
            item("new", "takeover:a.example.com", "high"),
            item(
                "reopened",
                "key:example.com:Stripe key:sk_live_…abcd",
                "critical",
            ),
        ];
        let p = webhook_payload(WebhookAlert {
            alert_id: Uuid::nil(),
            asset_id: Uuid::nil(),
            domain: "example.com",
            team_id: None,
            scan_id: Uuid::nil(),
            status: "complete",
            subdomains: &["a.example.com".to_string()],
            items: &items,
            not_compared: &[],
            third_parties: &[],
        });
        assert_eq!(p["newFindings"], json!(["takeover:a.example.com"]));
        assert_eq!(p["reopened"], 1);
        assert_eq!(p["topSeverity"], "critical");
        assert_eq!(p["findings"][1]["reason"], "reopened");
        assert!(p["url"].as_str().unwrap().ends_with("/dashboard#alerts"));
    }

    #[test]
    fn failures_are_said_plainly() {
        assert_eq!(
            failure_message(StatusCode::BAD_GATEWAY),
            "the site couldn't be reached"
        );
        assert_eq!(
            failure_message(StatusCode::BAD_REQUEST),
            "the scan refused this address"
        );
        assert_eq!(
            failure_message(StatusCode::INTERNAL_SERVER_ERROR),
            "the scan failed (500)"
        );
    }

    /// Needs a Postgres with the migrations applied: set
    /// `API_GATEWAY_DATABASE_URL`. Skipped otherwise.
    #[tokio::test]
    async fn claims_only_due_verified_monitored_assets() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.expect("connect");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");

        let owner = Uuid::new_v4();
        let insert = |domain: &'static str, status: &'static str, on: bool, due_in_mins: i32| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO assets (id, owner_id, created_by, domain, token, status,
                                         monitor_enabled, monitor_enabled_by, monitor_next_at)
                     VALUES ($1, $2, $2, $3, 'tok', $4, $5, $2, NOW() + make_interval(mins => $6))",
                )
                .bind(id)
                .bind(owner)
                .bind(domain)
                .bind(status)
                .bind(on)
                .bind(due_in_mins)
                .execute(&pool)
                .await
                .expect("insert asset");
                id
            }
        };
        let due = insert("due.example", "verified", true, -5).await;
        let _later = insert("later.example", "verified", true, 60).await;
        let _lapsed = insert("lapsed.example", "lapsed", true, -5).await;
        let _off = insert("off.example", "verified", false, -5).await;

        let claimed: Vec<Uuid> = claim_due(&pool, 100)
            .await
            .expect("claim")
            .into_iter()
            .filter(|d| d.owner_id == owner)
            .map(|d| d.id)
            .collect();
        assert_eq!(claimed, vec![due], "only the due, verified, monitored one");

        let again: Vec<Uuid> = claim_due(&pool, 100)
            .await
            .expect("claim again")
            .into_iter()
            .filter(|d| d.owner_id == owner)
            .map(|d| d.id)
            .collect();
        assert!(again.is_empty(), "a reserved asset isn't claimed twice");

        // A failed run retries in an hour; a good one waits for the interval.
        let row = |pool: PgPool| async move {
            sqlx::query_as::<_, (i32, Option<String>, f64)>(
                "SELECT monitor_failures, monitor_last_error,
                        EXTRACT(EPOCH FROM monitor_next_at - NOW())::float8 / 3600
                 FROM assets WHERE id = $1",
            )
            .bind(due)
            .fetch_one(&pool)
            .await
            .expect("read asset")
        };
        let d = Due {
            id: due,
            owner_id: owner,
            organization_id: None,
            domain: "due.example".into(),
            monitor_interval_hours: 24,
            monitor_enabled_by: Some(owner),
            monitor_failures: 0,
        };
        save_run(&pool, &d, None, Some("the site couldn't be reached"))
            .await
            .expect("save failure");
        let (failures, error, hours) = row(pool.clone()).await;
        assert_eq!(failures, 1);
        assert_eq!(error.as_deref(), Some("the site couldn't be reached"));
        assert!((0.9..1.1).contains(&hours), "retry in an hour, got {hours}");

        save_run(
            &pool,
            &Due {
                monitor_failures: 1,
                ..d
            },
            None,
            None,
        )
        .await
        .expect("save success");
        let (failures, error, hours) = row(pool.clone()).await;
        assert_eq!((failures, error), (0, None));
        assert!((23.9..24.1).contains(&hours), "next in a day, got {hours}");

        // Turned off mid-scan: the run is saved but nothing is scheduled.
        sqlx::query("UPDATE assets SET monitor_enabled = FALSE WHERE id = $1")
            .bind(due)
            .execute(&pool)
            .await
            .expect("turn off");
        let d = Due {
            id: due,
            owner_id: owner,
            organization_id: None,
            domain: "due.example".into(),
            monitor_interval_hours: 24,
            monitor_enabled_by: Some(owner),
            monitor_failures: 0,
        };
        save_run(&pool, &d, None, None)
            .await
            .expect("save after off");
        let next: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT monitor_next_at FROM assets WHERE id = $1")
                .bind(due)
                .fetch_one(&pool)
                .await
                .expect("read next");
        assert_eq!(next, None);

        sqlx::query("DELETE FROM assets WHERE owner_id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .expect("clean up");
    }
}
