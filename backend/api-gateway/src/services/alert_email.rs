//! Alert email: queues each new alert for the people who should hear about
//! it, and once a minute sends what's due, one email per person. See
//! docs/design/alert-email.md.

use std::time::Duration;

use chrono::{DateTime, Timelike, Utc};
use chrono_tz::Tz;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::alerts::{severity_rank, Item};
use crate::services::mailer::Mailer;
use crate::services::webhook_delivery;
use crate::AppState;

const TICK: Duration = Duration::from_secs(60);
/// People handled per tick. Sends are one at a time with a 20 second
/// timeout, so a full batch finishes well inside the lease.
const BATCH: i64 = 20;
const LEASE_MINUTES: i32 = 10;
/// Queued alerts older than this are dropped.
const MAX_QUEUE_DAYS: i32 = 3;
const MAX_BACKOFF_MINUTES: i64 = 60;
/// Issues listed per alert in an email.
const ITEMS_PER_ALERT: usize = 5;
pub const MODES: [&str; 3] = ["off", "instant", "daily"];

// ─── Pure rules ───────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct Settings {
    pub user_id: Uuid,
    pub mode: String,
    pub digest_hour: i32,
    pub quiet_start: Option<i32>,
    pub quiet_end: Option<i32>,
    pub timezone: String,
    pub last_digest_at: Option<DateTime<Utc>>,
    pub failures: i32,
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    /// Send now; `digest` says whether it's the daily digest.
    Send {
        digest: bool,
    },
    Wait,
    /// Email is off: drop what's queued.
    Drop,
}

pub fn parse_tz(name: &str) -> Option<Tz> {
    name.parse().ok()
}

/// True during quiet hours. `start == end` means none; a range can wrap past
/// midnight (22 to 7).
pub fn in_quiet_hours(hour: u32, start: Option<i32>, end: Option<i32>) -> bool {
    let (Some(s), Some(e)) = (start, end) else {
        return false;
    };
    let (s, e, h) = (s as u32, e as u32, hour);
    match s.cmp(&e) {
        std::cmp::Ordering::Equal => false,
        std::cmp::Ordering::Less => s <= h && h < e,
        std::cmp::Ordering::Greater => h >= s || h < e,
    }
}

/// Whether to send to someone with queued alerts now.
pub fn decide(s: &Settings, now: DateTime<Utc>) -> Decision {
    let tz = parse_tz(&s.timezone).unwrap_or(Tz::UTC);
    let local = now.with_timezone(&tz);
    match s.mode.as_str() {
        "off" => Decision::Drop,
        "instant" => {
            if in_quiet_hours(local.hour(), s.quiet_start, s.quiet_end) {
                Decision::Wait
            } else {
                Decision::Send { digest: false }
            }
        }
        _ => {
            let sent_today = s
                .last_digest_at
                .is_some_and(|t| t.with_timezone(&tz).date_naive() == local.date_naive());
            if !sent_today && local.hour() as i32 >= s.digest_hour {
                Decision::Send { digest: true }
            } else {
                Decision::Wait
            }
        }
    }
}

/// When to try again after `failures` failed sends in a row.
pub fn backoff(failures: i32) -> chrono::Duration {
    let minutes = 1i64 << failures.clamp(0, 6);
    chrono::Duration::minutes(minutes.min(MAX_BACKOFF_MINUTES))
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Queued {
    pub id: Uuid,
    pub domain: String,
    pub team_name: Option<String>,
    pub new_subdomains: Value,
    pub findings: Value,
    pub new_third_parties: Value,
    pub top_severity: Option<String>,
    pub created_at: DateTime<Utc>,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// How a new third party is used: hosting, scripts or mail.
fn third_party_use(kind: &str) -> &'static str {
    match kind {
        "hosted_on" => "hosting",
        "loads_script_from" => "scripts",
        "sends_mail_via" => "mail",
        _ => "used",
    }
}

fn headline(subdomains: usize, third_parties: usize, items: &[Item]) -> String {
    let fresh = items.iter().filter(|i| i.reason == "new").count();
    let back = items.iter().filter(|i| i.reason == "reopened").count();
    let mut parts = Vec::new();
    if fresh > 0 {
        parts.push(plural(fresh, "new issue", "new issues"));
    }
    if back > 0 {
        parts.push(plural(back, "reopened issue", "reopened issues"));
    }
    if subdomains > 0 {
        parts.push(plural(
            subdomains,
            "new live subdomain",
            "new live subdomains",
        ));
    }
    if third_parties > 0 {
        parts.push(plural(
            third_parties,
            "new third party",
            "new third parties",
        ));
    }
    if parts.is_empty() {
        "changes found".to_string()
    } else {
        parts.join(", ")
    }
}

/// The subject and plain-text body of one email covering `alerts`.
pub fn compose(alerts: &[Queued], digest: bool, web_url: &str) -> (String, String) {
    let domains: std::collections::BTreeSet<&str> =
        alerts.iter().map(|a| a.domain.as_str()).collect();
    let subject = match (alerts, digest) {
        ([a], false) => {
            let items: Vec<Item> = serde_json::from_value(a.findings.clone()).unwrap_or_default();
            let subs = a.new_subdomains.as_array().map_or(0, Vec::len);
            let third = a.new_third_parties.as_array().map_or(0, Vec::len);
            let sev = a
                .top_severity
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            format!(
                "[Verdyx] {}: {}{sev}",
                a.domain,
                headline(subs, third, &items)
            )
        }
        _ => format!(
            "[Verdyx] {}{} on {}",
            if digest { "Daily alerts: " } else { "" },
            plural(alerts.len(), "alert", "alerts"),
            plural(domains.len(), "domain", "domains"),
        ),
    };

    let mut body = String::new();
    body.push_str(if digest {
        "Here are today's unread alerts from monitoring.\n\n"
    } else {
        "Monitoring found something on your domains.\n\n"
    });
    for a in alerts {
        let mut items: Vec<Item> = serde_json::from_value(a.findings.clone()).unwrap_or_default();
        items.sort_by_key(|i| std::cmp::Reverse(severity_rank(&i.severity)));
        let subs: Vec<String> =
            serde_json::from_value(a.new_subdomains.clone()).unwrap_or_default();
        let third: Vec<Value> = a.new_third_parties.as_array().cloned().unwrap_or_default();
        let team = a
            .team_name
            .as_deref()
            .map(|t| format!(" (team {t})"))
            .unwrap_or_default();
        body.push_str(&format!(
            "{}{team}: {}\n",
            a.domain,
            headline(subs.len(), third.len(), &items)
        ));
        for i in items.iter().take(ITEMS_PER_ALERT) {
            let why = if i.reason == "reopened" {
                ", reopened"
            } else {
                ""
            };
            body.push_str(&format!("  - [{}{why}] {}\n", i.severity, i.title));
        }
        if items.len() > ITEMS_PER_ALERT {
            body.push_str(&format!("  - and {} more\n", items.len() - ITEMS_PER_ALERT));
        }
        for s in subs.iter().take(ITEMS_PER_ALERT) {
            body.push_str(&format!("  - new live subdomain: {s}\n"));
        }
        if subs.len() > ITEMS_PER_ALERT {
            body.push_str(&format!(
                "  - and {} more subdomains\n",
                subs.len() - ITEMS_PER_ALERT
            ));
        }
        for t in third.iter().take(ITEMS_PER_ALERT) {
            let label = t["label"].as_str().unwrap_or_default();
            let via = t["via"].as_str().unwrap_or_default();
            let used = third_party_use(t["type"].as_str().unwrap_or_default());
            body.push_str(&format!(
                "  - new third party: {label} ({used}, by {via})\n"
            ));
        }
        if third.len() > ITEMS_PER_ALERT {
            body.push_str(&format!(
                "  - and {} more third parties\n",
                third.len() - ITEMS_PER_ALERT
            ));
        }
        body.push('\n');
    }
    body.push_str(&format!("See them all: {web_url}/dashboard#alerts\n\n"));
    body.push_str(&format!(
        "You get these emails because monitoring is on for these domains. To change \
         when they're sent, or turn them off, open {web_url}/dashboard#alerts.\n"
    ));
    (subject, body)
}

// ─── Queueing ─────────────────────────────────────────────────────────────

/// Queues a new alert for email, if this server can send email. Without
/// SMTP nothing is queued, since nothing would ever send or clear it.
pub async fn enqueue(
    pool: &PgPool,
    alert: Uuid,
    owner: Uuid,
    team: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    if !Mailer::available() {
        return Ok(());
    }
    enqueue_for(pool, alert, owner, team).await
}

/// Queues a new alert for its owner, or for every member of its team, unless
/// they've turned alert email off. Someone who joined a team that already
/// required two-factor gets none until they set it up (or the team has SSO,
/// which may be how they sign in).
pub async fn enqueue_for(
    pool: &PgPool,
    alert: Uuid,
    owner: Uuid,
    team: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    const RECIPIENTS: &str = "SELECT u.id FROM users u
         WHERE ($2::uuid IS NULL AND u.id = $3)
            OR u.id IN (SELECT m.user_id FROM organization_members m
                        JOIN organizations o ON o.id = m.organization_id
                        WHERE m.organization_id = $2
                          AND (NOT o.require_two_factor OR u.two_factor
                               OR m.joined_at < o.require_two_factor_since
                               OR EXISTS (SELECT 1 FROM team_sso s
                                          WHERE s.organization_id = o.id AND s.enabled)))";
    // Everyone gets the default settings the first time, so the worker can
    // find them.
    sqlx::query(&format!(
        "INSERT INTO alert_email_settings (user_id)
         SELECT id FROM ({RECIPIENTS}) r WHERE $1::uuid IS NOT NULL
         ON CONFLICT (user_id) DO NOTHING"
    ))
    .bind(alert)
    .bind(team)
    .bind(owner)
    .execute(pool)
    .await?;
    sqlx::query(&format!(
        "INSERT INTO alert_email_queue (user_id, alert_id)
         SELECT r.id, $1 FROM ({RECIPIENTS}) r
         JOIN alert_email_settings s ON s.user_id = r.id
         WHERE s.mode <> 'off'
         ON CONFLICT DO NOTHING"
    ))
    .bind(alert)
    .bind(team)
    .bind(owner)
    .execute(pool)
    .await?;
    Ok(())
}

// ─── Sending ──────────────────────────────────────────────────────────────

/// Reserves people with queued alerts who aren't waiting out a failure.
pub async fn claim(pool: &PgPool, limit: i64) -> Result<Vec<Settings>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE alert_email_settings s SET lease_until = NOW() + make_interval(mins => $2)
         FROM (SELECT user_id FROM alert_email_settings c
               WHERE EXISTS (SELECT 1 FROM alert_email_queue q WHERE q.user_id = c.user_id)
                 AND (c.lease_until IS NULL OR c.lease_until < NOW())
                 AND (c.next_try_at IS NULL OR c.next_try_at <= NOW())
               ORDER BY user_id LIMIT $1
               FOR UPDATE SKIP LOCKED) due
         WHERE s.user_id = due.user_id
         RETURNING s.user_id, s.mode, s.digest_hour, s.quiet_start, s.quiet_end, s.timezone,
                   s.last_digest_at, s.failures",
    )
    .bind(limit)
    .bind(LEASE_MINUTES)
    .fetch_all(pool)
    .await
}

async fn release(pool: &PgPool, user: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE alert_email_settings SET lease_until = NULL WHERE user_id = $1")
        .bind(user)
        .execute(pool)
        .await?;
    Ok(())
}

async fn drop_queue(pool: &PgPool, user: Uuid, alerts: Option<&[Uuid]>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM alert_email_queue WHERE user_id = $1 AND ($2::uuid[] IS NULL OR alert_id = ANY($2))",
    )
    .bind(user)
    .bind(alerts)
    .execute(pool)
    .await?;
    Ok(())
}

/// The queued alerts still worth sending: unread, and personal or for a team
/// the person is still in. The rest are dropped from the queue.
pub async fn sendable(pool: &PgPool, user: Uuid) -> Result<Vec<Queued>, sqlx::Error> {
    sqlx::query(
        "DELETE FROM alert_email_queue q USING alerts a
         WHERE q.user_id = $1 AND a.id = q.alert_id
           AND (a.read_at IS NOT NULL
                OR (a.organization_id IS NOT NULL AND NOT EXISTS (
                      SELECT 1 FROM organization_members m
                      WHERE m.organization_id = a.organization_id AND m.user_id = $1)))",
    )
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query_as(
        "SELECT a.id, a.domain, o.name AS team_name, a.new_subdomains, a.findings,
                a.new_third_parties, a.top_severity, a.created_at
         FROM alert_email_queue q JOIN alerts a ON a.id = q.alert_id
         LEFT JOIN organizations o ON o.id = a.organization_id
         WHERE q.user_id = $1
         ORDER BY a.created_at",
    )
    .bind(user)
    .fetch_all(pool)
    .await
}

async fn record_failure(pool: &PgPool, s: &Settings, error: &str) -> Result<(), sqlx::Error> {
    let failures = s.failures + 1;
    sqlx::query(
        "UPDATE alert_email_settings SET failures = $2, next_try_at = NOW() + $3,
                last_error = $4, lease_until = NULL
         WHERE user_id = $1",
    )
    .bind(s.user_id)
    .bind(failures)
    .bind(backoff(failures))
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Handles one reserved person: decides, then sends one email or waits.
pub async fn handle(
    pool: &PgPool,
    mailer: &Mailer,
    s: &Settings,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let digest = match decide(s, now) {
        Decision::Drop => {
            drop_queue(pool, s.user_id, None).await?;
            release(pool, s.user_id).await?;
            return Ok(false);
        }
        Decision::Wait => {
            release(pool, s.user_id).await?;
            return Ok(false);
        }
        Decision::Send { digest } => digest,
    };
    let alerts = sendable(pool, s.user_id).await?;
    if alerts.is_empty() {
        release(pool, s.user_id).await?;
        return Ok(false);
    }
    let address: Option<(String, Option<bool>)> =
        sqlx::query_as("SELECT email, is_verified FROM users WHERE id = $1")
            .bind(s.user_id)
            .fetch_optional(pool)
            .await?;
    let Some((to, Some(true))) = address else {
        // No verified address: nothing can be sent, so don't keep queueing.
        drop_queue(pool, s.user_id, None).await?;
        record_failure(pool, s, "your email address isn't verified").await?;
        return Ok(false);
    };

    let (subject, body) = compose(&alerts, digest, &webhook_delivery::web_url());
    if let Err(e) = mailer.send_text(&to, &subject, body).await {
        tracing::warn!(user = %s.user_id, "alert email failed: {e}");
        record_failure(pool, s, &e).await?;
        return Ok(false);
    }
    let ids: Vec<Uuid> = alerts.iter().map(|a| a.id).collect();
    drop_queue(pool, s.user_id, Some(&ids)).await?;
    sqlx::query(
        "UPDATE alert_email_settings SET last_sent_at = NOW(),
                last_digest_at = CASE WHEN $2 THEN NOW() ELSE last_digest_at END,
                failures = 0, next_try_at = NULL, last_error = NULL, lease_until = NULL
         WHERE user_id = $1",
    )
    .bind(s.user_id)
    .bind(digest)
    .execute(pool)
    .await?;
    Ok(true)
}

/// One round: drop stale queue rows, then handle everyone due.
pub async fn run_due(pool: &PgPool, mailer: &Mailer) -> Result<usize, sqlx::Error> {
    sqlx::query(
        "DELETE FROM alert_email_queue WHERE created_at < NOW() - make_interval(days => $1)",
    )
    .bind(MAX_QUEUE_DAYS)
    .execute(pool)
    .await?;
    let now = Utc::now();
    let mut sent = 0;
    for s in claim(pool, BATCH).await? {
        match handle(pool, mailer, &s, now).await {
            Ok(true) => sent += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::error!(user = %s.user_id, "alert email round failed: {e}");
                let _ = release(pool, s.user_id).await;
            }
        }
    }
    Ok(sent)
}

/// Runs [`run_due`] every minute, if SMTP is set up.
pub fn spawn(state: AppState) {
    let Some(mailer) = Mailer::from_env() else {
        tracing::info!("alert email: SMTP isn't set up, so alert emails won't be sent");
        return;
    };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            match run_due(state.db.pool(), &mailer).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(sent = n, "alert email: sent"),
                Err(e) => tracing::error!("alert email: round failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn settings(mode: &str) -> Settings {
        Settings {
            user_id: Uuid::nil(),
            mode: mode.into(),
            digest_hour: 8,
            quiet_start: None,
            quiet_end: None,
            timezone: "UTC".into(),
            last_digest_at: None,
            failures: 0,
        }
    }

    fn at(h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 2, h, m, 0).unwrap()
    }

    #[test]
    fn quiet_hours_can_wrap_past_midnight() {
        assert!(!in_quiet_hours(3, None, Some(7)));
        assert!(!in_quiet_hours(3, Some(5), Some(5)), "start == end is none");
        assert!(in_quiet_hours(23, Some(22), Some(7)));
        assert!(in_quiet_hours(3, Some(22), Some(7)));
        assert!(
            !in_quiet_hours(7, Some(22), Some(7)),
            "the end hour isn't quiet"
        );
        assert!(!in_quiet_hours(12, Some(22), Some(7)));
        assert!(in_quiet_hours(13, Some(12), Some(14)));
        assert!(!in_quiet_hours(14, Some(12), Some(14)));
    }

    #[test]
    fn instant_waits_out_quiet_hours_in_the_persons_time_zone() {
        let mut s = settings("instant");
        assert_eq!(decide(&s, at(3, 0)), Decision::Send { digest: false });
        s.quiet_start = Some(22);
        s.quiet_end = Some(7);
        s.timezone = "Asia/Kolkata".into(); // UTC+5:30
                                            // 18:00 UTC is 23:30 in Kolkata: quiet.
        assert_eq!(decide(&s, at(18, 0)), Decision::Wait);
        // 02:00 UTC is 07:30 in Kolkata: quiet hours are over.
        assert_eq!(decide(&s, at(2, 0)), Decision::Send { digest: false });
    }

    #[test]
    fn the_digest_goes_once_a_day_after_its_hour() {
        let mut s = settings("daily");
        assert_eq!(decide(&s, at(7, 59)), Decision::Wait);
        assert_eq!(decide(&s, at(8, 0)), Decision::Send { digest: true });
        s.last_digest_at = Some(at(8, 1));
        assert_eq!(decide(&s, at(20, 0)), Decision::Wait, "already sent today");
        s.last_digest_at = Some(at(8, 1) - chrono::Duration::days(1));
        assert_eq!(decide(&s, at(9, 0)), Decision::Send { digest: true });
        // Quiet hours don't hold the digest back.
        s.quiet_start = Some(0);
        s.quiet_end = Some(23);
        assert_eq!(decide(&s, at(9, 0)), Decision::Send { digest: true });
    }

    #[test]
    fn off_drops_and_an_unknown_zone_falls_back_to_utc() {
        assert_eq!(decide(&settings("off"), at(9, 0)), Decision::Drop);
        let s = Settings {
            timezone: "Not/AZone".into(),
            ..settings("daily")
        };
        assert_eq!(decide(&s, at(8, 0)), Decision::Send { digest: true });
        assert!(parse_tz("Europe/Berlin").is_some());
        assert!(parse_tz("Not/AZone").is_none());
    }

    #[test]
    fn failures_back_off_up_to_an_hour() {
        assert_eq!(backoff(1), chrono::Duration::minutes(2));
        assert_eq!(backoff(3), chrono::Duration::minutes(8));
        assert_eq!(backoff(20), chrono::Duration::minutes(60));
    }

    fn queued(domain: &str, findings: Value, subs: Value, top: Option<&str>) -> Queued {
        Queued {
            id: Uuid::new_v4(),
            domain: domain.into(),
            team_name: None,
            new_subdomains: subs,
            findings,
            new_third_parties: json!([]),
            top_severity: top.map(String::from),
            created_at: at(9, 0),
        }
    }

    #[test]
    fn new_third_parties_are_listed() {
        let mut a = queued("example.com", json!([]), json!([]), None);
        a.new_third_parties = json!([
            {"kind": "external_host", "name": "evil.example.net", "label": "evil.example.net",
             "type": "loads_script_from", "via": "www.example.com"},
            {"kind": "provider", "name": "heroku", "label": "Heroku",
             "type": "hosted_on", "via": "old.example.com"},
        ]);
        let (subject, body) = compose(&[a], false, "https://verdyx.dev");
        assert_eq!(subject, "[Verdyx] example.com: 2 new third parties");
        assert!(body.contains("new third party: evil.example.net (scripts, by www.example.com)"));
        assert!(body.contains("new third party: Heroku (hosting, by old.example.com)"));
    }

    #[test]
    fn one_alert_is_named_in_the_subject() {
        let a = queued(
            "example.com",
            json!([
                {"id": Uuid::nil(), "fingerprint": "f1", "title": "Low thing", "severity": "low", "reason": "new"},
                {"id": Uuid::nil(), "fingerprint": "f2", "title": "Takeover risk on old.example.com", "severity": "critical", "reason": "reopened"},
            ]),
            json!(["new.example.com"]),
            Some("critical"),
        );
        let (subject, body) = compose(&[a], false, "https://verdyx.dev");
        assert_eq!(
            subject,
            "[Verdyx] example.com: 1 new issue, 1 reopened issue, 1 new live subdomain (critical)"
        );
        // Most severe first.
        let critical = body
            .find("[critical, reopened] Takeover risk")
            .expect("critical listed");
        let low = body.find("[low] Low thing").expect("low listed");
        assert!(critical < low);
        assert!(body.contains("new live subdomain: new.example.com"));
        assert!(body.contains("https://verdyx.dev/dashboard#alerts"));
    }

    #[test]
    fn several_alerts_make_one_email() {
        let many: Vec<Value> = (0..7)
            .map(|n| json!({"id": Uuid::nil(), "fingerprint": format!("f{n}"), "title": format!("Issue {n}"), "severity": "medium", "reason": "new"}))
            .collect();
        let alerts = [
            queued("a.example", json!(many), json!([]), Some("medium")),
            queued("b.example", json!([]), json!(["x.b.example"]), None),
            queued("a.example", json!([]), json!(["y.a.example"]), None),
        ];
        let (subject, body) = compose(&alerts, true, "https://verdyx.dev");
        assert_eq!(subject, "[Verdyx] Daily alerts: 3 alerts on 2 domains");
        assert!(body.starts_with("Here are today's unread alerts"));
        assert!(body.contains("and 2 more\n"));
        let (instant, _) = compose(&alerts, false, "https://verdyx.dev");
        assert_eq!(instant, "[Verdyx] 3 alerts on 2 domains");
    }

    /// Needs a Postgres with the migrations applied: set
    /// `API_GATEWAY_DATABASE_URL`. Skipped otherwise.
    #[tokio::test]
    async fn queueing_and_choosing_what_to_send() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.expect("connect");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");

        let user = |verified: bool| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO users (id, username, email, password_hash, is_verified)
                     VALUES ($1, $2, $3, 'x', $4)",
                )
                .bind(id)
                .bind(format!("u{}", &id.simple().to_string()[..12]))
                .bind(format!("{id}@example.test"))
                .bind(verified)
                .execute(&pool)
                .await
                .expect("insert user");
                id
            }
        };
        let (me, mate, quiet, unverified) = (
            user(true).await,
            user(true).await,
            user(true).await,
            user(false).await,
        );
        let team = Uuid::new_v4();
        sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, 't', $2)")
            .bind(team)
            .bind(me)
            .execute(&pool)
            .await
            .expect("team");
        for (u, role) in [
            (me, "owner"),
            (mate, "viewer"),
            (quiet, "member"),
            (unverified, "member"),
        ] {
            sqlx::query(
                "INSERT INTO organization_members (organization_id, user_id, role) VALUES ($1, $2, $3)",
            )
            .bind(team)
            .bind(u)
            .bind(role)
            .execute(&pool)
            .await
            .expect("member");
        }
        sqlx::query("INSERT INTO alert_email_settings (user_id, mode) VALUES ($1, 'off')")
            .bind(quiet)
            .execute(&pool)
            .await
            .expect("quiet settings");

        let alert = |team: Option<Uuid>, owner: Uuid, domain: &'static str| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO alerts (id, owner_id, organization_id, domain) VALUES ($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(owner)
                .bind(team)
                .bind(domain)
                .execute(&pool)
                .await
                .expect("alert");
                enqueue_for(&pool, id, owner, team).await.expect("enqueue");
                id
            }
        };
        let team_alert = alert(Some(team), team, "team.example").await;
        let mine = alert(None, me, "mine.example").await;

        let queued_for = |id: Uuid| {
            let pool = pool.clone();
            async move {
                let mut users: Vec<Uuid> =
                    sqlx::query_scalar("SELECT user_id FROM alert_email_queue WHERE alert_id = $1")
                        .bind(id)
                        .fetch_all(&pool)
                        .await
                        .expect("queue");
                users.sort();
                users
            }
        };
        let mut expected = vec![me, mate, unverified];
        expected.sort();
        assert_eq!(
            queued_for(team_alert).await,
            expected,
            "everyone but the one who turned email off"
        );
        assert_eq!(queued_for(mine).await, vec![me]);
        let default_mode: String =
            sqlx::query_scalar("SELECT mode FROM alert_email_settings WHERE user_id = $1")
                .bind(mate)
                .fetch_one(&pool)
                .await
                .expect("default");
        assert_eq!(default_mode, "daily");

        // A read alert, and a team the person left, aren't sent.
        sqlx::query("UPDATE alerts SET read_at = NOW() WHERE id = $1")
            .bind(mine)
            .execute(&pool)
            .await
            .expect("read");
        let left = alert(Some(team), team, "left.example").await;
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(team)
            .bind(mate)
            .execute(&pool)
            .await
            .expect("leave");
        let mine_left: Vec<Uuid> = sendable(&pool, me)
            .await
            .unwrap()
            .iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(mine_left, vec![team_alert, left]);
        assert!(sendable(&pool, mate).await.unwrap().is_empty());
        assert!(
            queued_for(mine).await.is_empty(),
            "read alerts leave the queue"
        );

        // Claimed once until released.
        let claimed: Vec<Uuid> = claim(&pool, 1000)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.user_id)
            .filter(|u| [me, mate, unverified].contains(u))
            .collect();
        assert!(claimed.contains(&me) && claimed.contains(&unverified));
        assert!(!claimed.contains(&mate), "nothing left to send them");
        assert!(claim(&pool, 1000)
            .await
            .unwrap()
            .iter()
            .all(|s| s.user_id != me));

        // Without a verified address the queue is dropped and the reason kept.
        let s = Settings {
            mode: "instant".into(),
            ..settings("instant")
        };
        let s = Settings {
            user_id: unverified,
            ..s
        };
        let mailer = Mailer::for_tests();
        assert!(!handle(&pool, &mailer, &s, Utc::now())
            .await
            .expect("handle"));
        let error: Option<String> =
            sqlx::query_scalar("SELECT last_error FROM alert_email_settings WHERE user_id = $1")
                .bind(unverified)
                .fetch_one(&pool)
                .await
                .expect("error");
        assert_eq!(error.as_deref(), Some("your email address isn't verified"));
        assert!(sendable(&pool, unverified).await.unwrap().is_empty());

        // Daily, before the digest hour: waits, keeps the queue, releases.
        let early = Utc.with_ymd_and_hms(2026, 12, 2, 3, 0, 0).unwrap();
        let s = Settings {
            user_id: me,
            ..settings("daily")
        };
        assert!(!handle(&pool, &mailer, &s, early).await.expect("wait"));
        assert_eq!(sendable(&pool, me).await.unwrap().len(), 2);

        for q in [
            "DELETE FROM alerts WHERE owner_id = $1",
            "DELETE FROM organizations WHERE id = $1",
        ] {
            sqlx::query(q)
                .bind(team)
                .execute(&pool)
                .await
                .expect("clean");
        }
        for u in [me, mate, quiet, unverified] {
            for q in [
                "DELETE FROM alerts WHERE owner_id = $1",
                "DELETE FROM alert_email_settings WHERE user_id = $1",
                "DELETE FROM users WHERE id = $1",
            ] {
                sqlx::query(q).bind(u).execute(&pool).await.expect("clean");
            }
        }
    }
}
