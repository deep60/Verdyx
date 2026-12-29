//! The audit log: an append-only record of who did what, when, and from where.
//!
//! Handlers record an [`Event`] after an action succeeds:
//!
//! ```ignore
//! audit::Event::by(&claims, "team.member.removed")
//!     .team(org_id)
//!     .subject(user_id)
//!     .record(state.db.pool())
//!     .await;
//! ```
//!
//! The browser's IP and user agent come from [`with_request_meta`], a
//! middleware around every request, so handlers don't pass them. Recording
//! never fails the request: an error is logged instead.
//!
//! Each event is also queued for the destinations that stream the audit log
//! (`audit.event`; see `docs/api/webhooks.md`).
//!
//! **Actions** (keep `docs/API.md` in step):
//!
//! | action | when |
//! |---|---|
//! | `auth.register` | an account was created |
//! | `auth.login` | a sign-in succeeded (`details.method`: password or a provider; `details.twoFactor`: code or recovery, when used) |
//! | `auth.login_failed` | a wrong password or two-factor code for an existing account (subject = that account; `details.reason`: `invalid_two_factor` for a wrong code) |
//! | `auth.password_reset_requested` | a reset link was asked for (subject = that account) |
//! | `account.updated` | profile changed (`details.fields`) |
//! | `account.deleted` | the account was deleted |
//! | `account.two_factor_enabled`, `account.two_factor_disabled` | two-factor sign-in turned on or off (`details.used`: code or recovery) |
//! | `account.recovery_codes_regenerated` | new two-factor recovery codes |
//! | `account.two_factor_reset` | a Verdyx administrator turned someone's two-factor off (actor = admin, subject = that person) |
//! | `api_key.created`, `api_key.revoked` | personal keys |
//! | `team.created`, `team.renamed`, `team.deleted` | (`details.scansDeleted`, `details.scansKept`: kept because of a bounty) |
//! | `team.member.role_changed`, `team.member.removed`, `team.member.left` | |
//! | `team.invitation.sent`, `team.invitation.withdrawn`, `team.invitation.accepted`, `team.invitation.declined` | |
//! | `team.api_key.created`, `team.api_key.revoked` | |
//! | `team.mailbox_changed`, `team.mailbox_rotated` | the phishing mailbox was turned on or off (`details.enabled`, `details.replies`), or got a new address |
//! | `scan.created` | a file, URL or email was submitted (`details.reported`, `details.senderVerified`: through the phishing mailbox) |
//! | `scan.deleted` | someone deleted a scan |
//! | `scan.expired` | retention deleted scans (`details.count`; via "system") |
//! | `account.retention_changed`, `team.retention_changed` | a scan retention choice changed |
//! | `account.exported`, `team.exported` | someone downloaded their data, or a team's |
//! | `retrohunt.started` | a YARA hunt over past uploads was queued (`details.rules`) |
//! | `livehunt.created`, `livehunt.updated`, `livehunt.deleted` | a live YARA hunt was saved (`details.rules`), turned on or off or edited (`details.enabled`, `details.ruleChanged`), or removed |

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Request},
    middleware::Next,
    response::Response,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::middleware::{auth::Claims, rate_limiter::ClientIp};

/// One audit event as the audit API and the stream show it.
#[derive(Debug, Clone)]
pub struct AuditRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub action: String,
    pub actor_id: Option<Uuid>,
    pub actor_name: Option<String>,
    pub via: String,
    pub api_key_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    pub subject_id: Option<Uuid>,
    pub subject_name: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub details: Value,
}

/// One event as JSON. `personal` adds the IP address and browser, which
/// team views and team destinations never get.
pub fn event_json(r: &AuditRow, personal: bool) -> Value {
    let mut v = json!({
        "id": r.id,
        "occurredAt": r.occurred_at,
        "action": r.action,
        "actor": r.actor_id.map(|id| json!({ "id": id, "username": r.actor_name })),
        "via": r.via,
        "apiKeyId": r.api_key_id,
        "teamId": r.organization_id,
        "subject": r.subject_id.map(|id| json!({ "id": id, "username": r.subject_name })),
        "targetType": r.target_type,
        "targetId": r.target_id,
        "details": r.details,
    });
    if personal {
        v["ip"] = json!(r.ip);
        v["userAgent"] = json!(r.user_agent);
    }
    v
}

/// Events older than this many days are deleted.
pub const DEFAULT_RETENTION_DAYS: i64 = 365;
const USER_AGENT_MAX: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    static REQUEST_META: RequestMeta;
}

/// Middleware: makes the caller's IP and user agent available to [`Event::record`].
pub async fn with_request_meta(
    client_ip: ClientIp,
    request: Request<Body>,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let ip = client_ip.resolve(request.headers(), peer);
    let meta = RequestMeta {
        ip: (ip != "unknown").then_some(ip),
        user_agent: request
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|ua| ua.chars().take(USER_AGENT_MAX).collect()),
    };
    REQUEST_META.scope(meta, next.run(request)).await
}

/// Runs `work` to the end even if the caller disconnects, with the caller's IP
/// and browser still recorded on its events.
pub fn detached<F>(work: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(REQUEST_META.scope(current_meta(), work))
}

fn current_meta() -> RequestMeta {
    REQUEST_META.try_with(Clone::clone).unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct Event {
    pub action: &'static str,
    pub actor_id: Option<Uuid>,
    pub via: &'static str,
    pub api_key_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    pub subject_user_id: Option<Uuid>,
    pub target_type: Option<&'static str>,
    pub target_id: Option<String>,
    pub details: Map<String, Value>,
}

impl Event {
    /// An event with nobody signed in.
    pub fn anonymous(action: &'static str) -> Self {
        Self {
            action,
            actor_id: None,
            via: "session",
            api_key_id: None,
            organization_id: None,
            subject_user_id: None,
            target_type: None,
            target_id: None,
            details: Map::new(),
        }
    }

    /// An event done by Verdyx itself (retention).
    pub fn system(action: &'static str) -> Self {
        Self {
            via: "system",
            ..Self::anonymous(action)
        }
    }

    /// An event done by a known user who isn't carrying claims here (sign-in).
    pub fn by_user(user_id: Uuid, action: &'static str) -> Self {
        Self {
            actor_id: Some(user_id),
            ..Self::anonymous(action)
        }
    }

    /// An event done by the caller: a session, or an API key acting for them.
    pub fn by(claims: &Claims, action: &'static str) -> Self {
        let key = claims.token_type == "api_key";
        Self {
            actor_id: Some(claims.sub),
            via: if key { "api_key" } else { "session" },
            api_key_id: if key {
                Uuid::parse_str(&claims.jti).ok()
            } else {
                None
            },
            // A team key's actions belong to its team.
            organization_id: claims.org_id,
            ..Self::anonymous(action)
        }
    }

    pub fn team(mut self, org_id: Uuid) -> Self {
        self.organization_id = Some(org_id);
        self
    }

    pub fn subject(mut self, user_id: Uuid) -> Self {
        self.subject_user_id = Some(user_id);
        self
    }

    pub fn target(mut self, kind: &'static str, id: impl ToString) -> Self {
        self.target_type = Some(kind);
        self.target_id = Some(id.to_string().chars().take(64).collect());
        self
    }

    pub fn detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_string(), value.into());
        self
    }

    /// Writes the event, then queues it for the destinations that stream the
    /// audit log. Never fails the caller.
    pub async fn record(self, pool: &sqlx::PgPool) {
        let meta = current_meta();
        let details = Value::Object(self.details);
        let inserted: Result<(i64, DateTime<Utc>), sqlx::Error> = sqlx::query_as(
            r#"INSERT INTO audit_events
                 (action, actor_id, via, api_key_id, organization_id, subject_user_id,
                  target_type, target_id, ip, user_agent, details)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
               RETURNING id, occurred_at"#,
        )
        .bind(self.action)
        .bind(self.actor_id)
        .bind(self.via)
        .bind(self.api_key_id)
        .bind(self.organization_id)
        .bind(self.subject_user_id)
        .bind(self.target_type)
        .bind(&self.target_id)
        .bind(&meta.ip)
        .bind(&meta.user_agent)
        .bind(&details)
        .fetch_one(pool)
        .await;
        let (id, occurred_at) = match inserted {
            Ok(row) => row,
            Err(e) => {
                tracing::error!(action = self.action, "failed to record audit event: {e}");
                return;
            }
        };
        let row = AuditRow {
            id,
            occurred_at,
            action: self.action.to_string(),
            actor_id: self.actor_id,
            actor_name: None,
            via: self.via.to_string(),
            api_key_id: self.api_key_id,
            organization_id: self.organization_id,
            subject_id: self.subject_user_id,
            subject_name: None,
            target_type: self.target_type.map(str::to_string),
            target_id: self.target_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            details,
        };
        if let Err(e) = queue_deliveries(pool, row).await {
            tracing::error!(action = self.action, "failed to queue audit event: {e}");
        }
    }
}

/// The destinations that stream an event: active, subscribed to
/// `audit.event` by name (not `*`), not Slack or Teams, and either personal
/// and owned by its actor or subject, or owned by its team.
///
/// `$1` actor, `$2` subject, `$3` team. Returns `(id, organization_id)`.
pub const AUDIT_DESTINATIONS_SQL: &str = r#"
SELECT w.id, w.organization_id
FROM webhooks w
WHERE COALESCE(w.is_active, TRUE)
  AND 'audit.event' = ANY(w.events)
  AND w.kind NOT IN ('slack', 'teams')
  AND (
        (w.organization_id IS NULL AND (w.user_id = $1 OR w.user_id = $2))
     OR (w.organization_id IS NOT NULL AND w.organization_id = $3)
  )
"#;

/// Queues one delivery per destination that streams this event, personal
/// ones with the IP address and browser, team ones without. Returns how many.
async fn queue_deliveries(pool: &sqlx::PgPool, mut row: AuditRow) -> Result<u64, sqlx::Error> {
    if row.actor_id.is_none() && row.subject_id.is_none() && row.organization_id.is_none() {
        return Ok(0);
    }
    let destinations: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(AUDIT_DESTINATIONS_SQL)
        .bind(row.actor_id)
        .bind(row.subject_id)
        .bind(row.organization_id)
        .fetch_all(pool)
        .await?;
    if destinations.is_empty() {
        return Ok(0);
    }
    let names: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, username FROM users WHERE id = ANY($1)")
            .bind(
                [row.actor_id, row.subject_id]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>(),
            )
            .fetch_all(pool)
            .await?;
    let name = |id: Option<Uuid>| {
        id.and_then(|id| names.iter().find(|(u, _)| *u == id).map(|(_, n)| n.clone()))
    };
    row.actor_name = name(row.actor_id);
    row.subject_name = name(row.subject_id);
    let mut queued = 0;
    for (webhook, team) in destinations {
        queued += sqlx::query(
            "INSERT INTO webhook_deliveries
               (id, webhook_id, event_type, payload, status, attempt_number, next_attempt_at)
             VALUES (gen_random_uuid(), $1, $2, $3, 'pending', 1, NOW())",
        )
        .bind(webhook)
        .bind(shared::webhooks::AUDIT_EVENT)
        .bind(event_json(&row, team.is_none()))
        .execute(pool)
        .await?
        .rows_affected();
    }
    Ok(queued)
}

/// The account a sign-in identifier (email or username) belongs to, if any,
/// so a failed attempt can be shown to its owner.
pub async fn user_for_identifier(pool: &sqlx::PgPool, identifier: &str) -> Option<Uuid> {
    let id = identifier.trim();
    if id.is_empty() || id.len() > 255 {
        return None;
    }
    sqlx::query_scalar(
        "SELECT id FROM users WHERE LOWER(email) = LOWER($1) OR LOWER(username) = LOWER($1) LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

pub fn retention_days() -> i64 {
    std::env::var("AUDIT_RETENTION_DAYS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|d| *d >= 30)
        .unwrap_or(DEFAULT_RETENTION_DAYS)
}

/// Deletes events older than the retention period. Runs at start-up and daily.
pub fn spawn_retention(pool: sqlx::PgPool) {
    tokio::spawn(async move {
        let mut daily = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
        loop {
            daily.tick().await;
            let days = retention_days();
            match sqlx::query(
                "DELETE FROM audit_events WHERE occurred_at < NOW() - make_interval(days => $1)",
            )
            .bind(days as i32)
            .execute(&pool)
            .await
            {
                Ok(r) if r.rows_affected() > 0 => {
                    tracing::info!(
                        "deleted {} audit events older than {days} days",
                        r.rows_affected()
                    )
                }
                Ok(_) => {}
                Err(e) => tracing::error!("audit retention failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims(token_type: &str, jti: &str, org: Option<Uuid>) -> Claims {
        let mut c: Claims = serde_json::from_value(json!({
            "sub": Uuid::nil(), "email": "a@example.com", "exp": 0,
            "token_type": token_type, "jti": jti
        }))
        .unwrap();
        c.org_id = org;
        c
    }

    #[test]
    fn team_payloads_leave_out_ip_and_browser() {
        let row = AuditRow {
            id: 7,
            occurred_at: "2026-12-16T10:00:00Z".parse().unwrap(),
            action: "auth.login".into(),
            actor_id: None,
            actor_name: None,
            via: "session".into(),
            api_key_id: None,
            organization_id: None,
            subject_id: None,
            subject_name: None,
            target_type: None,
            target_id: None,
            ip: Some("203.0.113.9".into()),
            user_agent: Some("ua".into()),
            details: json!({}),
        };
        let personal = event_json(&row, true);
        assert_eq!(personal["ip"], "203.0.113.9");
        assert_eq!(personal["userAgent"], "ua");
        let team = event_json(&row, false);
        assert!(team.get("ip").is_none() && team.get("userAgent").is_none());
        assert_eq!(team["action"], "auth.login");
        assert_eq!(team["id"], 7);
    }

    #[test]
    fn sessions_and_keys_are_told_apart() {
        let session = Event::by(&claims("access", "abc", None), "x");
        assert_eq!(session.via, "session");
        assert_eq!(session.api_key_id, None);

        let key_id = Uuid::new_v4();
        let team = Uuid::new_v4();
        let key = Event::by(&claims("api_key", &key_id.to_string(), Some(team)), "x");
        assert_eq!(key.via, "api_key");
        assert_eq!(key.api_key_id, Some(key_id));
        assert_eq!(
            key.organization_id,
            Some(team),
            "team keys act for the team"
        );
    }

    #[test]
    fn builder_fills_fields_and_trims_targets() {
        let (team, who) = (Uuid::new_v4(), Uuid::new_v4());
        let e = Event::anonymous("auth.login_failed")
            .team(team)
            .subject(who)
            .target("submission", "x".repeat(100))
            .detail("method", "password");
        assert_eq!(e.actor_id, None);
        assert_eq!(e.organization_id, Some(team));
        assert_eq!(e.subject_user_id, Some(who));
        assert_eq!(e.target_id.as_ref().unwrap().len(), 64);
        assert_eq!(e.details["method"], "password");
    }

    #[tokio::test]
    async fn request_meta_is_scoped_to_the_request() {
        assert!(current_meta().ip.is_none());
        let meta = RequestMeta {
            ip: Some("203.0.113.9".into()),
            user_agent: Some("curl/8".into()),
        };
        let seen = REQUEST_META.scope(meta, async { current_meta() }).await;
        assert_eq!(seen.ip.as_deref(), Some("203.0.113.9"));
        assert!(current_meta().ip.is_none());
    }

    /// Against a real database: `API_GATEWAY_DATABASE_URL=… cargo test audit_events_stream`.
    #[tokio::test]
    async fn audit_events_stream_to_subscribed_destinations() {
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

        let (alice, bob, team) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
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
        sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, $2, $3)")
            .bind(team)
            .bind(format!("team-{team}"))
            .bind(alice)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES ($1, $2, 'owner')",
        )
        .bind(team)
        .bind(alice)
        .execute(&db)
        .await
        .unwrap();

        let add = |user: Uuid,
                   kind: &'static str,
                   events: &'static str,
                   org: Option<Uuid>,
                   active: bool| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "INSERT INTO webhooks (user_id, url, events, kind, organization_id, is_active)
                     VALUES ($1, 'https://example.test/hook', $2::text[], $3, $4, $5) RETURNING id",
                )
                .bind(user)
                .bind(events)
                .bind(kind)
                .bind(org)
                .bind(active)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        let p_alice = add(alice, "webhook", "{audit.event}", None, true).await;
        let p_bob = add(bob, "webhook", "{audit.event}", None, true).await;
        let all_alice = add(alice, "webhook", "{*}", None, true).await;
        let t_splunk = add(alice, "splunk", "{audit.event}", Some(team), true).await;
        let t_slack = add(alice, "slack", "{audit.event}", Some(team), true).await;
        let off_alice = add(alice, "webhook", "{audit.event}", None, false).await;

        let meta = RequestMeta {
            ip: Some("203.0.113.9".into()),
            user_agent: Some("ua".into()),
        };
        REQUEST_META
            .scope(meta, async {
                Event::by_user(alice, "auth.login").record(&db).await;
                Event::by_user(alice, "team.renamed")
                    .team(team)
                    .record(&db)
                    .await;
                Event::system("scan.expired").record(&db).await;
            })
            .await;

        let sent = |id: Uuid| {
            let db = db.clone();
            async move {
                sqlx::query_as::<_, (Value, String)>(
                    "SELECT payload, status FROM webhook_deliveries
                     WHERE webhook_id = $1 AND event_type = 'audit.event' ORDER BY payload->>'id'",
                )
                .bind(id)
                .fetch_all(&db)
                .await
                .unwrap()
            }
        };
        let mine = sent(p_alice).await;
        assert_eq!(mine.len(), 2);
        assert!(mine
            .iter()
            .all(|(p, s)| p["ip"] == "203.0.113.9" && s == "pending"));
        assert_eq!(mine[0].0["actor"]["username"], format!("alice-{alice}"));
        let teams = sent(t_splunk).await;
        assert_eq!(teams.len(), 1);
        assert_eq!(teams[0].0["action"], "team.renamed");
        assert!(teams[0].0.get("ip").is_none() && teams[0].0.get("userAgent").is_none());
        for none in [p_bob, all_alice, t_slack, off_alice] {
            assert!(sent(none).await.is_empty());
        }
    }
}
