//! Findings as GitHub issues. See `docs/design/github-issues.md`.
//!
//! A worker reconciles each connected owner's findings with issues in one
//! repository: it opens an issue for an unresolved finding at or above the
//! connection's severity, closes it when a retest proves the fix (or someone
//! closes the finding as a false positive or accepted risk), and reopens it
//! when the finding comes back. It works from current state, so a missed
//! run is caught up on the next one and running twice changes nothing.

// Query rows are read as plain tuples.
#![allow(clippy::type_complexity)]

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::alerts::{severity_rank, SEVERITIES};
use crate::handlers::reports::{evidence_lines, fix_for};
use crate::services::siem::CredentialKey;
use crate::services::webhook_delivery::{public_client_builder, web_url};
use crate::AppState;

pub const API: &str = "https://api.github.com";
const USER_AGENT: &str = "Verdyx-GitHub/1.0 (+https://verdyx.dev)";
const TICK: Duration = Duration::from_secs(60);
/// Connections synced per run, across all owners.
const CONNECTIONS_PER_RUN: i64 = 20;
/// Findings looked at per connection per run.
const FINDINGS_PER_RUN: i64 = 50;
/// New issues per connection per run, so a first sync is spread out.
pub const OPENS_PER_RUN: usize = 10;
/// Issues opened, closed or reopened per connection per run. Each close or
/// reopen is two calls, and GitHub limits how fast content is created.
pub const CHANGES_PER_RUN: usize = 20;
/// How long a connection is held while it's synced.
const LEASE_MINUTES: i32 = 5;
const MAX_TITLE: usize = 240;
const MAX_VALUE: usize = 500;

pub const OPEN_STATUSES: [&str; 3] = ["new", "confirmed", "reopened"];

// ─── Settings (pure) ──────────────────────────────────────────────────────

/// `owner/name`, or why not.
pub fn check_repo(raw: &str) -> Result<String, &'static str> {
    let mut repo = raw.trim();
    for prefix in ["https://", "http://", "github.com/"] {
        repo = repo.strip_prefix(prefix).unwrap_or(repo);
    }
    let repo = repo.trim_matches('/');
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let Some((owner, name)) = repo.split_once('/') else {
        return Err("the repository must be owner/name");
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if owner_ok && name_ok {
        Ok(format!("{owner}/{name}"))
    } else {
        Err("the repository must be owner/name, as in github.com/owner/name")
    }
}

/// Whether a token looks like one GitHub issues. Checked against GitHub
/// before it's saved anyway.
pub fn token_ok(t: &str) -> bool {
    (20..=255).contains(&t.len()) && t.chars().all(|c| c.is_ascii_graphic())
}

// ─── What to do (pure) ────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Open,
    /// `completed` for a proven fix, otherwise closed as not planned.
    Close {
        completed: bool,
    },
    Reopen,
}

/// What a finding with `status` needs, given the issue Verdyx left (`None`,
/// or whether it's open) and whether its severity is in scope.
pub fn action_for(status: &str, in_scope: bool, issue_open: Option<bool>) -> Option<Action> {
    let open_status = OPEN_STATUSES.contains(&status);
    match issue_open {
        None if open_status && in_scope => Some(Action::Open),
        Some(true) if status == "resolved" => Some(Action::Close { completed: true }),
        Some(true) if matches!(status, "false_positive" | "accepted_risk") => {
            Some(Action::Close { completed: false })
        }
        Some(false) if open_status => Some(Action::Reopen),
        _ => None,
    }
}

/// The severities at or above `min`.
pub fn severities_from(min: &str) -> Vec<&'static str> {
    let floor = severity_rank(min);
    SEVERITIES
        .iter()
        .copied()
        .filter(|s| severity_rank(s) >= floor)
        .collect()
}

// ─── The issue's text (pure) ──────────────────────────────────────────────

/// `s` as inline code on one line, so text from a scanned site can't
/// mention people, add links or break the formatting.
pub fn code(s: &str) -> String {
    let one_line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_VALUE)
        .collect();
    let longest = one_line
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    format!("{fence} {} {fence}", one_line.trim())
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

pub struct IssueFinding<'a> {
    pub kind: &'a str,
    pub title: &'a str,
    pub severity: &'a str,
    pub confidence: &'a str,
    pub asset: &'a str,
    pub evidence: &'a Value,
    pub recheck: &'a Value,
}

pub fn issue_title(f: &IssueFinding) -> String {
    let title: String = f
        .title
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_TITLE)
        .collect();
    format!("[Verdyx] {title}")
}

pub fn issue_body(f: &IssueFinding, web: &str) -> String {
    let mut b = format!(
        "**Severity:** {} · **Confidence:** {}\n\n**Asset:** {}\n\n",
        capitalized(f.severity),
        code(f.confidence),
        code(f.asset)
    );
    let lines = evidence_lines(f.kind, f.evidence);
    if !lines.is_empty() {
        b.push_str("**What Verdyx saw**\n\n");
        for (label, value) in lines {
            b.push_str(&format!("- {label}: {}\n", code(&value)));
        }
        b.push('\n');
    }
    b.push_str(&format!(
        "**How to fix**\n\n{}\n\n",
        fix_for(f.kind, f.recheck["kind"].as_str())
    ));
    b.push_str(&format!(
        "[Open findings in Verdyx]({web}/dashboard#findings)\n\n"
    ));
    b.push_str(
        "---\n_Verdyx closes this issue when a retest confirms the fix, and reopens it if the \
         problem comes back. Closing it here doesn't change the finding in Verdyx; retest it \
         there._\n",
    );
    b
}

/// The comment when Verdyx closes or reopens an issue.
pub fn transition_comment(
    action: Action,
    status: &str,
    checked_at: Option<DateTime<Utc>>,
    by: Option<&str>,
    note: Option<&str>,
) -> String {
    match action {
        Action::Close { completed: true } => match checked_at {
            Some(t) => format!(
                "A Verdyx retest on {} found this fixed. Closing.",
                t.format("%Y-%m-%d %H:%M UTC")
            ),
            None => "A Verdyx retest found this fixed. Closing.".to_string(),
        },
        Action::Close { completed: false } => {
            let what = if status == "false_positive" {
                "a false positive"
            } else {
                "an accepted risk"
            };
            let mut s = format!("Closed in Verdyx as {what}");
            if let Some(by) = by {
                s.push_str(&format!(" by {}", code(by)));
            }
            s.push('.');
            if let Some(note) = note.filter(|n| !n.trim().is_empty()) {
                s.push_str(&format!("\n\nReason: {}", code(note)));
            }
            s
        }
        Action::Reopen => {
            "Verdyx found this again, so the finding is open again. Reopening.".to_string()
        }
        Action::Open => String::new(),
    }
}

// ─── GitHub ───────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
pub enum GhError {
    /// The token or repository won't work until someone changes it.
    Refused(String),
    /// Worth trying again later.
    Failed(String),
}

impl GhError {
    pub fn message(&self) -> &str {
        match self {
            GhError::Refused(m) | GhError::Failed(m) => m,
        }
    }
}

pub fn client() -> reqwest::Client {
    public_client_builder(false)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .user_agent(USER_AGENT)
        .build()
        .expect("GitHub HTTP client")
}

/// Calls the GitHub API and returns the JSON body.
async fn call(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, GhError> {
    let mut req = http
        .request(method, format!("{api}{path}"))
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| GhError::Failed(format!("GitHub couldn't be reached: {e}")))?;
    let status = resp.status().as_u16();
    let rate_limited = status == 429
        || (status == 403
            && resp
                .headers()
                .get("x-ratelimit-remaining")
                .is_some_and(|v| v == "0"));
    let text = resp.text().await.unwrap_or_default();
    if rate_limited {
        return Err(GhError::Failed(
            "GitHub's rate limit was reached; Verdyx will try again.".into(),
        ));
    }
    match status {
        200..=299 => Ok(serde_json::from_str(&text).unwrap_or(Value::Null)),
        401 => Err(GhError::Refused(
            "GitHub refused the token. It may have expired or been revoked.".into(),
        )),
        403 | 404 => Err(GhError::Refused(
            "The token can't reach this repository's issues. Give it Issues: Read and write \
             on this repository."
                .into(),
        )),
        410 => Err(GhError::Refused(
            "Issues are turned off for this repository.".into(),
        )),
        s => {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_string))
                .unwrap_or_default();
            Err(GhError::Failed(
                format!("GitHub answered {s}. {message}").trim().to_string(),
            ))
        }
    }
}

/// Checks that the token can see `repo` and that it has issues.
pub async fn check_access(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
) -> Result<(), GhError> {
    let r = call(
        http,
        api,
        token,
        reqwest::Method::GET,
        &format!("/repos/{repo}"),
        None,
    )
    .await?;
    if r["has_issues"] == json!(false) {
        return Err(GhError::Refused(
            "Issues are turned off for this repository.".into(),
        ));
    }
    Ok(())
}

async fn create_issue(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    title: &str,
    body: &str,
) -> Result<(i64, String), GhError> {
    let r = call(
        http,
        api,
        token,
        reqwest::Method::POST,
        &format!("/repos/{repo}/issues"),
        Some(json!({ "title": title, "body": body })),
    )
    .await?;
    match (r["number"].as_i64(), r["html_url"].as_str()) {
        (Some(n), Some(url)) => Ok((n, url.to_string())),
        _ => Err(GhError::Failed(
            "GitHub didn't say which issue it opened.".into(),
        )),
    }
}

async fn set_state(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    number: i64,
    action: Action,
    comment: &str,
) -> Result<(), GhError> {
    call(
        http,
        api,
        token,
        reqwest::Method::POST,
        &format!("/repos/{repo}/issues/{number}/comments"),
        Some(json!({ "body": comment })),
    )
    .await?;
    let body = match action {
        Action::Close { completed } => json!({
            "state": "closed",
            "state_reason": if completed { "completed" } else { "not_planned" },
        }),
        _ => json!({ "state": "open" }),
    };
    call(
        http,
        api,
        token,
        reqwest::Method::PATCH,
        &format!("/repos/{repo}/issues/{number}"),
        Some(body),
    )
    .await?;
    Ok(())
}

// ─── The worker ───────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct Connection {
    owner_id: Uuid,
    repo: String,
    token_sealed: String,
    min_severity: String,
}

#[derive(sqlx::FromRow)]
struct Work {
    id: Uuid,
    kind: String,
    title: String,
    severity: String,
    confidence: String,
    status: String,
    asset: String,
    evidence: Value,
    recheck: Value,
    last_checked_at: Option<DateTime<Utc>>,
    issue_number: Option<i64>,
    issue_state: Option<String>,
}

/// Takes the connections due for a sync, holding each for a while so
/// another gateway doesn't sync it at the same time.
async fn claim_due(pool: &PgPool) -> Result<Vec<Connection>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE github_connections c SET next_sync_at = NOW() + make_interval(mins => $2)
         FROM (SELECT owner_id FROM github_connections
               WHERE enabled AND next_sync_at <= NOW()
               ORDER BY next_sync_at LIMIT $1
               FOR UPDATE SKIP LOCKED) due
         WHERE c.owner_id = due.owner_id
         RETURNING c.owner_id, c.repo, c.token_sealed, c.min_severity",
    )
    .bind(CONNECTIONS_PER_RUN)
    .bind(LEASE_MINUTES)
    .fetch_all(pool)
    .await
}

/// The owner's findings that need something done in `repo`, issues to open
/// last and most severe first.
async fn work_for(
    pool: &PgPool,
    owner: Uuid,
    repo: &str,
    severities: &[&str],
) -> Result<Vec<Work>, sqlx::Error> {
    let severities: Vec<String> = severities.iter().map(|s| s.to_string()).collect();
    sqlx::query_as(
        "SELECT f.id, f.kind, f.title, f.severity, f.confidence, f.status, f.asset, f.evidence,
                f.recheck, f.last_checked_at, i.issue_number, i.state AS issue_state
         FROM findings f
         LEFT JOIN finding_issues i ON i.finding_id = f.id AND i.repo = $2
         WHERE f.owner_id = $1 AND (
             (i.finding_id IS NULL AND f.status IN ('new', 'confirmed', 'reopened')
              AND f.severity = ANY($3))
          OR (i.state = 'open' AND f.status IN ('resolved', 'false_positive', 'accepted_risk'))
          OR (i.state = 'closed' AND f.status IN ('new', 'confirmed', 'reopened')))
         ORDER BY (i.finding_id IS NULL),
                  array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], f.severity::text),
                  f.first_seen
         LIMIT $4",
    )
    .bind(owner)
    .bind(repo)
    .bind(&severities)
    .bind(FINDINGS_PER_RUN)
    .fetch_all(pool)
    .await
}

/// Who last changed the finding's status, and their note.
async fn last_status_change(
    pool: &PgPool,
    finding: Uuid,
) -> Result<(Option<String>, Option<String>), sqlx::Error> {
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT u.username, e.note FROM finding_events e
         LEFT JOIN users u ON u.id = e.actor_id
         WHERE e.finding_id = $1 AND e.kind = 'status'
         ORDER BY e.created_at DESC LIMIT 1",
    )
    .bind(finding)
    .fetch_optional(pool)
    .await?;
    Ok(row.unwrap_or((None, None)))
}

async fn finish(pool: &PgPool, owner: Uuid, error: Option<&GhError>) -> Result<(), sqlx::Error> {
    let refused = matches!(error, Some(GhError::Refused(_)));
    sqlx::query(
        "UPDATE github_connections
         SET last_sync_at = NOW(), last_error = $2, next_sync_at = NOW(),
             enabled = enabled AND NOT $3
         WHERE owner_id = $1",
    )
    .bind(owner)
    .bind(error.map(GhError::message))
    .bind(refused)
    .execute(pool)
    .await?;
    Ok(())
}

/// Syncs one connection. Returns how many issues were opened, closed or
/// reopened.
async fn sync_one(
    pool: &PgPool,
    http: &reqwest::Client,
    api: &str,
    token: &str,
    conn: &Connection,
) -> Result<usize, GhError> {
    let db = |e: sqlx::Error| GhError::Failed(format!("database: {e}"));
    let severities = severities_from(&conn.min_severity);
    let work = work_for(pool, conn.owner_id, &conn.repo, &severities)
        .await
        .map_err(db)?;
    let web = web_url();
    let (mut opened, mut done) = (0, 0);
    for w in work {
        if done >= CHANGES_PER_RUN {
            break;
        }
        let in_scope = severities.contains(&w.severity.as_str());
        let issue_open = w.issue_state.as_deref().map(|s| s == "open");
        let Some(action) = action_for(&w.status, in_scope, issue_open) else {
            continue;
        };
        match (action, w.issue_number) {
            (Action::Open, _) => {
                if opened >= OPENS_PER_RUN {
                    continue;
                }
                let f = IssueFinding {
                    kind: &w.kind,
                    title: &w.title,
                    severity: &w.severity,
                    confidence: &w.confidence,
                    asset: &w.asset,
                    evidence: &w.evidence,
                    recheck: &w.recheck,
                };
                let (number, url) = create_issue(
                    http,
                    api,
                    token,
                    &conn.repo,
                    &issue_title(&f),
                    &issue_body(&f, &web),
                )
                .await?;
                sqlx::query(
                    "INSERT INTO finding_issues (finding_id, repo, issue_number, issue_url, state)
                     VALUES ($1, $2, $3, $4, 'open')
                     ON CONFLICT (finding_id, repo) DO NOTHING",
                )
                .bind(w.id)
                .bind(&conn.repo)
                .bind(number)
                .bind(&url)
                .execute(pool)
                .await
                .map_err(db)?;
                opened += 1;
            }
            (_, Some(number)) => {
                let (by, note) = if matches!(action, Action::Close { completed: false }) {
                    last_status_change(pool, w.id).await.map_err(db)?
                } else {
                    (None, None)
                };
                let comment = transition_comment(
                    action,
                    &w.status,
                    w.last_checked_at,
                    by.as_deref(),
                    note.as_deref(),
                );
                set_state(http, api, token, &conn.repo, number, action, &comment).await?;
                let state = if action == Action::Reopen {
                    "open"
                } else {
                    "closed"
                };
                sqlx::query(
                    "UPDATE finding_issues SET state = $3, updated_at = NOW()
                     WHERE finding_id = $1 AND repo = $2",
                )
                .bind(w.id)
                .bind(&conn.repo)
                .bind(state)
                .execute(pool)
                .await
                .map_err(db)?;
            }
            _ => continue,
        }
        done += 1;
    }
    Ok(done)
}

/// Syncs every connection that's due. Returns how many issues changed.
pub async fn run_due(
    pool: &PgPool,
    key: &CredentialKey,
    http: &reqwest::Client,
    api: &str,
) -> Result<usize, sqlx::Error> {
    let mut total = 0;
    for conn in claim_due(pool).await? {
        let result = match key.open(&conn.token_sealed) {
            None => Err(GhError::Refused(
                "The saved token can't be read any more. Enter it again.".into(),
            )),
            Some(token) => sync_one(pool, http, api, &token, &conn).await,
        };
        match &result {
            Ok(n) => total += n,
            Err(e) => tracing::warn!(owner = %conn.owner_id, "github sync: {}", e.message()),
        }
        finish(pool, conn.owner_id, result.as_ref().err()).await?;
    }
    Ok(total)
}

/// Start the sync worker.
pub fn spawn(state: AppState) {
    let key = CredentialKey::from_config(&state.config.security.jwt_secret);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        let http = client();
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            match run_due(state.db.pool(), &key, &http, API).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(changed = n, "github sync: issues updated"),
                Err(e) => tracing::error!("github sync: round failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repositories_are_owner_and_name() {
        assert_eq!(check_repo("deep60/Verdyx").unwrap(), "deep60/Verdyx");
        assert_eq!(
            check_repo(" https://github.com/deep60/Verdyx.git/ ").unwrap(),
            "deep60/Verdyx"
        );
        assert_eq!(check_repo("a-b/c_d.e").unwrap(), "a-b/c_d.e");
        for bad in [
            "", "deep60", "deep60/", "/Verdyx", "a/b/c", "a/..", "a b/c", "a/c?x=1", "a_b/c",
            "../etc",
        ] {
            assert!(check_repo(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_each_finding_needs() {
        use Action::*;
        assert_eq!(action_for("new", true, None), Some(Open));
        assert_eq!(action_for("reopened", true, None), Some(Open));
        assert_eq!(action_for("new", false, None), None);
        assert_eq!(action_for("fixed", true, None), None);
        assert_eq!(action_for("resolved", true, None), None);
        assert_eq!(
            action_for("resolved", true, Some(true)),
            Some(Close { completed: true })
        );
        assert_eq!(
            action_for("false_positive", true, Some(true)),
            Some(Close { completed: false })
        );
        assert_eq!(
            action_for("accepted_risk", false, Some(true)),
            Some(Close { completed: false })
        );
        // Someone says it's fixed: only a retest closes the issue.
        assert_eq!(action_for("fixed", true, Some(true)), None);
        assert_eq!(action_for("reopened", false, Some(false)), Some(Reopen));
        assert_eq!(action_for("resolved", true, Some(false)), None);
        assert_eq!(action_for("new", true, Some(true)), None);
    }

    #[test]
    fn severities_at_or_above() {
        assert_eq!(severities_from("high"), vec!["high", "critical"]);
        assert_eq!(severities_from("info").len(), 5);
    }

    #[test]
    fn site_text_is_kept_in_code() {
        assert_eq!(code("@everyone"), "` @everyone `");
        assert_eq!(code("a`b"), "`` a`b ``");
        assert_eq!(
            code("x\n# heading\r\n[l](http://e)"),
            "` x # heading  [l](http://e) `"
        );
        assert_eq!(code(&"a".repeat(900)).len(), MAX_VALUE + 4);
    }

    fn finding<'a>(evidence: &'a Value, recheck: &'a Value) -> IssueFinding<'a> {
        IssueFinding {
            kind: "subdomain_takeover",
            title: "Possible subdomain takeover of old.example.com (Heroku)",
            severity: "high",
            confidence: "likely",
            asset: "old.example.com",
            evidence,
            recheck,
        }
    }

    #[test]
    fn the_issue_explains_the_finding() {
        let evidence =
            json!({"cname": "x.herokuapp.com", "service": "Heroku", "detail": "@octocat look"});
        let recheck = json!({"subdomain": "old.example.com"});
        let f = finding(&evidence, &recheck);
        assert_eq!(
            issue_title(&f),
            "[Verdyx] Possible subdomain takeover of old.example.com (Heroku)"
        );
        let body = issue_body(&f, "https://verdyx.dev");
        assert!(body.contains("**Severity:** High"));
        assert!(body.contains("**Asset:** ` old.example.com `"));
        assert!(body.contains("- Points at: ` x.herokuapp.com `"));
        assert!(body.contains("- What Verdyx saw: ` @octocat look `"));
        assert!(body.contains("Delete the DNS record"));
        assert!(body.contains("https://verdyx.dev/dashboard#findings"));
        assert!(body.contains("closes this issue when a retest confirms the fix"));
    }

    #[test]
    fn comments_say_why() {
        let t = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 4, 9, 30, 0).unwrap();
        assert_eq!(
            transition_comment(
                Action::Close { completed: true },
                "resolved",
                Some(t),
                None,
                None
            ),
            "A Verdyx retest on 2026-12-04 09:30 UTC found this fixed. Closing."
        );
        assert_eq!(
            transition_comment(
                Action::Close { completed: false },
                "false_positive",
                None,
                Some("arjun"),
                Some("staging only")
            ),
            "Closed in Verdyx as a false positive by ` arjun `.\n\nReason: ` staging only `"
        );
        assert!(
            transition_comment(Action::Reopen, "reopened", None, None, None).contains("Reopening")
        );
    }

    // ─── Against a local GitHub stand-in ──────────────────────────────

    /// Answers each request in turn with (status, body) and hands back the
    /// request line and body it received.
    async fn server(
        replies: Vec<(u16, &'static str)>,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<(String, String)>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            for (status, reply) in replies {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if got.len() >= end + 4 + len {
                            let _ = tx.send((
                                text[..end].lines().next().unwrap_or_default().to_string(),
                                text[end + 4..end + 4 + len].to_string(),
                            ));
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                let msg = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(msg.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{port}"), rx)
    }

    fn local() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn access_is_checked_and_refusals_say_why() {
        let (api, mut rx) = server(vec![
            (200, r#"{"has_issues": true}"#),
            (200, r#"{"has_issues": false}"#),
            (401, r#"{"message": "Bad credentials"}"#),
            (404, r#"{"message": "Not Found"}"#),
            (500, r#"{"message": "boom"}"#),
        ])
        .await;
        let http = local();
        assert_eq!(check_access(&http, &api, "t", "o/r").await, Ok(()));
        assert_eq!(rx.recv().await.unwrap().0, "GET /repos/o/r HTTP/1.1");
        assert!(matches!(
            check_access(&http, &api, "t", "o/r").await,
            Err(GhError::Refused(m)) if m.contains("turned off")
        ));
        assert!(matches!(
            check_access(&http, &api, "t", "o/r").await,
            Err(GhError::Refused(m)) if m.contains("refused the token")
        ));
        assert!(matches!(
            check_access(&http, &api, "t", "o/r").await,
            Err(GhError::Refused(m)) if m.contains("Issues: Read and write")
        ));
        assert!(matches!(
            check_access(&http, &api, "t", "o/r").await,
            Err(GhError::Failed(m)) if m.contains("500") && m.contains("boom")
        ));
    }

    #[tokio::test]
    async fn closing_comments_first_then_closes() {
        let (api, mut rx) = server(vec![(201, "{}"), (200, "{}")]).await;
        set_state(
            &local(),
            &api,
            "t",
            "o/r",
            7,
            Action::Close { completed: false },
            "why",
        )
        .await
        .unwrap();
        let (line, body) = rx.recv().await.unwrap();
        assert_eq!(line, "POST /repos/o/r/issues/7/comments HTTP/1.1");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["body"], "why");
        let (line, body) = rx.recv().await.unwrap();
        assert_eq!(line, "PATCH /repos/o/r/issues/7 HTTP/1.1");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"state": "closed", "state_reason": "not_planned"})
        );
    }

    /// Opens, closes and reopens against a database and a GitHub stand-in.
    /// Needs `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn sync_against_a_database() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let key = CredentialKey::derive(b"test key");
        let owner = Uuid::new_v4();
        let insert = |sev: &'static str, fp: &'static str| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO findings (id, owner_id, created_by, kind, fingerprint, root_domain,
                                           asset, title, severity, confidence, evidence, recheck)
                     VALUES ($1, $2, $2, 'subdomain_takeover', $3, 'example.com', 'a.example.com',
                             'Takeover', $4, 'likely', '{}', '{}')",
                )
                .bind(id)
                .bind(owner)
                .bind(fp)
                .bind(sev)
                .execute(&pool)
                .await
                .unwrap();
                id
            }
        };
        let high = insert("high", "takeover:a.example.com").await;
        let _low = insert("low", "takeover:b.example.com").await;
        sqlx::query(
            "INSERT INTO github_connections (owner_id, repo, token_sealed, min_severity,
                                             created_by, updated_by)
             VALUES ($1, 'o/r', $2, 'high', $1, $1)",
        )
        .bind(owner)
        .bind(key.seal("ghp_testtokenvalue000000"))
        .execute(&pool)
        .await
        .unwrap();
        let due = |pool: PgPool| async move {
            sqlx::query("UPDATE github_connections SET next_sync_at = NOW() WHERE owner_id = $1")
                .bind(owner)
                .execute(&pool)
                .await
                .unwrap();
        };

        // Only the high finding gets an issue.
        let (api, mut rx) = server(vec![(
            201,
            r#"{"number": 12, "html_url": "https://github.com/o/r/issues/12"}"#,
        )])
        .await;
        run_due(&pool, &key, &local(), &api).await.unwrap();
        let (line, body) = rx.recv().await.unwrap();
        assert_eq!(line, "POST /repos/o/r/issues HTTP/1.1");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["title"],
            "[Verdyx] Takeover"
        );
        let state: String = sqlx::query_scalar(
            "SELECT state FROM finding_issues WHERE finding_id = $1 AND repo = 'o/r'",
        )
        .bind(high)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, "open");

        // Running again with nothing new does nothing (no server is listening).
        due(pool.clone()).await;
        assert_eq!(
            run_due(&pool, &key, &local(), "http://127.0.0.1:9")
                .await
                .unwrap(),
            0
        );

        // A retest proves it fixed: comment, then close.
        sqlx::query("UPDATE findings SET status = 'resolved' WHERE id = $1")
            .bind(high)
            .execute(&pool)
            .await
            .unwrap();
        due(pool.clone()).await;
        let (api, mut rx) = server(vec![(201, "{}"), (200, "{}")]).await;
        assert_eq!(run_due(&pool, &key, &local(), &api).await.unwrap(), 1);
        assert!(rx.recv().await.unwrap().0.contains("/issues/12/comments"));
        assert!(rx
            .recv()
            .await
            .unwrap()
            .0
            .starts_with("PATCH /repos/o/r/issues/12"));

        // It comes back: reopen.
        sqlx::query("UPDATE findings SET status = 'reopened' WHERE id = $1")
            .bind(high)
            .execute(&pool)
            .await
            .unwrap();
        due(pool.clone()).await;
        let (api, mut rx) = server(vec![(201, "{}"), (200, "{}")]).await;
        assert_eq!(run_due(&pool, &key, &local(), &api).await.unwrap(), 1);
        rx.recv().await.unwrap();
        let (_, body) = rx.recv().await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"state": "open"})
        );

        // A refused token turns the connection off, with the reason.
        sqlx::query("UPDATE findings SET status = 'resolved' WHERE id = $1")
            .bind(high)
            .execute(&pool)
            .await
            .unwrap();
        due(pool.clone()).await;
        let (api, _rx) = server(vec![(401, r#"{"message": "Bad credentials"}"#)]).await;
        run_due(&pool, &key, &local(), &api).await.unwrap();
        let (enabled, error): (bool, Option<String>) = sqlx::query_as(
            "SELECT enabled, last_error FROM github_connections WHERE owner_id = $1",
        )
        .bind(owner)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!enabled);
        assert!(error.unwrap().contains("refused the token"));

        sqlx::query("DELETE FROM findings WHERE owner_id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM github_connections WHERE owner_id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
    }
}
