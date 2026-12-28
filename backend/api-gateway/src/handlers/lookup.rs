//! Has this file or link been scanned? `POST /submissions/lookup`.
//!
//! For playbooks that check before they scan. Searches only uploads the caller
//! may open, and starts nothing. It's a POST so a link, which may hold
//! personal data, stays out of request logs.

use axum::{extract::State, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::auth::Claims;
use crate::utils::crypto::calculate_file_hash;
use crate::AppState;

/// Longest link accepted.
const MAX_URL: usize = 8192;

#[derive(Debug, Deserialize)]
pub struct LookupRequest {
    pub sha256: Option<String>,
    pub url: Option<String>,
}

/// What to look for: the hashes that may be stored for it.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    hashes: Vec<String>,
    is_url: bool,
}

fn target(req: &LookupRequest) -> Result<Target, &'static str> {
    let given = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    match (given(&req.sha256), given(&req.url)) {
        (Some(_), Some(_)) => Err("send sha256 or url, not both"),
        (None, None) => Err("send sha256 or url"),
        (Some(hash), None) => {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("sha256 must be 64 hex characters; MD5 and SHA-1 aren't stored");
            }
            Ok(Target {
                hashes: vec![hash.to_ascii_lowercase()],
                is_url: false,
            })
        }
        (None, Some(link)) => {
            if link.len() > MAX_URL {
                return Err("the url is too long");
            }
            let parsed = url::Url::parse(&link)
                .ok()
                .filter(|u| matches!(u.scheme(), "http" | "https"))
                .ok_or("url must be an http or https link")?;
            Ok(Target {
                hashes: spellings(&link, &parsed)
                    .iter()
                    .map(|s| calculate_file_hash(s.as_bytes()))
                    .collect(),
                is_url: true,
            })
        }
    }
}

/// A link scan is stored under the hash of its text as sent, so look for the
/// link as given and as a parser writes it, and for a bare host with and
/// without the slash.
fn spellings(link: &str, parsed: &url::Url) -> Vec<String> {
    let mut out = vec![link.to_string(), parsed.to_string()];
    if parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none() {
        out.push(parsed.as_str().trim_end_matches('/').to_string());
    }
    out.sort();
    out.dedup();
    out
}

#[derive(Debug, sqlx::FromRow)]
struct Found {
    id: Uuid,
    file_hash: Option<String>,
    url: Option<String>,
    original_filename: Option<String>,
    submission_type: String,
    analysis_status: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// The newest completed scan the caller may open, else the newest of any status.
async fn find(
    pool: &sqlx::PgPool,
    caller: Uuid,
    team_key: Option<Uuid>,
    is_admin: bool,
    target: &Target,
) -> Result<Option<Found>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT s.id, s.file_hash, s.url, s.original_filename,
                COALESCE(s.submission_type, 'file') AS submission_type,
                LOWER(COALESCE(s.analysis_status, 'pending')) AS analysis_status, s.created_at
         FROM submissions s
         WHERE s.file_hash = ANY($4) AND (s.url IS NOT NULL) = $5 AND {}
         ORDER BY (LOWER(s.analysis_status) = 'completed') DESC NULLS LAST, s.created_at DESC
         LIMIT 1",
        shared::similarity::VISIBLE
    ))
    .bind(caller)
    .bind(team_key)
    .bind(is_admin)
    .bind(&target.hashes)
    .bind(target.is_url)
    .fetch_optional(pool)
    .await
}

/// `POST /submissions/lookup`
pub async fn lookup(
    State(state): State<AppState>,
    claims: Claims,
    Json(req): Json<LookupRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let fail = |status: StatusCode, why: &str| {
        (
            status,
            Json(json!({ "error": why, "status": status.as_u16() })),
        )
    };
    let db_error = |e: sqlx::Error| {
        tracing::error!("scan lookup failed: {e}");
        fail(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
    };
    let target = target(&req).map_err(|why| fail(StatusCode::BAD_REQUEST, why))?;
    let pool = state.db.pool();
    let is_admin = claims.is_admin || claims.role == "admin";
    let Some(scan) = find(pool, claims.sub, claims.org_id, is_admin, &target)
        .await
        .map_err(db_error)?
    else {
        return Ok(Json(json!({ "found": false, "scan": null })));
    };

    let (votes, consensus) = crate::handlers::submission::consensus_of(pool, scan.id)
        .await
        .map_err(db_error)?;
    let consensus = verdict_source(&scan.analysis_status, votes, consensus);
    let web = crate::services::webhook_delivery::web_url();
    Ok(Json(
        json!({ "found": true, "scan": body(&scan, &consensus, &web) }),
    ))
}

/// The consensus, if it counts: a scan that isn't completed, or that no engine
/// answered, has no verdict.
fn verdict_source(status: &str, votes: usize, consensus: Value) -> Value {
    if status == "completed" && votes > 0 {
        consensus
    } else {
        Value::Null
    }
}

fn body(scan: &Found, consensus: &Value, web: &str) -> Value {
    let votes = |k: &str| consensus.get(k).cloned().unwrap_or_else(|| json!(0));
    json!({
        "submissionId": scan.id,
        "type": scan.submission_type,
        // For a link the stored hash is of its text, not of a file.
        "sha256": if scan.url.is_none() { scan.file_hash.as_deref() } else { None },
        "url": scan.url,
        "filename": if scan.url.is_none() { scan.original_filename.as_deref() } else { None },
        "status": scan.analysis_status,
        "verdict": consensus.get("finalVerdict").and_then(Value::as_str).unwrap_or("unknown"),
        "explanation": consensus.get("explanation"),
        "maliciousVotes": votes("maliciousVotes"),
        "suspiciousVotes": votes("suspiciousVotes"),
        "cleanVotes": votes("cleanVotes"),
        "totalVotes": votes("totalVotes"),
        "createdAt": scan.created_at,
        "reportUrl": format!("{}/analysis/{}", web.trim_end_matches('/'), scan.id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(sha256: Option<&str>, url: Option<&str>) -> LookupRequest {
        LookupRequest {
            sha256: sha256.map(Into::into),
            url: url.map(Into::into),
        }
    }

    #[test]
    fn takes_one_sha256_or_one_link() {
        let up = "AB".repeat(32);
        assert_eq!(
            target(&req(Some(&format!(" {up} ")), None)).unwrap(),
            Target {
                hashes: vec!["ab".repeat(32)],
                is_url: false
            }
        );
        assert!(target(&req(None, None)).is_err());
        assert!(target(&req(Some(""), Some(" "))).is_err());
        assert!(target(&req(Some(&up), Some("https://a.example.com"))).is_err());
        // MD5, and 64 characters that aren't hex.
        assert!(target(&req(Some(&"a".repeat(32)), None)).is_err());
        assert!(target(&req(Some(&"z".repeat(64)), None)).is_err());
        assert!(target(&req(None, Some("ftp://a.example.com/"))).is_err());
        assert!(target(&req(None, Some("a.example.com"))).is_err());
        let long = format!("https://a.example.com/{}", "a".repeat(MAX_URL));
        assert!(target(&req(None, Some(&long))).is_err());
    }

    #[test]
    fn a_bare_host_matches_with_or_without_its_slash() {
        let hashes = |u: &str| target(&req(None, Some(u))).unwrap().hashes;
        let stored = |u: &str| calculate_file_hash(u.as_bytes());
        for asked in [
            "https://a.example.com",
            "https://a.example.com/",
            "https://A.example.com",
        ] {
            let h = hashes(asked);
            assert!(h.contains(&stored("https://a.example.com")), "{asked}");
            assert!(h.contains(&stored("https://a.example.com/")), "{asked}");
        }
        // Elsewhere a trailing slash is a different page.
        assert!(!hashes("https://a.example.com/x").contains(&stored("https://a.example.com/x/")));
    }

    #[test]
    fn a_scan_nobody_voted_on_has_no_verdict() {
        let said_clean = json!({ "finalVerdict": "clean" });
        assert_eq!(
            verdict_source("completed", 0, said_clean.clone()),
            Value::Null
        );
        assert_eq!(verdict_source("failed", 2, said_clean.clone()), Value::Null);
        assert_eq!(
            verdict_source("completed", 2, said_clean.clone()),
            said_clean
        );
    }

    #[test]
    fn an_unfinished_scan_has_no_verdict() {
        let scan = Found {
            id: Uuid::nil(),
            file_hash: Some("h".into()),
            url: Some("https://a.example.com".into()),
            original_filename: Some("https://a.example.com".into()),
            submission_type: "url".into(),
            analysis_status: "analyzing".into(),
            created_at: chrono::Utc::now(),
        };
        let b = body(&scan, &Value::Null, "https://verdyx.dev/");
        assert_eq!(b["verdict"], "unknown");
        assert_eq!(b["totalVotes"], 0);
        assert_eq!(b["sha256"], Value::Null);
        assert_eq!(
            b["reportUrl"],
            format!("https://verdyx.dev/analysis/{}", Uuid::nil())
        );
    }

    /// Who finds what. Needs `API_GATEWAY_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn finds_only_scans_the_caller_may_open() {
        let Ok(db) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&db).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let user = || {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query("INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')")
                    .bind(id)
                    .bind(format!("u{}", id.simple()))
                    .bind(format!("{id}@a.example.com"))
                    .execute(&pool)
                    .await
                    .unwrap();
                id
            }
        };
        let (owner, mate, stranger) = (user().await, user().await, user().await);
        let team = Uuid::new_v4();
        sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, 'T', $2)")
            .bind(team)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        for (who, role) in [(owner, "owner"), (mate, "viewer")] {
            sqlx::query("INSERT INTO organization_members VALUES ($1, $2, $3, NOW())")
                .bind(team)
                .bind(who)
                .bind(role)
                .execute(&pool)
                .await
                .unwrap();
        }
        let add = |by: Uuid,
                   hash: String,
                   url: Option<&'static str>,
                   org: Option<Uuid>,
                   status: &'static str,
                   age: i32| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO submissions (id, submitter_id, original_filename, file_hash, url,
                        file_size, mime_type, submission_type, analysis_status, organization_id, created_at)
                     VALUES ($1, $2, 'f', $3, $4, 1, 'x/y', $5, $6, $7, NOW() - make_interval(hours => $8))",
                )
                .bind(id)
                .bind(by)
                .bind(hash)
                .bind(url)
                .bind(if url.is_some() { "url" } else { "file" })
                .bind(status)
                .bind(org)
                .bind(age)
                .execute(&pool)
                .await
                .unwrap();
                id
            }
        };
        let hash = calculate_file_hash(Uuid::new_v4().as_bytes());
        let file = Target {
            hashes: vec![hash.clone()],
            is_url: false,
        };
        let who = |caller: Uuid, key: Option<Uuid>, t: &Target| {
            let (pool, t) = (
                pool.clone(),
                Target {
                    hashes: t.hashes.clone(),
                    is_url: t.is_url,
                },
            );
            async move {
                find(&pool, caller, key, false, &t)
                    .await
                    .unwrap()
                    .map(|f| f.id)
            }
        };

        let private = add(owner, hash.clone(), None, None, "completed", 5).await;
        assert_eq!(who(owner, None, &file).await, Some(private));
        assert_eq!(who(mate, None, &file).await, None, "private to its owner");
        assert_eq!(
            who(owner, Some(team), &file).await,
            None,
            "a team key sees only its team's"
        );

        let shared = add(owner, hash.clone(), None, Some(team), "completed", 3).await;
        assert_eq!(who(mate, None, &file).await, Some(shared));
        assert_eq!(who(owner, Some(team), &file).await, Some(shared));
        assert_eq!(who(stranger, None, &file).await, None);

        // A newer unfinished scan doesn't hide the finished one.
        add(owner, hash.clone(), None, Some(team), "analyzing", 0).await;
        assert_eq!(who(mate, None, &file).await, Some(shared));

        // Signed-out and link-shared scans are never listed.
        let other = Target {
            hashes: vec![calculate_file_hash(Uuid::new_v4().as_bytes())],
            is_url: false,
        };
        add(
            Uuid::nil(),
            other.hashes[0].clone(),
            None,
            None,
            "completed",
            0,
        )
        .await;
        let linked = add(owner, other.hashes[0].clone(), None, None, "completed", 0).await;
        sqlx::query("UPDATE submissions SET shared_by_link = TRUE WHERE id = $1")
            .bind(linked)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(who(stranger, None, &other).await, None);

        // A link's text hash isn't a file's.
        let text = Target {
            hashes: vec![calculate_file_hash(Uuid::new_v4().as_bytes())],
            is_url: false,
        };
        let link = add(
            owner,
            text.hashes[0].clone(),
            Some("https://a.example.com/"),
            None,
            "completed",
            0,
        )
        .await;
        assert_eq!(who(owner, None, &text).await, None);
        let as_link = Target {
            is_url: true,
            hashes: text.hashes,
        };
        assert_eq!(who(owner, None, &as_link).await, Some(link));
    }
}
