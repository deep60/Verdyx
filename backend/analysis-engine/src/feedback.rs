//! Analyst feedback: what the gateway needs when the site owner reviews a
//! report of a wrong verdict.
//!
//! - `POST /feedback/pe-features {"submissionId"}`: the stored file's
//!   EMBER2024 feature vector, from the ML service. 404 when the file is
//!   gone, 422 when it isn't a Windows program, 503 when the ML service
//!   isn't configured, 502 on other failures.
//! - `POST /feedback/evidence {"submissionId"}`: what outside sources say
//!   now: MalwareBazaar for files, Safe Browsing and URLhaus/ThreatFox for
//!   links.
//!
//! Only the gateway calls these, over the internal network.

use std::time::Duration;

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::analyzers::pe_model_analyzer::PeModelConfig;
use crate::scanners::abuse_ch::{AbuseChClient, ThreatIntelReport};
use crate::scanners::url_reputation::{SafeBrowsing, UrlReputationClient};
use crate::AppState;

const MALWAREBAZAAR_API: &str = "https://mb-api.abuse.ch/api/v1/";
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum FeaturesError {
    /// `PE_MODEL_URL` isn't set.
    NotConfigured,
    /// The ML service says the file isn't a Windows program.
    NotPe,
    /// The ML service couldn't parse it (common with malformed malware).
    Unreadable(String),
    /// Larger than `PE_MODEL_MAX_BYTES`.
    TooLarge,
    Failed(String),
}

/// The `reason` sent with a 422, for answers that won't change on retry.
pub fn features_reason(e: &FeaturesError) -> Option<&'static str> {
    match e {
        FeaturesError::NotPe => Some("not_pe"),
        FeaturesError::Unreadable(_) => Some("unreadable"),
        FeaturesError::TooLarge => Some("too_large"),
        FeaturesError::NotConfigured | FeaturesError::Failed(_) => None,
    }
}

/// Has the scan's file been deleted (or was it never stored)?
pub fn file_gone(file_path: Option<&str>) -> bool {
    file_path.is_none_or(|p| p.trim().is_empty())
}

/// Ask the ML service for a file's feature vector.
pub async fn fetch_pe_features(
    http: &reqwest::Client,
    config: &PeModelConfig,
    data: Vec<u8>,
) -> Result<Value, FeaturesError> {
    let base = config.url.as_deref().ok_or(FeaturesError::NotConfigured)?;
    if data.len() > config.max_bytes {
        return Err(FeaturesError::TooLarge);
    }
    let mut req = http
        .post(format!("{base}/v1/pe/features"))
        .timeout(config.timeout)
        .header("Content-Type", "application/octet-stream")
        .body(data);
    if let Some(t) = &config.token {
        req = req.header("X-Verdyx-ML-Token", t);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| FeaturesError::Failed(format!("ML service unreachable: {e}")))?;
    match resp.status().as_u16() {
        200 => resp
            .json()
            .await
            .map_err(|e| FeaturesError::Failed(format!("unreadable answer: {e}"))),
        422 => {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            match body.get("reason").and_then(Value::as_str) {
                Some("unreadable") => Err(FeaturesError::Unreadable(
                    body["error"].as_str().unwrap_or_default().to_string(),
                )),
                _ => Err(FeaturesError::NotPe),
            }
        }
        s => Err(FeaturesError::Failed(format!("ML service answered {s}"))),
    }
}

/// One outside source's answer, for the reviewer.
#[derive(Debug, Clone, Serialize)]
pub struct Source {
    pub name: &'static str,
    /// "listed", "not listed" or "unavailable".
    pub status: &'static str,
    pub detail: String,
}

fn source(name: &'static str, status: &'static str, detail: impl Into<String>) -> Source {
    Source {
        name,
        status,
        detail: detail.into(),
    }
}

/// MalwareBazaar's `get_info` answer; `None` when no key is set.
pub fn malwarebazaar_source(body: Option<&Value>) -> Source {
    const NAME: &str = "MalwareBazaar";
    let Some(body) = body else {
        return source(NAME, "unavailable", "key not set");
    };
    match body.get("query_status").and_then(Value::as_str) {
        Some("ok") => {
            let family = body
                .pointer("/data/0/signature")
                .and_then(Value::as_str)
                .unwrap_or("");
            source(NAME, "listed", family)
        }
        Some("hash_not_found") => source(NAME, "not listed", ""),
        Some(other) => source(NAME, "unavailable", other),
        None => source(NAME, "unavailable", "unreadable answer"),
    }
}

pub fn safe_browsing_source(gsb: Option<&SafeBrowsing>) -> Source {
    const NAME: &str = "Google Safe Browsing";
    match gsb {
        None => source(NAME, "unavailable", "key not set"),
        Some(SafeBrowsing::Listed(types)) => source(NAME, "listed", types.join(", ")),
        Some(SafeBrowsing::NotListed) => source(NAME, "not listed", ""),
        Some(SafeBrowsing::Error(e)) => source(NAME, "unavailable", e.clone()),
    }
}

pub fn feeds_source(report: Option<&ThreatIntelReport>) -> Source {
    const NAME: &str = "URLhaus and ThreatFox";
    let Some(r) = report else {
        return source(NAME, "unavailable", "key not set");
    };
    if let Some(m) = r.matches.first() {
        let what = m.threat.as_deref().or(m.malware.as_deref()).unwrap_or("");
        return source(
            NAME,
            "listed",
            format!("{} {}", m.source, what).trim().to_string(),
        );
    }
    if r.sources_checked.is_empty() {
        return source(NAME, "unavailable", r.errors.join("; "));
    }
    source(NAME, "not listed", "")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRef {
    submission_id: Uuid,
}

type Answer = (StatusCode, Json<Value>);

fn answer(status: StatusCode, body: Value) -> Answer {
    (status, Json(body))
}

/// `POST /feedback/pe-features`
pub async fn pe_features(State(state): State<AppState>, Json(scan): Json<ScanRef>) -> Answer {
    let row: Result<Option<(Option<String>, bool)>, sqlx::Error> = sqlx::query_as(
        "SELECT file_path, file_purged_at IS NOT NULL FROM submissions WHERE id = $1",
    )
    .bind(scan.submission_id)
    .fetch_optional(&state.gateway_db)
    .await;
    let (path, purged) = match row {
        Ok(Some(r)) => r,
        Ok(None) => return answer(StatusCode::NOT_FOUND, json!({"error": "scan not found"})),
        Err(e) => {
            tracing::error!("feedback: loading scan {} failed: {e}", scan.submission_id);
            return answer(StatusCode::BAD_GATEWAY, json!({"error": "database error"}));
        }
    };
    if purged || file_gone(path.as_deref()) {
        return answer(
            StatusCode::NOT_FOUND,
            json!({"error": "file deleted", "reason": "file_deleted"}),
        );
    }
    let data = match crate::queue::consumer::load_artifact(
        &state.s3_client,
        path.as_deref().unwrap_or_default(),
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(
                "feedback: reading the file of {} failed: {e}",
                scan.submission_id
            );
            return answer(
                StatusCode::BAD_GATEWAY,
                json!({"error": "couldn't read the stored file"}),
            );
        }
    };
    let config = PeModelConfig::default();
    match fetch_pe_features(&reqwest::Client::new(), &config, data).await {
        Ok(body) => answer(StatusCode::OK, body),
        Err(
            e @ (FeaturesError::NotPe | FeaturesError::Unreadable(_) | FeaturesError::TooLarge),
        ) => {
            let error = match &e {
                FeaturesError::NotPe => "not a Windows PE file".to_string(),
                FeaturesError::TooLarge => "file is larger than the PE model reads".to_string(),
                FeaturesError::Unreadable(m) => format!("the PE model couldn't read the file: {m}"),
                _ => unreachable!(),
            };
            answer(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": error, "reason": features_reason(&e)}),
            )
        }
        Err(FeaturesError::NotConfigured) => answer(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "PE model service not configured"}),
        ),
        Err(FeaturesError::Failed(e)) => {
            tracing::warn!("feedback: PE features failed: {e}");
            answer(StatusCode::BAD_GATEWAY, json!({"error": e}))
        }
    }
}

async fn malwarebazaar_lookup(sha256: &str) -> Option<Value> {
    let key = std::env::var("ABUSE_CH_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())?;
    let res = reqwest::Client::new()
        .post(MALWAREBAZAAR_API)
        .timeout(LOOKUP_TIMEOUT)
        .header("Auth-Key", key)
        .form(&[("query", "get_info"), ("hash", sha256)])
        .send()
        .await;
    Some(match res {
        Ok(r) => r
            .json()
            .await
            .unwrap_or_else(|_| json!({"query_status": "unreadable answer"})),
        Err(e) => json!({"query_status": format!("request failed: {e}")}),
    })
}

/// (submission_type, file_hash, url)
type ScanKind = (String, Option<String>, Option<String>);

/// `POST /feedback/evidence`
pub async fn evidence(State(state): State<AppState>, Json(scan): Json<ScanRef>) -> Answer {
    let row: Result<Option<ScanKind>, sqlx::Error> =
        sqlx::query_as("SELECT submission_type, file_hash, url FROM submissions WHERE id = $1")
            .bind(scan.submission_id)
            .fetch_optional(&state.gateway_db)
            .await;
    let (kind, hash, url) = match row {
        Ok(Some(r)) => r,
        Ok(None) => return answer(StatusCode::NOT_FOUND, json!({"error": "scan not found"})),
        Err(e) => {
            tracing::error!("feedback: loading scan {} failed: {e}", scan.submission_id);
            return answer(StatusCode::BAD_GATEWAY, json!({"error": "database error"}));
        }
    };
    let mut sources = Vec::new();
    if kind == "url" {
        match url.as_deref().and_then(|u| url::Url::parse(u).ok()) {
            Some(link) => {
                let gsb = match UrlReputationClient::from_env() {
                    Ok(c) => c.safe_browsing_only(&link).await,
                    Err(_) => None,
                };
                sources.push(safe_browsing_source(gsb.as_ref()));
                let feeds = match AbuseChClient::from_env() {
                    Some(c) => Some(c.check_url(&link).await),
                    None => None,
                };
                sources.push(feeds_source(feeds.as_ref()));
            }
            None => sources.push(source("Link lookups", "unavailable", "no address stored")),
        }
    } else {
        let sha = hash.filter(|h| h.len() == 64);
        match sha {
            Some(h) => sources.push(malwarebazaar_source(
                malwarebazaar_lookup(&h).await.as_ref(),
            )),
            None => sources.push(source("MalwareBazaar", "unavailable", "no SHA-256 stored")),
        }
    }
    answer(StatusCode::OK, json!({ "sources": sources }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, routing::post, Json, Router};
    use serde_json::json;
    use std::time::Duration;

    use crate::analyzers::pe_model_analyzer::VotePolicy;
    use crate::scanners::abuse_ch::{ThreatIntelMatch, ThreatIntelReport};
    use crate::scanners::url_reputation::SafeBrowsing;

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    fn config(url: Option<String>) -> PeModelConfig {
        PeModelConfig {
            url,
            timeout: Duration::from_secs(5),
            token: Some("tok".into()),
            vote: VotePolicy::Auto,
            max_bytes: 1024,
        }
    }

    #[tokio::test]
    async fn pe_features_maps_answers() {
        let http = reqwest::Client::new();
        let ok = serve(Router::new().route(
            "/v1/pe/features",
            post(|| async { Json(json!({"featureset": "1:ab", "dim": 2, "vector": [0.5, null]})) }),
        ))
        .await;
        let body = fetch_pe_features(&http, &config(Some(ok)), b"MZ".to_vec())
            .await
            .unwrap();
        assert_eq!(body["featureset"], "1:ab");

        let not_pe = serve(Router::new().route(
            "/v1/pe/features",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error": "not a Windows PE file"})),
                )
            }),
        ))
        .await;
        assert!(matches!(
            fetch_pe_features(&http, &config(Some(not_pe)), b"x".to_vec()).await,
            Err(FeaturesError::NotPe)
        ));

        let unreadable = serve(Router::new().route(
            "/v1/pe/features",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error": "could not read the file: ValueError", "reason": "unreadable"})),
                )
            }),
        ))
        .await;
        assert!(matches!(
            fetch_pe_features(&http, &config(Some(unreadable)), b"MZ".to_vec()).await,
            Err(FeaturesError::Unreadable(_))
        ));

        let broken = serve(Router::new().route(
            "/v1/pe/features",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        ))
        .await;
        assert!(matches!(
            fetch_pe_features(&http, &config(Some(broken)), b"x".to_vec()).await,
            Err(FeaturesError::Failed(_))
        ));
        assert!(matches!(
            fetch_pe_features(&http, &config(None), b"x".to_vec()).await,
            Err(FeaturesError::NotConfigured)
        ));
        assert!(matches!(
            fetch_pe_features(&http, &config(Some("http://unused".into())), vec![0; 2048]).await,
            Err(FeaturesError::TooLarge)
        ));

        assert_eq!(features_reason(&FeaturesError::NotPe), Some("not_pe"));
        assert_eq!(features_reason(&FeaturesError::TooLarge), Some("too_large"));
        assert_eq!(
            features_reason(&FeaturesError::Unreadable(String::new())),
            Some("unreadable")
        );
        assert_eq!(features_reason(&FeaturesError::NotConfigured), None);

        assert!(file_gone(None));
        assert!(file_gone(Some("")));
        assert!(!file_gone(Some("uploads/ab/cd")));
    }

    #[test]
    fn evidence_says_listed_not_listed_or_unavailable() {
        let mb = malwarebazaar_source(Some(
            &json!({"query_status": "ok", "data": [{"signature": "AgentTesla"}]}),
        ));
        assert_eq!((mb.status, mb.detail.as_str()), ("listed", "AgentTesla"));
        let mb = malwarebazaar_source(Some(&json!({"query_status": "hash_not_found"})));
        assert_eq!(mb.status, "not listed");
        let mb = malwarebazaar_source(None);
        assert_eq!(
            (mb.status, mb.detail.as_str()),
            ("unavailable", "key not set")
        );

        let gsb = safe_browsing_source(Some(&SafeBrowsing::Listed(vec![
            "SOCIAL_ENGINEERING".into()
        ])));
        assert_eq!(
            (gsb.status, gsb.detail.as_str()),
            ("listed", "SOCIAL_ENGINEERING")
        );
        assert_eq!(
            safe_browsing_source(Some(&SafeBrowsing::NotListed)).status,
            "not listed"
        );
        assert_eq!(
            safe_browsing_source(Some(&SafeBrowsing::Error("HTTP 500".into()))).status,
            "unavailable"
        );
        assert_eq!(safe_browsing_source(None).detail, "key not set");

        let mut feeds = ThreatIntelReport {
            sources_checked: vec!["URLhaus".into()],
            ..Default::default()
        };
        assert_eq!(feeds_source(Some(&feeds)).status, "not listed");
        feeds.matches.push(ThreatIntelMatch {
            source: "URLhaus".into(),
            match_type: "url".into(),
            indicator: "http://bad.example/".into(),
            threat: Some("malware_download".into()),
            malware: None,
            status: Some("online".into()),
            confidence: None,
            tags: vec![],
            reference: None,
        });
        assert_eq!(feeds_source(Some(&feeds)).status, "listed");
        assert_eq!(feeds_source(None).status, "unavailable");
    }
}
