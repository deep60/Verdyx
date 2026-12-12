//! URL model, served by the Verdyx ML service.
//!
//! A LightGBM model scores a URL from its address, its redirects and the page
//! the URL scanner already fetched (`ml/verdyx_ml/url_features.py`). The
//! scanner calls it while it still holds the page and stores only the
//! outcome in the scan result, so the page itself is never stored.
//!
//! The vote, made by `url_model_detection`:
//! - It votes only when the deployed model passed its quality gate (with
//!   `URL_MODEL_VOTE=auto`); otherwise its prediction is shown as advisory.
//! - It never votes on a trusted or well-known host, the same way the feeds
//!   are handled.
//! - It is never strong evidence, so it can't overrule the other engines on
//!   its own.
//!
//! Everything is off until `URL_MODEL_URL` is set.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;
use uuid::Uuid;

use crate::analyzers::pe_model_analyzer::VotePolicy;
use crate::models::analysis_result::{
    DetectionResult, EngineType, SeverityLevel, ThreatCategory, ThreatVerdict,
};

pub const ENGINE_NAME: &str = "URL Model";

/// The most page the service scores; the rest is cut off before sending.
pub const MAX_HTML_BYTES: usize = 512 * 1024;

pub const ADVISORY_REASON: &str = "Advisory only: the deployed URL model did not pass its quality gate, so its prediction does not count toward the verdict";
pub const TRUSTED_HOST_REASON: &str = "Not voting on a well-known site";

#[derive(Debug, Clone)]
pub struct UrlModelConfig {
    /// Base URL of the ML service, e.g. `http://10.0.0.5:8090`. Unset = off.
    pub url: Option<String>,
    pub timeout: Duration,
    pub token: Option<String>,
    pub vote: VotePolicy,
}

impl Default for UrlModelConfig {
    fn default() -> Self {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            url: env("URL_MODEL_URL").map(|u| u.trim().trim_end_matches('/').to_string()),
            timeout: Duration::from_secs(
                env("URL_MODEL_TIMEOUT_SECS")
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(10),
            ),
            token: env("ML_SERVICE_TOKEN"),
            vote: env("URL_MODEL_VOTE")
                .map(|v| VotePolicy::parse(&v))
                .unwrap_or(VotePolicy::Auto),
        }
    }
}

/// What the URL model said about one scan, stored with the scan result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UrlModelOutcome {
    Scored {
        verdict: String,
        probability: f32,
        page_used: bool,
        model_version: String,
        quality_gate_passed: bool,
        /// Decided at scan time from `URL_MODEL_VOTE` and the gate, so a
        /// stored scan shows the same vote later.
        votes: bool,
        explanation: Value,
        elapsed_ms: u64,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct ScoreResponse {
    verdict: String,
    probability: f32,
    #[serde(default)]
    page_used: bool,
    #[serde(default)]
    model_version: Option<String>,
    #[serde(default)]
    quality_gate_passed: bool,
    #[serde(default)]
    explanation: Value,
}

pub struct UrlModelClient {
    config: UrlModelConfig,
    http: reqwest::Client,
}

/// The first `max` bytes of `s`, cut back to a character boundary.
fn truncate_at_char(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Control characters (other than tab and line breaks) become spaces: they
/// carry nothing the model uses, and each costs 6 bytes of JSON.
fn without_controls(s: &str) -> std::borrow::Cow<'_, str> {
    let is_noise = |c: char| c.is_control() && !matches!(c, '\t' | '\n' | '\r');
    if s.chars().any(is_noise) {
        s.chars()
            .map(|c| if is_noise(c) { ' ' } else { c })
            .collect::<String>()
            .into()
    } else {
        s.into()
    }
}

impl UrlModelClient {
    pub fn new(config: UrlModelConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .user_agent("verdyx-analysis-engine")
            .build()
            .unwrap_or_default();
        Self { config, http }
    }

    pub fn is_configured(&self) -> bool {
        self.config.url.is_some()
    }

    /// Ask the model about a URL. `None` when the model isn't configured.
    pub async fn score(
        &self,
        url: &str,
        final_url: Option<&str>,
        redirects: &[String],
        html: Option<&str>,
    ) -> Option<UrlModelOutcome> {
        let base = self.config.url.as_ref()?;
        let started = Instant::now();
        let body = json!({
            "url": url,
            "final_url": final_url,
            "redirects": redirects,
            "html": html.map(|h| without_controls(truncate_at_char(h, MAX_HTML_BYTES))),
        });
        let mut req = self.http.post(format!("{base}/v1/url/score")).json(&body);
        if let Some(t) = &self.config.token {
            req = req.header("X-Verdyx-ML-Token", t);
        }
        let unavailable = |reason: String| Some(UrlModelOutcome::Unavailable { reason });
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                warn!("URL model service unreachable: {e}");
                let why = if e.is_timeout() {
                    format!(
                        "URL model did not answer within {}s",
                        self.config.timeout.as_secs()
                    )
                } else {
                    format!("URL model service unreachable: {e}")
                };
                return unavailable(why);
            }
        };
        let status = resp.status();
        let reply: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => return unavailable(format!("URL model sent an unreadable reply: {e}")),
        };
        if !status.is_success() {
            let why = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("no reason given");
            return unavailable(format!("URL model service returned {status}: {why}"));
        }
        let s: ScoreResponse = match serde_json::from_value(reply) {
            Ok(s) => s,
            Err(e) => return unavailable(format!("URL model reply did not match: {e}")),
        };
        let votes = match self.config.vote {
            VotePolicy::Always => true,
            VotePolicy::Never => false,
            VotePolicy::Auto => s.quality_gate_passed,
        };
        Some(UrlModelOutcome::Scored {
            verdict: s.verdict,
            probability: s.probability.clamp(0.0, 1.0),
            page_used: s.page_used,
            model_version: s.model_version.unwrap_or_else(|| "unknown".to_string()),
            quality_gate_passed: s.quality_gate_passed,
            votes,
            explanation: s.explanation,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// For the engine status page: (status, version, details, error).
    pub async fn status(&self) -> (String, String, String, Option<String>) {
        let Some(base) = &self.config.url else {
            return (
                "disabled".into(),
                "none".into(),
                "URL model not configured (set URL_MODEL_URL)".into(),
                None,
            );
        };
        let health: Result<Value, String> = async {
            let r = self
                .http
                .get(format!("{base}/health"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            r.json::<Value>().await.map_err(|e| e.to_string())
        }
        .await;
        match health {
            Err(e) => (
                "unavailable".into(),
                "unknown".into(),
                format!("Cannot reach the ML service at {base}"),
                Some(e),
            ),
            Ok(h) => {
                let m = &h["url_model"];
                if m["loaded"].as_bool() != Some(true) {
                    let why = m["reason"]
                        .as_str()
                        .unwrap_or("no URL model loaded")
                        .to_string();
                    return ("unavailable".into(), "none".into(), why.clone(), Some(why));
                }
                let version = m["model_version"].as_str().unwrap_or("unknown").to_string();
                let pct = |k: &str| {
                    m[k].as_f64()
                        .map(|v| format!("{:.2}%", v * 100.0))
                        .unwrap_or_else(|| "n/a".into())
                };
                let gate = m["quality_gate_passed"].as_bool() == Some(true);
                let votes = match self.config.vote {
                    VotePolicy::Always => true,
                    VotePolicy::Never => false,
                    VotePolicy::Auto => gate,
                };
                let details = format!(
                    "LightGBM on the address and the fetched page. On newer, held-out links: detects {} of phishing at {} false positives. {}",
                    pct("test_detection_rate"),
                    pct("test_false_positive_rate"),
                    if votes {
                        "Votes in the consensus, except on well-known sites."
                    } else if gate {
                        "Advisory only (URL_MODEL_VOTE=never)."
                    } else {
                        "Did not pass its quality gate; advisory only."
                    }
                );
                let status = if votes { "online" } else { "advisory" };
                (status.into(), version, details, None)
            }
        }
    }
}

fn base_detection(
    version: String,
    elapsed_ms: u64,
    metadata: HashMap<String, Value>,
) -> DetectionResult {
    DetectionResult {
        detection_id: Uuid::new_v4(),
        engine_name: ENGINE_NAME.to_string(),
        engine_version: version,
        engine_type: EngineType::Ml,
        verdict: ThreatVerdict::Unknown,
        confidence: 0.0,
        severity: SeverityLevel::Info,
        categories: vec![],
        metadata,
        detected_at: chrono::Utc::now(),
        processing_time_ms: elapsed_ms,
        error_message: None,
    }
}

/// The URL Model's detection for a scan.
pub fn url_model_detection(outcome: &UrlModelOutcome, host_is_trusted: bool) -> DetectionResult {
    let (
        verdict,
        probability,
        page_used,
        model_version,
        quality_gate_passed,
        votes,
        explanation,
        elapsed_ms,
    ) = match outcome {
        UrlModelOutcome::Unavailable { reason } => {
            let mut d = base_detection(
                "unavailable".to_string(),
                0,
                HashMap::from([
                    ("status".to_string(), json!("unavailable")),
                    ("reason".to_string(), json!(reason)),
                ]),
            );
            d.error_message = Some(reason.clone());
            return d;
        }
        UrlModelOutcome::Scored {
            verdict,
            probability,
            page_used,
            model_version,
            quality_gate_passed,
            votes,
            explanation,
            elapsed_ms,
        } => (
            verdict,
            *probability,
            *page_used,
            model_version,
            *quality_gate_passed,
            *votes,
            explanation,
            *elapsed_ms,
        ),
    };
    let (model_verdict, severity) = match verdict.as_str() {
        "malicious" => (ThreatVerdict::Malicious, SeverityLevel::High),
        "suspicious" => (ThreatVerdict::Suspicious, SeverityLevel::Medium),
        "benign" => (ThreatVerdict::Benign, SeverityLevel::Info),
        _ => (ThreatVerdict::Unknown, SeverityLevel::Info),
    };
    let confidence = match model_verdict {
        ThreatVerdict::Benign => 1.0 - probability,
        ThreatVerdict::Unknown => 0.0,
        _ => probability,
    };
    let mut metadata = HashMap::from([
        ("probability".to_string(), json!(probability)),
        ("model_verdict".to_string(), json!(verdict)),
        ("explanation".to_string(), explanation.clone()),
        ("page_used".to_string(), json!(page_used)),
        ("model_version".to_string(), json!(model_version)),
        (
            "quality_gate_passed".to_string(),
            json!(quality_gate_passed),
        ),
    ]);
    if let Some(summary) = explanation.get("summary").and_then(Value::as_str) {
        metadata.insert("summary".to_string(), json!(summary));
    }
    let counts = votes && !host_is_trusted;
    metadata.insert("counts_toward_verdict".to_string(), json!(counts));
    let mut d = base_detection(model_version.clone(), elapsed_ms, metadata);
    if !counts {
        d.metadata
            .insert("advisory_verdict".to_string(), json!(verdict));
        d.metadata
            .insert("advisory_confidence".to_string(), json!(confidence));
        d.error_message = Some(
            if votes {
                TRUSTED_HOST_REASON
            } else {
                ADVISORY_REASON
            }
            .to_string(),
        );
        return d;
    }
    d.categories = match model_verdict {
        ThreatVerdict::Malicious | ThreatVerdict::Suspicious => vec![ThreatCategory::Phishing],
        _ => vec![],
    };
    d.verdict = model_verdict;
    d.confidence = confidence;
    d.severity = severity;
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::analysis_result::STRONG_SIGNAL_KEY;
    use axum::{
        http::HeaderMap,
        routing::{get, post},
        Json, Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    fn client(url: Option<String>, vote: VotePolicy, timeout_secs: u64) -> UrlModelClient {
        UrlModelClient::new(UrlModelConfig {
            url,
            timeout: Duration::from_secs(timeout_secs),
            token: Some("k".into()),
            vote,
        })
    }

    fn reply(verdict: &str, probability: f32, gate: bool) -> Value {
        json!({
            "verdict": verdict, "probability": probability, "raw_score": 0.9,
            "thresholds": {"malicious": 0.9, "suspicious": 0.5},
            "explanation": {"summary": "Main reasons: password fields = 1", "reasons": []},
            "page_used": true, "model_version": "url-20270115", "quality_gate_passed": gate,
            "elapsed_ms": 3.0
        })
    }

    fn scoring_service(
        body: Value,
        hits: Arc<AtomicUsize>,
        seen: Arc<Mutex<Option<Value>>>,
    ) -> Router {
        Router::new().route(
            "/v1/url/score",
            post(move |headers: HeaderMap, Json(req): Json<Value>| {
                let body = body.clone();
                let hits = hits.clone();
                let seen = seen.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(headers["x-verdyx-ml-token"], "k");
                    *seen.lock().unwrap() = Some(req);
                    Json(body)
                }
            }),
        )
    }

    async fn scored(verdict: &str, p: f32, gate: bool, vote: VotePolicy) -> UrlModelOutcome {
        let base = serve(scoring_service(
            reply(verdict, p, gate),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(None)),
        ))
        .await;
        client(Some(base), vote, 5)
            .score("https://pp-verify.top/", None, &[], Some("<form>"))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn off_when_not_configured() {
        let c = client(None, VotePolicy::Auto, 5);
        assert!(!c.is_configured());
        assert!(c
            .score("https://a.example/", None, &[], None)
            .await
            .is_none());
        assert_eq!(c.status().await.0, "disabled");
    }

    #[tokio::test]
    async fn a_gated_score_votes_with_its_probability() {
        let outcome = scored("malicious", 0.93, true, VotePolicy::Auto).await;
        let d = url_model_detection(&outcome, false);
        assert_eq!(d.engine_name, ENGINE_NAME);
        assert_eq!(d.engine_type, EngineType::Ml);
        assert_eq!(d.verdict, ThreatVerdict::Malicious);
        assert!((d.confidence - 0.93).abs() < 1e-6);
        assert!(d.error_message.is_none());
        assert_eq!(d.engine_version, "url-20270115");
        assert_eq!(
            d.metadata["summary"],
            json!("Main reasons: password fields = 1")
        );
        assert_eq!(d.metadata["page_used"], json!(true));
        assert_eq!(d.metadata["counts_toward_verdict"], json!(true));

        let benign =
            url_model_detection(&scored("benign", 0.02, true, VotePolicy::Auto).await, false);
        assert_eq!(benign.verdict, ThreatVerdict::Benign);
        assert!((benign.confidence - 0.98).abs() < 1e-6);
    }

    #[tokio::test]
    async fn an_ungated_score_is_advisory_unless_forced() {
        let d = url_model_detection(
            &scored("malicious", 0.97, false, VotePolicy::Auto).await,
            false,
        );
        assert_eq!(d.verdict, ThreatVerdict::Unknown);
        assert_eq!(d.confidence, 0.0);
        assert_eq!(d.error_message.as_deref(), Some(ADVISORY_REASON));
        assert_eq!(d.metadata["advisory_verdict"], json!("malicious"));
        assert!((d.metadata["advisory_confidence"].as_f64().unwrap() - 0.97).abs() < 1e-6);

        let forced = url_model_detection(
            &scored("malicious", 0.97, false, VotePolicy::Always).await,
            false,
        );
        assert_eq!(forced.verdict, ThreatVerdict::Malicious);

        let never = url_model_detection(
            &scored("malicious", 0.97, true, VotePolicy::Never).await,
            false,
        );
        assert_eq!(never.verdict, ThreatVerdict::Unknown);
    }

    #[tokio::test]
    async fn trusted_hosts_never_get_a_url_model_vote() {
        let d = url_model_detection(
            &scored("malicious", 0.99, true, VotePolicy::Always).await,
            true,
        );
        assert_eq!(d.verdict, ThreatVerdict::Unknown);
        assert_eq!(d.error_message.as_deref(), Some(TRUSTED_HOST_REASON));
        assert_eq!(d.metadata["counts_toward_verdict"], json!(false));
    }

    #[tokio::test]
    async fn never_strong_evidence() {
        let d = url_model_detection(
            &scored("malicious", 0.999, true, VotePolicy::Auto).await,
            false,
        );
        assert_eq!(d.verdict, ThreatVerdict::Malicious);
        assert!(!d.metadata.contains_key(STRONG_SIGNAL_KEY));
    }

    #[tokio::test]
    async fn service_down_or_slow_is_unavailable_within_the_timeout() {
        let router = Router::new().route(
            "/v1/url/score",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Json(reply("malicious", 0.9, true))
            }),
        );
        let base = serve(router).await;
        let started = Instant::now();
        let outcome = client(Some(base), VotePolicy::Auto, 1)
            .score("https://a.example/", None, &[], None)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        let UrlModelOutcome::Unavailable { reason } = &outcome else {
            panic!("{outcome:?}")
        };
        assert!(reason.contains("did not answer"), "{reason}");
        let d = url_model_detection(&outcome, false);
        assert_eq!(d.verdict, ThreatVerdict::Unknown);
        assert_eq!(d.engine_version, "unavailable");
        assert!(d.error_message.is_some());

        let dead = client(Some("http://127.0.0.1:9".into()), VotePolicy::Auto, 1)
            .score("https://a.example/", None, &[], None)
            .await
            .unwrap();
        assert!(matches!(dead, UrlModelOutcome::Unavailable { .. }));

        let refusing = Router::new().route(
            "/v1/url/score",
            post(|| async {
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error": "no model bundle in /models/url"})),
                )
            }),
        );
        let base = serve(refusing).await;
        let UrlModelOutcome::Unavailable { reason } = client(Some(base), VotePolicy::Auto, 5)
            .score("https://a.example/", None, &[], None)
            .await
            .unwrap()
        else {
            panic!("expected unavailable")
        };
        assert!(reason.contains("no model bundle in /models/url"));
    }

    #[tokio::test]
    async fn control_characters_are_not_sent() {
        let seen = Arc::new(Mutex::new(None));
        let base = serve(scoring_service(
            reply("benign", 0.1, true),
            Arc::new(AtomicUsize::new(0)),
            seen.clone(),
        ))
        .await;
        client(Some(base), VotePolicy::Auto, 5)
            .score(
                "https://a.example/",
                None,
                &[],
                Some("a\u{0}b\u{7}c\td\re\nf"),
            )
            .await
            .unwrap();
        let req = seen.lock().unwrap().clone().unwrap();
        assert_eq!(req["html"], json!("a b c\td\re\nf"));
    }

    #[tokio::test]
    async fn html_sent_is_capped_at_512_kb() {
        let seen = Arc::new(Mutex::new(None));
        let base = serve(scoring_service(
            reply("benign", 0.1, true),
            Arc::new(AtomicUsize::new(0)),
            seen.clone(),
        ))
        .await;
        // A multi-byte character straddles the cut.
        let html = format!("{}é{}", "a".repeat(MAX_HTML_BYTES - 1), "b".repeat(100_000));
        let redirects = vec!["https://a.example/".to_string()];
        client(Some(base), VotePolicy::Auto, 5)
            .score(
                "https://a.example/",
                Some("https://b.example/x"),
                &redirects,
                Some(&html),
            )
            .await
            .unwrap();
        let req = seen.lock().unwrap().clone().unwrap();
        let sent = req["html"].as_str().unwrap();
        assert!(sent.len() <= MAX_HTML_BYTES);
        assert_eq!(sent.len(), MAX_HTML_BYTES - 1);
        assert_eq!(req["final_url"], json!("https://b.example/x"));
        assert_eq!(req["redirects"], json!(["https://a.example/"]));
    }

    #[tokio::test]
    async fn status_reads_the_service_health_url_model_section() {
        let router = Router::new().route(
            "/health",
            get(|| async {
                Json(json!({"status": "ok",
                    "pe_model": {"loaded": true, "model_version": "pe-1", "quality_gate_passed": true},
                    "url_model": {"loaded": true, "model_version": "url-1", "quality_gate_passed": false,
                                  "test_detection_rate": 0.71, "test_false_positive_rate": 0.0021}}))
            }),
        );
        let base = serve(router).await;
        let (status, version, details, err) =
            client(Some(base), VotePolicy::Auto, 5).status().await;
        assert_eq!((status.as_str(), version.as_str()), ("advisory", "url-1"));
        assert!(
            details.contains("71.00%") && details.contains("0.21%"),
            "{details}"
        );
        assert!(details.contains("advisory"));
        assert!(err.is_none());

        let missing = Router::new().route(
            "/health",
            get(|| async { Json(json!({"status": "ok", "url_model": {"loaded": false, "reason": "no model bundle in /models/url"}})) }),
        );
        let base = serve(missing).await;
        let (status, _, details, _) = client(Some(base), VotePolicy::Auto, 5).status().await;
        assert_eq!(status, "unavailable");
        assert!(details.contains("no model bundle"));
    }

    #[test]
    fn outcomes_round_trip_through_json() {
        let o = UrlModelOutcome::Scored {
            verdict: "suspicious".into(),
            probability: 0.4,
            page_used: false,
            model_version: "url-1".into(),
            quality_gate_passed: true,
            votes: true,
            explanation: json!({"summary": "x"}),
            elapsed_ms: 7,
        };
        let v = serde_json::to_value(&o).unwrap();
        assert_eq!(v["state"], json!("scored"));
        assert_eq!(serde_json::from_value::<UrlModelOutcome>(v).unwrap(), o);
        let u: UrlModelOutcome =
            serde_json::from_value(json!({"state": "unavailable", "reason": "down"})).unwrap();
        assert_eq!(
            u,
            UrlModelOutcome::Unavailable {
                reason: "down".into()
            }
        );
    }
}
