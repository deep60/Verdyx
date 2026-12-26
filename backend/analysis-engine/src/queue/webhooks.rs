//! Queues webhook events for the gateway's delivery worker.
//!
//! An event becomes one pending row per subscribed webhook of the user
//! (`shared::webhooks::ENQUEUE_SQL`, in the gateway's database). Queueing
//! never fails a scan: errors are logged.

use serde_json::{json, Value};
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::models::analysis_result::DetectionResult;

/// Queue `event` for `user`'s webhooks. Anonymous scans have nobody to tell.
pub async fn enqueue(db: &PgPool, user: Option<Uuid>, event: &str, data: Value) {
    let Some(user) = user.filter(|u| !u.is_nil()) else {
        return;
    };
    if let Err(e) = sqlx::query(shared::webhooks::ENQUEUE_SQL)
        .bind(user)
        .bind(event)
        .bind(&data)
        .execute(db)
        .await
    {
        warn!("could not queue {event} for {user}: {e}");
    }
}

/// The data of `analysis.completed` and `analysis.updated`.
///
/// `audit_grade` is the Android or iOS security audit's grade, when the
/// upload is an app that was graded. `was_malicious` is the verdict stored
/// before an update; Slack and Teams post an update only when it turned
/// malicious. `family` is from [`family`].
#[allow(clippy::too_many_arguments)]
pub fn analysis_data(
    submission_id: Uuid,
    kind: &str,
    target: Option<&str>,
    sha256: Option<&str>,
    is_malicious: bool,
    confidence: f64,
    engines: usize,
    team: Option<Uuid>,
    audit_grade: Option<char>,
    was_malicious: Option<bool>,
    family: Option<Value>,
) -> Value {
    json!({
        "submissionId": submission_id,
        "status": "completed",
        "type": kind,
        "target": target,
        "sha256": sha256,
        "isMalicious": is_malicious,
        "confidence": confidence,
        "engineResults": engines,
        "teamId": team,
        "auditGrade": audit_grade.map(String::from),
        "wasMalicious": was_malicious,
        "family": family,
    })
}

/// The malware family, from an engine that flagged the file: a known-sample
/// match (MalwareBazaar's `malware_family`) first, else the PE model's
/// `likely_family`. An engine that didn't flag it (an advisory model, a
/// lookup that found nothing) is not asked, and a scan that isn't
/// malicious overall has no family.
pub fn family(detections: &[DetectionResult], scan_malicious: bool) -> Option<Value> {
    // Only for a scan that is malicious overall, like the report's headline:
    // an engine can flag a file the consensus clears.
    if !scan_malicious {
        return None;
    }
    use crate::analyzers::pe_model_analyzer::{LIKELY_FAMILY_KEY, LIKELY_FAMILY_PROBABILITY_KEY};
    use crate::models::analysis_result::ThreatVerdict;

    let flagged = || {
        detections.iter().filter(|d| {
            matches!(
                d.verdict,
                ThreatVerdict::Malicious | ThreatVerdict::Suspicious
            )
        })
    };
    let name = |d: &DetectionResult, key: &str| {
        d.metadata
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    if let Some(n) = flagged().find_map(|d| name(d, "malware_family")) {
        return Some(json!({"name": n, "source": "known_sample", "confidence": null}));
    }
    flagged().find_map(|d| {
        let n = name(d, LIKELY_FAMILY_KEY)?;
        let confidence = d
            .metadata
            .get(LIKELY_FAMILY_PROBABILITY_KEY)
            .and_then(Value::as_f64);
        Some(json!({"name": n, "source": "model", "confidence": confidence}))
    })
}

/// The app audit's grade, from the Android or iOS analyzer's row.
pub fn audit_grade(detections: &[DetectionResult]) -> Option<char> {
    detections
        .iter()
        .filter(|d| {
            d.engine_name == crate::analyzers::apk_analyzer::ENGINE_NAME
                || d.engine_name == crate::analyzers::ipa_analyzer::ENGINE_NAME
        })
        .find_map(|d| {
            d.metadata
                .get("audit")?
                .get("grade")?
                .as_str()?
                .chars()
                .next()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_data_shape() {
        let id = Uuid::nil();
        let v = analysis_data(
            id,
            "file",
            Some("a.exe"),
            Some("ab"),
            true,
            0.75,
            9,
            None,
            None,
            None,
            Some(json!({"name": "Emotet", "source": "model", "confidence": 0.9})),
        );
        assert_eq!(v["submissionId"], json!(id));
        assert_eq!(v["family"]["name"], "Emotet");
        assert_eq!(v["isMalicious"], true);
        assert_eq!(v["target"], "a.exe");
        assert!(v["teamId"].is_null());
    }

    #[test]
    fn analysis_data_carries_grade_and_previous_verdict() {
        let id = Uuid::nil();
        let v = analysis_data(
            id,
            "file",
            Some("notes.ipa"),
            None,
            false,
            0.1,
            3,
            None,
            Some('D'),
            Some(false),
            None,
        );
        assert_eq!(v["auditGrade"], "D");
        assert_eq!(v["wasMalicious"], false);
        let v = analysis_data(
            id, "file", None, None, false, 0.1, 3, None, None, None, None,
        );
        assert!(v["auditGrade"].is_null() && v["wasMalicious"].is_null() && v["family"].is_null());
    }

    fn row(engine: &str, audit: Option<Value>) -> DetectionResult {
        use crate::models::analysis_result::{EngineType, SeverityLevel, ThreatVerdict};
        let mut metadata = std::collections::HashMap::new();
        if let Some(a) = audit {
            metadata.insert("audit".to_string(), a);
        }
        DetectionResult {
            detection_id: Uuid::nil(),
            engine_name: engine.to_string(),
            engine_version: "1".into(),
            engine_type: EngineType::Static,
            verdict: ThreatVerdict::Unknown,
            confidence: 0.0,
            severity: SeverityLevel::Low,
            categories: vec![],
            metadata,
            detected_at: chrono::Utc::now(),
            processing_time_ms: 0,
            error_message: None,
        }
    }

    fn flagged(engine: &str, verdict: &str, meta: &[(&str, Value)]) -> DetectionResult {
        use crate::models::analysis_result::ThreatVerdict;
        let mut d = row(engine, None);
        d.verdict = match verdict {
            "malicious" => ThreatVerdict::Malicious,
            "suspicious" => ThreatVerdict::Suspicious,
            _ => ThreatVerdict::Unknown,
        };
        for (k, v) in meta {
            d.metadata.insert(k.to_string(), v.clone());
        }
        d
    }

    #[test]
    fn family_prefers_a_known_sample() {
        let known = flagged(
            "MalwareBazaar",
            "malicious",
            &[("malware_family", json!("Formbook"))],
        );
        let model = flagged(
            "Verdyx PE Model",
            "malicious",
            &[
                ("likely_family", json!("AgentTesla")),
                ("likely_family_probability", json!(0.94)),
            ],
        );
        assert_eq!(
            family(&[model, known], true),
            Some(json!({"name": "Formbook", "source": "known_sample", "confidence": null}))
        );
    }

    #[test]
    fn family_from_the_model_when_flagged() {
        let model = flagged(
            "Verdyx PE Model",
            "suspicious",
            &[
                ("likely_family", json!("AgentTesla")),
                ("likely_family_probability", json!(0.94)),
            ],
        );
        let v = family(&[row("YARA", None), model], true).unwrap();
        assert_eq!(v["name"], "AgentTesla");
        assert_eq!(v["source"], "model");
        assert!((v["confidence"].as_f64().unwrap() - 0.94).abs() < 1e-6);
    }

    #[test]
    fn no_family_from_an_engine_that_did_not_flag() {
        // An advisory model (verdict Unknown) or a lookup that found the hash clean.
        let advisory = flagged(
            "Verdyx PE Model",
            "unknown",
            &[("likely_family", json!("AgentTesla"))],
        );
        let clean = flagged(
            "MalwareBazaar",
            "unknown",
            &[("malware_family", json!("Formbook"))],
        );
        assert_eq!(family(&[advisory, clean], true), None);
        let blank = flagged(
            "MalwareBazaar",
            "malicious",
            &[("malware_family", json!(" "))],
        );
        assert_eq!(family(&[blank], true), None);
    }

    #[test]
    fn no_family_when_the_scan_is_not_malicious() {
        // The PE model called a clean installer suspicious; the scan is "Not
        // malicious", so its alert must not name a family.
        let model = flagged(
            "Verdyx PE Model",
            "suspicious",
            &[
                ("likely_family", json!("agenttesla")),
                ("likely_family_probability", json!(0.91)),
            ],
        );
        assert_eq!(family(&[model], false), None);
    }

    #[test]
    fn audit_grade_reads_the_app_audit() {
        let ios = row("iOS App Analyzer", Some(json!({"grade": "F"})));
        assert_eq!(audit_grade(&[ios]), Some('F'));
        let android = row("Android App Analyzer", Some(json!({"grade": "D"})));
        assert_eq!(audit_grade(&[row("YARA", None), android]), Some('D'));
        // Encrypted or unreadable builds have an audit with no grade.
        let none = row("iOS App Analyzer", Some(json!({"grade": null})));
        assert_eq!(audit_grade(&[none]), None);
        // Another engine's "audit" metadata doesn't count.
        let other = row("Heuristic Engine", Some(json!({"grade": "F"})));
        assert_eq!(audit_grade(&[other, row("YARA", None)]), None);
    }
}
