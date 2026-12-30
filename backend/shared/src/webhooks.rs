//! Webhook events: their names, and how a service queues one for delivery.
//!
//! Delivery uses an outbox in the gateway's database. A service that wants to
//! send an event runs [`ENQUEUE_SQL`], which inserts one pending row in
//! `webhook_deliveries` per active webhook of that user subscribed to the
//! event. The gateway's delivery worker sends them, signs them and retries.

/// Events that are delivered, with a description for the API's event list.
pub const EVENTS: [(&str, &str); 6] = [
    (
        ANALYSIS_COMPLETED,
        "A scan you submitted finished, with its verdict",
    ),
    (
        ANALYSIS_UPDATED,
        "A finished scan's verdict changed (e.g. a sandbox report arrived)",
    ),
    (
        LIVEHUNT_MATCH,
        "One of your live hunts matched a new upload",
    ),
    (
        MONITOR_CHANGED,
        "A monitored domain has new live subdomains, new issues or reopened issues",
    ),
    (
        AUDIT_EVENT,
        "Your audit log, or your team's (owners and admins)",
    ),
    (TEST, "Sent by the test button; never by a real event"),
];

pub const ANALYSIS_COMPLETED: &str = "analysis.completed";
pub const ANALYSIS_UPDATED: &str = "analysis.updated";
pub const LIVEHUNT_MATCH: &str = "livehunt.match";
pub const MONITOR_CHANGED: &str = "monitor.changed";
pub const TEST: &str = "webhook.test";
/// One entry of the audit log. Only by name: `*` doesn't include it, and
/// Slack and Teams can't have it.
pub const AUDIT_EVENT: &str = "audit.event";

/// Subscribing to this receives every event.
pub const ALL: &str = "*";

/// True for an event name a webhook may subscribe to.
pub fn is_known_event(name: &str) -> bool {
    name == ALL || EVENTS.iter().any(|(e, _)| *e == name)
}

/// Chat destinations: they post only bad news (see [`should_post`]) and
/// may belong to a team.
pub const KIND_SLACK: &str = "slack";
pub const KIND_TEAMS: &str = "teams";

/// False when a Slack or Teams destination asks for events it can't have
/// (the audit log).
pub fn chat_events_ok(events: &[String]) -> bool {
    !events.iter().any(|e| e == AUDIT_EVENT)
}

/// True for Slack and Teams.
pub fn is_chat_kind(kind: &str) -> bool {
    kind == KIND_SLACK || kind == KIND_TEAMS
}

/// Whether a destination of `kind` gets `event`. Chat destinations get only
/// bad news: a malicious scan, an app graded D or F, a verdict that turned
/// malicious, a live hunt match, a monitored domain's change, and tests.
/// Every other kind gets every event it subscribes to.
///
/// Kept in step with the last condition of [`ENQUEUE_SQL`].
pub fn should_post(kind: &str, event: &str, data: &serde_json::Value) -> bool {
    if !is_chat_kind(kind) {
        return true;
    }
    let flag = |k: &str| data.get(k).and_then(serde_json::Value::as_bool) == Some(true);
    match event {
        LIVEHUNT_MATCH | MONITOR_CHANGED | TEST => true,
        ANALYSIS_COMPLETED => {
            flag("isMalicious")
                || matches!(
                    data.get("auditGrade").and_then(serde_json::Value::as_str),
                    Some("D" | "F")
                )
        }
        ANALYSIS_UPDATED => flag("isMalicious") && !flag("wasMalicious"),
        _ => false,
    }
}

/// Queue an event for every active webhook subscribed to it (by name, or
/// with `*`).
///
/// `$1` the user, `$2` the event name, `$3` the event's data (JSONB). A
/// personal destination matches its owner's events; a team destination
/// matches events whose data has its team as `teamId`, whoever caused them,
/// and never its creator's personal events. When the event's team requires
/// two-factor and the owner of a personal destination doesn't have it, only
/// a destination last changed before the rule still gets the event. Chat destinations also need
/// [`should_post`] to hold. The delivery id is the row id, which receivers
/// can use to drop duplicates.
pub const ENQUEUE_SQL: &str = r#"
INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, attempt_number, next_attempt_at)
SELECT gen_random_uuid(), w.id, $2, $3, 'pending', 1, NOW()
FROM webhooks w
WHERE COALESCE(w.is_active, TRUE)
  AND ($2 = ANY(w.events) OR '*' = ANY(w.events))
  AND (
        (w.organization_id IS NULL AND w.user_id = $1
         AND NOT EXISTS (
            SELECT 1 FROM organizations o
            WHERE o.id::text = NULLIF($3->>'teamId', '') AND o.require_two_factor
              AND (w.updated_at < o.require_two_factor_since) IS NOT TRUE
              AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = w.user_id AND u.two_factor)))
     OR (w.organization_id IS NOT NULL
         AND w.organization_id::text = NULLIF($3->>'teamId', ''))
  )
  AND (
        w.kind NOT IN ('slack', 'teams')
     OR $2 IN ('livehunt.match', 'monitor.changed', 'webhook.test')
     OR ($2 = 'analysis.completed'
         AND (COALESCE(($3->>'isMalicious')::boolean, FALSE)
              OR $3->>'auditGrade' IN ('D', 'F')))
     OR ($2 = 'analysis.updated'
         AND COALESCE(($3->>'isMalicious')::boolean, FALSE)
         AND NOT COALESCE(($3->>'wasMalicious')::boolean, FALSE))
  )
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_events_are_known_but_not_for_chat() {
        assert!(is_known_event("audit.event"));
        assert!(!chat_events_ok(&["audit.event".into()]));
        assert!(chat_events_ok(&["*".into(), "livehunt.match".into()]));
        assert!(!should_post("slack", AUDIT_EVENT, &serde_json::json!({})));
    }

    #[test]
    fn known_events() {
        assert!(is_known_event("analysis.completed"));
        assert!(is_known_event("livehunt.match"));
        assert!(is_known_event("monitor.changed"));
        assert!(is_known_event("*"));
        assert!(!is_known_event("bounty.created"));
        assert!(!is_known_event(""));
    }

    #[test]
    fn chat_kinds_post_only_bad_news() {
        use serde_json::json;
        for kind in ["slack", "teams"] {
            assert!(should_post(
                kind,
                "analysis.completed",
                &json!({"isMalicious": true})
            ));
            assert!(should_post(
                kind,
                "analysis.completed",
                &json!({"isMalicious": false, "auditGrade": "D"})
            ));
            assert!(should_post(
                kind,
                "analysis.completed",
                &json!({"isMalicious": false, "auditGrade": "F"})
            ));
            assert!(!should_post(
                kind,
                "analysis.completed",
                &json!({"isMalicious": false, "auditGrade": "C"})
            ));
            assert!(!should_post(
                kind,
                "analysis.completed",
                &json!({"isMalicious": false})
            ));
            assert!(should_post(
                kind,
                "analysis.updated",
                &json!({"isMalicious": true, "wasMalicious": false})
            ));
            assert!(should_post(
                kind,
                "analysis.updated",
                &json!({"isMalicious": true})
            ));
            assert!(!should_post(
                kind,
                "analysis.updated",
                &json!({"isMalicious": true, "wasMalicious": true})
            ));
            assert!(!should_post(
                kind,
                "analysis.updated",
                &json!({"isMalicious": false, "wasMalicious": true})
            ));
            for always in ["livehunt.match", "monitor.changed", "webhook.test"] {
                assert!(should_post(kind, always, &json!({})));
            }
        }
        for other in ["webhook", "splunk", "sentinel", ""] {
            assert!(should_post(
                other,
                "analysis.completed",
                &json!({"isMalicious": false})
            ));
        }
        assert!(is_chat_kind(KIND_SLACK) && is_chat_kind(KIND_TEAMS) && !is_chat_kind("splunk"));
    }
}
