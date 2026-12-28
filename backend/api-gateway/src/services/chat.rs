//! Slack and Microsoft Teams: which links are accepted, how a link is shown,
//! and the message each event becomes.
//!
//! A link is a bearer secret: it's stored sealed and shown only as
//! [`display_link`]. Messages carry names, a short hash, the verdict and a
//! report link — never file contents, keys or evidence. Text from uploads is
//! escaped (Slack) or kept out of markdown links (Teams), and scanned URLs
//! are defanged so they can't be clicked from the channel.

use serde_json::{json, Value};
use shared::webhooks::{
    ANALYSIS_COMPLETED, ANALYSIS_UPDATED, KIND_SLACK, KIND_TEAMS, LIVEHUNT_MATCH, MONITOR_CHANGED,
    TEST,
};

const MAX_TARGET: usize = 120;
const MAX_HUNT: usize = 80;
const MAX_DOMAIN: usize = 253;
const MAX_RULES: usize = 5;
const SLACK_HOSTS: [&str; 2] = ["hooks.slack.com", "hooks.slack-gov.com"];
const TEAMS_HOST_SUFFIXES: [&str; 3] = [
    ".logic.azure.com",
    ".powerplatform.com",
    ".webhook.office.com",
];

/// The link checked for its kind: https, an allowed host, and (Slack) the
/// incoming-webhook path. Also passes the usual outbound URL checks.
pub fn check_link(kind: &str, link: &str) -> Result<url::Url, String> {
    let url = super::webhook_delivery::check_url(link).map_err(str::to_string)?;
    if url.scheme() != "https" {
        return Err("the link must start with https://".into());
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let ok = match kind {
        // /services/T…/B…/<key>: the masked form shown back (".../services/…")
        // must not pass for a link, or a GET-then-PUT would overwrite it.
        KIND_SLACK => {
            SLACK_HOSTS.contains(&host.as_str())
                && url.path().strip_prefix("/services/").is_some_and(|rest| {
                    let parts: Vec<&str> = rest.split('/').collect();
                    parts.len() == 3
                        && parts
                            .iter()
                            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric()))
                })
        }
        KIND_TEAMS => {
            TEAMS_HOST_SUFFIXES.iter().any(|s| host.ends_with(s))
                && !link.contains('…')
                && !url.path().contains("%E2%80%A6")
        }
        _ => return Err("not a Slack or Teams destination".into()),
    };
    if ok {
        Ok(url)
    } else if kind == KIND_SLACK {
        Err("not a Slack incoming-webhook link (https://hooks.slack.com/services/…)".into())
    } else {
        Err("not a Teams Workflows link (…logic.azure.com or …powerplatform.com)".into())
    }
}

/// How a link is shown: its host and first path segment, the rest hidden.
pub fn display_link(link: &url::Url) -> String {
    let first = link
        .path_segments()
        .and_then(|mut s| s.next())
        .filter(|s| !s.is_empty())
        .map(|s| format!("/{s}"))
        .unwrap_or_default();
    format!("https://{}{first}/…", link.host_str().unwrap_or_default())
}

/// At most `max` characters, the last one an ellipsis when cut.
pub(crate) fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

/// A URL that can't be clicked: hxxps://evil[.]com/path.
pub(crate) fn defang(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if !lower.contains("://") {
        return s.to_string();
    }
    // Every http(s):// in it, not just the first: redirect wrappers carry the
    // real target in the query. ASCII lowercasing keeps byte offsets.
    let mut out = s.to_string();
    for (i, _) in lower.match_indices("http") {
        let rest = &lower[i + 4..];
        if rest.starts_with("://") {
            out.replace_range(i..i + 4, "hxxp");
        } else if rest.starts_with("s://") {
            out.replace_range(i..i + 5, "hxxps");
        }
    }
    out.replace('.', "[.]")
}

fn text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn target(data: &Value) -> String {
    defang_hosts(&defang(&cut(
        text(data, "target").unwrap_or("an upload"),
        MAX_TARGET,
    )))
}

/// File extensions that are not top-level domains. A name ending in one of
/// these is a file; any other `name.letters` could be a domain that Slack and
/// Teams would turn into a link (including .zip, .mov and .app).
const FILE_EXTENSIONS: &[&str] = &[
    "apk", "bat", "bin", "cmd", "cpl", "csv", "dat", "dll", "dmg", "doc", "docm", "docx", "elf",
    "eml", "exe", "gif", "gz", "hta", "htm", "html", "img", "ipa", "iso", "jar", "jpeg", "jpg",
    "js", "json", "lnk", "msg", "msi", "ocx", "odt", "pdf", "pif", "png", "ppt", "pptm", "pptx",
    "rar", "rtf", "scr", "svg", "sys", "tar", "tmp", "txt", "vbs", "wsf", "xls", "xlsm", "xlsx",
    "xml",
];

/// `name.tld`-shaped words with their dots bracketed, so a bare domain in a
/// file name or URL-less target can't be clicked from the channel.
pub(crate) fn defang_hosts(s: &str) -> String {
    let host_like = |w: &str| {
        let Some((_, last)) = w.rsplit_once('.') else {
            return false;
        };
        w.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
            && (2..=24).contains(&last.len())
            && last.chars().all(|c| c.is_ascii_alphabetic())
            && !FILE_EXTENSIONS.contains(&last.to_ascii_lowercase().as_str())
    };
    s.split(' ')
        .map(|w| {
            if host_like(w) {
                w.replace('.', "[.]")
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn count(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Array(a)) => a.len() as u64,
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        _ => 0,
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The message's headline.
pub fn title(envelope: &Value) -> String {
    let data = &envelope["data"];
    let event = envelope["event"].as_str().unwrap_or_default();
    match event {
        ANALYSIS_COMPLETED | ANALYSIS_UPDATED => {
            let malicious = data["isMalicious"].as_bool() == Some(true);
            match (event, malicious, text(data, "auditGrade")) {
                (ANALYSIS_UPDATED, true, _) => format!("Now malicious: {}", target(data)),
                (_, true, _) => format!("Malicious: {}", target(data)),
                (_, false, Some(g)) => format!("{}: security grade {g}", target(data)),
                _ => format!("Scan finished: {}", target(data)),
            }
        }
        LIVEHUNT_MATCH => format!(
            "Live hunt '{}' matched {}",
            cut(text(data, "huntName").unwrap_or("hunt"), MAX_HUNT),
            target(data)
        ),
        MONITOR_CHANGED => format!(
            "{} changed",
            cut(
                text(data, "domain").unwrap_or("A monitored domain"),
                MAX_DOMAIN
            )
        ),
        TEST => "Test message from Verdyx".to_string(),
        other => format!("Verdyx event: {}", cut(other, 60)),
    }
}

/// A line under the title, when the event needs one.
fn note(envelope: &Value) -> Option<&'static str> {
    match envelope["event"].as_str() {
        Some(ANALYSIS_UPDATED) => {
            Some("A later report (such as the sandbox) changed the verdict to malicious.")
        }
        Some(TEST) => Some("Alerts for this channel are set up."),
        _ => None,
    }
}

/// Label and value pairs, all plain text.
fn facts(envelope: &Value) -> Vec<(&'static str, String)> {
    let data = &envelope["data"];
    let mut out = Vec::new();
    let sha = || text(data, "sha256").map(|s| s.chars().take(12).collect::<String>());
    match envelope["event"].as_str().unwrap_or_default() {
        ANALYSIS_COMPLETED | ANALYSIS_UPDATED => {
            let malicious = data["isMalicious"].as_bool() == Some(true);
            out.push((
                "Verdict",
                if malicious {
                    "Malicious"
                } else {
                    "Not malicious"
                }
                .into(),
            ));
            if let Some(c) = data["confidence"].as_f64() {
                out.push(("Confidence", format!("{}%", (c * 100.0).round() as i64)));
            }
            if let Some(n) = data["engineResults"].as_u64() {
                out.push(("Engines", n.to_string()));
            }
            if let Some(name) = text(&data["family"], "name") {
                let how = match (
                    text(&data["family"], "source"),
                    data["family"]["confidence"].as_f64(),
                ) {
                    (Some("known_sample"), _) => "known sample".to_string(),
                    (_, Some(c)) => format!("likely, {}%", (c * 100.0).round() as i64),
                    _ => "likely".to_string(),
                };
                out.push((
                    "Family",
                    format!("{} ({how})", defang_hosts(&cut(name, 60))),
                ));
            }
            if let Some(g) = text(data, "auditGrade") {
                out.push(("Security audit", format!("Grade {}", cut(g, 2))));
            }
            if let Some(s) = sha() {
                out.push(("SHA-256", s));
            }
        }
        LIVEHUNT_MATCH => {
            let rules: Vec<String> = data["rules"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|r| cut(r, MAX_HUNT))
                        .collect()
                })
                .unwrap_or_default();
            if !rules.is_empty() {
                let mut shown = rules
                    .iter()
                    .take(MAX_RULES)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                if rules.len() > MAX_RULES {
                    shown.push_str(&format!(" +{} more", rules.len() - MAX_RULES));
                }
                out.push(("Rules", shown));
            }
            if let Some(s) = sha() {
                out.push(("SHA-256", s));
            }
        }
        MONITOR_CHANGED => {
            out.push((
                "Changes",
                format!(
                    "{}, {}, {} reopened",
                    plural(
                        count(data.get("newSubdomains")),
                        "new subdomain",
                        "new subdomains"
                    ),
                    plural(
                        count(data.get("newFindings")),
                        "new finding",
                        "new findings"
                    ),
                    count(data.get("reopened"))
                ),
            ));
            if let Some(s) = text(data, "topSeverity") {
                out.push(("Top severity", cut(s, 20)));
            }
        }
        _ => {}
    }
    out
}

/// Where the button goes, and what it says.
fn action(envelope: &Value) -> (&'static str, String) {
    if envelope["event"].as_str() == Some(MONITOR_CHANGED) {
        let base = super::webhook_delivery::web_url();
        return (
            "Open alerts",
            format!("{}/dashboard#alerts", base.trim_end_matches('/')),
        );
    }
    match text(&envelope["data"], "reportUrl") {
        Some(u) => ("View report", u.to_string()),
        None => ("Open Verdyx", super::webhook_delivery::web_url()),
    }
}

/// Slack's escaping for text it parses: no links, mentions or channels.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A Slack incoming-webhook body (Block Kit, with a text fallback).
pub fn slack_message(envelope: &Value) -> Value {
    let head = slack_escape(&title(envelope));
    let mut top = format!("*{head}*");
    if let Some(n) = note(envelope) {
        top.push('\n');
        top.push_str(n);
    }
    let mut blocks = vec![json!({"type": "section", "text": {"type": "mrkdwn", "text": top}})];
    let fields: Vec<Value> = facts(envelope)
        .into_iter()
        .take(10)
        .map(|(k, v)| json!({"type": "mrkdwn", "text": format!("*{k}*\n{}", slack_escape(&v))}))
        .collect();
    if !fields.is_empty() {
        blocks.push(json!({"type": "section", "fields": fields}));
    }
    let (label, url) = action(envelope);
    blocks.push(json!({"type": "actions", "elements": [{
        "type": "button",
        "text": {"type": "plain_text", "text": label},
        "url": url,
    }]}));
    json!({"text": head, "blocks": blocks})
}

/// Text for an Adaptive Card: markdown links and emphasis can't form.
fn teams_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '[' | ']' | '(' | ')' | '*' | '_' | '`' | '\\' | '<' | '>'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out.replace("](", "]\u{200b}(")
}

/// A Teams message holding one Adaptive Card (Workflows and legacy links).
pub fn teams_card(envelope: &Value) -> Value {
    let mut body = vec![json!({
        "type": "TextBlock",
        "text": teams_text(&title(envelope)),
        "weight": "Bolder",
        "size": "Medium",
        "wrap": true,
    })];
    if let Some(n) = note(envelope) {
        body.push(json!({"type": "TextBlock", "text": n, "isSubtle": true, "wrap": true}));
    }
    let facts: Vec<Value> = facts(envelope)
        .into_iter()
        .map(|(k, v)| json!({"title": k, "value": teams_text(&v)}))
        .collect();
    if !facts.is_empty() {
        body.push(json!({"type": "FactSet", "facts": facts}));
    }
    let (label, url) = action(envelope);
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
                "actions": [{"type": "Action.OpenUrl", "title": label, "url": url}],
            },
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SLACK: &str = "https://hooks.slack.com/services/T1/B2/abcdef";
    const TEAMS: &str = "https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=zzz";

    fn env(event: &str, data: Value) -> Value {
        let mut data = data;
        if data.get("reportUrl").is_none() {
            data["reportUrl"] = json!("https://verdyx.dev/analysis/s1");
        }
        json!({"id": "d1", "event": event, "createdAt": "2026-12-09T00:00:00Z", "data": data})
    }

    #[test]
    fn links_are_checked_per_kind() {
        assert!(check_link("slack", SLACK).is_ok());
        assert!(check_link("slack", "https://hooks.slack-gov.com/services/T1/B2/x").is_ok());
        for bad in [
            "http://hooks.slack.com/services/T1/B2/x",
            "https://hooks.slack.com.evil.io/services/x",
            "https://example.com/services/x",
            "https://hooks.slack.com/other/x",
        ] {
            assert!(check_link("slack", bad).is_err(), "{bad}");
        }
        for good in [
            TEAMS,
            "https://x.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/1/triggers/manual/paths/invoke",
            "https://acme.webhook.office.com/webhookb2/abc",
        ] {
            assert!(check_link("teams", good).is_ok(), "{good}");
        }
        for bad in [
            "https://logic.azure.com.evil.io/x",
            "http://prod-1.westus.logic.azure.com/workflows/x",
            "https://hooks.slack.com/services/T1/B2/x",
        ] {
            assert!(check_link("teams", bad).is_err(), "{bad}");
        }
        assert!(check_link("splunk", SLACK).is_err());
    }

    #[test]
    fn display_hides_the_path() {
        let s = display_link(&check_link("slack", SLACK).unwrap());
        assert_eq!(s, "https://hooks.slack.com/services/…");
        let t = display_link(&check_link("teams", TEAMS).unwrap());
        assert!(t.ends_with("/workflows/…"), "{t}");
        assert!(!t.contains("sig=") && !t.contains("abc"), "{t}");
    }

    #[test]
    fn titles_per_event() {
        let t = |event: &str, data: Value| title(&env(event, data));
        assert_eq!(
            t(
                "analysis.completed",
                json!({"isMalicious": true, "target": "invoice.exe"})
            ),
            "Malicious: invoice.exe"
        );
        assert_eq!(
            t(
                "analysis.completed",
                json!({"isMalicious": false, "auditGrade": "D", "target": "notes.ipa"})
            ),
            "notes.ipa: security grade D"
        );
        assert!(t(
            "analysis.updated",
            json!({"isMalicious": true, "target": "a.exe"})
        )
        .starts_with("Now malicious: "));
        assert_eq!(
            t(
                "livehunt.match",
                json!({"huntName": "emotet", "target": "b.doc"})
            ),
            "Live hunt 'emotet' matched b.doc"
        );
        assert_eq!(
            t("monitor.changed", json!({"domain": "example.com"})),
            "example.com changed"
        );
        assert_eq!(t("webhook.test", json!({})), "Test message from Verdyx");
    }

    #[test]
    fn slack_escapes_user_text() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "<https://evil|click> <!channel> & co"}),
        );
        let out = slack_message(&e).to_string();
        assert!(!out.contains("<https://evil"), "{out}");
        assert!(!out.contains("<!channel>"), "{out}");
        assert!(
            out.contains("&lt;hxxps://evil|click&gt; &lt;!channel&gt; &amp; co"),
            "{out}"
        );
        let hunt = env(
            "livehunt.match",
            json!({"huntName": "<!here>", "rules": ["<@U1>"], "target": "x"}),
        );
        let out = slack_message(&hunt).to_string();
        assert!(!out.contains("<!here>") && !out.contains("<@U1>"), "{out}");
    }

    #[test]
    fn scan_facts_name_the_family() {
        let known = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "a.exe",
                   "family": {"name": "Formbook", "source": "known_sample", "confidence": null}}),
        );
        assert!(facts(&known).contains(&("Family", "Formbook (known sample)".to_string())));
        let model = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "a.exe",
                   "family": {"name": "AgentTesla", "source": "model", "confidence": 0.94}}),
        );
        assert!(facts(&model).contains(&("Family", "AgentTesla (likely, 94%)".to_string())));
        let none = env(
            "analysis.completed",
            json!({"isMalicious": true, "family": null}),
        );
        assert!(facts(&none).iter().all(|(k, _)| *k != "Family"));
    }

    #[test]
    fn long_fields_are_cut() {
        let long = "a".repeat(500);
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": long}),
        );
        let t = title(&e);
        let name = t.trim_start_matches("Malicious: ");
        assert!(name.chars().count() <= 120, "{}", name.chars().count());
        let rules: Vec<String> = (0..12).map(|i| format!("rule_{i}")).collect();
        let e = env(
            "livehunt.match",
            json!({"huntName": "h", "target": "x", "rules": rules}),
        );
        let out = slack_message(&e).to_string();
        assert!(out.contains("rule_4") && !out.contains("rule_5"), "{out}");
        assert!(out.contains("+7 more"), "{out}");
    }

    #[test]
    fn slack_body_shape() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "invoice.exe", "confidence": 0.934,
                   "engineResults": 9, "sha256": "ab".repeat(32)}),
        );
        let v = slack_message(&e);
        assert_eq!(v["text"], "Malicious: invoice.exe");
        let blocks = v["blocks"].as_array().unwrap();
        let s = v.to_string();
        assert!(s.contains("93%"), "{s}");
        assert!(
            s.contains(&"ab".repeat(6)) && !s.contains(&"ab".repeat(7)),
            "{s}"
        );
        assert!(blocks
            .last()
            .unwrap()
            .to_string()
            .contains("https://verdyx.dev/analysis/s1"));
    }

    #[test]
    fn teams_body_shape() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": false, "auditGrade": "F", "target": "<b>x</b>"}),
        );
        let v = teams_card(&e);
        assert_eq!(v["type"], "message");
        let a = &v["attachments"][0];
        assert_eq!(a["contentType"], "application/vnd.microsoft.card.adaptive");
        let card = &a["content"];
        assert_eq!(card["type"], "AdaptiveCard");
        assert_eq!(card["version"], "1.4");
        let action = &card["actions"][0];
        assert_eq!(action["type"], "Action.OpenUrl");
        assert_eq!(action["url"], "https://verdyx.dev/analysis/s1");
        // User text sits only in TextBlock / FactSet text.
        for b in card["body"].as_array().unwrap() {
            assert!(
                matches!(b["type"].as_str(), Some("TextBlock" | "FactSet")),
                "{b}"
            );
        }
        assert!(v.to_string().contains("security grade F"));
    }

    #[test]
    fn monitor_links_to_alerts() {
        let e = json!({"id": "d", "event": "monitor.changed", "createdAt": "x",
            "data": {"domain": "example.com", "newSubdomains": ["a.example.com", "b.example.com"],
                     "newFindings": ["f1"], "reopened": 3, "topSeverity": "high"}});
        let s = slack_message(&e).to_string();
        assert!(s.contains("https://verdyx.dev/dashboard#alerts"), "{s}");
        assert!(
            s.contains("2 new subdomains")
                && s.contains("1 new finding")
                && s.contains("3 reopened"),
            "{s}"
        );
        assert!(s.contains("high"), "{s}");
    }

    #[test]
    fn domain_like_names_are_defanged() {
        let title_of = |target: &str| {
            title(&env(
                "analysis.completed",
                json!({"isMalicious": true, "target": target}),
            ))
        };
        assert_eq!(
            title_of("micros0ft-login.com"),
            "Malicious: micros0ft-login[.]com"
        );
        assert_eq!(title_of("Invoice.ZIP"), "Malicious: Invoice[.]ZIP");
        assert_eq!(
            title_of("see evil.ru now.exe"),
            "Malicious: see evil[.]ru now.exe"
        );
        assert_eq!(
            title_of("billing@pay-portal.net"),
            "Malicious: billing@pay-portal[.]net"
        );
        // Ordinary file names stay as they are.
        for name in [
            "invoice.exe",
            "Q3 report.pdf",
            "app-release.apk",
            "payload.tar.gz",
            "no_dots",
        ] {
            assert_eq!(title_of(name), format!("Malicious: {name}"));
        }
    }

    #[test]
    fn every_url_in_a_target_is_defanged() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "https://legit.com/r?u=HTTPS://evil.com/login"}),
        );
        let t = title(&e);
        assert_eq!(
            t,
            "Malicious: hxxps://legit[.]com/r?u=hxxps://evil[.]com/login"
        );
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "https://a.com?x=http://b.com"}),
        );
        let s = slack_message(&e).to_string() + &teams_card(&e).to_string();
        assert!(!s.contains("b.com") && !s.contains("x=http://"), "{s}");
        // File names are left alone.
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "invoice.exe"}),
        );
        assert_eq!(title(&e), "Malicious: invoice.exe");
    }

    #[test]
    fn the_masked_link_is_not_a_link() {
        for shown in [
            "https://hooks.slack.com/services/…",
            "https://hooks.slack.com/services/",
            "https://hooks.slack.com/services/T1/B2",
            "https://hooks.slack.com/services/T1//x",
        ] {
            assert!(check_link(KIND_SLACK, shown).is_err(), "{shown}");
        }
        assert!(check_link(KIND_SLACK, "https://hooks.slack.com/services/T1/B2/abcdef").is_ok());
        let teams = "https://prod-1.westus.logic.azure.com/workflows/…";
        assert!(check_link(KIND_TEAMS, teams).is_err());
        assert!(check_link(
            KIND_TEAMS,
            "https://prod-1.westus.logic.azure.com/workflows/a/triggers/manual/paths/invoke?sig=q"
        )
        .is_ok());
    }

    #[test]
    fn url_targets_are_defanged() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "https://evil.example.com/login"}),
        );
        assert_eq!(title(&e), "Malicious: hxxps://evil[.]example[.]com/login");
        let s = slack_message(&e).to_string() + &teams_card(&e).to_string();
        assert!(!s.contains("https://evil"), "{s}");
        // Teams markdown links can't be smuggled in through a name.
        let e = env(
            "livehunt.match",
            json!({"huntName": "[click](https://x.io)", "target": "a"}),
        );
        assert!(!teams_card(&e).to_string().contains("](https"));
    }

    #[test]
    fn no_evidence_in_messages() {
        let e = env(
            "analysis.completed",
            json!({"isMalicious": true, "target": "x",
                   "findings": [{"evidence": "AKIAEXAMPLEEXAMPLE12"}]}),
        );
        assert!(!slack_message(&e).to_string().contains("AKIA"));
        assert!(!teams_card(&e).to_string().contains("AKIA"));
    }
}
