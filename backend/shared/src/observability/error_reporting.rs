//! Error reporting to Sentry.
//!
//! Off unless `SENTRY_DSN` is set, so local runs and tests send nothing. When
//! on, each service reports:
//!
//! - `tracing::error!` events, as Sentry issues;
//! - panics, with a backtrace;
//! - recent `warn!`/`info!` lines, attached to the next issue as breadcrumbs.
//!
//! It sends no performance traces (keeping within the free quota) and no
//! cookies or request bodies. Email addresses, IP addresses and links are
//! blanked in every report just before it's sent (see [`scrub`]), so log lines
//! may name them: only this copy loses them.
//!
//! Usage, at the top of `main`:
//!
//! ```ignore
//! let _sentry = shared::observability::error_reporting::init("api-gateway", env!("CARGO_PKG_VERSION"));
//! tracing_subscriber::fmt()/* ...as before... */
//!     .finish()
//!     .with(shared::observability::error_reporting::layer())
//!     .init();
//! ```
//!
//! Keep the returned guard alive for the life of the process: dropping it
//! flushes queued events and stops reporting.

use regex::{Captures, Regex};
use sentry::protocol::{Context, Event, Value};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use tracing::Level;
use tracing_subscriber::Layer;

/// Holds the Sentry client open. Dropping it flushes pending events.
#[must_use = "dropping the guard stops error reporting"]
pub struct ErrorReporting {
    _guard: Option<sentry::ClientInitGuard>,
}

impl ErrorReporting {
    pub fn is_enabled(&self) -> bool {
        self._guard.as_ref().is_some_and(|g| g.is_enabled())
    }
}

/// The DSN to report to, if one is configured.
fn dsn_from_env() -> Option<String> {
    std::env::var("SENTRY_DSN")
        .ok()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
}

/// `SENTRY_ENVIRONMENT`, else `ENVIRONMENT`, else "production".
fn environment_from_env() -> String {
    ["SENTRY_ENVIRONMENT", "ENVIRONMENT"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "production".to_string())
}

/// Blanks links, email addresses and IP addresses in `text`.
fn scrub_text(text: &str) -> String {
    static LINK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\b[a-z][a-z0-9+.\-]*:(?://|\\/\\/)[^\s"'<>`]+"#).unwrap()
    });
    static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"[^\s<>()\[\]{}"'`,;:|@]+(?:@|%40)[\p{L}\p{N}.\-]*[\p{L}\p{N}]\.\p{L}[\p{L}\p{N}\-]+"#,
        )
        .unwrap()
    });
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w:.]+").unwrap());
    static IPV4: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}").unwrap());

    let text = LINK.replace_all(text, "[link]");
    let text = EMAIL.replace_all(&text, "[email]");
    let text = WORD.replace_all(&text, |c: &Captures| blank_ipv6(&c[0]));
    IPV4.replace_all(&text, |c: &Captures| {
        if c[0].parse::<Ipv4Addr>().is_ok() {
            "[ip]".to_string()
        } else {
            c[0].to_string()
        }
    })
    .into_owned()
}

/// Blanks the longest IPv6 address in a word such as `ip:2001:db8::1:minute`.
fn blank_ipv6(word: &str) -> String {
    let colons: Vec<usize> = word.match_indices(':').map(|(i, _)| i).collect();
    // Two colons and a digit at least, so `std::io` stays; the cap bounds the work.
    if colons.len() < 2 || colons.len() > 40 || !word.bytes().any(|b| b.is_ascii_digit()) {
        return word.to_string();
    }
    let trimmed = word.trim_end_matches('.').len();
    let starts = std::iter::once(0).chain(colons.iter().map(|i| i + 1));
    let ends: Vec<usize> = colons.iter().copied().chain([trimmed]).collect();
    let found = starts
        .flat_map(|a| ends.iter().map(move |&b| (a, b)))
        // `::1` starts at the word's start, or at its own first colon.
        .chain(
            colons
                .iter()
                .flat_map(|&a| ends.iter().map(move |&b| (a, b))),
        )
        .filter(|&(a, b)| a < b && word[a..b].parse::<Ipv6Addr>().is_ok())
        .filter(|&(a, b)| word[a..b].bytes().any(|c| c.is_ascii_digit()))
        .max_by_key(|&(a, b)| b - a);
    match found {
        Some((a, b)) => format!("{}[ip]{}", &word[..a], &word[b..]),
        None => word.to_string(),
    }
}

fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => *s = scrub_text(s),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => map.values_mut().for_each(scrub_value),
        _ => {}
    }
}

/// Blanks personal data in everything a report carries.
fn scrub(mut event: Event<'static>) -> Event<'static> {
    fn text(s: &mut Option<String>) {
        if let Some(s) = s {
            *s = scrub_text(s);
        }
    }
    event.user = None;
    event.request = None;
    text(&mut event.message);
    text(&mut event.culprit);
    text(&mut event.transaction);
    if let Some(entry) = &mut event.logentry {
        entry.message = scrub_text(&entry.message);
        entry.params.iter_mut().for_each(scrub_value);
    }
    for e in &mut event.exception.values {
        e.ty = scrub_text(&e.ty);
        text(&mut e.value);
    }
    for b in &mut event.breadcrumbs.values {
        text(&mut b.message);
        b.data.values_mut().for_each(scrub_value);
    }
    for context in event.contexts.values_mut() {
        if let Context::Other(fields) = context {
            fields.values_mut().for_each(scrub_value);
        }
    }
    event.extra.values_mut().for_each(scrub_value);
    for tag in event.tags.values_mut() {
        *tag = scrub_text(tag);
    }
    event
}

/// What every service's reporting has in common.
fn options() -> sentry::ClientOptions {
    let mut options = sentry::ClientOptions::default();
    options.send_default_pii = false;
    options.before_send = Some(std::sync::Arc::new(|event| Some(scrub(event))));
    options.attach_stacktrace = true;
    options
}

/// Start reporting for `service` at `version`, if `SENTRY_DSN` is set.
pub fn init(service: &'static str, version: &'static str) -> ErrorReporting {
    let Some(dsn) = dsn_from_env() else {
        return ErrorReporting { _guard: None };
    };
    let dsn = match dsn.parse() {
        Ok(d) => Some(d),
        Err(e) => {
            // Logged on stderr: tracing isn't set up yet.
            eprintln!("SENTRY_DSN is not a valid DSN, error reporting is off: {e}");
            return ErrorReporting { _guard: None };
        }
    };
    // Performance tracing stays at its default of off.
    let mut options = options();
    options.dsn = dsn;
    options.release = Some(format!("{service}@{version}").into());
    options.environment = Some(environment_from_env().into());
    let guard = sentry::init(options);
    sentry::configure_scope(|scope| scope.set_tag("service", service));
    ErrorReporting {
        _guard: Some(guard),
    }
}

/// What each log level becomes in Sentry.
fn filter(level: &Level) -> sentry::integrations::tracing::EventFilter {
    use sentry::integrations::tracing::EventFilter;
    match *level {
        Level::ERROR => EventFilter::Event,
        Level::WARN | Level::INFO => EventFilter::Breadcrumb,
        _ => EventFilter::Ignore,
    }
}

/// The tracing layer that forwards logs to Sentry. Harmless when reporting is
/// off: with no client, it records nothing.
pub fn layer<S>() -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    sentry::integrations::tracing::layer().event_filter(|md| filter(md.level()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::integrations::tracing::EventFilter;

    #[test]
    fn errors_become_issues_and_info_breadcrumbs() {
        // EventFilter is a set of flags without PartialEq; compare the bits.
        let is = |l: Level, f: EventFilter| filter(&l).bits() == f.bits();
        assert!(is(Level::ERROR, EventFilter::Event));
        assert!(is(Level::WARN, EventFilter::Breadcrumb));
        assert!(is(Level::INFO, EventFilter::Breadcrumb));
        assert!(is(Level::DEBUG, EventFilter::Ignore));
    }

    #[test]
    fn errors_reach_sentry_through_the_layer() {
        use tracing_subscriber::layer::SubscriberExt;

        let events = sentry::test::with_captured_events(|| {
            let subscriber = tracing_subscriber::registry().with(layer());
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!("routine line");
                tracing::error!("database unreachable");
            });
        });
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.message.as_deref(), Some("database unreachable"));
        // The info line rode along as a breadcrumb.
        assert!(event
            .breadcrumbs
            .iter()
            .any(|b| b.message.as_deref() == Some("routine line")));
    }

    #[test]
    fn links_emails_and_addresses_are_blanked() {
        for (text, want) in [
            (
                "Failed to send email to Ana.B+x@mail.example.co.uk: timeout",
                "Failed to send email to [email]: timeout",
            ),
            ("to <zoë@bücher.example>, retry", "to <[email]>, retry"),
            ("bounced user=bob%40corp.example", "bounced [email]"),
            (
                "error sending request for url (https://a.example/x?t=1&u=b@c.example): dns",
                "error sending request for url ([link] dns",
            ),
            (r"got https:\/\/a.example\/x in", "got [link] in"),
            ("postgres://verdyx:pw@db:5432/x refused", "[link] refused"),
            ("key=ip:203.0.113.9:minute", "key=ip:[ip]:minute"),
            ("peer 203.0.113.9:51234 reset", "peer [ip]:51234 reset"),
            ("ip_203.0.113.9", "ip_[ip]"),
            ("from 2001:db8::1, again", "from [ip], again"),
            ("from [2001:db8::1]:443.", "from [[ip]]:443."),
            ("key=ip:2001:db8:0:1:2:3:4:5:day", "key=ip:[ip]:day"),
            ("via ::ffff:203.0.113.9", "via [ip]"),
        ] {
            assert_eq!(scrub_text(text), want, "{text}");
        }
    }

    #[test]
    fn ordinary_text_survives() {
        for text in [
            "sqlx::Error at 12:30:45.123: pool timed out",
            "api-gateway@0.1.0 took 1.5s",
            "scan 7f0c1f5e-6a43-4c1e-9d6a-0c5b8a1c2d3e failed",
            "std::io::Error { kind: NotFound }",
            "version 999.1.1.1 and @mention",
        ] {
            assert_eq!(scrub_text(text), text);
        }
    }

    /// An error whose Debug text starts with an address: Sentry files that as
    /// the error's type.
    struct Odd;
    impl std::fmt::Debug for Odd {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bob@corp.example")
        }
    }
    impl std::fmt::Display for Odd {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("odd")
        }
    }
    impl std::error::Error for Odd {}

    #[test]
    fn nothing_personal_leaves_in_a_report() {
        use tracing_subscriber::layer::SubscriberExt;
        let events = sentry::test::with_captured_events_options(
            || {
                let subscriber = tracing_subscriber::registry().with(layer());
                tracing::subscriber::with_default(subscriber, || {
                    tracing::info!(ip = "203.0.113.9", "scanning https://a.example/?u=1");
                    let odd = Odd;
                    tracing::error!(error = &odd as &dyn std::error::Error, "odd");
                    let err = std::io::Error::other("mail to eve@corp.example");
                    tracing::error!(
                        who = "bob@corp.example",
                        error = &err as &dyn std::error::Error,
                        "failed for ana@corp.example"
                    );
                });
                sentry::configure_scope(|s| {
                    s.set_user(Some(sentry::User {
                        email: Some("ana@corp.example".into()),
                        ..Default::default()
                    }));
                    s.set_tag("peer", "203.0.113.9");
                    s.set_extra(
                        "list",
                        sentry::protocol::value::to_value(["x@corp.example"]).unwrap(),
                    );
                });
                sentry::capture_message("again", sentry::Level::Error);
            },
            options(),
        );
        assert_eq!(events.len(), 3);
        for e in &events {
            let sent = serde_json::to_string(e).unwrap();
            for leak in ["corp.example", "a.example", "203.0.113.9"] {
                assert!(!sent.contains(leak), "{leak} in {sent}");
            }
        }
        // The report itself is still useful.
        let first = serde_json::to_string(&events[1]).unwrap();
        assert!(first.contains("failed for [email]"), "{first}");
        assert!(first.contains("scanning [link]"), "{first}");
    }

    #[test]
    fn off_without_a_dsn() {
        // SAFETY of env mutation: this test only reads its own variable name
        // and runs in a test binary; no other test sets SENTRY_DSN.
        if std::env::var("SENTRY_DSN").is_ok() {
            return;
        }
        assert!(!init("test", "0.0.0").is_enabled());
    }
}
