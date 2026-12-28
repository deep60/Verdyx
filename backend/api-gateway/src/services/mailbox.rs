//! The hosted phishing mailbox: rules for reading a reported email, and the
//! worker that answers reporters with the verdict. The routes are in
//! [`crate::handlers::mailbox`]; see docs/integrations/phishing-mailbox.md.

// Query rows are read as plain tuples.
#![allow(clippy::type_complexity)]

use std::time::Duration;

use mail_parser::{HeaderName, Message, MessageParser, MimeHeaders};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::services::chat::{cut, defang, defang_hosts};
use crate::services::mailer::Mailer;
use crate::services::webhook_delivery;
use crate::AppState;

/// Largest email taken in: what Cloudflare Email Routing accepts.
pub const MAX_EMAIL_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_PER_SENDER_HOUR: i64 = 30;
pub const MAX_PER_TEAM_HOUR: i64 = 200;

/// The mail server whose sender checks we trust.
const TRUSTED_CHECKER: &str = "mx.cloudflare.net";
/// Letters and digits that aren't mistaken for one another.
const CODE_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

const TICK: Duration = Duration::from_secs(20);
const BATCH: i64 = 20;
const MAX_ATTEMPTS: i32 = 5;
/// A scan that isn't done after this long is reported as unfinished.
const GIVE_UP_HOURS: i32 = 6;

// ─── Settings ─────────────────────────────────────────────────────────────

/// The shared key the Email Worker sends, and the address it receives at.
#[derive(Clone)]
pub struct Config {
    pub key: String,
    pub address: String,
}

impl Config {
    /// `None` when the mailbox isn't set up on this server.
    pub fn from_env() -> Option<Config> {
        Self::new(
            std::env::var("REPORT_MAILBOX_KEY").ok(),
            std::env::var("REPORT_MAILBOX_ADDRESS").ok(),
        )
    }

    fn new(key: Option<String>, address: Option<String>) -> Option<Config> {
        let key = key.map(|k| k.trim().to_string()).unwrap_or_default();
        if key.len() < 32 {
            return None;
        }
        let address = address
            .and_then(|a| clean_address(&a))
            .unwrap_or_else(|| "report@verdyx.dev".to_string());
        Some(Config { key, address })
    }

    /// Whether `given` is the key. Digests are compared, so the time taken
    /// says nothing about the key.
    pub fn key_matches(&self, given: &str) -> bool {
        Sha256::digest(given.as_bytes()) == Sha256::digest(self.key.as_bytes())
    }

    /// A team's full address.
    pub fn address_of(&self, tag: &str) -> String {
        match self.address.split_once('@') {
            Some((local, domain)) => format!("{local}+{tag}@{domain}"),
            None => self.address.clone(),
        }
    }

    /// The team's tag in an address mail was sent to.
    pub fn tag_of(&self, recipient: &str) -> Option<String> {
        let recipient = clean_address(recipient)?;
        let (local, domain) = recipient.split_once('@')?;
        let (base, base_domain) = self.address.split_once('@')?;
        let tag = local.strip_prefix(base)?.strip_prefix('+')?;
        (domain == base_domain && !tag.is_empty() && tag.len() <= 40).then(|| tag.to_string())
    }
}

/// A new tag for a team: its name, shortened, and a random code.
pub fn new_tag(team_name: &str) -> String {
    let mut name = String::new();
    for c in team_name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    name.truncate(20);
    let name = name.trim_end_matches('-');
    let name = if name.is_empty() { "team" } else { name };
    // The six bytes before and after a v4 UUID's version bits are random.
    let id = *Uuid::new_v4().as_bytes();
    let code: String = id[..6]
        .iter()
        .chain(&id[10..12])
        .map(|b| CODE_ALPHABET[*b as usize % CODE_ALPHABET.len()] as char)
        .collect();
    format!("{name}-{code}")
}

// ─── Reading a reported email ─────────────────────────────────────────────

/// An address, lowercased, if it's a plain `name@domain`.
pub fn clean_address(raw: &str) -> Option<String> {
    let a = raw.trim().to_ascii_lowercase();
    let (local, domain) = a.split_once('@')?;
    let ok = !local.is_empty()
        && a.len() <= 320
        && domain.contains('.')
        && local
            .chars()
            .all(|c| c.is_ascii_graphic() && !"()<>[]:;,@\\\"".contains(c))
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    ok.then_some(a)
}

/// What intake needs to know about an email.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub from: String,
    /// The sender's address is proven, so it's safe to answer.
    pub verified: bool,
    /// Sent by a machine (an out-of-office note, a bounce): never answered.
    pub automatic: bool,
    pub message_id: Option<String>,
    /// The same for every delivery of one message.
    pub dedupe_key: String,
}

/// Reads an email. `None` if it isn't one, or doesn't have exactly one sender.
pub fn read(raw: &[u8], envelope_from: &str) -> Option<Report> {
    let message = MessageParser::default().parse(raw)?;
    let headers = message.headers();
    if headers
        .iter()
        .filter(|h| h.name == HeaderName::From)
        .count()
        != 1
    {
        return None;
    }
    let senders: Vec<_> = message.from()?.iter().collect();
    let [sender] = senders.as_slice() else {
        return None;
    };
    let from = clean_address(sender.address.as_deref()?)?;

    let has = |name: &str, test: &dyn Fn(&str) -> bool| {
        message
            .headers_raw()
            .any(|(n, v)| n.eq_ignore_ascii_case(name) && test(&v.trim().to_ascii_lowercase()))
    };
    let automatic = envelope_from.trim().is_empty()
        || has("auto-submitted", &|v| v != "no")
        || has("precedence", &|v| matches!(v, "bulk" | "list" | "junk"));

    let message_id = message
        .message_id()
        .map(str::trim)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 255
                && id.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>'))
        })
        .map(str::to_string);
    let mut digest = Sha256::new();
    digest.update(from.as_bytes());
    digest.update([0]);
    match &message_id {
        Some(id) => digest.update(id.as_bytes()),
        None => digest.update(raw),
    }
    Some(Report {
        verified: sender_proven(&message, &from, envelope_from),
        automatic,
        message_id,
        dedupe_key: hex::encode(digest.finalize()),
        from,
    })
}

/// Whether the mail server's own checks prove `from`.
fn sender_proven(message: &Message<'_>, from: &str, envelope_from: &str) -> bool {
    // Cloudflare adds its header above everything the sender wrote, so only the
    // first one counts.
    let Some((_, value)) = message
        .headers_raw()
        .find(|(n, _)| n.eq_ignore_ascii_case("authentication-results"))
    else {
        return false;
    };
    let Some(value) = without_free_text(value) else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim);
    if parts.next().and_then(|p| p.split_whitespace().next()) != Some(TRUSTED_CHECKER) {
        return false;
    }
    let Some((_, domain)) = from.split_once('@') else {
        return false;
    };
    // The sender's own domain, or one above or below it.
    let aligned = |d: &str| {
        let d = d.trim_start_matches('@');
        d.contains('.')
            && (d == domain
                || d.ends_with(&format!(".{domain}"))
                || domain.ends_with(&format!(".{d}")))
    };
    let mut proven = false;
    for part in parts {
        let mut words = part.split_whitespace();
        let Some((method, result)) = words.next().and_then(|w| w.split_once('=')) else {
            continue;
        };
        match (method, result) {
            ("dmarc", "pass") => proven = true,
            // "none" means the domain publishes no policy.
            ("dmarc", "none") => {}
            ("dmarc", _) => return false,
            ("dkim", "pass") => {
                proven |= words
                    .filter_map(|w| w.strip_prefix("header.d="))
                    .any(aligned);
            }
            // SPF checks the envelope sender.
            ("spf", "pass") => {
                proven |= clean_address(envelope_from)
                    .and_then(|a| a.split_once('@').map(|(_, d)| aligned(d)))
                    .unwrap_or(false);
            }
            _ => {}
        }
    }
    proven
}

/// A header value, lowercased, without its comments and with quoted text
/// blanked: both can hold text the sender chose. `None` if either is left open.
fn without_free_text(value: &str) -> Option<String> {
    let mut out = String::new();
    let mut depth = 0u32;
    let mut quoted = false;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted || depth > 0 => {
                chars.next();
            }
            '"' if depth == 0 => {
                quoted = !quoted;
                out.push('_');
            }
            _ if quoted => {}
            '(' => depth += 1,
            ')' if depth > 0 => {
                depth -= 1;
                out.push(' ');
            }
            _ if depth > 0 => {}
            _ => out.push(c.to_ascii_lowercase()),
        }
    }
    (depth == 0 && !quoted).then_some(out)
}

/// The email to scan: the forwarded original when exactly one message is
/// attached, otherwise the whole email.
pub fn original(raw: &[u8]) -> Vec<u8> {
    let attached = || {
        let message = MessageParser::default().parse(raw)?;
        let mut parts = message.attachments();
        let (part, None) = (parts.next()?, parts.next()) else {
            return None;
        };
        let bytes = match part.message() {
            Some(nested) => nested.raw_message().to_vec(),
            None if part
                .attachment_name()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".eml")) =>
            {
                part.contents().to_vec()
            }
            None => return None,
        };
        (!bytes.is_empty()).then_some(bytes)
    };
    attached().unwrap_or_else(|| raw.to_vec())
}

// ─── The reply ────────────────────────────────────────────────────────────

/// The subject and body of the answer. `verdict` is the scan's consensus, or
/// `None` if it never finished. `link` is only for people who can open it.
pub fn compose(
    team: &str,
    scan_name: &str,
    verdict: Option<&str>,
    link: Option<&str>,
) -> (String, String) {
    let name = scan_name.strip_suffix(".eml").unwrap_or(scan_name);
    let named = if name.is_empty() || name == "message" {
        "the email you reported".to_string()
    } else {
        let clean: String = name.chars().filter(|c| !c.is_control()).collect();
        format!(
            "the email you reported (\"{}\")",
            defang_hosts(&defang(&cut(&clean, 80)))
        )
    };
    let (subject, finding) = match verdict {
        Some("malicious") => (
            "The email you reported is malicious",
            format!(
                "Verdyx checked {named} and found it malicious.\n\nDon't open its links or \
                 attachments, and don't answer it. If you already did, or typed a password, tell \
                 your security team now."
            ),
        ),
        Some("suspicious") => (
            "The email you reported looks suspicious",
            format!(
                "Verdyx checked {named} and found it suspicious.\n\nDon't open its links or \
                 attachments until your security team has looked at it. If you already did, tell \
                 them now."
            ),
        ),
        Some("benign" | "clean") => (
            "Nothing harmful found in the email you reported",
            format!(
                "Verdyx checked {named} and found nothing harmful.\n\nThat doesn't prove the \
                 email is genuine: some scams have no link or attachment to catch. If it asks for \
                 money, a password or a favour, check with the sender another way, or ask your \
                 security team."
            ),
        ),
        Some(_) => (
            "No clear verdict on the email you reported",
            format!(
                "Verdyx checked {named} but couldn't reach a verdict.\n\nTreat it with care, and \
                 ask your security team before you act on it."
            ),
        ),
        None => (
            "Verdyx couldn't finish checking the email you reported",
            format!(
                "Verdyx couldn't finish checking {named}.\n\nTreat it with care, and ask your \
                 security team before you act on it."
            ),
        ),
    };
    let mut body = format!("Thanks for reporting this.\n\n{finding}\n\n");
    if let Some(link) = link {
        body.push_str(&format!("See the full report: {link}\n\n"));
    }
    let team: String = team.chars().filter(|c| !c.is_control()).collect();
    body.push_str(&format!(
        "You get this because you sent an email to {}'s phishing mailbox. Your security team \
         can see the report too.\n",
        defang_hosts(&defang(&team))
    ));
    (format!("[Verdyx] {subject}"), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn config() -> Config {
        Config::new(Some(KEY.into()), None).unwrap()
    }

    fn mail(headers: &str) -> Vec<u8> {
        format!("{headers}\r\nSubject: Fwd\r\n\r\nPlease check this.\r\n").into_bytes()
    }

    #[test]
    fn needs_a_long_key() {
        assert!(Config::new(None, None).is_none());
        assert!(Config::new(Some("short".into()), None).is_none());
        let c = config();
        assert_eq!(c.address, "report@verdyx.dev");
        assert!(c.key_matches(KEY));
        assert!(!c.key_matches(""));
        assert!(!c.key_matches("0123456789abcdef0123456789abcdee"));
    }

    #[test]
    fn tags_round_trip_through_the_address() {
        let c = config();
        let tag = new_tag("Acme, Inc. (Security Operations)");
        assert!(tag.starts_with("acme-inc-security-op-"), "{tag}");
        assert!(tag.len() <= 40);
        assert_ne!(tag, new_tag("Acme, Inc. (Security Operations)"));
        assert_eq!(c.tag_of(&c.address_of(&tag)), Some(tag.clone()));
        assert_eq!(c.tag_of(&c.address_of(&tag).to_uppercase()), Some(tag));
        // A name with nothing usable in it still gets an address.
        assert!(new_tag("日本").starts_with("team-"));
        for other in [
            "report@verdyx.dev",
            "report+@verdyx.dev",
            "report+acme@elsewhere.example",
            "support+acme@verdyx.dev",
            "nonsense",
        ] {
            assert_eq!(c.tag_of(other), None, "{other}");
        }
    }

    #[test]
    fn plain_addresses_only() {
        assert_eq!(
            clean_address(" Ada@Acme.com ").as_deref(),
            Some("ada@acme.com")
        );
        for bad in [
            "",
            "ada",
            "@acme.com",
            "ada@",
            "a@b@c.com",
            "ada @acme.com",
            "\"a,b\"@acme.com",
            "ada@acme.com\r\nBcc: x@y.z",
            "<ada@acme.com>",
        ] {
            assert_eq!(clean_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn exactly_one_sender() {
        let one = read(&mail("From: Ada <Ada@Acme.com>"), "").unwrap();
        assert_eq!(one.from, "ada@acme.com");
        for bad in [
            "To: x@acme.com",
            "From: a@acme.com, b@acme.com",
            "From: a@acme.com\r\nFrom: b@evil.example",
        ] {
            assert_eq!(read(&mail(bad), ""), None, "{bad}");
        }
    }

    fn verified(checks: &str, envelope: &str) -> bool {
        let headers = format!("{checks}From: ada@acme.com");
        read(&mail(&headers), envelope).unwrap().verified
    }

    #[test]
    fn a_proven_sender() {
        let ar = |s: &str| format!("Authentication-Results: mx.cloudflare.net; {s}\r\n");
        assert!(verified(&ar("dmarc=pass"), ""));
        assert!(verified(
            &ar("dkim=pass header.d=acme.com header.s=k1;\r\n dmarc=none"),
            ""
        ));
        assert!(verified(&ar("dkim=pass header.d=mail.acme.com"), ""));
        assert!(verified(&ar("spf=pass"), "bounce@acme.com"));
        assert!(verified(&ar("spf=pass"), "x@bounces.acme.com"));
    }

    #[test]
    fn an_unproven_sender() {
        let ar = |s: &str| format!("Authentication-Results: mx.cloudflare.net; {s}\r\n");
        assert!(!verified("", "ada@acme.com"));
        // Passing for someone else's domain proves nothing about this one.
        assert!(!verified(&ar("dkim=pass header.d=evil.example"), ""));
        assert!(!verified(&ar("dkim=pass header.d=notacme.com"), ""));
        assert!(!verified(&ar("spf=pass"), "x@evil.example"));
        assert!(!verified(&ar("spf=pass; dkim=pass"), ""));
        // A failed DMARC check wins over a passed part.
        assert!(!verified(
            &ar("dkim=pass header.d=acme.com; dmarc=fail"),
            "a@acme.com"
        ));
        assert!(!verified(&ar("spf=softfail; dkim=fail"), "a@acme.com"));
        // Someone else's checks, or a copy the sender wrote below Cloudflare's.
        assert!(!verified(
            "Authentication-Results: mx.evil.example; dmarc=pass\r\n",
            ""
        ));
        assert!(!verified(
            &format!("{}{}", ar("dmarc=fail"), ar("dmarc=pass")),
            ""
        ));
        // Text the sender controls can't add a result.
        assert!(!verified(&ar("spf=fail (x; dmarc=pass)"), ""));
        assert!(!verified(
            &ar("spf=pass smtp.mailfrom=\"x; dmarc=pass\"@evil.example"),
            "x@evil.example"
        ));
        assert!(!verified(&ar("spf=fail (unclosed; dmarc=pass"), ""));
    }

    #[test]
    fn automatic_mail_is_noticed() {
        let auto = |h: &str, env: &str| {
            read(&mail(&format!("From: ada@acme.com\r\n{h}")), env)
                .unwrap()
                .automatic
        };
        assert!(!auto("X-A: b", "ada@acme.com"));
        assert!(!auto("Auto-Submitted: no", "ada@acme.com"));
        assert!(auto("Auto-Submitted: auto-replied", "ada@acme.com"));
        assert!(auto("Precedence: Bulk", "ada@acme.com"));
        assert!(auto("X-A: b", ""));
    }

    #[test]
    fn repeats_share_a_key() {
        let first = read(
            &mail("Received: a\r\nFrom: ada@acme.com\r\nMessage-ID: <m1@acme.com>"),
            "",
        )
        .unwrap();
        let again = read(
            &mail("Received: b\r\nFrom: ada@acme.com\r\nMessage-ID: <m1@acme.com>"),
            "",
        )
        .unwrap();
        let other = read(
            &mail("From: ada@acme.com\r\nMessage-ID: <m2@acme.com>"),
            "",
        )
        .unwrap();
        assert_eq!(first.message_id.as_deref(), Some("m1@acme.com"));
        assert_eq!(first.dedupe_key, again.dedupe_key);
        assert_ne!(first.dedupe_key, other.dedupe_key);
        assert_eq!(first.dedupe_key.len(), 64);
        // Without an id, the message itself.
        let a = read(&mail("From: ada@acme.com"), "").unwrap();
        let b = read(&mail("From: ada@acme.com\r\nX-A: b"), "").unwrap();
        assert_eq!(a.message_id, None);
        assert_ne!(a.dedupe_key, b.dedupe_key);
    }

    fn forward(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut out = String::from(
            "From: ada@acme.com\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nLooks odd\r\n",
        );
        for (head, body) in parts {
            out.push_str(&format!("--B\r\n{head}\r\n\r\n{body}\r\n"));
        }
        out.push_str("--B--\r\n");
        out.into_bytes()
    }

    #[test]
    fn the_forwarded_original_is_scanned() {
        let bad = "From: boss@evil.example\r\nSubject: Wire money\r\n\r\nNow";
        let text = |v: Vec<u8>| String::from_utf8(v).unwrap();

        let one = text(original(&forward(&[("Content-Type: message/rfc822", bad)])));
        assert!(one.starts_with("From: boss@evil.example"), "{one}");
        assert!(!one.contains("ada@acme.com"));

        // Some mail apps attach it as a plain file.
        let file = "Content-Type: application/octet-stream; name=\"odd.eml\"\r\n\
                    Content-Disposition: attachment; filename=\"odd.eml\"";
        let one = text(original(&forward(&[(file, bad)])));
        assert!(one.starts_with("From: boss@evil.example"), "{one}");

        // None, or several: the whole email, so nothing is missed.
        for whole in [
            forward(&[]),
            forward(&[
                ("Content-Type: message/rfc822", bad),
                ("Content-Type: message/rfc822", bad),
            ]),
            forward(&[
                ("Content-Type: message/rfc822", bad),
                (
                    "Content-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"",
                    "%PDF",
                ),
            ]),
        ] {
            assert_eq!(original(&whole), whole);
        }
    }

    #[test]
    fn replies_say_what_was_found() {
        let (subject, body) = compose(
            "Acme",
            "Pay at evil.example.eml",
            Some("malicious"),
            Some("https://verdyx.dev/analysis/1"),
        );
        assert!(subject.contains("malicious"), "{subject}");
        assert!(body.contains("Pay at evil[.]example"), "{body}");
        assert!(body.contains("Don't open"), "{body}");
        assert!(body.contains("https://verdyx.dev/analysis/1"));

        let (subject, body) = compose("Acme", "message.eml", Some("suspicious"), None);
        assert!(subject.contains("suspicious"));
        assert!(!body.contains("https://"), "{body}");
        assert!(!body.contains("message.eml"), "{body}");
    }

    #[test]
    fn replies_never_call_an_email_safe() {
        for verdict in [Some("benign"), Some("clean"), Some("unknown"), None] {
            let (subject, body) = compose("Acme", "Hi.eml", verdict, None);
            let all = format!("{subject}\n{body}").to_lowercase();
            assert!(!all.contains("is safe"), "{all}");
            assert!(!subject.to_lowercase().contains("safe"), "{subject}");
            assert!(all.contains("security team"), "{all}");
        }
        assert!(compose("Acme", "a.eml", Some("benign"), None)
            .1
            .contains("doesn't prove"));
        assert!(compose("Acme", "a.eml", None, None)
            .0
            .contains("couldn't finish"));
    }
}
