//! The hosted phishing mailbox: rules for reading a reported email, and the
//! worker that answers reporters with the verdict. The routes are in
//! [`crate::handlers::mailbox`]; see docs/integrations/phishing-mailbox.md.

// Query rows are read as plain tuples.
#![allow(clippy::type_complexity)]

use std::time::Duration;

use mail_parser::{HeaderName, Message, MessageParser, MimeHeaders, PartType};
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
    // Only the headers: decoding a large attachment here would be wasted.
    let message = MessageParser::default().parse_headers(raw)?;
    let mut froms = message
        .headers()
        .iter()
        .filter(|h| h.name == HeaderName::From);
    let (Some(header), None) = (froms.next(), froms.next()) else {
        return None;
    };
    // The parser also takes "Fr om:", which the mail server's checks may not
    // have read as the sender.
    let spelled = message
        .raw_message
        .get(header.offset_field as usize..)?
        .get(..5)?;
    if !spelled.eq_ignore_ascii_case(b"from:") {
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
                && id
                    .chars()
                    .all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>'))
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
        verified: sender_proven(&message, &from),
        automatic,
        message_id,
        dedupe_key: hex::encode(digest.finalize()),
        from,
    })
}

/// Whether the mail server's own checks prove `from`.
fn sender_proven(message: &Message<'_>, from: &str) -> bool {
    // Cloudflare adds its header above everything the sender wrote, so only the
    // first one counts.
    let first = message.headers().iter().find(|h| {
        h.name
            .as_str()
            .eq_ignore_ascii_case("authentication-results")
    });
    // Text that can't be read proves nothing, and isn't skipped either.
    let Some(value) = first
        .and_then(|h| {
            message
                .raw_message
                .get(h.offset_start as usize..h.offset_end as usize)
        })
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(without_free_text)
    else {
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
        // "acme.com", "@acme.com" or "bounce@acme.com".
        let d = d.rsplit('@').next().unwrap_or(d);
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
        let mut named = |property: &str| words.find_map(|w| w.strip_prefix(property));
        match (method, result) {
            ("dmarc", "pass") => {
                if named("header.from=").is_some_and(|d| !aligned(d)) {
                    return false;
                }
                proven = true;
            }
            // "none" means the domain publishes no policy.
            ("dmarc", "none") => {}
            ("dmarc", _) => return false,
            ("dkim", "pass") => proven |= named("header.d=").is_some_and(aligned),
            // Not SPF for the server's greeting name, which anyone can choose.
            ("spf", "pass") => proven |= named("smtp.mailfrom=").is_some_and(aligned),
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
/// attached, otherwise the whole email. Takes the email so a large one isn't
/// held twice.
pub fn original(raw: Vec<u8>) -> Vec<u8> {
    attached_message(&raw).unwrap_or(raw)
}

fn attached_message(raw: &[u8]) -> Option<Vec<u8>> {
    let mut message = MessageParser::default().parse(raw)?;
    let mut found: Option<usize> = None;
    for id in message.attachments.clone() {
        let part = message.parts.get(id as usize)?;
        // Images in the reporter's signature don't count.
        let image = part
            .content_type()
            .is_some_and(|ct| ct.ctype().eq_ignore_ascii_case("image"));
        let shown = part.content_id().is_some()
            || part.content_disposition().is_some_and(|d| d.is_inline());
        if image && shown {
            continue;
        }
        if found.replace(id as usize).is_some() {
            return None;
        }
    }
    let part = message.parts.swap_remove(found?);
    let named_eml = part
        .attachment_name()
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".eml"));
    // Moved out where it was decoded, copied only where it points into `raw`.
    let bytes = match part.body {
        PartType::Message(nested) => nested.raw_message().to_vec(),
        PartType::Binary(b) | PartType::InlineBinary(b) if named_eml => b.into_owned(),
        PartType::Text(t) | PartType::Html(t) if named_eml => t.into_owned().into_bytes(),
        _ => return None,
    };
    (!bytes.is_empty()).then_some(bytes)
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

// ─── Intake: what the database decides ────────────────────────────────────

/// A team whose mailbox is on.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Mailbox {
    pub organization_id: Uuid,
    pub created_by: Uuid,
    pub replies: bool,
}

pub async fn find(pool: &PgPool, tag: &str) -> Result<Option<Mailbox>, sqlx::Error> {
    sqlx::query_as(
        "SELECT organization_id, created_by, replies FROM team_mailboxes
         WHERE address_key = $1 AND enabled",
    )
    .bind(tag)
    .fetch_optional(pool)
    .await
}

/// Whether the team takes reports from this address: one in its proven
/// domains, or a member's verified address.
pub async fn sender_allowed(pool: &PgPool, team: Uuid, from: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM team_domains
                        WHERE organization_id = $1 AND verified_at IS NOT NULL
                          AND domain = split_part($2, '@', 2))
             OR EXISTS (SELECT 1 FROM users u
                        JOIN organization_members m ON m.user_id = u.id
                        WHERE m.organization_id = $1 AND u.is_verified AND LOWER(u.email) = $2)",
    )
    .bind(team)
    .bind(from)
    .fetch_one(pool)
    .await
}

/// Whether this sender, or the whole team, has sent too much this hour.
pub async fn too_many(pool: &PgPool, team: Uuid, from: &str) -> Result<bool, sqlx::Error> {
    let (team_count, sender_count): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE reporter = $2) FROM mailbox_reports
         WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '1 hour'",
    )
    .bind(team)
    .bind(from)
    .fetch_one(pool)
    .await?;
    Ok(team_count >= MAX_PER_TEAM_HOUR || sender_count >= MAX_PER_SENDER_HOUR)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Claim {
    New(Uuid),
    /// Already scanned.
    Repeat,
    /// Another delivery of it is being saved right now.
    Busy,
}

/// Reserves a message, so two deliveries of it make one scan. A reservation
/// left behind by a crash is taken over after five minutes.
pub async fn claim(pool: &PgPool, team: Uuid, r: &Report) -> Result<Claim, sqlx::Error> {
    let reserved: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO mailbox_reports
             (id, organization_id, reporter, sender_verified, message_id, dedupe_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (organization_id, dedupe_key) DO UPDATE SET created_at = NOW()
             WHERE mailbox_reports.submission_id IS NULL
               AND mailbox_reports.created_at < NOW() - INTERVAL '5 minutes'
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(team)
    .bind(&r.from)
    .bind(r.verified)
    .bind(&r.message_id)
    .bind(&r.dedupe_key)
    .fetch_optional(pool)
    .await?;
    if let Some(id) = reserved {
        return Ok(Claim::New(id));
    }
    let saved: Option<bool> = sqlx::query_scalar(
        "SELECT submission_id IS NOT NULL FROM mailbox_reports
         WHERE organization_id = $1 AND dedupe_key = $2",
    )
    .bind(team)
    .bind(&r.dedupe_key)
    .fetch_optional(pool)
    .await?;
    Ok(if saved == Some(true) {
        Claim::Repeat
    } else {
        Claim::Busy
    })
}

/// Ties the saved scan to its report, and asks for a reply if one is due.
pub async fn attach(
    pool: &PgPool,
    report: Uuid,
    submission: Uuid,
    reply: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE mailbox_reports SET submission_id = $2,
                reply_state = CASE WHEN $3 THEN 'waiting' ELSE 'none' END
         WHERE id = $1",
    )
    .bind(report)
    .bind(submission)
    .bind(reply)
    .execute(pool)
    .await?;
    Ok(())
}

/// Gives a reservation back when its scan couldn't be saved.
pub async fn release(pool: &PgPool, report: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM mailbox_reports WHERE id = $1 AND submission_id IS NULL")
        .bind(report)
        .execute(pool)
        .await?;
    Ok(())
}

/// Whether a scan came in through a phishing mailbox.
pub async fn is_report(pool: &PgPool, submission: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mailbox_reports WHERE submission_id = $1)")
        .bind(submission)
        .fetch_one(pool)
        .await
}

/// Whose scan it is: whoever turned the mailbox on while they still run the
/// team, otherwise an owner.
pub async fn submitter(pool: &PgPool, m: &Mailbox) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT user_id FROM organization_members
         WHERE organization_id = $1
           AND (role = 'owner' OR (user_id = $2 AND role = 'admin'))
         ORDER BY (user_id = $2) DESC, joined_at LIMIT 1",
    )
    .bind(m.organization_id)
    .bind(m.created_by)
    .fetch_optional(pool)
    .await
    .map(|id| id.unwrap_or(m.created_by))
}

// ─── Sending replies ──────────────────────────────────────────────────────

/// A reply to send now.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Due {
    pub id: Uuid,
    pub reporter: String,
    pub message_id: Option<String>,
    pub team: String,
    pub submission_id: Uuid,
    pub scan_name: Option<String>,
    pub finished: bool,
    pub verdict: Option<String>,
    /// The reporter is in the team, so they can open the scan.
    pub is_member: bool,
    pub reply_attempts: i32,
}

/// Reserves the replies that are due. Each reservation is also the wait
/// before the next try, so a crash or a second gateway doesn't send twice.
pub async fn claim_replies(pool: &PgPool, limit: i64) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(
        "WITH due AS (
             SELECT r.id FROM mailbox_reports r
             JOIN submissions s ON s.id = r.submission_id
             JOIN team_mailboxes m ON m.organization_id = r.organization_id
             WHERE r.reply_state = 'waiting' AND r.reply_next_at <= NOW()
               AND r.reply_attempts < $2 AND m.enabled AND m.replies
               AND (s.analysis_status IN ('completed', 'failed')
                    OR r.created_at < NOW() - make_interval(hours => $3))
             ORDER BY r.reply_next_at LIMIT $1
             FOR UPDATE OF r SKIP LOCKED)
         UPDATE mailbox_reports r
         SET reply_attempts = r.reply_attempts + 1,
             reply_next_at = NOW() + make_interval(mins => 10 * (r.reply_attempts + 1))
         FROM due, submissions s, organizations o
         WHERE r.id = due.id AND s.id = r.submission_id AND o.id = r.organization_id
         RETURNING r.id, r.reporter, r.message_id, o.name AS team, s.id AS submission_id,
                   s.original_filename AS scan_name, s.analysis_status = 'completed' AS finished,
                   COALESCE(s.metadata ->> 'consensus_verdict',
                            CASE WHEN s.is_malicious THEN 'malicious' END) AS verdict,
                   EXISTS (SELECT 1 FROM users u JOIN organization_members x ON x.user_id = u.id
                           WHERE x.organization_id = r.organization_id AND u.is_verified
                             AND LOWER(u.email) = r.reporter) AS is_member,
                   r.reply_attempts",
    )
    .bind(limit)
    .bind(MAX_ATTEMPTS)
    .bind(GIVE_UP_HOURS)
    .fetch_all(pool)
    .await
}

/// Records how a try went.
pub async fn finish_reply(pool: &PgPool, due: &Due, sent: bool) -> Result<(), sqlx::Error> {
    let state = match (sent, due.reply_attempts >= MAX_ATTEMPTS) {
        (true, _) => "sent",
        (false, true) => "failed",
        (false, false) => "waiting",
    };
    sqlx::query("UPDATE mailbox_reports SET reply_state = $2 WHERE id = $1")
        .bind(due.id)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

/// Sends the replies that are due, and drops ones nobody needs any more.
async fn run_due(pool: &PgPool, mailer: &Mailer) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE mailbox_reports SET reply_state = 'none'
         WHERE reply_state = 'waiting' AND created_at < NOW() - INTERVAL '3 days'",
    )
    .execute(pool)
    .await?;
    for due in claim_replies(pool, BATCH).await? {
        let verdict = due
            .finished
            .then(|| due.verdict.as_deref().unwrap_or("unknown"));
        let link = due.is_member.then(|| {
            format!(
                "{}/analysis/{}",
                webhook_delivery::web_url(),
                due.submission_id
            )
        });
        let (subject, body) = compose(
            &due.team,
            due.scan_name.as_deref().unwrap_or_default(),
            verdict,
            link.as_deref(),
        );
        let sent = mailer
            .send_reply(&due.reporter, &subject, body, due.message_id.as_deref())
            .await;
        if let Err(e) = &sent {
            tracing::warn!(report = %due.id, "mailbox reply failed: {e}");
        }
        // One bad row doesn't hold up the rest.
        if let Err(e) = finish_reply(pool, &due, sent.is_ok()).await {
            tracing::error!(report = %due.id, "mailbox reply not recorded: {e}");
        }
    }
    Ok(())
}

/// Start the reply worker, if this server takes reports and can send mail.
pub fn spawn(state: AppState) {
    if Config::from_env().is_none() {
        return;
    }
    let Some(mailer) = Mailer::from_env() else {
        tracing::warn!("The phishing mailbox is on, but without SMTP it can't send replies");
        return;
    };
    tokio::spawn(async move {
        tracing::info!("Phishing mailbox reply worker started");
        loop {
            tokio::time::sleep(TICK).await;
            if let Err(e) = run_due(state.db.pool(), &mailer).await {
                tracing::warn!("mailbox replies: {e}");
            }
        }
    });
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
        assert!(verified(&ar("spf=pass smtp.mailfrom=bounce@acme.com"), ""));
        assert!(verified(&ar("spf=pass smtp.mailfrom=bounces.acme.com"), ""));
        assert!(verified(&ar("dmarc=pass header.from=acme.com"), ""));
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
        // SPF for the server's greeting name, or for nothing in particular.
        assert!(!verified(
            &ar("spf=pass smtp.helo=mail.acme.com; spf=none smtp.mailfrom=acme.com"),
            "x@acme.com"
        ));
        assert!(!verified(&ar("spf=pass"), "x@acme.com"));
        // DMARC passed for the address another parser saw.
        assert!(!verified(&ar("dmarc=pass header.from=evil.example"), ""));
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
    fn an_unreadable_first_check_isnt_skipped() {
        let mut raw = b"Authentication-Results: mx.cloudflare.net; dmarc=fail (\xff)\r\n".to_vec();
        raw.extend(mail(
            "Authentication-Results: mx.cloudflare.net; dmarc=pass\r\nFrom: ada@acme.com",
        ));
        assert!(!read(&raw, "").unwrap().verified);
    }

    #[test]
    fn a_misspelled_from_isnt_a_sender() {
        for odd in ["Fr om: ada@acme.com", "From : ada@acme.com"] {
            assert_eq!(read(&mail(odd), ""), None, "{odd}");
        }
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
        let other = read(&mail("From: ada@acme.com\r\nMessage-ID: <m2@acme.com>"), "").unwrap();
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

        let one = text(original(forward(&[("Content-Type: message/rfc822", bad)])));
        assert!(one.starts_with("From: boss@evil.example"), "{one}");
        assert!(!one.contains("ada@acme.com"));

        // Some mail apps attach it as a plain file.
        let file = "Content-Type: application/octet-stream; name=\"odd.eml\"\r\n\
                    Content-Disposition: attachment; filename=\"odd.eml\"";
        let one = text(original(forward(&[(file, bad)])));
        assert!(one.starts_with("From: boss@evil.example"), "{one}");

        // The reporter's signature logo doesn't count.
        for logo in [
            "Content-Type: image/png\r\nContent-Disposition: inline; filename=\"logo.png\"",
            "Content-Type: image/png; name=\"logo.png\"\r\nContent-ID: <logo@acme.com>\r\n\
             Content-Disposition: attachment; filename=\"logo.png\"",
        ] {
            let one = text(original(forward(&[
                (logo, "PNG"),
                ("Content-Type: message/rfc822", bad),
            ])));
            assert!(one.starts_with("From: boss@evil.example"), "{one}");
        }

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
            assert_eq!(original(whole.clone()), whole);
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

    /// A connection to the test database, or `None` to skip.
    async fn db() -> Option<PgPool> {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return None;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(3)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        Some(pool)
    }

    async fn run(pool: &PgPool, sql: &str, id: Uuid) {
        sqlx::query(sql).bind(id).execute(pool).await.unwrap();
    }

    /// A team with its mailbox on: (mailbox, owner, tag).
    async fn team(pool: &PgPool) -> (Mailbox, Uuid, String) {
        let (org, owner) = (Uuid::new_v4(), Uuid::new_v4());
        let tag = new_tag("Acme");
        sqlx::query("INSERT INTO organizations (id, name, created_by) VALUES ($1, 'Acme', $2)")
            .bind(org)
            .bind(owner)
            .execute(pool)
            .await
            .unwrap();
        join(pool, org, owner, "owner").await;
        sqlx::query(
            "INSERT INTO team_mailboxes (organization_id, address_key, created_by) VALUES ($1, $2, $3)",
        )
        .bind(org)
        .bind(&tag)
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
        (find(pool, &tag).await.unwrap().unwrap(), owner, tag)
    }

    async fn join(pool: &PgPool, org: Uuid, user: Uuid, role: &str) {
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES ($1, $2, $3)",
        )
        .bind(org)
        .bind(user)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn user(pool: &PgPool, email: &str, verified: bool) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, is_verified) VALUES ($1, $2, $3, 'x', $4)",
        )
        .bind(id)
        .bind(format!("u{}", &id.simple().to_string()[..16]))
        .bind(email)
        .bind(verified)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    fn report(from: &str, key: &str) -> Report {
        Report {
            from: from.into(),
            verified: true,
            automatic: false,
            message_id: Some(format!("{key}@acme.com")),
            dedupe_key: hex::encode(Sha256::digest(key)),
        }
    }

    async fn scan(pool: &PgPool, m: &Mailbox, status: &str, verdict: Option<&str>) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO submissions (id, submitter_id, original_filename, file_hash, file_size,
                 mime_type, submission_type, analysis_status, metadata, organization_id)
             VALUES ($1, $2, 'Invoice.eml', 'h', 1, 'message/rfc822', 'email', $3, $4, $5)",
        )
        .bind(id)
        .bind(m.created_by)
        .bind(status)
        .bind(serde_json::json!({ "consensus_verdict": verdict }))
        .bind(m.organization_id)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn only_the_teams_own_people_can_report() {
        let Some(pool) = db().await else { return };
        let (m, _, tag) = team(&pool).await;
        let org = m.organization_id;
        let domain = format!("{}.example", tag);
        let allowed = |a: String| {
            let pool = pool.clone();
            async move { sender_allowed(&pool, org, &a).await.unwrap() }
        };
        sqlx::query(
            "INSERT INTO team_domains (organization_id, domain, verify_code) VALUES ($1, $2, $3)",
        )
        .bind(org)
        .bind(&domain)
        .bind(Uuid::new_v4().simple().to_string())
        .execute(&pool)
        .await
        .unwrap();
        // The domain has to be proven first.
        assert!(!allowed(format!("ada@{domain}")).await);
        run(
            &pool,
            "UPDATE team_domains SET verified_at = NOW() WHERE organization_id = $1",
            org,
        )
        .await;
        assert!(allowed(format!("ada@{domain}")).await);
        assert!(!allowed(format!("ada@sub.{domain}")).await);

        let outside = format!("{}@mail.example", tag);
        let bob = user(&pool, &outside.to_uppercase(), false).await;
        assert!(!allowed(outside.clone()).await);
        join(&pool, org, bob, "viewer").await;
        // A member's address counts once they've verified it.
        assert!(!allowed(outside.clone()).await);
        run(
            &pool,
            "UPDATE users SET is_verified = TRUE WHERE id = $1",
            bob,
        )
        .await;
        assert!(allowed(outside).await);

        // Turned off, the address finds nobody.
        run(
            &pool,
            "UPDATE team_mailboxes SET enabled = FALSE WHERE organization_id = $1",
            org,
        )
        .await;
        assert_eq!(find(&pool, &tag).await.unwrap(), None);
    }

    #[tokio::test]
    async fn one_message_makes_one_scan() {
        let Some(pool) = db().await else { return };
        let (m, _, _) = team(&pool).await;
        let org = m.organization_id;
        let r = report("ada@acme.com", "m1");
        let Claim::New(id) = claim(&pool, org, &r).await.unwrap() else {
            panic!("the first delivery is new");
        };
        assert_eq!(claim(&pool, org, &r).await.unwrap(), Claim::Busy);
        // A crash before the scan was saved: a later delivery takes over.
        run(
            &pool,
            "UPDATE mailbox_reports SET created_at = NOW() - INTERVAL '6 minutes' WHERE id = $1",
            id,
        )
        .await;
        assert_eq!(claim(&pool, org, &r).await.unwrap(), Claim::New(id));
        attach(&pool, id, scan(&pool, &m, "pending", None).await, true)
            .await
            .unwrap();
        assert_eq!(claim(&pool, org, &r).await.unwrap(), Claim::Repeat);
        // A scan that couldn't be saved gives its place back.
        let r2 = report("ada@acme.com", "m2");
        let Claim::New(id2) = claim(&pool, org, &r2).await.unwrap() else {
            panic!("new");
        };
        release(&pool, id2).await.unwrap();
        assert!(matches!(
            claim(&pool, org, &r2).await.unwrap(),
            Claim::New(_)
        ));
    }

    #[tokio::test]
    async fn floods_are_held_back() {
        let Some(pool) = db().await else { return };
        let (m, _, _) = team(&pool).await;
        let org = m.organization_id;
        for i in 0..MAX_PER_SENDER_HOUR {
            assert!(!too_many(&pool, org, "ada@acme.com").await.unwrap(), "{i}");
            claim(&pool, org, &report("ada@acme.com", &i.to_string()))
                .await
                .unwrap();
        }
        assert!(too_many(&pool, org, "ada@acme.com").await.unwrap());
        assert!(!too_many(&pool, org, "bob@acme.com").await.unwrap());
        run(
            &pool,
            "UPDATE mailbox_reports SET created_at = NOW() - INTERVAL '61 minutes' WHERE organization_id = $1",
            org,
        )
        .await;
        assert!(!too_many(&pool, org, "ada@acme.com").await.unwrap());
        for i in 0..MAX_PER_TEAM_HOUR {
            let from = format!("p{i}@acme.com");
            claim(&pool, org, &report(&from, &from)).await.unwrap();
        }
        assert!(too_many(&pool, org, "bob@acme.com").await.unwrap());
    }

    #[tokio::test]
    async fn scans_belong_to_someone_who_runs_the_team() {
        let Some(pool) = db().await else { return };
        let (mut m, owner, _) = team(&pool).await;
        let admin = Uuid::new_v4();
        join(&pool, m.organization_id, admin, "admin").await;
        m.created_by = admin;
        assert_eq!(submitter(&pool, &m).await.unwrap(), admin);
        run(
            &pool,
            "UPDATE organization_members SET role = 'member' WHERE user_id = $1",
            admin,
        )
        .await;
        assert_eq!(submitter(&pool, &m).await.unwrap(), owner);
        run(
            &pool,
            "DELETE FROM organization_members WHERE user_id = $1",
            admin,
        )
        .await;
        assert_eq!(submitter(&pool, &m).await.unwrap(), owner);
    }

    #[tokio::test]
    async fn leaving_the_team_ends_access_to_its_reports() {
        let Some(pool) = db().await else { return };
        let (mut m, owner, _) = team(&pool).await;
        let org = m.organization_id;
        let admin = Uuid::new_v4();
        join(&pool, org, admin, "admin").await;
        m.created_by = admin;
        let Claim::New(id) = claim(&pool, org, &report("ada@acme.com", "l"))
            .await
            .unwrap()
        else {
            panic!("new");
        };
        let reported = scan(&pool, &m, "completed", None).await;
        attach(&pool, id, reported, false).await.unwrap();
        let own = scan(&pool, &m, "completed", None).await;
        assert!(is_report(&pool, reported).await.unwrap());
        assert!(!is_report(&pool, own).await.unwrap());

        run(
            &pool,
            "DELETE FROM organization_members WHERE user_id = $1",
            admin,
        )
        .await;
        let whose = |id: Uuid| {
            sqlx::query_scalar::<_, Uuid>("SELECT submitter_id FROM submissions WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
        };
        assert_eq!(whose(reported).await.unwrap(), owner);
        // A scan they made themselves stays theirs.
        assert_eq!(whose(own).await.unwrap(), admin);
    }

    /// The replies due for one team; others' are given back by the wait.
    async fn due_for(pool: &PgPool, submission: Uuid) -> Option<Due> {
        // Other tests share the database, so only this row may be due.
        run(
            pool,
            "UPDATE mailbox_reports SET reply_next_at = NOW() + INTERVAL '1 hour'
             WHERE submission_id IS DISTINCT FROM $1 AND reply_state = 'waiting'",
            submission,
        )
        .await;
        claim_replies(pool, 10)
            .await
            .unwrap()
            .into_iter()
            .find(|d| d.submission_id == submission)
    }

    #[tokio::test]
    async fn a_reply_waits_for_the_verdict_and_goes_once() {
        let Some(pool) = db().await else { return };
        let (m, _, tag) = team(&pool).await;
        let org = m.organization_id;
        let ada = format!("{tag}@mail.example");
        let make = |key: &'static str, status: &'static str, reply: bool| {
            let (pool, m, ada) = (pool.clone(), m.clone(), ada.clone());
            async move {
                let Claim::New(id) = claim(&pool, org, &report(&ada, key)).await.unwrap() else {
                    panic!("new");
                };
                let s = scan(&pool, &m, status, Some("malicious")).await;
                attach(&pool, id, s, reply).await.unwrap();
                s
            }
        };
        let s = make("a", "analyzing", true).await;
        assert!(due_for(&pool, s).await.is_none());
        run(
            &pool,
            "UPDATE submissions SET analysis_status = 'completed' WHERE id = $1",
            s,
        )
        .await;
        let d = due_for(&pool, s).await.expect("due");
        assert_eq!(d.reporter, ada);
        assert_eq!(d.verdict.as_deref(), Some("malicious"));
        assert_eq!(d.scan_name.as_deref(), Some("Invoice.eml"));
        assert_eq!(d.message_id.as_deref(), Some("a@acme.com"));
        assert!(d.finished && !d.is_member);
        // Reserved: nobody else picks it up, and once sent it's done.
        assert!(due_for(&pool, s).await.is_none());
        finish_reply(&pool, &d, true).await.unwrap();
        run(
            &pool,
            "UPDATE mailbox_reports SET reply_next_at = NOW() WHERE submission_id = $1",
            s,
        )
        .await;
        assert!(due_for(&pool, s).await.is_none());

        // Not asked for: never due.
        let quiet = make("b", "completed", false).await;
        assert!(due_for(&pool, quiet).await.is_none());

        // Replies turned off while it waited.
        let off = make("c", "completed", true).await;
        run(
            &pool,
            "UPDATE team_mailboxes SET replies = FALSE WHERE organization_id = $1",
            org,
        )
        .await;
        assert!(due_for(&pool, off).await.is_none());
        run(
            &pool,
            "UPDATE team_mailboxes SET replies = TRUE WHERE organization_id = $1",
            org,
        )
        .await;

        // A member gets a link; a scan that failed says so.
        let id = user(&pool, &ada, true).await;
        join(&pool, org, id, "member").await;
        let failed = make("d", "failed", true).await;
        let d = due_for(&pool, failed).await.expect("due");
        assert!(d.is_member && !d.finished);

        // Tries run out.
        for _ in 1..MAX_ATTEMPTS {
            finish_reply(
                &pool,
                &Due {
                    reply_attempts: 1,
                    ..d.clone()
                },
                false,
            )
            .await
            .unwrap();
            run(
                &pool,
                "UPDATE mailbox_reports SET reply_next_at = NOW() WHERE submission_id = $1",
                failed,
            )
            .await;
            assert!(due_for(&pool, failed).await.is_some());
        }
        finish_reply(
            &pool,
            &Due {
                reply_attempts: MAX_ATTEMPTS,
                ..d
            },
            false,
        )
        .await
        .unwrap();
        let state: String =
            sqlx::query_scalar("SELECT reply_state FROM mailbox_reports WHERE submission_id = $1")
                .bind(failed)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, "failed");

        // Stuck in analysis for hours: the reporter hears that it didn't finish.
        let stuck = make("e", "analyzing", true).await;
        run(
            &pool,
            "UPDATE mailbox_reports SET created_at = NOW() - INTERVAL '7 hours' WHERE submission_id = $1",
            stuck,
        )
        .await;
        assert!(!due_for(&pool, stuck).await.expect("due").finished);

        // Deleting the scan deletes the reporter's address.
        run(&pool, "DELETE FROM submissions WHERE id = $1", stuck).await;
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mailbox_reports WHERE organization_id = $1 AND dedupe_key = $2",
        )
        .bind(org)
        .bind(report("", "e").dedupe_key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, 0);
    }
}
