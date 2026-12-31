//! Plain-text email over SMTP, with the settings user-service already uses
//! for password resets: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME` (or
//! `SMTP_USER`), `SMTP_PASSWORD` and `EMAIL_FROM`.

use lettre::{
    message::{
        header::{ContentType, HeaderName, HeaderValue},
        Mailbox,
    },
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

#[derive(Clone, Debug)]
pub struct Mailer {
    host: String,
    port: u16,
    username: String,
    password: String,
    from: Mailbox,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

impl Mailer {
    /// The mailer, or `None` when SMTP isn't set up.
    pub fn from_env() -> Option<Mailer> {
        let host = env("SMTP_HOST")?;
        let username = env("SMTP_USERNAME").or_else(|| env("SMTP_USER"))?;
        let password = std::env::var("SMTP_PASSWORD").unwrap_or_default();
        let port = env("SMTP_PORT").and_then(|p| p.parse().ok()).unwrap_or(587);
        let from = env("EMAIL_FROM")
            .unwrap_or_else(|| "noreply@verdyx.dev".to_string())
            .parse()
            .ok()?;
        Some(Mailer {
            host,
            port,
            username,
            password,
            from,
        })
    }

    /// A mailer that points nowhere, for tests that never reach sending.
    #[cfg(test)]
    pub fn for_tests() -> Mailer {
        Mailer {
            host: "smtp.invalid".into(),
            port: 587,
            username: "test".into(),
            password: String::new(),
            from: "test@example.test".parse().expect("address"),
        }
    }

    pub fn available() -> bool {
        Self::from_env().is_some()
    }

    pub async fn send_text(&self, to: &str, subject: &str, body: String) -> Result<(), String> {
        let message = self.build(to, subject, body, None)?;
        self.send(message).await
    }

    /// Answers an email someone sent us: in its thread, and marked automatic
    /// so an out-of-office note doesn't answer back.
    pub async fn send_reply(
        &self,
        to: &str,
        subject: &str,
        body: String,
        in_reply_to: Option<&str>,
    ) -> Result<(), String> {
        let message = self.build(to, subject, body, Some(in_reply_to))?;
        self.send(message).await
    }

    fn build(
        &self,
        to: &str,
        subject: &str,
        body: String,
        reply: Option<Option<&str>>,
    ) -> Result<Message, String> {
        let to: Mailbox = to
            .parse()
            .map_err(|_| "the email address isn't valid".to_string())?;
        let mut message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN);
        if let Some(in_reply_to) = reply {
            message = message.raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Auto-Submitted"),
                "auto-replied".to_string(),
            ));
            if let Some(id) = in_reply_to {
                message = message
                    .in_reply_to(format!("<{id}>"))
                    .references(format!("<{id}>"));
            }
        }
        message
            .body(body)
            .map_err(|e| format!("couldn't build the email: {e}"))
    }

    async fn send(&self, message: Message) -> Result<(), String> {
        let builder = if self.port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&self.host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.host)
        }
        .map_err(|e| format!("the mail server setting is invalid: {e}"))?;
        builder
            .port(self.port)
            .credentials(Credentials::new(
                self.username.clone(),
                self.password.clone(),
            ))
            .timeout(Some(std::time::Duration::from_secs(20)))
            .build()
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| format!("the mail server refused it: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_threaded_and_marked_automatic() {
        let m = Mailer::for_tests();
        let text = |reply| {
            let m = m.build("a@b.example", "Hi", "Body".into(), reply).unwrap();
            String::from_utf8(m.formatted()).unwrap()
        };
        let reply = text(Some(Some("m1@acme.com")));
        assert!(reply.contains("In-Reply-To: <m1@acme.com>\r\n"), "{reply}");
        assert!(reply.contains("References: <m1@acme.com>\r\n"), "{reply}");
        assert!(
            reply.contains("Auto-Submitted: auto-replied\r\n"),
            "{reply}"
        );
        assert!(!text(None).contains("Auto-Submitted"));
    }
}
