//! Plain-text email over SMTP, with the settings user-service already uses
//! for password resets: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME` (or
//! `SMTP_USER`), `SMTP_PASSWORD` and `EMAIL_FROM`.

use lettre::{
    message::{header::ContentType, Mailbox},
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
        let to: Mailbox = to
            .parse()
            .map_err(|_| "the email address isn't valid".to_string())?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|e| format!("couldn't build the email: {e}"))?;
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
