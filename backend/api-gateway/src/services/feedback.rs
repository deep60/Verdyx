//! Analyst feedback: reports of wrong verdicts, the owner's review, and the
//! training examples confirmed reports become. See
//! docs/superpowers/specs/2026-12-15-analyst-feedback-design.md.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Open reports one account may have at once.
pub const MAX_OPEN_REPORTS: i64 = 20;
/// Characters a reason needs, after trimming.
pub const REASON_CHARS: std::ops::RangeInclusive<usize> = 10..=1000;

/// What the reporter says the verdict should have been.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShouldBe {
    Malicious,
    Safe,
}

impl ShouldBe {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "malicious" => Some(Self::Malicious),
            "safe" => Some(Self::Safe),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Safe => "safe",
        }
    }

    /// The training label: 1 malicious, 0 safe.
    pub fn label(&self) -> u8 {
        match self {
            Self::Malicious => 1,
            Self::Safe => 0,
        }
    }
}

/// A report body: `{"shouldBe": "malicious"|"safe", "reason": "…"}`. The
/// reason is trimmed and must be 10 to 1,000 characters.
pub fn validate_report(body: &Value) -> Result<(ShouldBe, String), &'static str> {
    let should_be = body
        .get("shouldBe")
        .and_then(Value::as_str)
        .and_then(ShouldBe::parse)
        .ok_or("send shouldBe: \"malicious\" or \"safe\"")?;
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or("send a reason")?;
    if !REASON_CHARS.contains(&reason.chars().count()) {
        return Err("the reason must be 10 to 1,000 characters");
    }
    Ok((should_be, reason.to_string()))
}

#[derive(Debug)]
pub enum ReportError {
    /// This account already reported this scan.
    AlreadyReported,
    Db(sqlx::Error),
}

/// Open reports this account has filed.
pub async fn open_report_count(pool: &PgPool, reporter: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM verdict_reports WHERE reporter_id = $1 AND status = 'open'",
    )
    .bind(reporter)
    .fetch_one(pool)
    .await
}

/// Files a report. Returns its id.
pub async fn insert_report(
    pool: &PgPool,
    submission: Uuid,
    reporter: Uuid,
    scan_owner: Uuid,
    team: Option<Uuid>,
    should_be: ShouldBe,
    reason: &str,
) -> Result<Uuid, ReportError> {
    sqlx::query_scalar(
        r#"INSERT INTO verdict_reports
               (submission_id, reporter_id, scan_owner_id, organization_id, should_be, reason)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id"#,
    )
    .bind(submission)
    .bind(reporter)
    .bind(scan_owner)
    .bind(team)
    .bind(should_be.as_str())
    .bind(reason)
    .fetch_one(pool)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
            ReportError::AlreadyReported
        }
        _ => ReportError::Db(e),
    })
}

/// May a confirmed report on a new scan become a training example?
/// Signed-out scans never; team scans by the team's setting; others by the
/// account's. Any doubt (a failed lookup) means no.
pub async fn may_train(pool: &PgPool, submitter: Uuid, team: Option<Uuid>) -> bool {
    if submitter.is_nil() {
        return false;
    }
    let found: Result<Option<bool>, sqlx::Error> = match team {
        Some(t) => {
            sqlx::query_scalar("SELECT train_on_files FROM organizations WHERE id = $1")
                .bind(t)
                .fetch_optional(pool)
                .await
        }
        None => {
            sqlx::query_scalar("SELECT train_on_files FROM users WHERE id = $1")
                .bind(submitter)
                .fetch_optional(pool)
                .await
        }
    };
    match found {
        Ok(v) => v.unwrap_or(false),
        Err(e) => {
            tracing::warn!("could not read the training setting; not training: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_report_needs_a_direction_and_a_reason_of_10_to_1000_chars() {
        assert!(validate_report(&json!({"shouldBe": "malicious", "reason": "short"})).is_err());
        assert!(
            validate_report(&json!({"shouldBe": "bad", "reason": "long enough reason"})).is_err()
        );
        assert!(validate_report(&json!({"reason": "long enough reason"})).is_err());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": "é".repeat(1000)})).is_ok());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": "x".repeat(1001)})).is_err());
        assert!(validate_report(&json!({"shouldBe": "safe", "reason": 42})).is_err());
        let (s, r) =
            validate_report(&json!({"shouldBe": "safe", "reason": "  our own installer  "}))
                .unwrap();
        assert_eq!((s.as_str(), r.as_str()), ("safe", "our own installer"));
        assert_eq!(
            (ShouldBe::Malicious.label(), ShouldBe::Safe.label()),
            (1, 0)
        );
        assert_eq!(ShouldBe::parse("malicious"), Some(ShouldBe::Malicious));
    }

    /// Against a real database; runs only when API_GATEWAY_DATABASE_URL is
    /// set, and removes what it adds.
    #[tokio::test]
    async fn reports_are_limited_and_unique() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            eprintln!("skipping: API_GATEWAY_DATABASE_URL not set");
            return;
        };
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let bob = Uuid::new_v4();
        let name = format!("rep-{}", &bob.to_string()[..8]);
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, 'x', NOW(), NOW())",
        )
        .bind(bob)
        .bind(&name)
        .bind(format!("{name}@example.com"))
        .execute(&db)
        .await
        .unwrap();
        let mut scans = Vec::new();
        for i in 0..MAX_OPEN_REPORTS {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO submissions (id, submitter_id, submission_type, analysis_status, file_hash) \
                 VALUES ($1, $2, 'file', 'completed', $3)",
            )
            .bind(id)
            .bind(bob)
            .bind(format!("{name}-{i}"))
            .execute(&db)
            .await
            .unwrap();
            insert_report(
                &db,
                id,
                bob,
                bob,
                None,
                ShouldBe::Safe,
                "a reason long enough",
            )
            .await
            .unwrap();
            scans.push(id);
        }
        assert_eq!(open_report_count(&db, bob).await.unwrap(), MAX_OPEN_REPORTS);
        let again = insert_report(
            &db,
            scans[0],
            bob,
            bob,
            None,
            ShouldBe::Safe,
            "a reason long enough",
        )
        .await;
        assert!(matches!(again, Err(ReportError::AlreadyReported)));

        sqlx::query("DELETE FROM submissions WHERE submitter_id = $1")
            .bind(bob)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(open_report_count(&db, bob).await.unwrap(), 0);
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(bob)
            .execute(&db)
            .await
            .unwrap();
    }
}
