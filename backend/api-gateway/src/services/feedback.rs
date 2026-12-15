//! Analyst feedback: reports of wrong verdicts, the owner's review, and the
//! training examples confirmed reports become. See
//! docs/superpowers/specs/2026-12-15-analyst-feedback-design.md.

use sqlx::PgPool;
use uuid::Uuid;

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
