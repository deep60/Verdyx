//! Teams that require two-factor sign-in.
//!
//! A member who doesn't meet the rule stays in the team, but the team is
//! *locked* for them: they can't see or do anything there. What meets it:
//! - two-factor on the account, or
//! - a session (or an API key made in one) that came through this team's own
//!   SSO, whose identity provider handles the second factor.
//!
//! Worked out once per request, when the caller is authenticated, and kept in
//! `Claims::locked_teams`. `organization::member_role` answers `None` for a
//! locked team, so it looks like a team they aren't in; queries that read team
//! data without asking for a role leave those teams out themselves. That
//! includes scans the person made and saved to the team: otherwise a stolen
//! password would still reach them.
//!
//! Team API keys belong to the team, not a member, and aren't affected.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Whether `m` (a membership) meets the rule. `$2` is the team whose SSO the
/// session came through, if any.
const MEETS_SQL: &str = r#"(
    EXISTS (SELECT 1 FROM users u WHERE u.id = m.user_id AND u.two_factor)
    OR (m.organization_id IS NOT DISTINCT FROM $2 AND EXISTS (
        SELECT 1 FROM team_sso s WHERE s.organization_id = m.organization_id AND s.enabled)))"#;

/// The person's teams that are locked for this session.
pub async fn locked_teams(
    pool: &PgPool,
    user: Uuid,
    sso_team: Option<Uuid>,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT m.organization_id FROM organization_members m
         JOIN organizations o ON o.id = m.organization_id AND o.require_two_factor
         WHERE m.user_id = $1 AND {MEETS_SQL} IS NOT TRUE"
    ))
    .bind(user)
    .bind(sso_team)
    .fetch_all(pool)
    .await
}

/// Would this session still get into the team if it required two-factor?
pub async fn meets(
    pool: &PgPool,
    user: Uuid,
    sso_team: Option<Uuid>,
    team: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM organization_members m
         WHERE m.user_id = $1 AND m.organization_id = $3 AND {MEETS_SQL})"
    ))
    .bind(user)
    .bind(sso_team)
    .bind(team)
    .fetch_one(pool)
    .await
}

/// Two-factor was just turned on.
pub async fn turned_on(pool: &PgPool, user: Uuid) {
    let done =
        sqlx::query("UPDATE users SET two_factor = TRUE, two_factor_off_at = NULL WHERE id = $1")
            .bind(user)
            .execute(pool)
            .await;
    if let Err(e) = done {
        tracing::error!("couldn't record two-factor for {user}: {e}");
    }
}

/// What the copy said before [`turning_off`].
pub struct Before {
    on: bool,
    at: DateTime<Utc>,
}

/// Locks the person's teams *before* user-service turns two-factor off, so a
/// failure on the way can't leave them open. If user-service refuses, call
/// [`still_on`].
pub async fn turning_off(pool: &PgPool, user: Uuid) -> Result<Option<Before>, sqlx::Error> {
    let row: Option<(bool, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE users u SET two_factor = FALSE, two_factor_off_at = clock_timestamp()
         FROM (SELECT id, two_factor FROM users WHERE id = $1 FOR UPDATE) old
         WHERE u.id = old.id RETURNING old.two_factor, u.two_factor_off_at",
    )
    .bind(user)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(on, at)| Before { on, at }))
}

/// user-service refused to turn it off: put the copy back, unless another
/// attempt has started since.
pub async fn still_on(pool: &PgPool, user: Uuid, before: Option<Before>) {
    let Some(Before { on: true, at }) = before else {
        return;
    };
    let done = sqlx::query(
        "UPDATE users SET two_factor = TRUE, two_factor_off_at = NULL
         WHERE id = $1 AND two_factor_off_at = $2",
    )
    .bind(user)
    .bind(at)
    .execute(pool)
    .await;
    if let Err(e) = done {
        tracing::error!("couldn't record two-factor for {user}: {e}");
    }
}

/// Copies what user-service said at a sign-in or site visit. An "on" is
/// ignored for a minute after it was turned off: it may be older than that.
pub async fn sync(pool: &PgPool, user: Uuid, on: bool) {
    let done = sqlx::query(
        "UPDATE users SET two_factor = $2 WHERE id = $1 AND two_factor <> $2
         AND (NOT $2 OR two_factor_off_at IS NULL
              OR two_factor_off_at < NOW() - INTERVAL '1 minute')",
    )
    .bind(user)
    .bind(on)
    .execute(pool)
    .await;
    if let Err(e) = done {
        tracing::error!("couldn't record two-factor for {user}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_team_is_locked_until_two_factor_or_its_own_sso() {
        let Ok(url) = std::env::var("API_GATEWAY_DATABASE_URL") else {
            return;
        };
        let db = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let (user, strict, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let run = |sql: String| {
            let db = db.clone();
            async move { sqlx::raw_sql(&sql).execute(&db).await.unwrap() }
        };
        run(format!(
            "INSERT INTO users (id, username, email, password_hash) VALUES ('{user}', '{user}', '{user}@t.example', 'x');
             INSERT INTO organizations (id, name, created_by, require_two_factor)
               VALUES ('{strict}', 'S', '{user}', TRUE), ('{other}', 'O', '{user}', FALSE);
             INSERT INTO organization_members (organization_id, user_id, role)
               VALUES ('{strict}', '{user}', 'owner'), ('{other}', '{user}', 'owner');
             INSERT INTO team_sso (organization_id, enabled) VALUES ('{strict}', TRUE), ('{other}', TRUE);"
        ))
        .await;
        let locked = |sso| locked_teams(&db, user, sso);
        assert_eq!(locked(None).await.unwrap(), [strict]);
        assert_eq!(
            locked(Some(other)).await.unwrap(),
            [strict],
            "another team's SSO"
        );
        assert!(locked(Some(strict)).await.unwrap().is_empty());
        assert!(!meets(&db, user, None, other).await.unwrap());
        assert!(meets(&db, user, Some(other), other).await.unwrap());

        // SSO sessions stop counting when the team turns its SSO off.
        run(format!(
            "UPDATE team_sso SET enabled = FALSE WHERE organization_id = '{strict}'"
        ))
        .await;
        assert_eq!(locked(Some(strict)).await.unwrap(), [strict]);

        sync(&db, user, true).await;
        assert!(locked(None).await.unwrap().is_empty());
        assert!(meets(&db, user, None, strict).await.unwrap());
        sync(&db, user, false).await;
        assert_eq!(locked(None).await.unwrap(), [strict]);

        // Turning it off locks first; an older "on" can't undo that.
        turned_on(&db, user).await;
        assert!(locked(None).await.unwrap().is_empty());
        let first = turning_off(&db, user).await.unwrap();
        assert_eq!(locked(None).await.unwrap(), [strict]);
        sync(&db, user, true).await;
        assert_eq!(locked(None).await.unwrap(), [strict], "a stale answer");
        // A refusal puts it back, but not over a later attempt.
        let second = turning_off(&db, user).await.unwrap();
        still_on(&db, user, first).await;
        assert_eq!(locked(None).await.unwrap(), [strict]);
        still_on(&db, user, second).await;
        assert_eq!(locked(None).await.unwrap(), [strict]);
        turned_on(&db, user).await;
        let only = turning_off(&db, user).await.unwrap();
        still_on(&db, user, only).await;
        assert!(locked(None).await.unwrap().is_empty());
        run(format!(
            "DELETE FROM organizations WHERE created_by = '{user}'; DELETE FROM users WHERE id = '{user}'"
        ))
        .await;
    }
}
