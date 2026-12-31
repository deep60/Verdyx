//! `PUT /orgs/{id}/two-factor`: owners and admins require two-factor sign-in
//! for the team, or stop. How it's enforced: `services::team_lock`.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::organization::{can_manage, member_role};
use crate::middleware::auth::Claims;
use crate::services::{audit, mailer::Mailer, team_lock};
use crate::AppState;

type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("team two-factor query failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

#[derive(Deserialize)]
pub struct Body {
    pub required: bool,
}

pub async fn set(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
    Json(body): Json<Body>,
) -> Result<Json<Value>, ApiError> {
    let pool = state.db.pool();
    match member_role(pool, org_id, &claims).await.map_err(db_err)? {
        Some(role) if can_manage(&role) => {}
        Some(_) => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "only owners and admins can do this",
            ))
        }
        None => return Err(err(StatusCode::NOT_FOUND, "team not found")),
    }
    // Whoever turns it on must meet it, so a team always has someone who can
    // turn it off again.
    if body.required
        && !team_lock::meets(pool, claims.sub, claims.sso_team, org_id)
            .await
            .map_err(db_err)?
    {
        return Err(err(
            StatusCode::CONFLICT,
            "set up two-factor sign-in on your own account first",
        ));
    }
    let changed: Option<String> = sqlx::query_scalar(
        "UPDATE organizations SET require_two_factor = $2, updated_at = NOW(),
                require_two_factor_since = CASE WHEN $2 THEN NOW() END
         WHERE id = $1 AND require_two_factor <> $2 RETURNING name",
    )
    .bind(org_id)
    .bind(body.required)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    if let Some(team) = changed {
        audit::Event::by(&claims, "team.two_factor_changed")
            .team(org_id)
            .detail("required", body.required)
            .record(pool)
            .await;
        if body.required {
            let without = without_two_factor(pool, org_id, claims.sub)
                .await
                .unwrap_or_else(|e| {
                    tracing::error!("couldn't look up who to email: {e}");
                    Vec::new()
                });
            tokio::spawn(tell(team, without));
        }
    }
    Ok(Json(json!({ "requireTwoFactor": body.required })))
}

/// Addresses of the team's other members without two-factor.
async fn without_two_factor(
    pool: &PgPool,
    org_id: Uuid,
    actor: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT u.email FROM organization_members m JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1 AND m.user_id <> $2 AND NOT u.two_factor
           AND u.is_active IS NOT FALSE ORDER BY u.email",
    )
    .bind(org_id)
    .bind(actor)
    .fetch_all(pool)
    .await
}

fn message(team: &str) -> (String, String) {
    // A team's name is chosen by its owner: keep it on one line, and don't let
    // it carry a link into an email from us.
    let mut line = String::new();
    let mut chars = team.chars().peekable();
    while let Some(c) = chars.next() {
        line.push(if c.is_control() || c == '/' { ' ' } else { c });
        if c == '.' && chars.peek().is_some_and(|n| n.is_alphanumeric()) {
            line.push(' ');
        }
    }
    let team = line;
    (
        format!("{team} now requires two-factor sign-in"),
        format!(
            "Your team \"{team}\" on Verdyx now requires two-factor sign-in, and your account \
             doesn't have it yet.\n\n\
             You can still sign in and use your own account, but the team stays locked for you \
             until you set it up. It takes a few minutes and an authenticator app:\n\n\
             {}/profile#account\n\n\
             If you only use Google or GitHub to sign in, set a password first with \"Forgot \
             password?\" on the sign-in page. If your team has its own single sign-on, signing \
             in with it is enough.\n",
            crate::handlers::sso::site_url()
        ),
    )
}

async fn tell(team: String, to: Vec<String>) {
    let Some(mailer) = Mailer::from_env() else {
        return;
    };
    let (subject, body) = message(&team);
    for address in to {
        if let Err(e) = mailer.send_text(&address, &subject, body.clone()).await {
            tracing::warn!("team two-factor email not sent: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_email_cant_carry_a_link_or_a_header() {
        let (subject, body) = message("x\r\nBcc: a@b.example https://evil.example/n");
        assert!(!subject.contains(['\r', '\n']));
        assert!(!subject.contains("://") && !body.contains("evil.example"));
        assert!(message("Acme Inc.").0.starts_with("Acme Inc. now"));
        assert!(body.contains("/profile#account"));
    }
}
