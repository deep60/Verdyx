//! Billing routes ([`crate::services::billing`]):
//!
//! - `GET /billing/config`: whether checkout is open, for the pricing page
//! - `POST /billing/webhook`: Stripe's events, checked by signature
//! - `GET /orgs/{id}/billing`: the team's subscription, for any member
//! - `POST /orgs/{id}/billing/checkout`: a Checkout page for the Team plan
//! - `POST /orgs/{id}/billing/portal`: Stripe's billing portal
//!
//! Buying and managing take an owner or admin, signed in themselves (not a
//! team API key).

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::organization::member_role;
use crate::handlers::sso::site_url;
use crate::middleware::auth::Claims;
use crate::services::audit;
use crate::services::billing::{self, BillingError, Config, Interval};
use crate::AppState;

type ApiError = (StatusCode, Json<Value>);
type ApiResult<T> = Result<T, ApiError>;

fn err(status: StatusCode, message: &str) -> ApiError {
    (
        status,
        Json(json!({ "error": message, "status": status.as_u16() })),
    )
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!("billing query failed: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
}

fn billing_err(e: BillingError) -> ApiError {
    match e {
        BillingError::NotFound => err(StatusCode::NOT_FOUND, "team not found"),
        BillingError::Db(e) => db_err(e),
        BillingError::Stripe(e) => {
            tracing::error!("billing: {e}");
            err(
                StatusCode::BAD_GATEWAY,
                "the payment provider didn't answer as expected; try again in a minute",
            )
        }
    }
}

fn config() -> ApiResult<Config> {
    Config::from_env().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "online payment isn't available yet; contact us to change plans",
        )
    })
}

/// An owner or admin of the team, in their own session.
async fn require_manager(state: &AppState, org_id: Uuid, claims: &Claims) -> ApiResult<()> {
    if claims.org_id.is_some() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "billing can't be changed with an API key; sign in to verdyx.dev",
        ));
    }
    match member_role(state.db.pool(), org_id, claims.sub)
        .await
        .map_err(db_err)?
        .as_deref()
    {
        Some("owner" | "admin") => Ok(()),
        Some(_) => Err(err(
            StatusCode::FORBIDDEN,
            "only the team's owners and admins can manage billing",
        )),
        None => Err(err(StatusCode::NOT_FOUND, "team not found")),
    }
}

/// `GET /billing/config`: no sign-in.
pub async fn public_config() -> Json<Value> {
    let c = Config::from_env();
    Json(json!({
        "enabled": c.is_some(),
        "intervals": c.as_ref().map(Config::intervals).unwrap_or_default(),
        "trialDays": c.as_ref().map_or(0, |c| c.trial_days),
    }))
}

/// `GET /orgs/{id}/billing`: any member.
pub async fn team_billing(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let pool = state.db.pool();
    let role = member_role(pool, org_id, claims.sub)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    let c = Config::from_env();
    let mut v = billing::team_billing(pool, org_id, c.as_ref())
        .await
        .map_err(db_err)?;
    if v.is_null() {
        return Err(err(StatusCode::NOT_FOUND, "team not found"));
    }
    v["canManage"] = json!(claims.org_id.is_none() && matches!(role.as_str(), "owner" | "admin"));
    Ok(Json(v))
}

#[derive(Debug, Deserialize)]
pub struct CheckoutBody {
    pub interval: String,
}

/// `POST /orgs/{id}/billing/checkout` `{ "interval": "month" | "year" }`:
/// returns `{ "url" }`, Stripe's Checkout page.
pub async fn checkout(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
    Json(body): Json<CheckoutBody>,
) -> ApiResult<Json<Value>> {
    let c = config()?;
    require_manager(&state, org_id, &claims).await?;
    let interval = Interval::parse(body.interval.trim())
        .filter(|i| c.price(*i).is_some())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "choose monthly or yearly"))?;
    let pool = state.db.pool();
    let (plan, status): (String, Option<String>) =
        sqlx::query_as("SELECT plan, billing_status FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "team not found"))?;
    if plan == "enterprise" {
        return Err(err(
            StatusCode::CONFLICT,
            "this team is on Enterprise; contact us to change it",
        ));
    }
    if status.as_deref().is_some_and(billing::grants_team) {
        return Err(err(
            StatusCode::CONFLICT,
            "this team already has a subscription; use Manage billing to change it",
        ));
    }
    let url = billing::start_checkout(&c, pool, org_id, interval, &claims.email, &site_url())
        .await
        .map_err(billing_err)?;
    audit::Event::by(&claims, "billing.checkout_started")
        .team(org_id)
        .target("team", org_id)
        .detail("interval", interval.as_str())
        .record(pool)
        .await;
    Ok(Json(json!({ "url": url })))
}

/// `POST /orgs/{id}/billing/portal`: returns `{ "url" }`, Stripe's portal.
pub async fn portal(
    State(state): State<AppState>,
    claims: Claims,
    Path(org_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let c = config()?;
    require_manager(&state, org_id, &claims).await?;
    let customer: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(state.db.pool())
            .await
            .map_err(db_err)?
            .flatten();
    let customer = customer.ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "this team hasn't paid through Verdyx's checkout",
        )
    })?;
    let back = format!("{}/teams?team={org_id}", site_url());
    let url = billing::portal(&c, &customer, &back)
        .await
        .map_err(|e| billing_err(e.into()))?;
    Ok(Json(json!({ "url": url })))
}

/// `POST /billing/webhook`: Stripe's events. 400 for a bad signature;
/// 500 when handling failed, so Stripe retries.
pub async fn webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let c = config()?;
    let signature = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Err(why) = billing::check_webhook(&c, signature, &body) {
        tracing::warn!("billing: rejected a webhook: {why}");
        return Err(err(StatusCode::BAD_REQUEST, "bad signature"));
    }
    let event: Value =
        serde_json::from_slice(&body).map_err(|_| err(StatusCode::BAD_REQUEST, "not JSON"))?;
    let (Some(id), Some(kind)) = (event["id"].as_str(), event["type"].as_str()) else {
        return Err(err(StatusCode::BAD_REQUEST, "not an event"));
    };
    let Some(subscription) = billing::subscription_in_event(&event) else {
        return Ok(StatusCode::OK);
    };
    let pool = state.db.pool();
    if !billing::first_time(pool, id, kind).await.map_err(db_err)? {
        return Ok(StatusCode::OK);
    }
    if let Err(e) = billing::sync_subscription(&c, pool, &subscription).await {
        billing::forget(pool, id).await;
        return Err(billing_err(e));
    }
    Ok(StatusCode::OK)
}
