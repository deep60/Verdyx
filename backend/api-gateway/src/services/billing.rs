//! Billing with Stripe.
//!
//! A team's owner or an admin buys the **Team** plan through Stripe
//! Checkout, monthly or yearly, with a free trial the first time. Stripe
//! keeps the card, charges it and emails receipts; people change their card,
//! switch between monthly and yearly, or cancel in Stripe's billing portal.
//!
//! Verdyx never trusts what a webhook says about a subscription: it uses the
//! event only to learn *which* subscription changed, then reads that
//! subscription from Stripe and copies its state to the team
//! ([`sync_subscription`]). Events can arrive late, twice or out of order and
//! the result is the same.
//!
//! Plans follow the subscription:
//! - trialing, active, or past due (Stripe is still retrying the card) →
//!   **Team**;
//! - anything else (canceled, unpaid, paused, never paid) → **Free**.
//!
//! A team an administrator moved to **Enterprise** is never changed by
//! Stripe. Enterprise is sold by contract and invoiced.
//!
//! Billing is off unless `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` and
//! at least one Team price are set; the routes then answer 503 and the
//! website shows "Contact us" instead of a checkout.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;
use uuid::Uuid;

use crate::services::audit;

/// How old a webhook's signature may be, as Stripe's own libraries allow.
pub const SIGNATURE_TOLERANCE_SECS: i64 = 300;

pub const DEFAULT_TRIAL_DAYS: u32 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interval {
    Month,
    Year,
}

impl Interval {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "month" | "monthly" => Some(Self::Month),
            "year" | "yearly" => Some(Self::Year),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Month => "month",
            Self::Year => "year",
        }
    }
}

/// Stripe settings, from the environment.
#[derive(Clone)]
pub struct Config {
    api_key: String,
    webhook_key: String,
    pub price_month: Option<String>,
    pub price_year: Option<String>,
    pub trial_days: u32,
    pub api_base: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("price_month", &self.price_month)
            .field("price_year", &self.price_year)
            .field("trial_days", &self.trial_days)
            .finish_non_exhaustive()
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl Config {
    pub fn from_env() -> Option<Self> {
        let c = Config {
            api_key: env("STRIPE_SECRET_KEY")?,
            webhook_key: env("STRIPE_WEBHOOK_SECRET")?,
            price_month: env("STRIPE_PRICE_TEAM_MONTHLY"),
            price_year: env("STRIPE_PRICE_TEAM_YEARLY"),
            trial_days: env("BILLING_TRIAL_DAYS")
                .and_then(|v| v.parse().ok())
                .filter(|d: &u32| *d <= 90)
                .unwrap_or(DEFAULT_TRIAL_DAYS),
            api_base: env("STRIPE_API_BASE")
                .unwrap_or_else(|| "https://api.stripe.com".to_string())
                .trim_end_matches('/')
                .to_string(),
        };
        (c.price_month.is_some() || c.price_year.is_some()).then_some(c)
    }

    pub fn price(&self, interval: Interval) -> Option<&str> {
        match interval {
            Interval::Month => self.price_month.as_deref(),
            Interval::Year => self.price_year.as_deref(),
        }
    }

    /// Which interval a Stripe price is, if it's one of ours.
    pub fn interval_of(&self, price: &str) -> Option<Interval> {
        if self.price_month.as_deref() == Some(price) {
            Some(Interval::Month)
        } else if self.price_year.as_deref() == Some(price) {
            Some(Interval::Year)
        } else {
            None
        }
    }

    pub fn intervals(&self) -> Vec<&'static str> {
        [Interval::Month, Interval::Year]
            .into_iter()
            .filter(|i| self.price(*i).is_some())
            .map(Interval::as_str)
            .collect()
    }
}

// ─── Webhook signatures ──────────────────────────────────────────────

/// Checks a `Stripe-Signature` header (`t=…,v1=…[,v1=…]`) against the raw
/// body: an HMAC-SHA256 of `"{t}.{body}"` with the endpoint's signing key,
/// made within the tolerance of `now`.
pub fn verify_signature(
    header: &str,
    body: &[u8],
    signing_key: &str,
    now: i64,
) -> Result<(), &'static str> {
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<Vec<u8>> = Vec::new();
    for part in header.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        match k {
            "t" => timestamp = v.parse().ok(),
            "v1" => {
                if let Ok(sig) = hex::decode(v) {
                    signatures.push(sig);
                }
            }
            _ => {}
        }
    }
    let t = timestamp.ok_or("no timestamp in the signature")?;
    if signatures.is_empty() {
        return Err("no v1 signature");
    }
    if (now - t).abs() > SIGNATURE_TOLERANCE_SECS {
        return Err("the signature is too old");
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, signing_key.as_bytes());
    let mut signed = Vec::with_capacity(body.len() + 12);
    signed.extend_from_slice(t.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    if signatures
        .iter()
        .any(|s| ring::hmac::verify(&key, &signed, s).is_ok())
    {
        Ok(())
    } else {
        Err("the signature doesn't match")
    }
}

pub fn check_webhook(c: &Config, header: &str, body: &[u8]) -> Result<(), &'static str> {
    verify_signature(header, body, &c.webhook_key, Utc::now().timestamp())
}

// ─── Stripe's API ────────────────────────────────────────────────────

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_default()
    })
}

#[derive(Debug)]
pub struct StripeError(pub String);

impl std::fmt::Display for StripeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

async fn call(
    c: &Config,
    method: reqwest::Method,
    path: &str,
    form: &[(String, String)],
) -> Result<Value, StripeError> {
    let mut req = client()
        .request(method.clone(), format!("{}{}", c.api_base, path))
        .basic_auth(&c.api_key, None::<&str>);
    if method != reqwest::Method::GET {
        req = req.form(form);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| StripeError(format!("Stripe didn't answer: {e}")))?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .map_err(|e| StripeError(format!("Stripe's answer wasn't JSON: {e}")))?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(StripeError(format!(
            "Stripe answered {status}: {}",
            body["error"]["message"].as_str().unwrap_or("no message")
        )))
    }
}

fn kv(k: &str, v: impl ToString) -> (String, String) {
    (k.to_string(), v.to_string())
}

/// A Stripe customer for the team, made the first time it's needed.
async fn customer_for(
    c: &Config,
    pool: &sqlx::PgPool,
    org_id: Uuid,
    team_name: &str,
    email: &str,
) -> Result<String, BillingError> {
    let existing: Option<Option<String>> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    match existing {
        None => return Err(BillingError::NotFound),
        Some(Some(id)) => return Ok(id),
        Some(None) => {}
    }
    let mut form = vec![
        kv("name", team_name),
        kv("metadata[org_id]", org_id),
        kv("description", format!("Verdyx team {team_name}")),
    ];
    if !email.is_empty() {
        form.push(kv("email", email));
    }
    let customer = call(c, reqwest::Method::POST, "/v1/customers", &form).await?;
    let id = customer["id"]
        .as_str()
        .ok_or_else(|| StripeError("Stripe returned no customer id".into()))?
        .to_string();
    // Two clicks at once must not leave two customers: keep the first.
    let kept: String = sqlx::query_scalar(
        "UPDATE organizations SET stripe_customer_id = COALESCE(stripe_customer_id, $2)
         WHERE id = $1 RETURNING stripe_customer_id",
    )
    .bind(org_id)
    .bind(&id)
    .fetch_one(pool)
    .await?;
    Ok(kept)
}

#[derive(Debug)]
pub enum BillingError {
    NotFound,
    Db(sqlx::Error),
    Stripe(StripeError),
}

impl From<sqlx::Error> for BillingError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl From<StripeError> for BillingError {
    fn from(e: StripeError) -> Self {
        Self::Stripe(e)
    }
}

/// What Checkout is asked for, kept apart so it can be tested.
pub fn checkout_form(
    customer: &str,
    org_id: Uuid,
    price: &str,
    trial_days: Option<u32>,
    site: &str,
) -> Vec<(String, String)> {
    let back = format!("{site}/teams?team={org_id}");
    let mut form = vec![
        kv("mode", "subscription"),
        kv("customer", customer),
        kv("client_reference_id", org_id),
        kv("line_items[0][price]", price),
        kv("line_items[0][quantity]", 1),
        kv("success_url", format!("{back}&billing=success")),
        kv("cancel_url", format!("{back}&billing=canceled")),
        kv("allow_promotion_codes", "true"),
        kv("billing_address_collection", "auto"),
        kv("payment_method_collection", "always"),
        kv("customer_update[name]", "auto"),
        kv("customer_update[address]", "auto"),
        kv("metadata[org_id]", org_id),
        kv("subscription_data[metadata][org_id]", org_id),
    ];
    if let Some(days) = trial_days.filter(|d| *d > 0) {
        form.push(kv("subscription_data[trial_period_days]", days));
        // A trial that ends without a card on file (it was removed) cancels
        // rather than running on unpaid.
        form.push(kv(
            "subscription_data[trial_settings][end_behavior][missing_payment_method]",
            "cancel",
        ));
    }
    form
}

/// A Checkout page for the Team plan. The team gets a trial if it never
/// had one.
pub async fn start_checkout(
    c: &Config,
    pool: &sqlx::PgPool,
    org_id: Uuid,
    interval: Interval,
    email: &str,
    site: &str,
) -> Result<String, BillingError> {
    let price = c
        .price(interval)
        .ok_or_else(|| StripeError(format!("no {} price is set", interval.as_str())))?
        .to_string();
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT name, billing_trial_used FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    let (name, trial_used) = row.ok_or(BillingError::NotFound)?;
    let customer = customer_for(c, pool, org_id, &name, email).await?;
    let trial = (!trial_used).then_some(c.trial_days);
    let session = call(
        c,
        reqwest::Method::POST,
        "/v1/checkout/sessions",
        &checkout_form(&customer, org_id, &price, trial, site),
    )
    .await?;
    session["url"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| StripeError("Stripe returned no checkout URL".into()).into())
}

/// Stripe's billing portal for the team's customer: card, invoices,
/// monthly or yearly, cancel.
pub async fn portal(c: &Config, customer: &str, return_url: &str) -> Result<String, StripeError> {
    let session = call(
        c,
        reqwest::Method::POST,
        "/v1/billing_portal/sessions",
        &[kv("customer", customer), kv("return_url", return_url)],
    )
    .await?;
    session["url"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| StripeError("Stripe returned no portal URL".into()))
}

/// Ends a subscription now, without a refund. For a team that's being
/// deleted with its owner's account.
pub async fn cancel_now(c: &Config, subscription: &str) -> Result<(), StripeError> {
    call(
        c,
        reqwest::Method::DELETE,
        &format!("/v1/subscriptions/{subscription}"),
        &[],
    )
    .await
    .map(|_| ())
}

// ─── Keeping the team in step with Stripe ───────────────────────────

/// A subscription's state, as Verdyx keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct SubState {
    pub id: String,
    pub customer: String,
    pub org_id: Option<Uuid>,
    pub status: String,
    pub price: Option<String>,
    pub interval: Option<String>,
    pub period_end: Option<DateTime<Utc>>,
    pub trial_end: Option<DateTime<Utc>>,
    pub cancel_at_period_end: bool,
}

fn ts(v: &Value) -> Option<DateTime<Utc>> {
    v.as_i64().and_then(|s| Utc.timestamp_opt(s, 0).single())
}

/// Reads a Stripe subscription object. `current_period_end` moved from the
/// subscription to its items in newer API versions; either is read.
pub fn parse_subscription(v: &Value) -> Option<SubState> {
    let item = &v["items"]["data"][0];
    let customer = match &v["customer"] {
        Value::String(s) => s.clone(),
        o => o["id"].as_str()?.to_string(),
    };
    Some(SubState {
        id: v["id"].as_str()?.to_string(),
        customer,
        org_id: v["metadata"]["org_id"]
            .as_str()
            .and_then(|s| s.parse().ok()),
        status: v["status"].as_str()?.to_string(),
        price: item["price"]["id"].as_str().map(str::to_string),
        interval: item["price"]["recurring"]["interval"]
            .as_str()
            .map(str::to_string),
        period_end: ts(&v["current_period_end"]).or_else(|| ts(&item["current_period_end"])),
        trial_end: ts(&v["trial_end"]),
        cancel_at_period_end: v["cancel_at_period_end"].as_bool().unwrap_or(false)
            || !v["cancel_at"].is_null(),
    })
}

/// Whether a subscription in this state gives the team the Team plan.
/// Past due keeps it while Stripe retries the card; Stripe then cancels
/// or marks it unpaid, and the team goes back to Free.
pub fn grants_team(status: &str) -> bool {
    matches!(status, "trialing" | "active" | "past_due")
}

/// The plan a team should be on after a subscription change.
/// Enterprise is set by an administrator and stays.
pub fn next_plan(current: &str, status: &str) -> &'static str {
    match (current, grants_team(status)) {
        ("enterprise", _) => "enterprise",
        (_, true) => "team",
        ("team", false) => "free",
        _ => "free",
    }
}

/// The subscription ids a webhook event points at.
pub fn subscription_in_event(event: &Value) -> Option<String> {
    let obj = &event["data"]["object"];
    match event["type"].as_str()? {
        "checkout.session.completed" | "checkout.session.async_payment_succeeded" => {
            obj["subscription"].as_str().map(str::to_string)
        }
        t if t.starts_with("customer.subscription.") => obj["id"].as_str().map(str::to_string),
        _ => None,
    }
}

/// Fetches the subscription from Stripe and applies it to its team.
pub async fn sync_subscription(
    c: &Config,
    pool: &sqlx::PgPool,
    subscription: &str,
) -> Result<(), BillingError> {
    let v = call(
        c,
        reqwest::Method::GET,
        &format!("/v1/subscriptions/{subscription}"),
        &[],
    )
    .await?;
    let sub = parse_subscription(&v)
        .ok_or_else(|| StripeError("couldn't read the subscription".into()))?;
    apply(c, pool, &sub).await
}

/// Copies a subscription's state to its team and sets the plan.
pub async fn apply(c: &Config, pool: &sqlx::PgPool, sub: &SubState) -> Result<(), BillingError> {
    if let Some(price) = &sub.price {
        if c.interval_of(price).is_none() {
            // Not a Team price (an Enterprise invoice, say): not ours to act on.
            tracing::info!(subscription = %sub.id, "billing: ignoring a subscription to another price");
            return Ok(());
        }
    }
    let mut tx = pool.begin().await?;
    // The team is the one this customer belongs to; the metadata is only a
    // fallback for a customer we haven't stored yet.
    let row: Option<(Uuid, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, plan, stripe_subscription_id, billing_status
             FROM organizations
             WHERE stripe_customer_id = $1 OR (stripe_customer_id IS NULL AND id = $2)
             ORDER BY (stripe_customer_id = $1) DESC NULLS LAST
             LIMIT 1 FOR UPDATE",
    )
    .bind(&sub.customer)
    .bind(sub.org_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((org_id, plan, current_sub, current_status)) = row else {
        tracing::warn!(subscription = %sub.id, "billing: no team for this subscription");
        return Ok(());
    };
    // A team has one subscription that counts. An old one ending doesn't
    // undo a newer one that's still paying.
    if let Some(cur) = current_sub.as_deref() {
        if cur != sub.id && current_status.as_deref().is_some_and(grants_team) {
            tracing::info!(subscription = %sub.id, team = %org_id, "billing: ignoring an older subscription");
            return Ok(());
        }
    }
    let new_plan = next_plan(&plan, &sub.status);
    sqlx::query(
        "UPDATE organizations SET
            stripe_customer_id = COALESCE(stripe_customer_id, $2),
            stripe_subscription_id = $3,
            billing_status = $4,
            billing_interval = $5,
            billing_period_end = $6,
            billing_trial_end = $7,
            billing_cancel_at_period_end = $8,
            billing_trial_used = billing_trial_used OR $7 IS NOT NULL,
            billing_updated_at = NOW(),
            plan = $9,
            plan_changed_at = CASE WHEN plan <> $9 THEN NOW() ELSE plan_changed_at END
         WHERE id = $1",
    )
    .bind(org_id)
    .bind(&sub.customer)
    .bind(&sub.id)
    .bind(&sub.status)
    .bind(&sub.interval)
    .bind(sub.period_end)
    .bind(sub.trial_end)
    .bind(sub.cancel_at_period_end)
    .bind(new_plan)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if current_status.as_deref() != Some(sub.status.as_str()) || plan != new_plan {
        audit::Event::system("billing.subscription_changed")
            .team(org_id)
            .target("team", org_id)
            .detail("status", sub.status.clone())
            .detail("from", plan)
            .detail("plan", new_plan)
            .record(pool)
            .await;
    }
    Ok(())
}

/// Records an event's id; false if it was already handled.
pub async fn first_time(pool: &sqlx::PgPool, id: &str, kind: &str) -> Result<bool, sqlx::Error> {
    let r =
        sqlx::query("INSERT INTO stripe_events (id, type) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(kind)
            .execute(pool)
            .await?;
    Ok(r.rows_affected() == 1)
}

/// Forgets an event so Stripe's retry is handled, when handling it failed.
pub async fn forget(pool: &sqlx::PgPool, id: &str) {
    if let Err(e) = sqlx::query("DELETE FROM stripe_events WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
    {
        tracing::error!("billing: couldn't forget event {id}: {e}");
    }
}

/// A team's billing, for its members.
pub async fn team_billing(
    pool: &sqlx::PgPool,
    org_id: Uuid,
    c: Option<&Config>,
) -> Result<Value, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
        bool,
    )> = sqlx::query_as(
        "SELECT plan, stripe_customer_id, billing_status, billing_interval, billing_period_end,
                billing_trial_end, billing_cancel_at_period_end, billing_trial_used
         FROM organizations WHERE id = $1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    let Some((plan, customer, status, interval, period_end, trial_end, cancel, trial_used)) = row
    else {
        return Ok(Value::Null);
    };
    Ok(json!({
        "enabled": c.is_some(),
        "intervals": c.map(Config::intervals).unwrap_or_default(),
        "trialDays": if trial_used { 0 } else { c.map_or(0, |c| c.trial_days) },
        "plan": plan,
        "status": status,
        "interval": interval,
        "periodEnd": period_end,
        "trialEnd": trial_end,
        "cancelAtPeriodEnd": cancel,
        "hasCustomer": customer.is_some(),
        // Paid through Stripe now, so checkout would be a second subscription.
        "subscribed": status.as_deref().is_some_and(grants_team),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(key: &str, t: i64, body: &[u8]) -> String {
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes());
        let mut msg = format!("{t}.").into_bytes();
        msg.extend_from_slice(body);
        hex::encode(ring::hmac::sign(&k, &msg).as_ref())
    }

    #[test]
    fn webhooks_must_be_signed_recently_with_our_key() {
        let key = "whsec_test";
        let body = br#"{"id":"evt_1"}"#;
        let now = 1_800_000_000;
        let good = sign(key, now, body);
        let ok = |h: &str, b: &[u8], at: i64| verify_signature(h, b, key, at);

        assert!(ok(&format!("t={now},v1={good}"), body, now).is_ok());
        // Several v1 signatures (a key being rolled): any one may match.
        assert!(ok(&format!("t={now},v1=00ff,v1={good},v0=abc"), body, now + 10).is_ok());
        // Another key, another body, or a stale one.
        let other = sign("whsec_other", now, body);
        assert!(ok(&format!("t={now},v1={other}"), body, now).is_err());
        assert!(ok(&format!("t={now},v1={good}"), br#"{"id":"evt_2"}"#, now).is_err());
        assert!(ok(
            &format!("t={now},v1={good}"),
            body,
            now + SIGNATURE_TOLERANCE_SECS + 1
        )
        .is_err());
        // The timestamp is part of what's signed.
        assert!(ok(&format!("t={},v1={good}", now + 1), body, now).is_err());
        // Malformed.
        assert!(ok("", body, now).is_err());
        assert!(ok(&format!("v1={good}"), body, now).is_err());
        assert!(ok(&format!("t={now}"), body, now).is_err());
    }

    #[test]
    fn the_plan_follows_the_subscription() {
        for s in ["trialing", "active", "past_due"] {
            assert_eq!(next_plan("free", s), "team", "{s}");
            assert_eq!(next_plan("team", s), "team", "{s}");
        }
        for s in [
            "canceled",
            "unpaid",
            "incomplete",
            "incomplete_expired",
            "paused",
        ] {
            assert_eq!(next_plan("team", s), "free", "{s}");
            assert_eq!(next_plan("free", s), "free", "{s}");
        }
        // Enterprise is by contract; Stripe never moves it.
        assert_eq!(next_plan("enterprise", "canceled"), "enterprise");
        assert_eq!(next_plan("enterprise", "active"), "enterprise");
    }

    #[test]
    fn subscriptions_are_read_from_old_and_new_api_versions() {
        let org = Uuid::new_v4();
        let old = json!({
            "id": "sub_1", "customer": "cus_1", "status": "trialing",
            "metadata": { "org_id": org.to_string() },
            "current_period_end": 1_800_000_000, "trial_end": 1_800_000_000,
            "cancel_at_period_end": false, "cancel_at": null,
            "items": { "data": [{ "price": { "id": "price_m", "recurring": { "interval": "month" } } }] }
        });
        let s = parse_subscription(&old).unwrap();
        assert_eq!(
            (s.id.as_str(), s.customer.as_str(), s.org_id),
            ("sub_1", "cus_1", Some(org))
        );
        assert_eq!(s.interval.as_deref(), Some("month"));
        assert_eq!(s.period_end.unwrap().timestamp(), 1_800_000_000);
        assert!(!s.cancel_at_period_end);

        // Newer: the period is on the item, the customer may be expanded,
        // and a scheduled cancel shows as cancel_at.
        let new = json!({
            "id": "sub_2", "customer": { "id": "cus_2" }, "status": "active",
            "metadata": {}, "trial_end": null, "cancel_at_period_end": false,
            "cancel_at": 1_800_000_500,
            "items": { "data": [{ "current_period_end": 1_800_000_500,
                "price": { "id": "price_y", "recurring": { "interval": "year" } } }] }
        });
        let s = parse_subscription(&new).unwrap();
        assert_eq!((s.customer.as_str(), s.org_id), ("cus_2", None));
        assert_eq!(s.period_end.unwrap().timestamp(), 1_800_000_500);
        assert!(s.trial_end.is_none() && s.cancel_at_period_end);
        assert!(parse_subscription(&json!({ "id": "sub_3" })).is_none());
    }

    #[test]
    fn events_point_at_their_subscription() {
        let ev = |t: &str, obj: Value| json!({ "type": t, "data": { "object": obj } });
        assert_eq!(
            subscription_in_event(&ev(
                "checkout.session.completed",
                json!({ "subscription": "sub_1" })
            )),
            Some("sub_1".into())
        );
        assert_eq!(
            subscription_in_event(&ev(
                "customer.subscription.deleted",
                json!({ "id": "sub_2" })
            )),
            Some("sub_2".into())
        );
        // A one-off payment's checkout has no subscription; invoices aren't read.
        assert_eq!(
            subscription_in_event(&ev(
                "checkout.session.completed",
                json!({ "subscription": null })
            )),
            None
        );
        assert_eq!(
            subscription_in_event(&ev("invoice.paid", json!({ "id": "in_1" }))),
            None
        );
    }

    #[test]
    fn checkout_asks_for_a_card_and_a_trial_only_the_first_time() {
        let org = Uuid::new_v4();
        let has =
            |f: &[(String, String)], k: &str, v: &str| f.iter().any(|(a, b)| a == k && b == v);
        let f = checkout_form("cus_1", org, "price_m", Some(14), "https://verdyx.dev");
        assert!(has(&f, "mode", "subscription"));
        assert!(has(&f, "payment_method_collection", "always"));
        assert!(has(&f, "subscription_data[trial_period_days]", "14"));
        assert!(has(
            &f,
            "subscription_data[metadata][org_id]",
            &org.to_string()
        ));
        assert!(has(
            &f,
            "success_url",
            &format!("https://verdyx.dev/teams?team={org}&billing=success")
        ));
        let again = checkout_form("cus_1", org, "price_m", None, "https://verdyx.dev");
        assert!(!again.iter().any(|(k, _)| k.contains("trial")));
    }

    #[test]
    fn prices_name_their_interval() {
        let c = Config {
            api_key: "k".into(),
            webhook_key: "w".into(),
            price_month: Some("price_m".into()),
            price_year: None,
            trial_days: 14,
            api_base: "http://localhost".into(),
        };
        assert_eq!(c.interval_of("price_m"), Some(Interval::Month));
        assert_eq!(c.interval_of("price_enterprise"), None);
        assert_eq!(c.intervals(), vec!["month"]);
        assert!(c.price(Interval::Year).is_none());
        // Keys never reach the logs.
        assert!(!format!("{c:?}").contains("\"k\""));
        assert_eq!(Interval::parse("yearly"), Some(Interval::Year));
        assert_eq!(Interval::parse("weekly"), None);
    }

    /// Against a real database; runs only when API_GATEWAY_DATABASE_URL is
    /// set, and removes what it adds.
    #[tokio::test]
    async fn subscriptions_set_the_team_plan_in_the_database() {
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
        let c = Config {
            api_key: "k".into(),
            webhook_key: "w".into(),
            price_month: Some("price_m".into()),
            price_year: Some("price_y".into()),
            trial_days: 14,
            api_base: "http://127.0.0.1:9".into(),
        };
        let (team, other, owner) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let cus = format!("cus_{}", team.simple());
        let other_cus = format!("cus_{}", other.simple());
        for (t, customer) in [(team, None), (other, Some(other_cus.clone()))] {
            sqlx::query("INSERT INTO organizations (id, name, created_by, stripe_customer_id) VALUES ($1, 'Acme', $2, $3)")
                .bind(t)
                .bind(owner)
                .bind(customer)
                .execute(&db)
                .await
                .unwrap();
        }
        let state = |id: &str, customer: &str, status: &str| SubState {
            id: id.into(),
            customer: customer.into(),
            org_id: Some(team),
            status: status.into(),
            price: Some("price_m".into()),
            interval: Some("month".into()),
            period_end: Some(Utc::now()),
            trial_end: (status == "trialing").then(Utc::now),
            cancel_at_period_end: false,
        };
        let row = |t: Uuid| {
            let db = db.clone();
            async move {
                sqlx::query_as::<_, (String, Option<String>, Option<String>, Option<String>, bool)>(
                    "SELECT plan, stripe_customer_id, stripe_subscription_id, billing_status, billing_trial_used
                     FROM organizations WHERE id = $1",
                )
                .bind(t)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };

        // Someone else's customer can't claim another team through metadata.
        let mut hijack = state("sub_x", &other_cus, "active");
        hijack.org_id = Some(team);
        apply(&c, &db, &hijack).await.unwrap();
        assert_eq!(row(team).await.0, "free");
        assert_eq!(row(other).await.0, "team");

        // A trial: Team, and the trial is used up. The customer is stored
        // from the metadata on first sight.
        apply(&c, &db, &state("sub_1", &cus, "trialing"))
            .await
            .unwrap();
        let r = row(team).await;
        assert_eq!(
            (r.0.as_str(), r.1.as_deref(), r.3.as_deref(), r.4),
            ("team", Some(cus.as_str()), Some("trialing"), true)
        );

        // A subscription to some other price (an invoice) is left alone.
        let mut foreign = state("sub_9", &cus, "canceled");
        foreign.price = Some("price_enterprise".into());
        apply(&c, &db, &foreign).await.unwrap();
        assert_eq!(row(team).await.2.as_deref(), Some("sub_1"));

        // An old, ended subscription doesn't undo the current one.
        apply(&c, &db, &state("sub_0", &cus, "canceled"))
            .await
            .unwrap();
        assert_eq!(
            (row(team).await.0.as_str(), row(team).await.2),
            ("team", Some("sub_1".into()))
        );

        // Past due keeps Team; cancelled goes back to Free, trial still used.
        apply(&c, &db, &state("sub_1", &cus, "past_due"))
            .await
            .unwrap();
        assert_eq!(row(team).await.0, "team");
        apply(&c, &db, &state("sub_1", &cus, "canceled"))
            .await
            .unwrap();
        let r = row(team).await;
        assert_eq!(
            (r.0.as_str(), r.3.as_deref(), r.4),
            ("free", Some("canceled"), true)
        );
        let b = team_billing(&db, team, Some(&c)).await.unwrap();
        assert_eq!(
            (b["trialDays"].as_i64(), b["subscribed"].as_bool()),
            (Some(0), Some(false))
        );

        // Enterprise, set by an administrator, isn't Stripe's to change.
        sqlx::query("UPDATE organizations SET plan = 'enterprise' WHERE id = $1")
            .bind(team)
            .execute(&db)
            .await
            .unwrap();
        apply(&c, &db, &state("sub_2", &cus, "active"))
            .await
            .unwrap();
        apply(&c, &db, &state("sub_2", &cus, "canceled"))
            .await
            .unwrap();
        assert_eq!(row(team).await.0, "enterprise");

        // Each event is handled once.
        let ev = format!("evt_{}", team.simple());
        assert!(first_time(&db, &ev, "customer.subscription.updated")
            .await
            .unwrap());
        assert!(!first_time(&db, &ev, "customer.subscription.updated")
            .await
            .unwrap());
        forget(&db, &ev).await;
        assert!(first_time(&db, &ev, "customer.subscription.updated")
            .await
            .unwrap());

        sqlx::query("DELETE FROM stripe_events WHERE id = $1")
            .bind(&ev)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
            .bind(vec![team, other])
            .execute(&db)
            .await
            .unwrap();
    }
}
