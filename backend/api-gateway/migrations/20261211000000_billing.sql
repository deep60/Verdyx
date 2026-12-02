-- Billing with Stripe: a team can buy the Team plan itself. Stripe holds
-- the card and the subscription; Verdyx keeps a copy of the subscription's
-- state, refreshed from Stripe on every webhook, and sets the team's plan
-- from it.

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT,
    ADD COLUMN IF NOT EXISTS stripe_subscription_id TEXT,
    -- Stripe's subscription status: trialing, active, past_due, canceled,
    -- unpaid, incomplete, incomplete_expired or paused.
    ADD COLUMN IF NOT EXISTS billing_status TEXT,
    ADD COLUMN IF NOT EXISTS billing_interval TEXT,
    ADD COLUMN IF NOT EXISTS billing_period_end TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS billing_trial_end TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS billing_cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
    -- A team gets one free trial.
    ADD COLUMN IF NOT EXISTS billing_trial_used BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS billing_updated_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_organizations_stripe_customer
    ON organizations (stripe_customer_id) WHERE stripe_customer_id IS NOT NULL;

-- Stripe sends an event at least once; each is handled once.
CREATE TABLE IF NOT EXISTS stripe_events (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
