-- Alert email: per-person settings, and a queue of alerts waiting to be
-- emailed. See docs/design/alert-email.md.

CREATE TABLE IF NOT EXISTS alert_email_settings (
    user_id UUID PRIMARY KEY,
    mode VARCHAR(8) NOT NULL DEFAULT 'daily' CHECK (mode IN ('off', 'instant', 'daily')),
    digest_hour INT NOT NULL DEFAULT 8 CHECK (digest_hour BETWEEN 0 AND 23),
    quiet_start INT CHECK (quiet_start BETWEEN 0 AND 23),
    quiet_end INT CHECK (quiet_end BETWEEN 0 AND 23),
    timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
    last_sent_at TIMESTAMPTZ,
    last_digest_at TIMESTAMPTZ,
    -- Failed sends in a row, and when to try again.
    failures INT NOT NULL DEFAULT 0,
    next_try_at TIMESTAMPTZ,
    last_error TEXT,
    -- Reserved by a gateway while it sends.
    lease_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alert_email_queue (
    user_id UUID NOT NULL,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, alert_id)
);

CREATE INDEX IF NOT EXISTS idx_alert_email_queue_created ON alert_email_queue (created_at);
