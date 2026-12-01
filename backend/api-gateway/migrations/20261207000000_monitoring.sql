-- Monitoring: scheduled findings scans of verified assets. See
-- docs/design/monitoring.md.

ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS monitor_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS monitor_interval_hours INT NOT NULL DEFAULT 24
        CHECK (monitor_interval_hours IN (24, 168)),
    -- Scheduled runs are made in this person's name and alert their webhooks.
    ADD COLUMN IF NOT EXISTS monitor_enabled_by UUID,
    ADD COLUMN IF NOT EXISTS monitor_next_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS monitor_last_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS monitor_last_scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS monitor_last_error TEXT,
    -- Failed runs in a row, for the hourly retries.
    ADD COLUMN IF NOT EXISTS monitor_failures INT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_assets_monitor_due
    ON assets (monitor_next_at) WHERE monitor_enabled;
