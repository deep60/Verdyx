-- Scan history: one row per findings scan, so runs can be compared. See
-- docs/design/scan-history.md.

CREATE TABLE IF NOT EXISTS scan_runs (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    created_by UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    root_domain VARCHAR(255) NOT NULL,
    target_url VARCHAR(2048) NOT NULL,
    scanner_version VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('complete', 'incomplete')),
    -- The checks that didn't finish: 'subdomains', 'javascript'.
    incomplete JSONB NOT NULL DEFAULT '[]',
    detected INT NOT NULL DEFAULT 0,
    new_count INT NOT NULL DEFAULT 0,
    seen_again INT NOT NULL DEFAULT 0,
    reopened INT NOT NULL DEFAULT 0,
    subdomains_total INT NOT NULL DEFAULT 0,
    subdomains_live INT NOT NULL DEFAULT 0,
    -- The subdomain list was cut short, so "no longer seen" can't be trusted.
    subdomains_truncated BOOLEAN NOT NULL DEFAULT FALSE,
    -- What this run saw, to compare with the next: sorted names and
    -- finding fingerprints.
    live_subdomains JSONB NOT NULL DEFAULT '[]',
    fingerprints JSONB NOT NULL DEFAULT '[]',
    started_at TIMESTAMPTZ NOT NULL,
    duration_ms INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_owner ON scan_runs (owner_id, root_domain, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_runs_owner_time ON scan_runs (owner_id, started_at DESC);

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS first_scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS last_scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL;
