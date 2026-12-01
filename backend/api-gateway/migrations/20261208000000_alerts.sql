-- Alerts: an inbox for monitoring runs that found something, and rules for
-- what counts. See docs/design/alerts.md.

CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES assets(id) ON DELETE SET NULL,
    scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    domain VARCHAR(255) NOT NULL,
    new_subdomains JSONB NOT NULL DEFAULT '[]',
    -- [{id, fingerprint, title, severity, reason: 'new' | 'reopened'}]
    findings JSONB NOT NULL DEFAULT '[]',
    not_compared JSONB NOT NULL DEFAULT '[]',
    top_severity VARCHAR(8) CHECK (top_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    read_at TIMESTAMPTZ,
    read_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_owner ON alerts (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON alerts (owner_id) WHERE read_at IS NULL;

CREATE TABLE IF NOT EXISTS alert_rules (
    owner_id UUID PRIMARY KEY,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    new_subdomains BOOLEAN NOT NULL DEFAULT TRUE,
    new_issues BOOLEAN NOT NULL DEFAULT TRUE,
    reopened BOOLEAN NOT NULL DEFAULT TRUE,
    min_severity VARCHAR(8) NOT NULL DEFAULT 'info'
        CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
