-- Findings: a security issue Verdyx detected, tracked until a retest shows
-- it's gone. See docs/design/findings.md.
--
-- A finding belongs to a person (organization_id NULL) or a team. owner_id is
-- whichever of the two owns it, so one issue is one finding per owner.

CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    created_by UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    kind VARCHAR(32) NOT NULL CHECK (kind IN ('subdomain_takeover', 'exposed_key')),
    fingerprint VARCHAR(512) NOT NULL,
    root_domain VARCHAR(255) NOT NULL,
    asset VARCHAR(2048) NOT NULL,
    title VARCHAR(300) NOT NULL,
    severity VARCHAR(8) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'new' CHECK (status IN (
        'new', 'confirmed', 'fixed', 'resolved', 'false_positive', 'accepted_risk', 'reopened'
    )),
    -- What was seen when it was last detected.
    evidence JSONB NOT NULL,
    -- What a retest checks again (the subdomain, or the page and key).
    recheck JSONB NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_checked_at TIMESTAMPTZ,
    -- 'present', 'absent' or 'inconclusive'.
    last_check_result VARCHAR(16),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_owner ON findings(owner_id, updated_at DESC);

-- Everything that happened to a finding. actor_id NULL means Verdyx did it.
CREATE TABLE IF NOT EXISTS finding_events (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    actor_id UUID,
    -- 'detected', 'seen_again', 'status' or 'retest'.
    kind VARCHAR(16) NOT NULL,
    from_status VARCHAR(16),
    to_status VARCHAR(16),
    note TEXT,
    evidence JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_finding_events_finding ON finding_events(finding_id, created_at);
