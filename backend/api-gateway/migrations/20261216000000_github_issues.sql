-- Findings as GitHub issues. See docs/design/github-issues.md.

-- One per owner: a person (organization_id NULL) or a team.
CREATE TABLE IF NOT EXISTS github_connections (
    owner_id UUID PRIMARY KEY,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    -- owner/name
    repo VARCHAR(140) NOT NULL,
    -- A fine-grained token, sealed with AES-256-GCM (services::siem::CredentialKey).
    token_sealed TEXT NOT NULL,
    min_severity VARCHAR(8) NOT NULL DEFAULT 'high'
        CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    -- When the sync worker may next take it; moved ahead while it runs.
    next_sync_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_sync_at TIMESTAMPTZ,
    last_error TEXT,
    created_by UUID NOT NULL,
    updated_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_github_connections_due
    ON github_connections(next_sync_at) WHERE enabled;

-- The issue Verdyx opened for a finding in a repository.
CREATE TABLE IF NOT EXISTS finding_issues (
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    repo VARCHAR(140) NOT NULL,
    issue_number BIGINT NOT NULL,
    issue_url VARCHAR(512) NOT NULL,
    -- What Verdyx last left it as: 'open' or 'closed'.
    state VARCHAR(8) NOT NULL CHECK (state IN ('open', 'closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (finding_id, repo)
);
