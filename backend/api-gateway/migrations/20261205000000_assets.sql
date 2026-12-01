-- Assets: domains a person or team has proved they control. See
-- docs/design/assets.md.
--
-- Like findings, an asset belongs to a person (organization_id NULL) or a
-- team, and owner_id is whichever of the two owns it.

CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    created_by UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    -- The registrable domain, lower case.
    domain VARCHAR(255) NOT NULL,
    -- Published in DNS or a file to prove control.
    token VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'verified', 'lapsed')),
    -- How it was last verified: 'dns' or 'http'.
    method VARCHAR(8) CHECK (method IN ('dns', 'http')),
    -- The last time the proof was found.
    verified_at TIMESTAMPTZ,
    last_checked_at TIMESTAMPTZ,
    -- 'found', 'missing' or 'inconclusive'.
    last_check_result VARCHAR(16),
    last_check_detail VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_assets_owner ON assets (owner_id, domain);
CREATE INDEX IF NOT EXISTS idx_assets_recheck ON assets (last_checked_at) WHERE status = 'verified';
