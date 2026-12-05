-- Asset relationships: what a domain is made of, as findings scans see it.
-- See docs/design/asset-relationships.md.
--
-- An entity is one thing (a host, an IP address, a provider, …) and exists
-- once per owner however many scans or domains see it. A relationship links
-- two entities within one root domain and remembers when it was first and
-- last seen, which check saw it and, once a complete check stops seeing it,
-- when it ended.

CREATE TABLE IF NOT EXISTS asset_entities (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    kind VARCHAR(16) NOT NULL CHECK (kind IN (
        'domain', 'host', 'ip', 'provider', 'external_host', 'ca', 'software'
    )),
    -- The canonical identity: lower-case host or domain, the address, the
    -- provider id, the CA name, the software id.
    name VARCHAR(512) NOT NULL,
    -- What people read: "AWS CloudFront", "Let's Encrypt", "nginx".
    label VARCHAR(512) NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_id, kind, name)
);

CREATE TABLE IF NOT EXISTS asset_relationships (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    root_domain VARCHAR(255) NOT NULL,
    source_id UUID NOT NULL REFERENCES asset_entities(id) ON DELETE CASCADE,
    type VARCHAR(32) NOT NULL CHECK (type IN (
        'has_subdomain', 'resolves_to', 'aliases', 'hosted_on',
        'loads_script_from', 'sends_mail_via', 'certificate_from', 'runs'
    )),
    target_id UUID NOT NULL REFERENCES asset_entities(id) ON DELETE CASCADE,
    confidence VARCHAR(8) NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    -- The check that saw it.
    source VARCHAR(16) NOT NULL CHECK (source IN (
        'subdomains', 'dns', 'javascript', 'email', 'tls', 'cve'
    )),
    -- A little of what was seen: the CNAME, the SPF include, the version.
    evidence JSONB NOT NULL DEFAULT '{}',
    first_scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    last_scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Set when a complete run of its check no longer saw it.
    ended_at TIMESTAMPTZ,
    UNIQUE (owner_id, root_domain, source_id, type, target_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_rel_domain ON asset_relationships (owner_id, root_domain);
CREATE INDEX IF NOT EXISTS idx_asset_rel_target ON asset_relationships (target_id);

-- New third parties alert like new subdomains do.
ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS new_third_parties BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS new_third_parties JSONB NOT NULL DEFAULT '[]';
