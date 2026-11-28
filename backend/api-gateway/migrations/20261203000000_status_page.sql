-- The public status page (services/status.rs): every minute the gateway
-- checks each part of Verdyx and adds the result to that day's totals, so 90
-- days of history is a few hundred rows. Incidents are written by Verdyx
-- administrators.

CREATE TABLE IF NOT EXISTS status_daily (
    component TEXT NOT NULL,
    day DATE NOT NULL,
    checks INTEGER NOT NULL DEFAULT 0,
    -- Checks that found the component down (confirmed by a second failure).
    failures INTEGER NOT NULL DEFAULT 0,
    -- The first check that day: on the first day, uptime counts from here.
    first_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (component, day)
);

CREATE TABLE IF NOT EXISTS status_components (
    component TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('operational', 'outage')),
    since TIMESTAMPTZ NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS status_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL,
    impact TEXT NOT NULL CHECK (impact IN ('minor', 'major', 'maintenance')),
    status TEXT NOT NULL
        CHECK (status IN ('scheduled', 'investigating', 'identified', 'monitoring', 'resolved')),
    components TEXT[] NOT NULL DEFAULT '{}',
    starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_status_incidents_open
    ON status_incidents (starts_at DESC) WHERE status <> 'resolved';
CREATE INDEX IF NOT EXISTS idx_status_incidents_resolved
    ON status_incidents (resolved_at DESC) WHERE status = 'resolved';

CREATE TABLE IF NOT EXISTS status_incident_updates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES status_incidents (id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_status_incident_updates
    ON status_incident_updates (incident_id, created_at);
