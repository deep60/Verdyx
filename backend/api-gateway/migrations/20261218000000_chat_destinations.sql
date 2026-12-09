-- Slack and Microsoft Teams destinations, which may belong to a team.
-- A team destination (organization_id set) gets every event whose data names
-- that team (shared::webhooks::ENQUEUE_SQL); only chat kinds may have one.

ALTER TABLE webhooks DROP CONSTRAINT IF EXISTS webhooks_kind_check;
ALTER TABLE webhooks
    ADD CONSTRAINT webhooks_kind_check
    CHECK (kind IN ('webhook', 'splunk', 'sentinel', 'slack', 'teams'));

ALTER TABLE webhooks
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'webhooks_team_kind_check') THEN
        ALTER TABLE webhooks
            ADD CONSTRAINT webhooks_team_kind_check
            CHECK (organization_id IS NULL OR kind IN ('slack', 'teams'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_webhooks_org
    ON webhooks(organization_id) WHERE organization_id IS NOT NULL;
