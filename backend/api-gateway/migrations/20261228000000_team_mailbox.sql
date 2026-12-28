-- The hosted phishing mailbox: an address per team that people forward
-- suspicious emails to. Each one becomes a team scan.

CREATE TABLE IF NOT EXISTS team_mailboxes (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    address_key VARCHAR(40) NOT NULL UNIQUE,  -- the part after "report+", lowercased
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    replies BOOLEAN NOT NULL DEFAULT TRUE,    -- answer the reporter with the verdict
    created_by UUID NOT NULL,                 -- who last turned it on; its scans are theirs
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One row per email taken in. Deleting the scan deletes it, and with it the
-- reporter's address.
CREATE TABLE IF NOT EXISTS mailbox_reports (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    submission_id UUID REFERENCES submissions(id) ON DELETE CASCADE, -- null while being saved
    reporter VARCHAR(320) NOT NULL,           -- lowercased
    sender_verified BOOLEAN NOT NULL,         -- SPF, DKIM or DMARC proved the address
    message_id VARCHAR(255),                  -- to thread the reply
    dedupe_key CHAR(64) NOT NULL,             -- mail servers deliver some messages twice
    reply_state VARCHAR(8) NOT NULL DEFAULT 'none'
        CHECK (reply_state IN ('none', 'waiting', 'sent', 'failed')),
    reply_attempts INT NOT NULL DEFAULT 0,
    reply_next_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_mailbox_reports_recent
    ON mailbox_reports(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mailbox_reports_submission ON mailbox_reports(submission_id);
CREATE INDEX IF NOT EXISTS idx_mailbox_reports_waiting
    ON mailbox_reports(reply_next_at) WHERE reply_state = 'waiting';

-- Reported emails are other people's mail. When the person they're saved
-- under leaves the team (removed, left, account deleted, or deprovisioned),
-- they pass to an owner, so nobody keeps reading them from outside.
CREATE OR REPLACE FUNCTION hand_over_mailbox_reports() RETURNS trigger AS $$
DECLARE
    new_owner UUID;
BEGIN
    SELECT user_id INTO new_owner FROM organization_members
    WHERE organization_id = OLD.organization_id AND user_id <> OLD.user_id AND role = 'owner'
    ORDER BY joined_at LIMIT 1;
    IF new_owner IS NOT NULL THEN
        UPDATE submissions s SET submitter_id = new_owner
        FROM mailbox_reports r
        WHERE r.submission_id = s.id AND r.organization_id = OLD.organization_id
          AND s.submitter_id = OLD.user_id;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_hand_over_mailbox_reports ON organization_members;
CREATE TRIGGER trg_hand_over_mailbox_reports
    AFTER DELETE ON organization_members
    FOR EACH ROW EXECUTE FUNCTION hand_over_mailbox_reports();
