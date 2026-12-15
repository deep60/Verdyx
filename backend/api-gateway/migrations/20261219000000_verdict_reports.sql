-- Analyst feedback: wrong verdicts become training labels.
--
-- train_on_files (users, organizations): may a confirmed report on a scan
--   saved to this account (or team) become a training example? On unless
--   the account or team turns it off. Only derived features and the link are
--   kept, never the file or the page.
-- submissions.may_train: that choice, recorded when the scan is made, so a
--   later change never reaches back to earlier scans. Existing scans get
--   FALSE: they were made before the privacy page said anything about
--   training. Signed-out scans are always FALSE.
-- verdict_reports: one report per scan per account. Only the site owner
--   confirms or rejects. A confirmed report on a scan that may train keeps
--   its example (a PE feature vector, or the link and its redirects).
--   Deleting the scan or the team removes the report (foreign keys);
--   deleting an account removes the reports it filed and those on its scans
--   (handlers/data.rs).

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS train_on_files BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS train_on_files BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE submissions
    ADD COLUMN IF NOT EXISTS may_train BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS verdict_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    submission_id UUID NOT NULL REFERENCES submissions(id) ON DELETE CASCADE,
    reporter_id UUID NOT NULL,
    scan_owner_id UUID NOT NULL,
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    should_be TEXT NOT NULL CHECK (should_be IN ('malicious', 'safe')),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 1000),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'rejected')),
    example_kind TEXT CHECK (example_kind IN ('pe', 'url', 'none')),
    example JSONB,
    example_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ,
    decided_by UUID,
    UNIQUE (submission_id, reporter_id)
);

CREATE INDEX IF NOT EXISTS idx_verdict_reports_status_created
    ON verdict_reports (status, created_at);
CREATE INDEX IF NOT EXISTS idx_verdict_reports_open_by_reporter
    ON verdict_reports (reporter_id) WHERE status = 'open';
