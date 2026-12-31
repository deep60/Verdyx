-- Reporters' addresses no longer go in the audit log: it can't be edited, so
-- they outlived the scans. Clear any already there. The log's no-update rule
-- is lifted for this one statement, inside the migration's transaction.
ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update;
UPDATE audit_events
SET details = (details - 'reportedBy') || '{"reported": true}'
WHERE action = 'scan.created' AND details ? 'reportedBy';
ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update;

-- Deleting scans checks for a bounty on the same file or link, on any contract.
CREATE INDEX IF NOT EXISTS idx_chain_bounties_key ON chain_bounties (artifact_key);
