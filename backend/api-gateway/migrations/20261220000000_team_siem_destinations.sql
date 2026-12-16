-- Teams can own webhook, Splunk and Sentinel destinations too, not only Slack
-- and Teams channels (for the team's audit log and scan events).
ALTER TABLE webhooks DROP CONSTRAINT IF EXISTS webhooks_team_kind_check;
