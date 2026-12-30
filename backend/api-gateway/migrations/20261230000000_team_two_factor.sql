-- A team can require two-factor sign-in. Members who don't have it stay in the
-- team but can't see or do anything there until they set it up.
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS require_two_factor BOOLEAN NOT NULL DEFAULT FALSE;
-- When the rule was turned on: alerts set up before then keep arriving.
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS require_two_factor_since TIMESTAMPTZ;

-- The gateway's copy of whether the account has two-factor on. user-service
-- owns it; the gateway updates it at every change, sign-in and site visit.
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor BOOLEAN NOT NULL DEFAULT FALSE;
-- When it was last being turned off, so a slower, older answer from
-- user-service can't switch the copy back on.
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_off_at TIMESTAMPTZ;

-- A key made while signed in through a team's SSO counts as that sign-in.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS sso_organization_id UUID
    REFERENCES organizations(id) ON DELETE SET NULL;

-- People who turned two-factor on before this column existed: the audit log
-- records every change since the feature began.
UPDATE users u SET two_factor = TRUE
FROM (
    SELECT DISTINCT ON (COALESCE(subject_user_id, actor_id))
           COALESCE(subject_user_id, actor_id) AS person, action
    FROM audit_events
    WHERE action IN ('account.two_factor_enabled', 'account.two_factor_disabled', 'account.two_factor_reset')
    ORDER BY COALESCE(subject_user_id, actor_id), id DESC
) last
WHERE u.id = last.person AND last.action = 'account.two_factor_enabled';
