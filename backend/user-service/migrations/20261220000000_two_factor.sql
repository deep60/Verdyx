-- Two-factor sign-in: the last accepted code's time step (so a code can't be
-- used twice), and one-time recovery codes stored as SHA-256 hashes.
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_last_step BIGINT;

CREATE TABLE IF NOT EXISTS two_factor_recovery_codes (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

-- A secret left by an unfinished setup is never used.
UPDATE users SET two_factor_secret = NULL WHERE NOT two_factor_enabled;
