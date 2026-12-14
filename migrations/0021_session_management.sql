-- Session management: inactivity tracking, session-to-token-family linkage for revocation
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ;

UPDATE sessions
SET last_activity_at = created_at
WHERE last_activity_at IS NULL;

ALTER TABLE sessions
    ALTER COLUMN last_activity_at SET NOT NULL,
    ALTER COLUMN last_activity_at SET DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_sessions_tenant_active
    ON sessions (tenant_id, revoked_at, expires_at);

ALTER TABLE authorization_codes
    ADD COLUMN IF NOT EXISTS session_id UUID REFERENCES sessions (id) ON DELETE SET NULL;

ALTER TABLE device_codes
    ADD COLUMN IF NOT EXISTS session_id UUID REFERENCES sessions (id) ON DELETE SET NULL;

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS session_id UUID REFERENCES sessions (id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session
    ON refresh_tokens (tenant_id, session_id);

