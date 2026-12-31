-- Persistent per-user account lockout tracking (Phase 1, Item 2)
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_failed_login_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_users_tenant_locked_until
    ON users (tenant_id, locked_until)
    WHERE locked_until IS NOT NULL;
