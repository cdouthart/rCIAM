-- Protocol replay protection and MFA brute-force/replay hardening (Phase 3: SEC-04, SEC-09).

CREATE TABLE IF NOT EXISTS assertion_jti_replay (
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    scope_key  TEXT NOT NULL,
    jti        TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, scope_key, jti)
);

CREATE INDEX IF NOT EXISTS idx_assertion_jti_replay_expires_at
    ON assertion_jti_replay (expires_at);

ALTER TABLE user_totp
    ADD COLUMN IF NOT EXISTS last_used_step BIGINT;

ALTER TABLE auth_flow_sessions
    ADD COLUMN IF NOT EXISTS failed_attempts INT NOT NULL DEFAULT 0;
