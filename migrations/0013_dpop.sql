-- RFC 9449 OAuth 2.0 Demonstrating Proof of Possession (DPoP)
ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS dpop_bound_access_tokens BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE authorization_codes
    ADD COLUMN IF NOT EXISTS dpop_jkt TEXT;

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS dpop_jkt TEXT;

CREATE TABLE IF NOT EXISTS dpop_jti_replay (
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    jti        TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, jti)
);

CREATE INDEX IF NOT EXISTS idx_dpop_jti_replay_expires_at ON dpop_jti_replay (expires_at);

