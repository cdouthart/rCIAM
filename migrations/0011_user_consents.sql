-- Interactive OAuth user consent support and client consent_required flag
ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS consent_required BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS user_consents (
    id             UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id        UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id      TEXT NOT NULL,
    granted_scopes TEXT NOT NULL DEFAULT '',
    decision       TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, user_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_user_consents_tenant_user_client
    ON user_consents (tenant_id, user_id, client_id);

