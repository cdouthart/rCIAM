-- Tenant-level RFC 8707 Resource definitions and client access policies
CREATE TABLE IF NOT EXISTS resources (
    id             UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    identifier     TEXT NOT NULL,
    name           TEXT NOT NULL,
    description    TEXT NOT NULL DEFAULT '',
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    allowed_scopes TEXT NOT NULL DEFAULT '',
    token_ttl_secs BIGINT NULL,
    token_contract TEXT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_resources_tenant_identifier
    ON resources (tenant_id, identifier);

CREATE INDEX IF NOT EXISTS idx_resources_tenant
    ON resources (tenant_id);

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS resource_policy JSONB NOT NULL DEFAULT '{"mode":"inherit_tenant_default","rules":[]}'::jsonb;

ALTER TABLE user_consents
    ADD COLUMN IF NOT EXISTS granted_resources TEXT[] NOT NULL DEFAULT '{}';

