-- Milestone 2: Per-tenant OAuth/OIDC clients and signing keys
CREATE TABLE IF NOT EXISTS clients (
    id             TEXT NOT NULL,
    tenant_id      UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL,
    auth_method    TEXT NOT NULL,
    secret_hash    TEXT,
    jwks           JSONB,
    jwks_uri       TEXT,
    redirect_uris  TEXT[] NOT NULL DEFAULT '{}',
    allowed_grants JSONB NOT NULL,
    allowed_scopes TEXT NOT NULL DEFAULT '',
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS signing_keys (
    id                TEXT NOT NULL,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    algorithm         TEXT NOT NULL,
    status            TEXT NOT NULL,
    public_jwk        JSONB NOT NULL,
    private_pkcs8_pem TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    retires_at        TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_signing_keys_tenant_status ON signing_keys (tenant_id, status);

