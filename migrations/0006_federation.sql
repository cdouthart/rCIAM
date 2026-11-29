-- Milestone 6: External OIDC & SAML 2.0 Identity Providers and Auth State
CREATE TABLE IF NOT EXISTS identity_providers (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug              TEXT NOT NULL,
    display_name      TEXT NOT NULL,
    protocol          TEXT NOT NULL,
    config_json       JSONB NOT NULL,
    attribute_mapping JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS federation_auth_states (
    state         TEXT NOT NULL,
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_slug      TEXT NOT NULL,
    nonce         TEXT,
    code_verifier TEXT,
    return_to     TEXT,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, state)
);

