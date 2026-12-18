-- Initial schema for rCIAM

-- ============================================================================
-- Tenants, Clients, Keys, and Resources
-- ============================================================================

CREATE TABLE IF NOT EXISTS tenants (
    id           UUID PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    issuer       TEXT NOT NULL UNIQUE,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    settings     JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants (slug);
CREATE INDEX IF NOT EXISTS idx_tenants_issuer ON tenants (issuer);

CREATE TABLE IF NOT EXISTS clients (
    id                       TEXT NOT NULL,
    tenant_id                UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name                     TEXT NOT NULL,
    kind                     TEXT NOT NULL,
    auth_method              TEXT NOT NULL,
    secret_hash              TEXT,
    jwks                     JSONB,
    jwks_uri                 TEXT,
    redirect_uris            TEXT[] NOT NULL DEFAULT '{}',
    allowed_grants           JSONB NOT NULL,
    allowed_scopes           TEXT NOT NULL DEFAULT '',
    allowed_resources        TEXT[] NOT NULL DEFAULT '{}',
    resource_policy          JSONB NOT NULL DEFAULT '{"mode":"inherit_tenant_default","rules":[]}'::jsonb,
    consent_required         BOOLEAN NOT NULL DEFAULT TRUE,
    obo_policy               JSONB NOT NULL DEFAULT '{}'::jsonb,
    dpop_bound_access_tokens BOOLEAN NOT NULL DEFAULT FALSE,
    token_contract           TEXT NULL,
    auth_flow_slug           TEXT,
    software_id              TEXT,
    client_secret_expires_at TIMESTAMPTZ,
    enabled                  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at               TIMESTAMPTZ NOT NULL,
    updated_at               TIMESTAMPTZ NOT NULL,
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

CREATE TABLE IF NOT EXISTS encryption_keys (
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

CREATE INDEX IF NOT EXISTS idx_encryption_keys_tenant_status ON encryption_keys (tenant_id, status);

CREATE TABLE IF NOT EXISTS resources (
    id             UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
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

-- ============================================================================
-- Users, Groups, Consents, MFA, and Passkeys
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
    id             UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    email          TEXT NOT NULL,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    display_name   TEXT,
    password_hash  TEXT,
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb,
    tags           JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, email)
);

CREATE TABLE IF NOT EXISTS groups (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS user_groups (
    tenant_id UUID NOT NULL,
    user_id   UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id  UUID NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, user_id, group_id)
);

CREATE TABLE IF NOT EXISTS user_consents (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id           UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id         TEXT NOT NULL,
    granted_scopes    TEXT NOT NULL DEFAULT '',
    granted_resources TEXT[] NOT NULL DEFAULT '{}',
    decision          TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, user_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_user_consents_tenant_user_client
    ON user_consents (tenant_id, user_id, client_id);

CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email       TEXT NOT NULL,
    token_hash  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_verification_tokens_hash
    ON email_verification_tokens (tenant_id, token_hash);
CREATE INDEX IF NOT EXISTS idx_email_verification_tokens_user
    ON email_verification_tokens (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS user_totp (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id       UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    secret_base32 TEXT NOT NULL,
    verified      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS email_otp_challenges (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS mfa_pending_sessions (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    methods    JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mfa_pending_sessions_expires_at
    ON mfa_pending_sessions (expires_at);

CREATE TABLE IF NOT EXISTS user_passkeys (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id       UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL,
    label         TEXT NOT NULL,
    passkey_json  JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, credential_id)
);

CREATE TABLE IF NOT EXISTS webauthn_ceremonies (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id    UUID,
    kind       TEXT NOT NULL,
    state_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webauthn_ceremonies_expires_at
    ON webauthn_ceremonies (expires_at);

-- ============================================================================
-- Sessions, Tokens, Codes, PAR, and DPoP
-- ============================================================================

CREATE TABLE IF NOT EXISTS sessions (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id           UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    amr               TEXT[] NOT NULL DEFAULT '{}',
    acr               TEXT,
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    last_activity_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    upstream_idp_slug TEXT,
    upstream_subject  TEXT,
    upstream_sid      TEXT,
    upstream_id_token TEXT,
    created_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user ON sessions (tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant_active
    ON sessions (tenant_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_upstream_sid
    ON sessions (tenant_id, upstream_idp_slug, upstream_sid)
    WHERE upstream_idp_slug IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_upstream_sub
    ON sessions (tenant_id, upstream_idp_slug, upstream_subject)
    WHERE upstream_idp_slug IS NOT NULL;

CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash      TEXT PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id      TEXT NOT NULL,
    user_id        UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id     UUID REFERENCES sessions (id) ON DELETE SET NULL,
    redirect_uri   TEXT NOT NULL,
    scope          TEXT NOT NULL,
    code_challenge TEXT,
    nonce          TEXT,
    dpop_jkt       TEXT,
    resources      TEXT[] NOT NULL DEFAULT '{}',
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authorization_codes_expires_at
    ON authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id         UUID PRIMARY KEY,
    family_id  UUID NOT NULL,
    parent_id  UUID,
    token_hash TEXT NOT NULL,
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id  TEXT NOT NULL,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id UUID REFERENCES sessions (id) ON DELETE SET NULL,
    scope      TEXT NOT NULL,
    dpop_jkt   TEXT,
    resources  TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_tokens_hash ON refresh_tokens (tenant_id, token_hash);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens (tenant_id, family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session ON refresh_tokens (tenant_id, session_id);

CREATE TABLE IF NOT EXISTS device_codes (
    id               UUID PRIMARY KEY,
    device_code_hash TEXT NOT NULL,
    user_code        TEXT NOT NULL,
    tenant_id        UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    scope            TEXT NOT NULL,
    resources        TEXT[] NOT NULL DEFAULT '{}',
    status           TEXT NOT NULL,
    user_id          UUID REFERENCES users (id) ON DELETE CASCADE,
    session_id       UUID REFERENCES sessions (id) ON DELETE SET NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    last_polled_at   TIMESTAMPTZ,
    interval_secs    BIGINT NOT NULL DEFAULT 5,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_device_codes_hash ON device_codes (tenant_id, device_code_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes (tenant_id, user_code);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires_at ON device_codes (expires_at);

CREATE TABLE IF NOT EXISTS pushed_authorization_requests (
    request_uri_hash TEXT PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    redirect_uri     TEXT NOT NULL,
    scope            TEXT NOT NULL,
    state            TEXT,
    nonce            TEXT,
    code_challenge   TEXT,
    dpop_jkt         TEXT,
    resources        TEXT[] NOT NULL DEFAULT '{}',
    prompt           TEXT,
    extra_params     JSONB NOT NULL DEFAULT '{}',
    expires_at       TIMESTAMPTZ NOT NULL,
    consumed_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_par_tenant_expires
    ON pushed_authorization_requests (tenant_id, expires_at);

CREATE TABLE IF NOT EXISTS dpop_jti_replay (
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    jti        TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, jti)
);

CREATE INDEX IF NOT EXISTS idx_dpop_jti_replay_expires_at ON dpop_jti_replay (expires_at);

-- ============================================================================
-- Authentication Flows and External Federation
-- ============================================================================

CREATE TABLE IF NOT EXISTS identity_providers (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug              TEXT NOT NULL,
    display_name      TEXT NOT NULL,
    protocol          TEXT NOT NULL,
    config_json       JSONB NOT NULL,
    attribute_mapping JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags              JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS auth_flows (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug         TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description  TEXT,
    acr_value    TEXT,
    root         JSONB NOT NULL,
    is_builtin   BOOLEAN NOT NULL DEFAULT FALSE,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_auth_flows_tenant
    ON auth_flows (tenant_id, slug);

-- Note: flow_id has no foreign key to auth_flows because built-in flows use
-- deterministic synthetic UUIDs and are not necessarily persisted in auth_flows.
CREATE TABLE IF NOT EXISTS auth_flow_sessions (
    id                       UUID PRIMARY KEY,
    tenant_id                UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    flow_id                  UUID NOT NULL,
    flow_slug                TEXT NOT NULL,
    user_id                  UUID REFERENCES users (id) ON DELETE CASCADE,
    current_node_id          TEXT,
    completed_nodes          TEXT[] NOT NULL DEFAULT '{}',
    amr                      TEXT[] NOT NULL DEFAULT '{}',
    acr                      TEXT,
    required_tags            JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_id                TEXT,
    return_to                TEXT,
    federation_idp_slug      TEXT,
    federation_session_index TEXT,
    federation_raw_id_token  TEXT,
    custom_data              JSONB NOT NULL DEFAULT '{}'::jsonb,
    access_token_claims      JSONB NOT NULL DEFAULT '{}'::jsonb,
    id_token_claims          JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at               TIMESTAMPTZ NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_flow_sessions_tenant
    ON auth_flow_sessions (tenant_id, id);
CREATE INDEX IF NOT EXISTS idx_auth_flow_sessions_expires_at
    ON auth_flow_sessions (expires_at);

CREATE TABLE IF NOT EXISTS federation_auth_states (
    state           TEXT NOT NULL,
    tenant_id       UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_slug        TEXT NOT NULL,
    nonce           TEXT,
    code_verifier   TEXT,
    return_to       TEXT,
    flow_session_id UUID REFERENCES auth_flow_sessions (id) ON DELETE SET NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, state)
);

CREATE INDEX IF NOT EXISTS idx_federation_auth_states_expires_at
    ON federation_auth_states (expires_at);

-- ============================================================================
-- Background Jobs, Global Scopes, and Token Contracts
-- ============================================================================

CREATE TABLE IF NOT EXISTS background_jobs (
    id         UUID PRIMARY KEY,
    job_type   TEXT NOT NULL,
    tenant_id  UUID REFERENCES tenants (id) ON DELETE CASCADE,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    status     TEXT NOT NULL DEFAULT 'pending',
    run_after  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at  TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_background_jobs_due ON background_jobs (status, run_after);

CREATE TABLE IF NOT EXISTS global_scopes (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    standard    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO global_scopes (name, description, standard) VALUES
    ('openid', 'OIDC subject identifier', TRUE),
    ('profile', 'Basic user profile claims', TRUE),
    ('email', 'Email address and verification status', TRUE),
    ('address', 'Postal address claims', TRUE),
    ('phone', 'Phone number and verification status', TRUE),
    ('offline_access', 'Issue rotating refresh tokens', TRUE),
    ('rciam:admin', 'Full administrative API and console access', FALSE)
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS token_contracts (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug         TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    extends      TEXT NULL,
    claims       JSONB NOT NULL DEFAULT '[]'::jsonb,
    version      BIGINT NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_token_contracts_scope_slug
    ON token_contracts (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), slug);
CREATE INDEX IF NOT EXISTS idx_token_contracts_tenant
    ON token_contracts (tenant_id);

INSERT INTO token_contracts (id, tenant_id, slug, display_name, extends, claims, version)
VALUES
    (
        '00000000-0000-0000-0000-000000000001'::uuid,
        NULL,
        'default-access-token',
        'Default Access Token Contract',
        NULL,
        '[
            {"name": "tenant_slug", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "tenant.slug"}},
            {"name": "email", "target": "both", "claim_type": "string", "required": false, "required_scope": "email", "source": {"kind": "path", "value": "user.email"}},
            {"name": "email_verified", "target": "both", "claim_type": "bool", "required": false, "required_scope": "email", "source": {"kind": "path", "value": "user.email_verified"}},
            {"name": "name", "target": "both", "claim_type": "string", "required": false, "required_scope": "profile", "source": {"kind": "path", "value": "user.display_name"}}
        ]'::jsonb,
        1
    ),
    (
        '00000000-0000-0000-0000-000000000002'::uuid,
        NULL,
        'm2m-service',
        'Machine-to-Machine Service Contract',
        NULL,
        '[
            {"name": "tenant_slug", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "tenant.slug"}},
            {"name": "client_kind", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "client.kind"}}
        ]'::jsonb,
        1
    )
ON CONFLICT DO NOTHING;
