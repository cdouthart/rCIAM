-- B2B Organizations & Email-Domain Home-Realm Discovery (Phase 2, Item 6)

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS organization_mode TEXT NOT NULL DEFAULT 'disabled'
    CHECK (organization_mode IN ('disabled', 'optional', 'required'));

CREATE TABLE IF NOT EXISTS organizations (
    id                UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug              TEXT NOT NULL,
    display_name      TEXT NOT NULL,
    verified_domains  TEXT[] NOT NULL DEFAULT '{}',
    branding_override JSONB,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_organizations_tenant_enabled
    ON organizations (tenant_id, created_at DESC)
    WHERE enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_organizations_tenant_created
    ON organizations (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_organizations_verified_domains
    ON organizations USING GIN (verified_domains);

CREATE TABLE IF NOT EXISTS organization_members (
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    roles           TEXT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_organization_members_tenant_user
    ON organization_members (tenant_id, user_id);

CREATE INDEX IF NOT EXISTS idx_organization_members_tenant_org
    ON organization_members (tenant_id, organization_id);

CREATE TABLE IF NOT EXISTS organization_idps (
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    idp_id          UUID NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    auto_redirect   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, idp_id)
);

CREATE INDEX IF NOT EXISTS idx_organization_idps_tenant_org
    ON organization_idps (tenant_id, organization_id);

CREATE INDEX IF NOT EXISTS idx_organization_idps_idp
    ON organization_idps (idp_id);

CREATE TABLE IF NOT EXISTS organization_invitations (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE,
    roles           TEXT[] NOT NULL DEFAULT '{}',
    invited_by      TEXT,
    expires_at      TIMESTAMPTZ NOT NULL,
    accepted_at     TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_organization_invitations_org_created
    ON organization_invitations (organization_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_org_invitations_tenant_email_pending
    ON organization_invitations (tenant_id, lower(email))
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

ALTER TABLE auth_flow_sessions
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL;

ALTER TABLE authorization_codes
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL;

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL;

ALTER TABLE pushed_authorization_requests
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL;
