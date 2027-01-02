-- ============================================================================
-- Migration 0017: First-class RBAC (roles, permissions, assignments) and
-- per-IdP claim -> group/role mapping for transient federated sessions.
-- Fresh-start schema: no data backfills required.
-- ============================================================================

-- Ensure composite (tenant_id, id) uniqueness on organizations for tenant-scoped FKs
-- (users, groups, and clients already enforce this in earlier migrations).
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'organizations_tenant_id_id_key'
    ) THEN
        ALTER TABLE organizations ADD CONSTRAINT organizations_tenant_id_id_key UNIQUE (tenant_id, id);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS permissions (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    resource_id UUID REFERENCES resources (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_permissions_tenant_global_name
    ON permissions (tenant_id, lower(name)) WHERE resource_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_permissions_tenant_resource_name
    ON permissions (tenant_id, resource_id, lower(name)) WHERE resource_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_permissions_resource
    ON permissions (tenant_id, resource_id);

CREATE TABLE IF NOT EXISTS roles (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id    TEXT,
    name         TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    is_system    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_tenant_name
    ON roles (tenant_id, lower(name)) WHERE client_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_client_name
    ON roles (tenant_id, client_id, lower(name)) WHERE client_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    role_id       UUID NOT NULL,
    permission_id UUID NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, permission_id) REFERENCES permissions (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_perm
    ON role_permissions (tenant_id, permission_id);

CREATE TABLE IF NOT EXISTS user_roles (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id         UUID NOT NULL,
    role_id         UUID NOT NULL,
    organization_id UUID,
    granted_by      TEXT,
    created_at      TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_roles_tenant_wide
    ON user_roles (tenant_id, user_id, role_id) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_roles_org_scoped
    ON user_roles (tenant_id, user_id, role_id, organization_id) WHERE organization_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_user_roles_user
    ON user_roles (tenant_id, user_id, organization_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role
    ON user_roles (tenant_id, role_id);

CREATE TABLE IF NOT EXISTS group_roles (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    group_id        UUID NOT NULL,
    role_id         UUID NOT NULL,
    organization_id UUID,
    granted_by      TEXT,
    created_at      TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_group_roles_tenant_wide
    ON group_roles (tenant_id, group_id, role_id) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_group_roles_org_scoped
    ON group_roles (tenant_id, group_id, role_id, organization_id) WHERE organization_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_group_roles_group
    ON group_roles (tenant_id, group_id, organization_id);

CREATE TABLE IF NOT EXISTS client_roles (
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id  TEXT NOT NULL,
    role_id    UUID NOT NULL,
    granted_by TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, client_id, role_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);

-- Per-IdP claim -> tenant group / RBAC role mapping (transient federated sessions).
ALTER TABLE identity_providers
    ADD COLUMN IF NOT EXISTS rbac_mapping JSONB NOT NULL DEFAULT '{}'::jsonb;
