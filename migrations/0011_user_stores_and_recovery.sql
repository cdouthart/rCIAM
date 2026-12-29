-- ============================================================================
-- Migration 0011: Pluggable User Stores, Group Provenance, and Account Recovery
-- ============================================================================

CREATE TABLE IF NOT EXISTS user_stores (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug                TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('local_postgres', 'ldap', 'external_postgres')),
    priority            INTEGER NOT NULL DEFAULT 100,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    allow_email_linking BOOLEAN NOT NULL DEFAULT FALSE,
    config_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    secrets_encrypted   TEXT,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_user_stores_tenant_priority
    ON user_stores (tenant_id, enabled, priority, slug);

-- Extend users table with optional username and external user store linkage.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS username TEXT,
    ADD COLUMN IF NOT EXISTS user_store_id UUID REFERENCES user_stores (id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS external_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_tenant_username
    ON users (tenant_id, lower(username))
    WHERE username IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_tenant_store_external_id
    ON users (tenant_id, user_store_id, external_id)
    WHERE user_store_id IS NOT NULL AND external_id IS NOT NULL;

-- Track membership provenance on user_groups:
--   source_store_id IS NULL     => manually assigned local membership (preserved on store sync)
--   source_store_id IS NOT NULL => synced/managed by that user store
ALTER TABLE user_groups
    ADD COLUMN IF NOT EXISTS source_store_id UUID REFERENCES user_stores (id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_user_groups_store
    ON user_groups (tenant_id, user_id, source_store_id);

-- Single-use password reset tokens (hashed at rest with SHA-256).
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_password_reset_tokens_hash
    ON password_reset_tokens (tenant_id, token_hash);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user
    ON password_reset_tokens (tenant_id, user_id);

-- Single-use MFA recovery codes (hashed at rest with SHA-256).
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id         UUID PRIMARY KEY,
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_unused
    ON mfa_recovery_codes (tenant_id, user_id)
    WHERE used_at IS NULL;
