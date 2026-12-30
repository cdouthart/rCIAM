-- ============================================================================
-- Migration 0012: Unified Authenticator Model, Challenges, Recovery & Audit
-- ============================================================================
-- Backward-compatible and reversible (see rollback/0012_unified_authenticators_and_audit.down.sql).
-- Existing `user_totp` and `user_passkeys` rows are preserved and backfilled
-- into `authenticators` / `webauthn_credentials` without requiring re-enrollment.

CREATE TABLE IF NOT EXISTS authenticators (
    id            UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id       UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('totp', 'passkey', 'security_key', 'email_otp')),
    name          TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'active', 'suspended', 'revoked')),
    created_at    TIMESTAMPTZ NOT NULL,
    activated_at  TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    suspended_at  TIMESTAMPTZ,
    suspended_by  TEXT,
    revoked_at    TIMESTAMPTZ,
    revoked_by    TEXT,
    status_reason TEXT,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_authenticators_tenant_user_status
    ON authenticators (tenant_id, user_id, status);

CREATE INDEX IF NOT EXISTS idx_authenticators_tenant_user_kind
    ON authenticators (tenant_id, user_id, kind)
    WHERE status IN ('active', 'suspended');

-- Extend `user_totp` to link to unified `authenticators` and allow multiple TOTP devices per user.
ALTER TABLE user_totp
    ADD COLUMN IF NOT EXISTS authenticator_id UUID UNIQUE REFERENCES authenticators (id) ON DELETE CASCADE;

ALTER TABLE user_totp
    DROP CONSTRAINT IF EXISTS user_totp_tenant_id_user_id_key;

INSERT INTO authenticators (
    id, tenant_id, user_id, kind, name, status, created_at, activated_at, metadata
)
SELECT
    ut.id,
    ut.tenant_id,
    ut.user_id,
    'totp',
    'Authenticator App',
    CASE WHEN ut.verified THEN 'active' ELSE 'pending' END,
    ut.created_at,
    CASE WHEN ut.verified THEN ut.created_at ELSE NULL END,
    '{}'::jsonb
FROM user_totp ut
WHERE ut.authenticator_id IS NULL
ON CONFLICT (id) DO NOTHING;

UPDATE user_totp
SET authenticator_id = id
WHERE authenticator_id IS NULL;

-- Extend `users` with opaque WebAuthn user handle, OTP failure tracking, and recovery state.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS webauthn_user_handle BYTEA,
    ADD COLUMN IF NOT EXISTS consecutive_otp_failures INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS recovery_required_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS reenrollment_required_at TIMESTAMPTZ;

UPDATE users
SET webauthn_user_handle = decode(
    replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''),
    'hex'
)
WHERE webauthn_user_handle IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_tenant_webauthn_handle
    ON users (tenant_id, webauthn_user_handle)
    WHERE webauthn_user_handle IS NOT NULL;

-- Unified WebAuthn credential metadata linked 1:1 with `authenticators`.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    authenticator_id     UUID PRIMARY KEY REFERENCES authenticators (id) ON DELETE CASCADE,
    tenant_id            UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id              UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    rp_id                TEXT NOT NULL,
    credential_id        BYTEA NOT NULL,
    public_key_cose      BYTEA NOT NULL DEFAULT '\x'::bytea,
    passkey_json         JSONB NOT NULL,
    algorithm            INTEGER NOT NULL DEFAULT -7,
    sign_count           BIGINT NOT NULL DEFAULT 0,
    aaguid               UUID,
    transports           TEXT[] NOT NULL DEFAULT '{}',
    uv_capable           BOOLEAN NOT NULL DEFAULT FALSE,
    backup_eligible      BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state         BOOLEAN NOT NULL DEFAULT FALSE,
    attestation_format   TEXT,
    attestation_verified BOOLEAN NOT NULL DEFAULT FALSE,
    user_handle          BYTEA NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL,
    UNIQUE (rp_id, credential_id)
);

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_tenant_user
    ON webauthn_credentials (tenant_id, user_id);

-- Backfill existing `user_passkeys` rows into `authenticators` + `webauthn_credentials`.
INSERT INTO authenticators (
    id, tenant_id, user_id, kind, name, status, created_at, activated_at, metadata
)
SELECT
    up.id,
    up.tenant_id,
    up.user_id,
    'passkey',
    COALESCE(NULLIF(up.label, ''), 'Passkey'),
    'active',
    up.created_at,
    up.created_at,
    '{}'::jsonb
FROM user_passkeys up
ON CONFLICT (id) DO NOTHING;

INSERT INTO webauthn_credentials (
    authenticator_id, tenant_id, user_id, rp_id, credential_id, passkey_json,
    user_handle, created_at
)
SELECT
    up.id,
    up.tenant_id,
    up.user_id,
    split_part(split_part(regexp_replace(t.issuer, '^https?://', ''), '/', 1), ':', 1),
    decode(
        translate(trim(both '"' from up.credential_id), '-_', '+/')
        || repeat('=', (4 - length(trim(both '"' from up.credential_id)) % 4) % 4),
        'base64'
    ),
    up.passkey_json,
    u.webauthn_user_handle,
    up.created_at
FROM user_passkeys up
JOIN tenants t ON t.id = up.tenant_id
JOIN users u ON u.id = up.user_id
WHERE u.webauthn_user_handle IS NOT NULL
ON CONFLICT DO NOTHING;

-- Short-lived, browser-bound, atomically consumed WebAuthn ceremony challenges.
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id                   UUID PRIMARY KEY,
    tenant_id            UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id              UUID REFERENCES users (id) ON DELETE CASCADE,
    ceremony_kind        TEXT NOT NULL,
    rp_id                TEXT NOT NULL,
    origin               TEXT NOT NULL,
    browser_binding_hash TEXT,
    state_json           JSONB NOT NULL,
    expires_at           TIMESTAMPTZ NOT NULL,
    consumed_at          TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_totp_tenant_user
    ON user_totp (tenant_id, user_id);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at
    ON webauthn_challenges (expires_at);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_user_id
    ON webauthn_challenges (user_id)
    WHERE user_id IS NOT NULL;

-- Extend `email_otp_challenges` with purpose, destination, login transaction, and attempt tracking.
ALTER TABLE email_otp_challenges
    ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'login_otp',
    ADD COLUMN IF NOT EXISTS destination_email TEXT,
    ADD COLUMN IF NOT EXISTS login_tx_id UUID,
    ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 5,
    ADD COLUMN IF NOT EXISTS invalidated_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_email_otp_active_lookup
    ON email_otp_challenges (tenant_id, user_id, purpose, created_at DESC)
    WHERE consumed_at IS NULL AND invalidated_at IS NULL;

-- Pre-registration takeover prevention: unverified self-registrations live here, never in `users`.
CREATE TABLE IF NOT EXISTS registration_intents (
    id                   UUID PRIMARY KEY,
    tenant_id            UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    email                TEXT NOT NULL,
    display_name         TEXT,
    attributes           JSONB NOT NULL DEFAULT '{}'::jsonb,
    invitation_id        UUID,
    browser_binding_hash TEXT,
    expires_at           TIMESTAMPTZ NOT NULL,
    verified_at          TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_registration_intents_active_email
    ON registration_intents (tenant_id, lower(email))
    WHERE verified_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_registration_intents_expires_at
    ON registration_intents (expires_at);

-- Single-use, short-lived admin-issued enrollment invitations.
CREATE TABLE IF NOT EXISTS enrollment_invitations (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    channel     TEXT NOT NULL,
    destination TEXT NOT NULL,
    token_hmac  TEXT NOT NULL,
    issued_by   TEXT NOT NULL,
    reason      TEXT,
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_enrollment_invitations_token
    ON enrollment_invitations (tenant_id, token_hmac);

CREATE INDEX IF NOT EXISTS idx_enrollment_invitations_tenant_user
    ON enrollment_invitations (tenant_id, user_id);

-- Track per-assurance authentication timestamps on sessions for step-up windows.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS factor_auth_times JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Append-only, per-tenant SHA-256 hash-chained audit events table.
CREATE TABLE IF NOT EXISTS audit_events (
    seq              BIGSERIAL,
    id               UUID PRIMARY KEY,
    tenant_id        UUID,
    occurred_at      TIMESTAMPTZ NOT NULL,
    category         TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    outcome          TEXT NOT NULL,
    actor_type       TEXT,
    actor_id         TEXT,
    target_user_id   UUID,
    method           TEXT,
    authenticator_id UUID,
    reason           TEXT,
    ip_hash          TEXT,
    user_agent       TEXT,
    correlation_id   TEXT,
    details          JSONB NOT NULL,
    prev_hash        TEXT NOT NULL,
    event_hash       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_seq
    ON audit_events (tenant_id, seq DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_time
    ON audit_events (tenant_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_target_user
    ON audit_events (tenant_id, target_user_id, occurred_at DESC)
    WHERE target_user_id IS NOT NULL;
