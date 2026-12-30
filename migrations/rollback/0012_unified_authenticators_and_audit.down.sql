-- ============================================================================
-- Rollback for Migration 0012: Unified Authenticator Model, Challenges, Recovery & Audit
-- ============================================================================
-- Note: Restoring UNIQUE (tenant_id, user_id) on `user_totp` will fail if any user
-- has enrolled multiple TOTP devices. Remove extra TOTP rows before rolling back.

DROP TABLE IF EXISTS audit_events;

ALTER TABLE sessions
    DROP COLUMN IF EXISTS factor_auth_times;

DROP TABLE IF EXISTS enrollment_invitations;
DROP TABLE IF EXISTS registration_intents;

DROP INDEX IF EXISTS idx_email_otp_active_lookup;

ALTER TABLE email_otp_challenges
    DROP COLUMN IF EXISTS invalidated_at,
    DROP COLUMN IF EXISTS max_attempts,
    DROP COLUMN IF EXISTS attempt_count,
    DROP COLUMN IF EXISTS login_tx_id,
    DROP COLUMN IF EXISTS destination_email,
    DROP COLUMN IF EXISTS purpose;

DROP INDEX IF EXISTS idx_webauthn_challenges_user_id;
DROP INDEX IF EXISTS idx_webauthn_challenges_expires_at;
DROP INDEX IF EXISTS idx_user_totp_tenant_user;

DROP TABLE IF EXISTS webauthn_challenges;
DROP TABLE IF EXISTS webauthn_credentials;

DROP INDEX IF EXISTS idx_users_tenant_webauthn_handle;
ALTER TABLE users
    DROP COLUMN IF EXISTS reenrollment_required_at,
    DROP COLUMN IF EXISTS recovery_required_at,
    DROP COLUMN IF EXISTS consecutive_otp_failures,
    DROP COLUMN IF EXISTS webauthn_user_handle;

ALTER TABLE user_totp
    DROP COLUMN IF EXISTS authenticator_id;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'user_totp_tenant_id_user_id_key'
    ) THEN
        ALTER TABLE user_totp
            ADD CONSTRAINT user_totp_tenant_id_user_id_key UNIQUE (tenant_id, user_id);
    END IF;
END $$;

DROP TABLE IF EXISTS authenticators;
