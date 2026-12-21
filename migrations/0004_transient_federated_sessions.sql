-- Support transient (ephemeral) federated users scoped to authenticated sessions
-- without creating shadow rows in the local `users` table.

ALTER TABLE sessions
    ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS federated_identity JSONB;

ALTER TABLE sessions
    DROP CONSTRAINT IF EXISTS chk_sessions_principal;

ALTER TABLE sessions
    ADD CONSTRAINT chk_sessions_principal
    CHECK (user_id IS NOT NULL OR federated_identity IS NOT NULL);

ALTER TABLE authorization_codes
    ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE refresh_tokens
    ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE auth_flow_sessions
    ADD COLUMN IF NOT EXISTS federated_identity JSONB;

