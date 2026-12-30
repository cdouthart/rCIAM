-- Rollback for 0013_oidc_op_logout.sql

DROP INDEX IF EXISTS idx_session_clients_tenant_session;
DROP TABLE IF EXISTS session_clients;

ALTER TABLE clients
    DROP COLUMN IF EXISTS frontchannel_logout_session_required,
    DROP COLUMN IF EXISTS frontchannel_logout_uri,
    DROP COLUMN IF EXISTS backchannel_logout_session_required,
    DROP COLUMN IF EXISTS backchannel_logout_uri,
    DROP COLUMN IF EXISTS post_logout_redirect_uris;
