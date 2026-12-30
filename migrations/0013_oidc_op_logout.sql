-- OP-side OIDC Single Logout (RP-Initiated 1.0, Back-Channel 1.0, Front-Channel 1.0)

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS backchannel_logout_uri TEXT,
    ADD COLUMN IF NOT EXISTS backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS frontchannel_logout_uri TEXT,
    ADD COLUMN IF NOT EXISTS frontchannel_logout_session_required BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS session_clients (
    tenant_id     UUID NOT NULL,
    session_id    UUID NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    client_id     TEXT NOT NULL,
    subject       TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    logged_out_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, session_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_session_clients_tenant_session
    ON session_clients (tenant_id, session_id);
