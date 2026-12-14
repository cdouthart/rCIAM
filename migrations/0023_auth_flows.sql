-- Authentication flows and in-progress flow execution sessions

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

CREATE TABLE IF NOT EXISTS auth_flow_sessions (
    id                       UUID PRIMARY KEY,
    tenant_id                UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    flow_id                  UUID NOT NULL REFERENCES auth_flows (id) ON DELETE CASCADE,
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

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS acr TEXT;

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS auth_flow_slug TEXT;

ALTER TABLE federation_auth_states
    ADD COLUMN IF NOT EXISTS flow_session_id UUID REFERENCES auth_flow_sessions (id) ON DELETE SET NULL;
