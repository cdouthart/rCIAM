CREATE TABLE IF NOT EXISTS federation_state_fences (
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    state_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, state_hash)
);

CREATE INDEX IF NOT EXISTS idx_federation_state_fences_expires_at
    ON federation_state_fences (expires_at);

CREATE INDEX IF NOT EXISTS idx_federation_auth_states_flow_session_id
    ON federation_auth_states (flow_session_id)
    WHERE flow_session_id IS NOT NULL;
