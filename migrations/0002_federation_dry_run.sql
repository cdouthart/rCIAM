-- Federated IDP Dry-Run diagnostic sessions and auth state linkage

CREATE TABLE IF NOT EXISTS federation_dry_runs (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_slug            TEXT NOT NULL,
    protocol            TEXT NOT NULL,
    status              TEXT NOT NULL,
    authorization_url   TEXT NOT NULL,
    callback_or_acs_url TEXT NOT NULL,
    request_details     JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_json         JSONB,
    expires_at          TIMESTAMPTZ NOT NULL,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_federation_dry_runs_tenant_idp
    ON federation_dry_runs (tenant_id, idp_slug, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_federation_dry_runs_expires_at
    ON federation_dry_runs (expires_at);

ALTER TABLE federation_auth_states
    ADD COLUMN IF NOT EXISTS dry_run_id UUID REFERENCES federation_dry_runs (id) ON DELETE CASCADE;
