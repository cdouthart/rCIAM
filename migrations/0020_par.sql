-- RFC 9126 OAuth 2.0 Pushed Authorization Requests (PAR)
CREATE TABLE IF NOT EXISTS pushed_authorization_requests (
    request_uri_hash TEXT PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    redirect_uri     TEXT NOT NULL,
    scope            TEXT NOT NULL,
    state            TEXT,
    nonce            TEXT,
    code_challenge   TEXT,
    dpop_jkt         TEXT,
    resources        TEXT[] NOT NULL DEFAULT '{}',
    prompt           TEXT,
    extra_params     JSONB NOT NULL DEFAULT '{}',
    expires_at       TIMESTAMPTZ NOT NULL,
    consumed_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_par_tenant_expires
    ON pushed_authorization_requests (tenant_id, expires_at);
