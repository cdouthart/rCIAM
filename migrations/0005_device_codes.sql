-- Milestone 4: RFC 8628 Device Authorization Grant
CREATE TABLE IF NOT EXISTS device_codes (
    id               UUID PRIMARY KEY,
    device_code_hash TEXT NOT NULL,
    user_code        TEXT NOT NULL,
    tenant_id        UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    scope            TEXT NOT NULL,
    status           TEXT NOT NULL,
    user_id          UUID REFERENCES users (id) ON DELETE CASCADE,
    expires_at       TIMESTAMPTZ NOT NULL,
    last_polled_at   TIMESTAMPTZ,
    interval_secs    BIGINT NOT NULL DEFAULT 5,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_device_codes_hash ON device_codes (tenant_id, device_code_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes (tenant_id, user_code);

