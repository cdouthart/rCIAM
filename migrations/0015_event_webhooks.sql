-- General-purpose event webhooks (Phase 2, Item 5)

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
    id                 UUID PRIMARY KEY,
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               TEXT NOT NULL DEFAULT '',
    url                TEXT NOT NULL,
    signing_secret_enc TEXT NOT NULL,
    event_types        TEXT[] NOT NULL DEFAULT '{}',
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    max_retries        INTEGER NOT NULL DEFAULT 5 CHECK (max_retries >= 0 AND max_retries <= 20),
    timeout_ms         INTEGER NOT NULL DEFAULT 10000 CHECK (timeout_ms >= 1000 AND timeout_ms <= 30000),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_subscriptions_tenant_enabled
    ON webhook_subscriptions (tenant_id)
    WHERE enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_webhook_subscriptions_tenant_created
    ON webhook_subscriptions (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subscription_id  UUID NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    event_id         UUID NOT NULL,
    event_type       TEXT NOT NULL,
    payload          JSONB NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'retrying', 'dead_letter')),
    attempt_count    INTEGER NOT NULL DEFAULT 0,
    max_retries      INTEGER NOT NULL DEFAULT 5,
    next_retry_at    TIMESTAMPTZ,
    last_attempt_at  TIMESTAMPTZ,
    delivered_at     TIMESTAMPTZ,
    last_http_status INTEGER,
    last_error       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (subscription_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_sub_created
    ON webhook_deliveries (subscription_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_sub_status
    ON webhook_deliveries (subscription_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant_created
    ON webhook_deliveries (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
    ON webhook_deliveries (next_retry_at ASC)
    WHERE status IN ('pending', 'retrying');
