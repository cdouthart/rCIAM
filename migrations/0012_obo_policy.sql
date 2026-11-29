-- Per-client RFC 8693 OBO token-exchange policy
ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS obo_policy JSONB NOT NULL DEFAULT '{}'::jsonb;

