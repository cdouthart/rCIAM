-- Global platform settings (key-value store for instance-wide configuration
-- managed via the Admin API / Global Configuration UI).
CREATE TABLE IF NOT EXISTS global_settings (
    key TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

