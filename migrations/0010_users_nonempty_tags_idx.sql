-- Partial index accelerating distinct tag-key lookups for tenants where users carry tags.
CREATE INDEX IF NOT EXISTS idx_users_tenant_nonempty_tags
    ON users (tenant_id)
    WHERE tags <> '{}'::jsonb;
