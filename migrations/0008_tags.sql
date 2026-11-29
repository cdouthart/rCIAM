-- Runtime tag-based selection for users and identity providers (e.g. {"siteId": ["site1", "site2"]})
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE identity_providers
    ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '{}'::jsonb;

