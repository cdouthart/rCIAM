-- Upstream IDP front-channel / back-channel / RP-initiated logout linkage on sessions
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS upstream_idp_slug TEXT,
    ADD COLUMN IF NOT EXISTS upstream_subject  TEXT,
    ADD COLUMN IF NOT EXISTS upstream_sid      TEXT,
    ADD COLUMN IF NOT EXISTS upstream_id_token TEXT;

CREATE INDEX IF NOT EXISTS idx_sessions_upstream_sid
    ON sessions (tenant_id, upstream_idp_slug, upstream_sid)
    WHERE upstream_idp_slug IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_upstream_sub
    ON sessions (tenant_id, upstream_idp_slug, upstream_subject)
    WHERE upstream_idp_slug IS NOT NULL;

