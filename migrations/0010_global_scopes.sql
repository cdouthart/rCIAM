-- Global OAuth 2.0 / OIDC scopes available to all tenants
CREATE TABLE IF NOT EXISTS global_scopes (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    standard    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO global_scopes (name, description, standard) VALUES
    ('openid', 'OIDC subject identifier', TRUE),
    ('profile', 'Basic user profile claims', TRUE),
    ('email', 'Email address and verification status', TRUE),
    ('address', 'Postal address claims', TRUE),
    ('phone', 'Phone number and verification status', TRUE),
    ('offline_access', 'Issue rotating refresh tokens', TRUE),
    ('rciam:admin', 'Full administrative API and console access', FALSE)
ON CONFLICT (name) DO NOTHING;

