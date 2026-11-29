-- RFC 8707 Resource Indicators for OAuth 2.0
ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS allowed_resources TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE authorization_codes
    ADD COLUMN IF NOT EXISTS resources TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS resources TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE device_codes
    ADD COLUMN IF NOT EXISTS resources TEXT[] NOT NULL DEFAULT '{}';

