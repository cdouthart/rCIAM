-- Performance indexes for background cleanup of expired records and session lookups.
CREATE INDEX IF NOT EXISTS idx_authorization_codes_expires_at ON authorization_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires_at ON device_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_mfa_pending_sessions_expires_at ON mfa_pending_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_webauthn_ceremonies_expires_at ON webauthn_ceremonies (expires_at);
CREATE INDEX IF NOT EXISTS idx_federation_auth_states_expires_at ON federation_auth_states (expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
