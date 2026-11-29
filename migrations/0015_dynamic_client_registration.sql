ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS software_id TEXT,
    ADD COLUMN IF NOT EXISTS client_secret_expires_at TIMESTAMPTZ;

