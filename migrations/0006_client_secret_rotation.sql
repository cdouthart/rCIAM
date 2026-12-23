-- Per-client client_secret rotation policy, grace-period previous secret, notification tracking, and webhook registration.

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS admin_email TEXT,
    ADD COLUMN IF NOT EXISTS secret_rotation_policy TEXT,
    ADD COLUMN IF NOT EXISTS secret_rotation_webhook_url TEXT,
    ADD COLUMN IF NOT EXISTS secret_rotation_webhook_secret TEXT,
    ADD COLUMN IF NOT EXISTS previous_secret_hash TEXT,
    ADD COLUMN IF NOT EXISTS previous_secret_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS client_secret_rotated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS client_secret_rotation_notified_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_clients_secret_rotation_due
    ON clients (client_secret_expires_at)
    WHERE enabled = TRUE AND client_secret_expires_at IS NOT NULL;
