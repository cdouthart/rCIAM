-- Per-client local user and group assignments for user-based OAuth grants.
-- When either table has rows for (tenant_id, client_id), only those local users
-- (or local users belonging to those groups) may complete a login flow for that client.

CREATE TABLE IF NOT EXISTS client_users (
    tenant_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    user_id   UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, client_id, user_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_client_users_tenant_client
    ON client_users (tenant_id, client_id);

CREATE TABLE IF NOT EXISTS client_groups (
    tenant_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    group_id  UUID NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, client_id, group_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_client_groups_tenant_client
    ON client_groups (tenant_id, client_id);

