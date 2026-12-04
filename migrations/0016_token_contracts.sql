-- Global (tenant_id IS NULL) and tenant-scoped token contracts
CREATE TABLE IF NOT EXISTS token_contracts (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug         TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    extends      TEXT NULL,
    claims       JSONB NOT NULL DEFAULT '[]'::jsonb,
    version      BIGINT NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_token_contracts_scope_slug
    ON token_contracts (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), slug);

CREATE INDEX IF NOT EXISTS idx_token_contracts_tenant
    ON token_contracts (tenant_id);

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS token_contract TEXT NULL;

-- Seed baseline global contracts
INSERT INTO token_contracts (id, tenant_id, slug, display_name, extends, claims, version)
VALUES
    (
        '00000000-0000-0000-0000-000000000001'::uuid,
        NULL,
        'default-access-token',
        'Default Access Token Contract',
        NULL,
        '[
            {"name": "tenant_slug", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "tenant.slug"}},
            {"name": "email", "target": "both", "claim_type": "string", "required": false, "required_scope": "email", "source": {"kind": "path", "value": "user.email"}},
            {"name": "email_verified", "target": "both", "claim_type": "bool", "required": false, "required_scope": "email", "source": {"kind": "path", "value": "user.email_verified"}},
            {"name": "name", "target": "both", "claim_type": "string", "required": false, "required_scope": "profile", "source": {"kind": "path", "value": "user.display_name"}}
        ]'::jsonb,
        1
    ),
    (
        '00000000-0000-0000-0000-000000000002'::uuid,
        NULL,
        'm2m-service',
        'Machine-to-Machine Service Contract',
        NULL,
        '[
            {"name": "tenant_slug", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "tenant.slug"}},
            {"name": "client_kind", "target": "access_token", "claim_type": "string", "required": false, "source": {"kind": "path", "value": "client.kind"}}
        ]'::jsonb,
        1
    )
ON CONFLICT DO NOTHING;

