-- Post-quantum (ML-KEM) encryption keys for JWE token encryption/decryption
CREATE TABLE IF NOT EXISTS encryption_keys (
    id                TEXT NOT NULL,
    tenant_id         UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    algorithm         TEXT NOT NULL,
    status            TEXT NOT NULL,
    public_jwk        JSONB NOT NULL,
    private_pkcs8_pem TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    retires_at        TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_encryption_keys_tenant_status ON encryption_keys (tenant_id, status);

