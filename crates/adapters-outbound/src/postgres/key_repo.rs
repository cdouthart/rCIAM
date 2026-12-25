use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::key::{
    EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
};
use rciam_domain::ports::repositories::KeyRepository;
use rciam_domain::values::ids::{KeyId, TenantId};

use crate::secret_cipher::SecretCipher;

const AAD_SIGNING_PRIVATE_KEY: &[u8] = b"signing_keys.private_pkcs8_pem";
const AAD_ENCRYPTION_PRIVATE_KEY: &[u8] = b"encryption_keys.private_key_pem";

#[derive(Debug, FromRow)]
struct KeyRow {
    id: String,
    tenant_id: Uuid,
    algorithm: String,
    status: String,
    public_jwk: serde_json::Value,
    private_pkcs8_pem: String,
    created_at: DateTime<Utc>,
    retires_at: Option<DateTime<Utc>>,
}

fn decode_signing_key(row: KeyRow, cipher: &SecretCipher) -> Result<SigningKey, DomainError> {
    let algorithm: SigningAlgorithm =
        serde_json::from_value(serde_json::Value::String(row.algorithm))
            .map_err(|e| DomainError::Internal(format!("corrupt key algorithm: {e}")))?;
    let status: KeyStatus = serde_json::from_value(serde_json::Value::String(row.status))
        .map_err(|e| DomainError::Internal(format!("corrupt key status: {e}")))?;
    let private_pkcs8_pem = cipher.decrypt(AAD_SIGNING_PRIVATE_KEY, &row.private_pkcs8_pem)?;

    Ok(SigningKey {
        id: KeyId::parse(row.id)?,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        algorithm,
        status,
        public_jwk: row.public_jwk,
        private_pkcs8_pem: SecretString::from(private_pkcs8_pem),
        created_at: row.created_at,
        retires_at: row.retires_at,
    })
}

fn decode_encryption_key(row: KeyRow, cipher: &SecretCipher) -> Result<EncryptionKey, DomainError> {
    let algorithm: EncryptionAlgorithm =
        serde_json::from_value(serde_json::Value::String(row.algorithm))
            .map_err(|e| DomainError::Internal(format!("corrupt encryption key algorithm: {e}")))?;
    let status: KeyStatus = serde_json::from_value(serde_json::Value::String(row.status))
        .map_err(|e| DomainError::Internal(format!("corrupt encryption key status: {e}")))?;
    let private_pkcs8_pem = cipher.decrypt(AAD_ENCRYPTION_PRIVATE_KEY, &row.private_pkcs8_pem)?;

    Ok(EncryptionKey {
        id: KeyId::parse(row.id)?,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        algorithm,
        status,
        public_jwk: row.public_jwk,
        private_pkcs8_pem: SecretString::from(private_pkcs8_pem),
        created_at: row.created_at,
        retires_at: row.retires_at,
    })
}

#[derive(Clone)]
pub struct PostgresKeyRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresKeyRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cipher: SecretCipher::noop(),
        }
    }

    #[must_use]
    pub fn with_cipher(mut self, cipher: SecretCipher) -> Self {
        self.cipher = cipher;
        self
    }
}

#[async_trait]
impl KeyRepository for PostgresKeyRepository {
    async fn list_valid(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
        let rows: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM signing_keys \
             WHERE tenant_id = $1 \
               AND (status = 'active' OR (status = 'retiring' AND (retires_at IS NULL OR retires_at > NOW()))) \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|row| decode_signing_key(row, &self.cipher))
            .collect()
    }

    async fn list_active(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
        let rows: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM signing_keys \
             WHERE tenant_id = $1 AND status = 'active' \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|row| decode_signing_key(row, &self.cipher))
            .collect()
    }

    async fn get_active(&self, tenant_id: TenantId) -> Result<Option<SigningKey>, DomainError> {
        let row: Option<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM signing_keys \
             WHERE tenant_id = $1 AND status = 'active' \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(|r| decode_signing_key(r, &self.cipher)).transpose()
    }

    async fn save(&self, key: &SigningKey) -> Result<(), DomainError> {
        let private_pkcs8_pem = self.cipher.encrypt(
            AAD_SIGNING_PRIVATE_KEY,
            key.private_pkcs8_pem.expose_secret(),
        )?;

        sqlx::query(
            "INSERT INTO signing_keys (id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (tenant_id, id) DO NOTHING",
        )
        .bind(key.id.as_str())
        .bind(key.tenant_id.as_uuid())
        .bind(key.algorithm.as_str())
        .bind(key.status.as_str())
        .bind(&key.public_jwk)
        .bind(private_pkcs8_pem)
        .bind(key.created_at)
        .bind(key.retires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn deactivate(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        retires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE signing_keys SET status = 'retiring', retires_at = $3 \
             WHERE tenant_id = $1 AND id = $2 AND status = 'active'",
        )
        .bind(tenant_id.as_uuid())
        .bind(key_id.as_str())
        .bind(retires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }

    async fn update_status(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        status: KeyStatus,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE signing_keys SET status = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(key_id.as_str())
            .bind(status.as_str())
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn list_valid_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError> {
        let rows: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM encryption_keys \
             WHERE tenant_id = $1 \
               AND (status = 'active' OR (status = 'retiring' AND (retires_at IS NULL OR retires_at > NOW()))) \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|row| decode_encryption_key(row, &self.cipher))
            .collect()
    }

    async fn list_active_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError> {
        let rows: Vec<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM encryption_keys \
             WHERE tenant_id = $1 AND status = 'active' \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|row| decode_encryption_key(row, &self.cipher))
            .collect()
    }

    async fn get_active_encryption_key(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<EncryptionKey>, DomainError> {
        let row: Option<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at \
             FROM encryption_keys \
             WHERE tenant_id = $1 AND status = 'active' \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(|r| decode_encryption_key(r, &self.cipher))
            .transpose()
    }

    async fn save_encryption_key(&self, key: &EncryptionKey) -> Result<(), DomainError> {
        let private_pkcs8_pem = self.cipher.encrypt(
            AAD_ENCRYPTION_PRIVATE_KEY,
            key.private_pkcs8_pem.expose_secret(),
        )?;

        sqlx::query(
            "INSERT INTO encryption_keys (id, tenant_id, algorithm, status, public_jwk, private_pkcs8_pem, created_at, retires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (tenant_id, id) DO NOTHING",
        )
        .bind(key.id.as_str())
        .bind(key.tenant_id.as_uuid())
        .bind(key.algorithm.as_str())
        .bind(key.status.as_str())
        .bind(&key.public_jwk)
        .bind(private_pkcs8_pem)
        .bind(key.created_at)
        .bind(key.retires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn deactivate_encryption_key(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        retires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE encryption_keys SET status = 'retiring', retires_at = $3 \
             WHERE tenant_id = $1 AND id = $2 AND status = 'active'",
        )
        .bind(tenant_id.as_uuid())
        .bind(key_id.as_str())
        .bind(retires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }
}
