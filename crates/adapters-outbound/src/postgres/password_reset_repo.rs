use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::user::PasswordResetToken;
use rciam_domain::ports::repositories::PasswordResetRepository;
use rciam_domain::values::ids::{TenantId, UserId};

#[derive(Debug, FromRow)]
struct PasswordResetTokenRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    token_hash: String,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<PasswordResetTokenRow> for PasswordResetToken {
    fn from(row: PasswordResetTokenRow) -> Self {
        Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            user_id: UserId::from_uuid(row.user_id),
            token_hash: row.token_hash,
            expires_at: row.expires_at,
            consumed_at: row.consumed_at,
            created_at: row.created_at,
        }
    }
}

#[derive(Clone)]
pub struct PostgresPasswordResetRepository {
    pool: PgPool,
}

impl PostgresPasswordResetRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl PasswordResetRepository for PostgresPasswordResetRepository {
    async fn save(&self, token: &PasswordResetToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO password_reset_tokens (id, tenant_id, user_id, token_hash, expires_at, consumed_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(token.id)
        .bind(token.tenant_id.as_uuid())
        .bind(token.user_id.as_uuid())
        .bind(&token.token_hash)
        .bind(token.expires_at)
        .bind(token.consumed_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }

    async fn find_active_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PasswordResetToken>, DomainError> {
        let row: Option<PasswordResetTokenRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, token_hash, expires_at, consumed_at, created_at \
             FROM password_reset_tokens \
             WHERE tenant_id = $1 AND token_hash = $2 AND consumed_at IS NULL AND expires_at > $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(row.map(PasswordResetToken::from))
    }

    async fn consume(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PasswordResetToken>, DomainError> {
        let row: Option<PasswordResetTokenRow> = sqlx::query_as(
            "UPDATE password_reset_tokens \
             SET consumed_at = $3 \
             WHERE tenant_id = $1 AND token_hash = $2 AND consumed_at IS NULL AND expires_at > $3 \
             RETURNING id, tenant_id, user_id, token_hash, expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(row.map(PasswordResetToken::from))
    }

    async fn invalidate_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE password_reset_tokens SET consumed_at = NOW() \
             WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }
}
