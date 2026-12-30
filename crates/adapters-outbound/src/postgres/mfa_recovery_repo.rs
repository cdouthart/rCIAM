use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgPool;

use rciam_domain::error::DomainError;
use rciam_domain::models::user::MfaRecoveryCode;
use rciam_domain::ports::repositories::MfaRecoveryCodeRepository;
use rciam_domain::values::ids::{TenantId, UserId};

#[derive(Clone)]
pub struct PostgresMfaRecoveryCodeRepository {
    pool: PgPool,
}

impl PostgresMfaRecoveryCodeRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl MfaRecoveryCodeRepository for PostgresMfaRecoveryCodeRepository {
    async fn replace_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        codes: &[MfaRecoveryCode],
    ) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        sqlx::query("DELETE FROM mfa_recovery_codes WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        for code in codes {
            sqlx::query(
                "INSERT INTO mfa_recovery_codes (id, tenant_id, user_id, code_hash, used_at, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(code.id)
            .bind(code.tenant_id.as_uuid())
            .bind(code.user_id.as_uuid())
            .bind(&code.code_hash)
            .bind(code.used_at)
            .bind(code.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }

    async fn count_unused(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<usize, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM mfa_recovery_codes \
             WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(count.max(0) as usize)
    }

    async fn consume(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE mfa_recovery_codes SET used_at = $4 \
             WHERE id = ( \
               SELECT id FROM mfa_recovery_codes \
               WHERE tenant_id = $1 AND user_id = $2 AND code_hash = $3 AND used_at IS NULL \
               LIMIT 1 \
             )",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(code_hash)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(res.rows_affected() > 0)
    }
}
