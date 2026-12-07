use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::user::EmailVerificationToken;
use rciam_domain::ports::repositories::EmailVerificationRepository;
use rciam_domain::values::ids::{TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

#[derive(Debug, FromRow)]
struct EmailVerificationRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    email: String,
    token_hash: String,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<EmailVerificationRow> for EmailVerificationToken {
    type Error = DomainError;

    fn try_from(r: EmailVerificationRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            email: EmailAddress::parse(r.email)?,
            token_hash: r.token_hash,
            expires_at: r.expires_at,
            consumed_at: r.consumed_at,
            created_at: r.created_at,
        })
    }
}

/// PostgreSQL implementation of [`EmailVerificationRepository`].
#[derive(Clone)]
pub struct PostgresEmailVerificationRepository {
    pool: PgPool,
}

impl PostgresEmailVerificationRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl EmailVerificationRepository for PostgresEmailVerificationRepository {
    async fn save(&self, token: &EmailVerificationToken) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO email_verification_tokens \
             (id, tenant_id, user_id, email, token_hash, expires_at, consumed_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(token.id)
        .bind(token.tenant_id.as_uuid())
        .bind(token.user_id.as_uuid())
        .bind(token.email.as_str())
        .bind(&token.token_hash)
        .bind(token.expires_at)
        .bind(token.consumed_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn consume(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<EmailVerificationToken>, DomainError> {
        let row: Option<EmailVerificationRow> = sqlx::query_as(
            "UPDATE email_verification_tokens \
             SET consumed_at = $3 \
             WHERE tenant_id = $1 AND token_hash = $2 AND consumed_at IS NULL AND expires_at > $3 \
             RETURNING id, tenant_id, user_id, email, token_hash, expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(EmailVerificationToken::try_from).transpose()
    }

    async fn invalidate_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE email_verification_tokens \
             SET consumed_at = $3 \
             WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(Utc::now())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }
}
