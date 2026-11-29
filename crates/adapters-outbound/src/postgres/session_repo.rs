use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::session::Session;
use rciam_domain::ports::repositories::SessionRepository;
use rciam_domain::values::ids::{SessionId, TenantId, UserId};

#[derive(Debug, FromRow)]
struct SessionRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    amr: Vec<String>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<SessionRow> for Session {
    fn from(row: SessionRow) -> Self {
        Self {
            id: SessionId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            user_id: UserId::from_uuid(row.user_id),
            amr: row.amr,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

#[derive(Clone)]
pub struct PostgresSessionRepository {
    pool: PgPool,
}

impl PostgresSessionRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SessionRepository for PostgresSessionRepository {
    async fn create(&self, session: &Session) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO sessions (id, tenant_id, user_id, amr, expires_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(session.id.as_uuid())
        .bind(session.tenant_id.as_uuid())
        .bind(session.user_id.as_uuid())
        .bind(&session.amr)
        .bind(session.expires_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn find_active(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, amr, expires_at, revoked_at, created_at \
             FROM sessions \
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(row.map(Session::from))
    }

    async fn revoke(&self, tenant_id: TenantId, session_id: SessionId) -> Result<(), DomainError> {
        sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(session_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }
}

