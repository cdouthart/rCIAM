use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::consent::{ConsentDecision, UserConsent};
use rciam_domain::ports::repositories::ConsentRepository;
use rciam_domain::values::ids::{ClientId, TenantId, UserId};
use rciam_domain::values::oauth::ScopeSet;

#[derive(Debug, FromRow)]
struct ConsentRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    client_id: String,
    granted_scopes: String,
    granted_resources: Vec<String>,
    decision: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<ConsentRow> for UserConsent {
    type Error = DomainError;

    fn try_from(row: ConsentRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            user_id: UserId::from_uuid(row.user_id),
            client_id: ClientId::parse(row.client_id)?,
            granted_scopes: ScopeSet::parse_space_delimited(&row.granted_scopes)?,
            granted_resources: row.granted_resources,
            decision: ConsentDecision::parse(&row.decision)?,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresConsentRepository {
    pool: PgPool,
}

impl PostgresConsentRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ConsentRepository for PostgresConsentRepository {
    async fn find_by_user_and_client(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        client_id: &ClientId,
    ) -> Result<Option<UserConsent>, DomainError> {
        let row: Option<ConsentRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, client_id, granted_scopes, granted_resources, decision, created_at, updated_at \
             FROM user_consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(client_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(UserConsent::try_from).transpose()
    }

    async fn record(&self, consent: &UserConsent) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_consents (id, tenant_id, user_id, client_id, granted_scopes, granted_resources, decision, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (tenant_id, user_id, client_id) DO UPDATE SET \
               granted_scopes = EXCLUDED.granted_scopes, \
               granted_resources = EXCLUDED.granted_resources, \
               decision = EXCLUDED.decision, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(consent.id)
        .bind(consent.tenant_id.as_uuid())
        .bind(consent.user_id.as_uuid())
        .bind(consent.client_id.as_str())
        .bind(consent.granted_scopes.to_space_delimited())
        .bind(&consent.granted_resources)
        .bind(consent.decision.as_str())
        .bind(consent.created_at)
        .bind(consent.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }
}
