use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::resource::Resource;
use rciam_domain::models::token_contract::ContractRef;
use rciam_domain::ports::repositories::ResourceRepository;
use rciam_domain::values::ids::TenantId;
use rciam_domain::values::oauth::{ResourceIndicator, ScopeSet};

#[derive(Debug, FromRow)]
struct ResourceRow {
    id: Uuid,
    tenant_id: Uuid,
    identifier: String,
    name: String,
    description: String,
    enabled: bool,
    allowed_scopes: String,
    token_ttl_secs: Option<i64>,
    token_contract: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<ResourceRow> for Resource {
    type Error = DomainError;

    fn try_from(row: ResourceRow) -> Result<Self, Self::Error> {
        let token_contract = row
            .token_contract
            .as_deref()
            .map(ContractRef::parse)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt resource token_contract: {e}")))?;

        let token_ttl_secs = row
            .token_ttl_secs
            .map(|v| {
                u64::try_from(v)
                    .map_err(|_| DomainError::Internal("negative token_ttl_secs".into()))
            })
            .transpose()?;

        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            identifier: ResourceIndicator::parse(row.identifier)?,
            name: row.name,
            description: row.description,
            enabled: row.enabled,
            allowed_scopes: ScopeSet::parse_space_delimited(&row.allowed_scopes)?,
            token_ttl_secs,
            token_contract,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresResourceRepository {
    pool: PgPool,
}

impl PostgresResourceRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ResourceRepository for PostgresResourceRepository {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Resource>, DomainError> {
        let row: Option<ResourceRow> = sqlx::query_as(
            "SELECT id, tenant_id, identifier, name, description, enabled, allowed_scopes, \
             token_ttl_secs, token_contract, created_at, updated_at \
             FROM resources WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Resource::try_from).transpose()
    }

    async fn find_by_identifier(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Resource>, DomainError> {
        let row: Option<ResourceRow> = sqlx::query_as(
            "SELECT id, tenant_id, identifier, name, description, enabled, allowed_scopes, \
             token_ttl_secs, token_contract, created_at, updated_at \
             FROM resources WHERE tenant_id = $1 AND identifier = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(identifier)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Resource::try_from).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Resource>, DomainError> {
        let rows: Vec<ResourceRow> = sqlx::query_as(
            "SELECT id, tenant_id, identifier, name, description, enabled, allowed_scopes, \
             token_ttl_secs, token_contract, created_at, updated_at \
             FROM resources WHERE tenant_id = $1 ORDER BY identifier ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(Resource::try_from).collect()
    }

    async fn upsert(&self, resource: &Resource) -> Result<Resource, DomainError> {
        let token_ttl_secs = resource
            .token_ttl_secs
            .map(|v| {
                i64::try_from(v)
                    .map_err(|_| DomainError::Validation("token_ttl_secs too large".into()))
            })
            .transpose()?;
        let token_contract = resource.token_contract.as_ref().map(ToString::to_string);

        let row: ResourceRow = sqlx::query_as(
            "INSERT INTO resources (id, tenant_id, identifier, name, description, enabled, allowed_scopes, \
             token_ttl_secs, token_contract, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (tenant_id, identifier) DO UPDATE SET \
               name = EXCLUDED.name, \
               description = EXCLUDED.description, \
               enabled = EXCLUDED.enabled, \
               allowed_scopes = EXCLUDED.allowed_scopes, \
               token_ttl_secs = EXCLUDED.token_ttl_secs, \
               token_contract = EXCLUDED.token_contract, \
               updated_at = EXCLUDED.updated_at \
             RETURNING id, tenant_id, identifier, name, description, enabled, allowed_scopes, \
               token_ttl_secs, token_contract, created_at, updated_at",
        )
        .bind(resource.id)
        .bind(resource.tenant_id.as_uuid())
        .bind(resource.identifier.as_str())
        .bind(&resource.name)
        .bind(&resource.description)
        .bind(resource.enabled)
        .bind(resource.allowed_scopes.to_space_delimited())
        .bind(token_ttl_secs)
        .bind(token_contract)
        .bind(resource.created_at)
        .bind(resource.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Resource::try_from(row)
    }

    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM resources WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }
}
