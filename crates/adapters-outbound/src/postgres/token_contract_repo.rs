use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::token_contract::{ContractClaimRule, ContractRef, TokenContract};
use rciam_domain::ports::repositories::TokenContractRepository;
use rciam_domain::values::ids::TenantId;

#[derive(Debug, FromRow)]
struct TokenContractRow {
    id: Uuid,
    tenant_id: Option<Uuid>,
    slug: String,
    display_name: String,
    extends: Option<String>,
    claims: serde_json::Value,
    version: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<TokenContractRow> for TokenContract {
    type Error = DomainError;

    fn try_from(row: TokenContractRow) -> Result<Self, Self::Error> {
        let extends = row
            .extends
            .as_deref()
            .map(ContractRef::parse)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt contract extends ref: {e}")))?;
        let claims: Vec<ContractClaimRule> = serde_json::from_value(row.claims)
            .map_err(|e| DomainError::Internal(format!("corrupt contract claims: {e}")))?;

        Ok(Self {
            id: row.id,
            tenant_id: row.tenant_id.map(TenantId::from_uuid),
            slug: row.slug,
            display_name: row.display_name,
            extends,
            claims,
            version: row.version,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresTokenContractRepository {
    pool: PgPool,
}

impl PostgresTokenContractRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TokenContractRepository for PostgresTokenContractRepository {
    async fn find_by_slug(
        &self,
        tenant_id: Option<TenantId>,
        slug: &str,
    ) -> Result<Option<TokenContract>, DomainError> {
        let row: Option<TokenContractRow> = match tenant_id {
            Some(tid) => sqlx::query_as(
                "SELECT id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at \
                 FROM token_contracts WHERE tenant_id = $1 AND slug = $2",
            )
            .bind(tid.as_uuid())
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?,
            None => sqlx::query_as(
                "SELECT id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at \
                 FROM token_contracts WHERE tenant_id IS NULL AND slug = $1",
            )
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?,
        };

        row.map(TokenContract::try_from).transpose()
    }

    async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError> {
        let rows: Vec<TokenContractRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at \
             FROM token_contracts WHERE tenant_id IS NULL ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(TokenContract::try_from).collect()
    }

    async fn list_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<TokenContract>, DomainError> {
        let rows: Vec<TokenContractRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at \
             FROM token_contracts WHERE tenant_id = $1 ORDER BY slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(TokenContract::try_from).collect()
    }

    async fn upsert(&self, contract: &TokenContract) -> Result<TokenContract, DomainError> {
        let claims = serde_json::to_value(&contract.claims)
            .map_err(|e| DomainError::Internal(format!("serialize contract claims: {e}")))?;
        let extends = contract.extends.as_ref().map(ToString::to_string);

        let row: TokenContractRow = sqlx::query_as(
            "INSERT INTO token_contracts (id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT ((COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)), slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               extends = EXCLUDED.extends, \
               claims = EXCLUDED.claims, \
               version = token_contracts.version + 1, \
               updated_at = EXCLUDED.updated_at \
             RETURNING id, tenant_id, slug, display_name, extends, claims, version, created_at, updated_at",
        )
        .bind(contract.id)
        .bind(contract.tenant_id.map(|t| t.as_uuid()))
        .bind(&contract.slug)
        .bind(&contract.display_name)
        .bind(extends)
        .bind(claims)
        .bind(contract.version)
        .bind(contract.created_at)
        .bind(contract.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        TokenContract::try_from(row)
    }

    async fn delete(&self, tenant_id: Option<TenantId>, slug: &str) -> Result<bool, DomainError> {
        let res = match tenant_id {
            Some(tid) => {
                sqlx::query("DELETE FROM token_contracts WHERE tenant_id = $1 AND slug = $2")
                    .bind(tid.as_uuid())
                    .bind(slug)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| DomainError::Internal(format!("database error: {e}")))?
            }
            None => {
                sqlx::query("DELETE FROM token_contracts WHERE tenant_id IS NULL AND slug = $1")
                    .bind(slug)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| DomainError::Internal(format!("database error: {e}")))?
            }
        };
        Ok(res.rows_affected() > 0)
    }
}
