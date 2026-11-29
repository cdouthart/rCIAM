use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::{ScopeDefinition, Tenant, TenantSettings};
use rciam_domain::ports::repositories::{GlobalScopeRepository, TenantRepository};
use rciam_domain::values::ids::TenantId;
use rciam_domain::values::web::{IssuerUrl, TenantSlug};

#[derive(Debug, FromRow)]
struct TenantRow {
    id: Uuid,
    slug: String,
    display_name: String,
    issuer: String,
    enabled: bool,
    settings: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<TenantRow> for Tenant {
    type Error = DomainError;

    fn try_from(row: TenantRow) -> Result<Self, Self::Error> {
        let slug = TenantSlug::parse(row.slug)?;
        let issuer = IssuerUrl::parse(row.issuer)?;
        let settings: TenantSettings = serde_json::from_value(row.settings)
            .map_err(|e| DomainError::Internal(format!("corrupt tenant settings JSON: {e}")))?;

        Ok(Self {
            id: TenantId::from_uuid(row.id),
            slug,
            display_name: row.display_name,
            issuer,
            enabled: row.enabled,
            settings,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// PostgreSQL implementation of `TenantRepository`.
#[derive(Clone)]
pub struct PostgresTenantRepository {
    pool: PgPool,
}

impl PostgresTenantRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn map_sqlx_err(err: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {err}"))
}

#[async_trait]
impl TenantRepository for PostgresTenantRepository {
    async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(Tenant::try_from).transpose()
    }

    async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE slug = $1",
        )
        .bind(slug.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(Tenant::try_from).transpose()
    }

    async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE issuer = $1",
        )
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(Tenant::try_from).transpose()
    }

    async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
        let rows: Vec<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.into_iter().map(Tenant::try_from).collect()
    }

    async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
        let settings_json = serde_json::to_value(&tenant.settings)
            .map_err(|e| DomainError::Internal(format!("serialize tenant settings: {e}")))?;

        sqlx::query(
            "INSERT INTO tenants (id, slug, display_name, issuer, enabled, settings, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               issuer = EXCLUDED.issuer, \
               enabled = EXCLUDED.enabled, \
               settings = EXCLUDED.settings, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(tenant.id.as_uuid())
        .bind(tenant.slug.as_str())
        .bind(&tenant.display_name)
        .bind(tenant.issuer.as_str())
        .bind(tenant.enabled)
        .bind(settings_json)
        .bind(tenant.created_at)
        .bind(tenant.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

#[derive(Debug, FromRow)]
struct GlobalScopeRow {
    name: String,
    description: String,
    standard: bool,
}

impl From<GlobalScopeRow> for ScopeDefinition {
    fn from(r: GlobalScopeRow) -> Self {
        Self {
            name: r.name,
            description: r.description,
            standard: r.standard,
        }
    }
}

/// PostgreSQL implementation of `GlobalScopeRepository`.
#[derive(Clone)]
pub struct PostgresGlobalScopeRepository {
    pool: PgPool,
}

impl PostgresGlobalScopeRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GlobalScopeRepository for PostgresGlobalScopeRepository {
    async fn list_all(&self) -> Result<Vec<ScopeDefinition>, DomainError> {
        let rows: Vec<GlobalScopeRow> = sqlx::query_as(
            "SELECT name, description, standard FROM global_scopes ORDER BY standard DESC, name ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(ScopeDefinition::from).collect())
    }

    async fn upsert(&self, scope: &ScopeDefinition) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO global_scopes (name, description, standard, created_at, updated_at) \
             VALUES ($1, $2, $3, NOW(), NOW()) \
             ON CONFLICT (name) DO UPDATE SET \
               description = EXCLUDED.description, \
               updated_at = NOW()",
        )
        .bind(&scope.name)
        .bind(&scope.description)
        .bind(scope.standard)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn delete(&self, name: &str) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM global_scopes WHERE name = $1 AND standard = FALSE")
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }
}

