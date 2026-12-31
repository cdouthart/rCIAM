use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use std::collections::BTreeSet;

use rciam_domain::models::organization::{
    MAX_ORGS_PER_TENANT, MAX_ROLES_PER_MEMBER, Organization, OrganizationIdpBinding,
    OrganizationInvitation, OrganizationMember, OrganizationMemberDetail,
};
use rciam_domain::models::tenant::OrganizationBrandingOverride;
use rciam_domain::ports::repositories::OrganizationRepository;
use rciam_domain::values::ids::{OrganizationId, TenantId, UserId};

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

fn escape_like_pattern(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let mut escaped = String::with_capacity(lower.len());
    for ch in lower.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    format!("%{escaped}%")
}

#[derive(Debug, FromRow)]
struct OrganizationRow {
    id: Uuid,
    tenant_id: Uuid,
    slug: String,
    display_name: String,
    verified_domains: Vec<String>,
    branding_override: Option<serde_json::Value>,
    metadata: serde_json::Value,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<OrganizationRow> for Organization {
    type Error = DomainError;

    fn try_from(row: OrganizationRow) -> Result<Self, Self::Error> {
        let branding_override = row
            .branding_override
            .map(serde_json::from_value::<OrganizationBrandingOverride>)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt branding_override: {e}")))?;
        let metadata = match row.metadata {
            serde_json::Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        Ok(Self {
            id: OrganizationId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            slug: row.slug,
            display_name: row.display_name,
            verified_domains: row.verified_domains,
            branding_override,
            metadata,
            enabled: row.enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct OrganizationMemberRow {
    tenant_id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
    roles: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<OrganizationMemberRow> for OrganizationMember {
    fn from(row: OrganizationMemberRow) -> Self {
        Self {
            tenant_id: TenantId::from_uuid(row.tenant_id),
            organization_id: OrganizationId::from_uuid(row.organization_id),
            user_id: UserId::from_uuid(row.user_id),
            roles: row.roles,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct OrganizationMemberDetailRow {
    organization_id: Uuid,
    user_id: Uuid,
    email: String,
    display_name: Option<String>,
    roles: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<OrganizationMemberDetailRow> for OrganizationMemberDetail {
    fn from(row: OrganizationMemberDetailRow) -> Self {
        Self {
            organization_id: OrganizationId::from_uuid(row.organization_id),
            user_id: UserId::from_uuid(row.user_id),
            email: row.email,
            display_name: row.display_name,
            roles: row.roles,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct OrganizationIdpRow {
    tenant_id: Uuid,
    organization_id: Uuid,
    idp_id: Uuid,
    idp_slug: String,
    idp_display_name: String,
    idp_enabled: bool,
    auto_redirect: bool,
    created_at: DateTime<Utc>,
}

impl From<OrganizationIdpRow> for OrganizationIdpBinding {
    fn from(row: OrganizationIdpRow) -> Self {
        Self {
            tenant_id: TenantId::from_uuid(row.tenant_id),
            organization_id: OrganizationId::from_uuid(row.organization_id),
            idp_id: row.idp_id,
            idp_slug: row.idp_slug,
            idp_display_name: row.idp_display_name,
            idp_enabled: row.idp_enabled,
            auto_redirect: row.auto_redirect,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct OrganizationInvitationRow {
    id: Uuid,
    tenant_id: Uuid,
    organization_id: Uuid,
    email: String,
    token_hash: String,
    roles: Vec<String>,
    invited_by: Option<String>,
    expires_at: DateTime<Utc>,
    accepted_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<OrganizationInvitationRow> for OrganizationInvitation {
    fn from(row: OrganizationInvitationRow) -> Self {
        Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            organization_id: OrganizationId::from_uuid(row.organization_id),
            email: row.email,
            token_hash: row.token_hash,
            roles: row.roles,
            invited_by: row.invited_by,
            expires_at: row.expires_at,
            accepted_at: row.accepted_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

/// PostgreSQL implementation of [`OrganizationRepository`].
#[derive(Clone)]
pub struct PostgresOrganizationRepository {
    pool: PgPool,
}

impl PostgresOrganizationRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl OrganizationRepository for PostgresOrganizationRepository {
    async fn count(&self, tenant_id: TenantId) -> Result<i64, DomainError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE tenant_id = $1")
            .bind(tenant_id.as_uuid())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn list(
        &self,
        tenant_id: TenantId,
        search: Option<&str>,
    ) -> Result<Vec<Organization>, DomainError> {
        let pattern = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(escape_like_pattern);

        let rows: Vec<OrganizationRow> = if let Some(pat) = pattern {
            sqlx::query_as(
                "SELECT id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at \
                 FROM organizations \
                 WHERE tenant_id = $1 AND (lower(slug) LIKE $2 ESCAPE '\\' OR lower(display_name) LIKE $2 ESCAPE '\\' OR EXISTS (SELECT 1 FROM unnest(verified_domains) AS d WHERE lower(d) LIKE $2 ESCAPE '\\')) \
                 ORDER BY created_at DESC",
            )
            .bind(tenant_id.as_uuid())
            .bind(pat)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query_as(
                "SELECT id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at \
                 FROM organizations \
                 WHERE tenant_id = $1 \
                 ORDER BY created_at DESC",
            )
            .bind(tenant_id.as_uuid())
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
        };

        rows.into_iter().map(Organization::try_from).collect()
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: OrganizationId,
    ) -> Result<Option<Organization>, DomainError> {
        let row: Option<OrganizationRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at \
             FROM organizations WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(Organization::try_from).transpose()
    }

    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<Organization>, DomainError> {
        let row: Option<OrganizationRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at \
             FROM organizations WHERE tenant_id = $1 AND slug = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(slug.trim().to_ascii_lowercase())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(Organization::try_from).transpose()
    }

    async fn find_by_slug_or_id(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Organization>, DomainError> {
        let trimmed = identifier.trim();
        if let Ok(uuid) = Uuid::parse_str(trimmed) {
            self.find_by_id(tenant_id, OrganizationId::from_uuid(uuid))
                .await
        } else {
            self.find_by_slug(tenant_id, trimmed).await
        }
    }

    async fn find_by_verified_domain(
        &self,
        tenant_id: TenantId,
        domain: &str,
    ) -> Result<Option<Organization>, DomainError> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let row: Option<OrganizationRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at \
             FROM organizations \
             WHERE tenant_id = $1 AND enabled = TRUE AND $2 = ANY(verified_domains) \
             LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .bind(normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(Organization::try_from).transpose()
    }

    async fn has_domain_conflict(
        &self,
        tenant_id: TenantId,
        domains: &[String],
        exclude_org_id: Option<OrganizationId>,
    ) -> Result<Option<String>, DomainError> {
        if domains.is_empty() {
            return Ok(None);
        }
        let conflict: Option<(String,)> = if let Some(exclude_id) = exclude_org_id {
            sqlx::query_as(
                "SELECT d FROM organizations o, unnest(o.verified_domains) AS d \
                 WHERE o.tenant_id = $1 AND o.id <> $2 AND d = ANY($3) \
                 LIMIT 1",
            )
            .bind(tenant_id.as_uuid())
            .bind(exclude_id.as_uuid())
            .bind(domains)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query_as(
                "SELECT d FROM organizations o, unnest(o.verified_domains) AS d \
                 WHERE o.tenant_id = $1 AND d = ANY($2) \
                 LIMIT 1",
            )
            .bind(tenant_id.as_uuid())
            .bind(domains)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
        };
        Ok(conflict.map(|(d,)| d))
    }

    async fn create(&self, org: &Organization) -> Result<Organization, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Serialize org count limit and domain uniqueness checks per tenant inside the transaction.
        let lock_key = format!("org_domains:{}", org.tenant_id.as_uuid());
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE tenant_id = $1")
                .bind(org.tenant_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_ORGS_PER_TENANT {
            return Err(DomainError::Validation(format!(
                "maximum of {MAX_ORGS_PER_TENANT} organizations per tenant reached"
            )));
        }

        if !org.verified_domains.is_empty() {
            let conflict: Option<(String,)> = sqlx::query_as(
                "SELECT d FROM organizations o, unnest(o.verified_domains) AS d \
                 WHERE o.tenant_id = $1 AND d = ANY($2) \
                 LIMIT 1",
            )
            .bind(org.tenant_id.as_uuid())
            .bind(&org.verified_domains)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if let Some((domain,)) = conflict {
                return Err(DomainError::Conflict(format!(
                    "verified domain '{domain}' is already claimed by another organization in this tenant"
                )));
            }
        }

        let branding_override = org
            .branding_override
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize branding_override: {e}")))?;
        let metadata = serde_json::Value::Object(org.metadata.clone());

        let row: OrganizationRow = sqlx::query_as(
            "INSERT INTO organizations \
             (id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             RETURNING id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at",
        )
        .bind(org.id.as_uuid())
        .bind(org.tenant_id.as_uuid())
        .bind(&org.slug)
        .bind(&org.display_name)
        .bind(&org.verified_domains)
        .bind(branding_override)
        .bind(metadata)
        .bind(org.enabled)
        .bind(org.created_at)
        .bind(org.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23505") => {
                DomainError::Conflict(format!("organization slug '{}' already exists", org.slug))
            }
            other => db_err(other),
        })?;

        tx.commit().await.map_err(db_err)?;
        Organization::try_from(row)
    }

    async fn update(&self, org: &Organization) -> Result<Option<Organization>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let lock_key = format!("org_domains:{}", org.tenant_id.as_uuid());
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        if !org.verified_domains.is_empty() {
            let conflict: Option<(String,)> = sqlx::query_as(
                "SELECT d FROM organizations o, unnest(o.verified_domains) AS d \
                 WHERE o.tenant_id = $1 AND o.id <> $2 AND d = ANY($3) \
                 LIMIT 1",
            )
            .bind(org.tenant_id.as_uuid())
            .bind(org.id.as_uuid())
            .bind(&org.verified_domains)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if let Some((domain,)) = conflict {
                return Err(DomainError::Conflict(format!(
                    "verified domain '{domain}' is already claimed by another organization in this tenant"
                )));
            }
        }

        let branding_override = org
            .branding_override
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize branding_override: {e}")))?;
        let metadata = serde_json::Value::Object(org.metadata.clone());

        let row: Option<OrganizationRow> = sqlx::query_as(
            "UPDATE organizations \
             SET slug = $3, display_name = $4, verified_domains = $5, branding_override = $6, \
                 metadata = $7, enabled = $8, updated_at = $9 \
             WHERE tenant_id = $1 AND id = $2 \
             RETURNING id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled, created_at, updated_at",
        )
        .bind(org.tenant_id.as_uuid())
        .bind(org.id.as_uuid())
        .bind(&org.slug)
        .bind(&org.display_name)
        .bind(&org.verified_domains)
        .bind(branding_override)
        .bind(metadata)
        .bind(org.enabled)
        .bind(org.updated_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23505") => {
                DomainError::Conflict(format!("organization slug '{}' already exists", org.slug))
            }
            other => db_err(other),
        })?;

        tx.commit().await.map_err(db_err)?;
        row.map(Organization::try_from).transpose()
    }

    async fn delete(&self, tenant_id: TenantId, id: OrganizationId) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM organizations WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_members(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<OrganizationMemberDetail>, i64), DomainError> {
        let pattern = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(escape_like_pattern);

        let (rows, total) = if let Some(pat) = pattern {
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) \
                 FROM organization_members m \
                 JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
                 WHERE m.tenant_id = $1 AND m.organization_id = $2 \
                   AND (lower(u.email) LIKE $3 ESCAPE '\\' OR lower(COALESCE(u.display_name, '')) LIKE $3 ESCAPE '\\')",
            )
            .bind(tenant_id.as_uuid())
            .bind(org_id.as_uuid())
            .bind(&pat)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;

            let rows: Vec<OrganizationMemberDetailRow> = sqlx::query_as(
                "SELECT m.organization_id, m.user_id, u.email, u.display_name, m.roles, m.created_at, m.updated_at \
                 FROM organization_members m \
                 JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
                 WHERE m.tenant_id = $1 AND m.organization_id = $2 \
                   AND (lower(u.email) LIKE $3 ESCAPE '\\' OR lower(COALESCE(u.display_name, '')) LIKE $3 ESCAPE '\\') \
                 ORDER BY u.email ASC \
                 LIMIT $4 OFFSET $5",
            )
            .bind(tenant_id.as_uuid())
            .bind(org_id.as_uuid())
            .bind(&pat)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
            (rows, total)
        } else {
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM organization_members WHERE tenant_id = $1 AND organization_id = $2",
            )
            .bind(tenant_id.as_uuid())
            .bind(org_id.as_uuid())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;

            let rows: Vec<OrganizationMemberDetailRow> = sqlx::query_as(
                "SELECT m.organization_id, m.user_id, u.email, u.display_name, m.roles, m.created_at, m.updated_at \
                 FROM organization_members m \
                 JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id \
                 WHERE m.tenant_id = $1 AND m.organization_id = $2 \
                 ORDER BY u.email ASC \
                 LIMIT $3 OFFSET $4",
            )
            .bind(tenant_id.as_uuid())
            .bind(org_id.as_uuid())
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
            (rows, total)
        };

        Ok((
            rows.into_iter()
                .map(OrganizationMemberDetail::from)
                .collect(),
            total,
        ))
    }

    async fn find_member(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        user_id: UserId,
    ) -> Result<Option<OrganizationMember>, DomainError> {
        let row: Option<OrganizationMemberRow> = sqlx::query_as(
            "SELECT tenant_id, organization_id, user_id, roles, created_at, updated_at \
             FROM organization_members \
             WHERE tenant_id = $1 AND organization_id = $2 AND user_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(OrganizationMember::from))
    }

    async fn upsert_member(
        &self,
        member: &OrganizationMember,
    ) -> Result<OrganizationMember, DomainError> {
        let row: OrganizationMemberRow = sqlx::query_as(
            "INSERT INTO organization_members (tenant_id, organization_id, user_id, roles, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (organization_id, user_id) DO UPDATE SET \
               roles = EXCLUDED.roles, \
               updated_at = EXCLUDED.updated_at \
             RETURNING tenant_id, organization_id, user_id, roles, created_at, updated_at",
        )
        .bind(member.tenant_id.as_uuid())
        .bind(member.organization_id.as_uuid())
        .bind(member.user_id.as_uuid())
        .bind(&member.roles)
        .bind(member.created_at)
        .bind(member.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(OrganizationMember::from(row))
    }

    async fn remove_member(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "DELETE FROM organization_members WHERE tenant_id = $1 AND organization_id = $2 AND user_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_user_organizations(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<(Organization, Vec<String>)>, DomainError> {
        #[derive(Debug, FromRow)]
        struct Row {
            id: Uuid,
            tenant_id: Uuid,
            slug: String,
            display_name: String,
            verified_domains: Vec<String>,
            branding_override: Option<serde_json::Value>,
            metadata: serde_json::Value,
            enabled: bool,
            created_at: DateTime<Utc>,
            updated_at: DateTime<Utc>,
            roles: Vec<String>,
        }

        let rows: Vec<Row> = sqlx::query_as(
            "SELECT o.id, o.tenant_id, o.slug, o.display_name, o.verified_domains, o.branding_override, \
                    o.metadata, o.enabled, o.created_at, o.updated_at, m.roles \
             FROM organization_members m \
             JOIN organizations o ON o.id = m.organization_id AND o.tenant_id = m.tenant_id \
             WHERE m.tenant_id = $1 AND m.user_id = $2 \
             ORDER BY o.slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let roles = row.roles;
            let org = Organization::try_from(OrganizationRow {
                id: row.id,
                tenant_id: row.tenant_id,
                slug: row.slug,
                display_name: row.display_name,
                verified_domains: row.verified_domains,
                branding_override: row.branding_override,
                metadata: row.metadata,
                enabled: row.enabled,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })?;
            out.push((org, roles));
        }
        Ok(out)
    }

    async fn list_idps(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationIdpBinding>, DomainError> {
        let rows: Vec<OrganizationIdpRow> = sqlx::query_as(
            "SELECT oi.tenant_id, oi.organization_id, oi.idp_id, i.slug AS idp_slug, \
                    i.display_name AS idp_display_name, i.enabled AS idp_enabled, \
                    oi.auto_redirect, oi.created_at \
             FROM organization_idps oi \
             JOIN identity_providers i ON i.id = oi.idp_id AND i.tenant_id = oi.tenant_id \
             WHERE oi.tenant_id = $1 AND oi.organization_id = $2 \
             ORDER BY i.slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(rows.into_iter().map(OrganizationIdpBinding::from).collect())
    }

    async fn bind_idp(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        idp_id: Uuid,
        auto_redirect: bool,
    ) -> Result<OrganizationIdpBinding, DomainError> {
        sqlx::query(
            "INSERT INTO organization_idps (tenant_id, organization_id, idp_id, auto_redirect, created_at) \
             VALUES ($1, $2, $3, $4, NOW()) \
             ON CONFLICT (organization_id, idp_id) DO UPDATE SET \
               auto_redirect = EXCLUDED.auto_redirect",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(idp_id)
        .bind(auto_redirect)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        let row: OrganizationIdpRow = sqlx::query_as(
            "SELECT oi.tenant_id, oi.organization_id, oi.idp_id, i.slug AS idp_slug, \
                    i.display_name AS idp_display_name, i.enabled AS idp_enabled, \
                    oi.auto_redirect, oi.created_at \
             FROM organization_idps oi \
             JOIN identity_providers i ON i.id = oi.idp_id AND i.tenant_id = oi.tenant_id \
             WHERE oi.tenant_id = $1 AND oi.organization_id = $2 AND oi.idp_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(idp_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(OrganizationIdpBinding::from(row))
    }

    async fn unbind_idp(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        idp_id: Uuid,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "DELETE FROM organization_idps WHERE tenant_id = $1 AND organization_id = $2 AND idp_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(idp_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn create_invitation(
        &self,
        inv: &OrganizationInvitation,
    ) -> Result<OrganizationInvitation, DomainError> {
        let row: OrganizationInvitationRow = sqlx::query_as(
            "INSERT INTO organization_invitations \
             (id, tenant_id, organization_id, email, token_hash, roles, invited_by, expires_at, accepted_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             RETURNING id, tenant_id, organization_id, email, token_hash, roles, invited_by, expires_at, accepted_at, revoked_at, created_at",
        )
        .bind(inv.id)
        .bind(inv.tenant_id.as_uuid())
        .bind(inv.organization_id.as_uuid())
        .bind(&inv.email)
        .bind(&inv.token_hash)
        .bind(&inv.roles)
        .bind(&inv.invited_by)
        .bind(inv.expires_at)
        .bind(inv.accepted_at)
        .bind(inv.revoked_at)
        .bind(inv.created_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(OrganizationInvitation::from(row))
    }

    async fn find_invitation_by_id(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
    ) -> Result<Option<OrganizationInvitation>, DomainError> {
        let row: Option<OrganizationInvitationRow> = sqlx::query_as(
            "SELECT id, tenant_id, organization_id, email, token_hash, roles, invited_by, expires_at, accepted_at, revoked_at, created_at \
             FROM organization_invitations \
             WHERE tenant_id = $1 AND organization_id = $2 AND id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(invitation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(OrganizationInvitation::from))
    }

    async fn find_invitation_by_token_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<OrganizationInvitation>, DomainError> {
        let row: Option<OrganizationInvitationRow> = sqlx::query_as(
            "SELECT id, tenant_id, organization_id, email, token_hash, roles, invited_by, expires_at, accepted_at, revoked_at, created_at \
             FROM organization_invitations \
             WHERE tenant_id = $1 AND token_hash = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(OrganizationInvitation::from))
    }

    async fn list_invitations(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationInvitation>, DomainError> {
        let rows: Vec<OrganizationInvitationRow> = sqlx::query_as(
            "SELECT id, tenant_id, organization_id, email, token_hash, roles, invited_by, expires_at, accepted_at, revoked_at, created_at \
             FROM organization_invitations \
             WHERE tenant_id = $1 AND organization_id = $2 \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(rows.into_iter().map(OrganizationInvitation::from).collect())
    }

    async fn mark_invitation_accepted(
        &self,
        tenant_id: TenantId,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE organization_invitations \
             SET accepted_at = $3 \
             WHERE tenant_id = $1 AND id = $2 \
               AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(invitation_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn accept_invitation_atomic(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
        user_id: UserId,
        invite_roles: &[String],
        now: DateTime<Utc>,
    ) -> Result<Option<OrganizationMember>, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let accepted = sqlx::query(
            "UPDATE organization_invitations \
             SET accepted_at = $4 \
             WHERE tenant_id = $1 AND organization_id = $2 AND id = $3 \
               AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > $4",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(invitation_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if accepted.rows_affected() == 0 {
            return Ok(None);
        }

        let existing_roles: Option<(Vec<String>,)> = sqlx::query_as(
            "SELECT roles FROM organization_members \
             WHERE tenant_id = $1 AND organization_id = $2 AND user_id = $3 \
             FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let mut merged_roles: BTreeSet<String> = existing_roles
            .map(|(roles,)| roles.into_iter().collect())
            .unwrap_or_default();
        merged_roles.extend(invite_roles.iter().cloned());
        if merged_roles.len() > MAX_ROLES_PER_MEMBER {
            return Err(DomainError::Validation(format!(
                "at most {MAX_ROLES_PER_MEMBER} roles may be assigned per organization member"
            )));
        }
        let roles: Vec<String> = merged_roles.into_iter().collect();

        let row: OrganizationMemberRow = sqlx::query_as(
            "INSERT INTO organization_members (tenant_id, organization_id, user_id, roles, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $5) \
             ON CONFLICT (organization_id, user_id) DO UPDATE SET \
               roles = EXCLUDED.roles, \
               updated_at = EXCLUDED.updated_at \
             RETURNING tenant_id, organization_id, user_id, roles, created_at, updated_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(&roles)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(Some(OrganizationMember::from(row)))
    }

    async fn revoke_invitation(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE organization_invitations \
             SET revoked_at = $4 \
             WHERE tenant_id = $1 AND organization_id = $2 AND id = $3 \
               AND accepted_at IS NULL AND revoked_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(org_id.as_uuid())
        .bind(invitation_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }
}
