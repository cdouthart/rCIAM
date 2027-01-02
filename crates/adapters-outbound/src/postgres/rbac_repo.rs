use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::rbac::{Permission, Role, RoleAssignment, RoleResolutionQuery};
use rciam_domain::ports::repositories::RbacRepository;
use rciam_domain::values::ids::{GroupId, OrganizationId, TenantId, UserId};

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

fn map_write_err(e: sqlx::Error, what: &str) -> DomainError {
    if let Some(db) = e.as_database_error() {
        if db.is_unique_violation() {
            return DomainError::Conflict(format!("{what} already exists"));
        }
        if db.is_foreign_key_violation() {
            return DomainError::Validation(format!("{what} references an unknown entity"));
        }
    }
    db_err(e)
}

macro_rules! role_cols {
    () => {
        "r.id, r.tenant_id, r.client_id, r.name, r.display_name, r.description, \
         r.is_system, r.created_at, r.updated_at"
    };
}

macro_rules! perm_cols {
    () => {
        "p.id, p.tenant_id, p.resource_id, res.identifier AS resource_identifier, \
         p.name, p.description, p.is_system, p.created_at, p.updated_at"
    };
}

#[derive(Debug, FromRow)]
struct RoleRow {
    id: Uuid,
    tenant_id: Uuid,
    client_id: Option<String>,
    name: String,
    display_name: String,
    description: String,
    is_system: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<RoleRow> for Role {
    fn from(r: RoleRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            client_id: r.client_id,
            name: r.name,
            display_name: r.display_name,
            description: r.description,
            is_system: r.is_system,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct RoleAssignmentRow {
    id: Uuid,
    tenant_id: Uuid,
    client_id: Option<String>,
    name: String,
    display_name: String,
    description: String,
    is_system: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    organization_id: Option<Uuid>,
    granted_by: Option<String>,
    assigned_at: DateTime<Utc>,
}

impl From<RoleAssignmentRow> for RoleAssignment {
    fn from(r: RoleAssignmentRow) -> Self {
        Self {
            role: Role {
                id: r.id,
                tenant_id: TenantId::from_uuid(r.tenant_id),
                client_id: r.client_id,
                name: r.name,
                display_name: r.display_name,
                description: r.description,
                is_system: r.is_system,
                created_at: r.created_at,
                updated_at: r.updated_at,
            },
            organization_id: r.organization_id.map(OrganizationId::from_uuid),
            granted_by: r.granted_by,
            created_at: r.assigned_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct PermissionRow {
    id: Uuid,
    tenant_id: Uuid,
    resource_id: Option<Uuid>,
    resource_identifier: Option<String>,
    name: String,
    description: String,
    is_system: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<PermissionRow> for Permission {
    fn from(r: PermissionRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            resource_id: r.resource_id,
            resource_identifier: r.resource_identifier,
            name: r.name,
            description: r.description,
            is_system: r.is_system,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

/// PostgreSQL implementation of [`RbacRepository`].
#[derive(Clone)]
pub struct PostgresRbacRepository {
    pool: PgPool,
}

impl PostgresRbacRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn assert_roles_exist(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant_id: TenantId,
        role_ids: &[Uuid],
    ) -> Result<(), DomainError> {
        if role_ids.is_empty() {
            return Ok(());
        }
        let found: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE tenant_id = $1 AND id = ANY($2)")
                .bind(tenant_id.as_uuid())
                .bind(role_ids)
                .fetch_one(&mut **tx)
                .await
                .map_err(db_err)?;
        if usize::try_from(found).unwrap_or(usize::MAX) != role_ids.len() {
            return Err(DomainError::Validation(
                "one or more role ids do not exist in this tenant".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl RbacRepository for PostgresRbacRepository {
    async fn list_roles(&self, tenant_id: TenantId) -> Result<Vec<Role>, DomainError> {
        let rows: Vec<RoleRow> = sqlx::query_as(concat!(
            "SELECT ",
            role_cols!(),
            " FROM roles r WHERE r.tenant_id = $1 \
             ORDER BY r.client_id NULLS FIRST, lower(r.name)"
        ))
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Role::from).collect())
    }

    async fn find_role(&self, tenant_id: TenantId, id: Uuid) -> Result<Option<Role>, DomainError> {
        let row: Option<RoleRow> = sqlx::query_as(concat!(
            "SELECT ",
            role_cols!(),
            " FROM roles r WHERE r.tenant_id = $1 AND r.id = $2"
        ))
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(Role::from))
    }

    async fn find_role_by_name(
        &self,
        tenant_id: TenantId,
        client_id: Option<&str>,
        name: &str,
    ) -> Result<Option<Role>, DomainError> {
        let row: Option<RoleRow> = sqlx::query_as(concat!(
            "SELECT ",
            role_cols!(),
            " FROM roles r WHERE r.tenant_id = $1 \
             AND r.client_id IS NOT DISTINCT FROM $2 AND lower(r.name) = lower($3)"
        ))
        .bind(tenant_id.as_uuid())
        .bind(client_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(Role::from))
    }

    async fn count_roles(&self, tenant_id: TenantId) -> Result<i64, DomainError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE tenant_id = $1")
            .bind(tenant_id.as_uuid())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn create_role(&self, role: &Role) -> Result<Role, DomainError> {
        sqlx::query(
            "INSERT INTO roles (id, tenant_id, client_id, name, display_name, description, \
             is_system, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(role.id)
        .bind(role.tenant_id.as_uuid())
        .bind(&role.client_id)
        .bind(&role.name)
        .bind(&role.display_name)
        .bind(&role.description)
        .bind(role.is_system)
        .bind(role.created_at)
        .bind(role.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_write_err(e, "role"))?;
        Ok(role.clone())
    }

    async fn update_role(&self, role: &Role) -> Result<Option<Role>, DomainError> {
        let row: Option<RoleRow> = sqlx::query_as(
            "UPDATE roles r SET display_name = $3, description = $4, updated_at = $5 \
             WHERE r.tenant_id = $1 AND r.id = $2 \
             RETURNING r.id, r.tenant_id, r.client_id, r.name, r.display_name, r.description, \
             r.is_system, r.created_at, r.updated_at",
        )
        .bind(role.tenant_id.as_uuid())
        .bind(role.id)
        .bind(&role.display_name)
        .bind(&role.description)
        .bind(role.updated_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(Role::from))
    }

    async fn delete_role(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM roles WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_permissions(
        &self,
        tenant_id: TenantId,
        resource_id: Option<Uuid>,
    ) -> Result<Vec<Permission>, DomainError> {
        let rows: Vec<PermissionRow> = sqlx::query_as(concat!(
            "SELECT ",
            perm_cols!(),
            " FROM permissions p \
             LEFT JOIN resources res ON res.id = p.resource_id \
             WHERE p.tenant_id = $1 AND ($2::uuid IS NULL OR p.resource_id = $2) \
             ORDER BY res.identifier NULLS FIRST, lower(p.name)"
        ))
        .bind(tenant_id.as_uuid())
        .bind(resource_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Permission::from).collect())
    }

    async fn find_permission(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Permission>, DomainError> {
        let row: Option<PermissionRow> = sqlx::query_as(concat!(
            "SELECT ",
            perm_cols!(),
            " FROM permissions p \
             LEFT JOIN resources res ON res.id = p.resource_id \
             WHERE p.tenant_id = $1 AND p.id = $2"
        ))
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(Permission::from))
    }

    async fn count_permissions(&self, tenant_id: TenantId) -> Result<i64, DomainError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM permissions WHERE tenant_id = $1")
            .bind(tenant_id.as_uuid())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn create_permission(&self, permission: &Permission) -> Result<Permission, DomainError> {
        if let Some(resource_id) = permission.resource_id {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM resources WHERE tenant_id = $1 AND id = $2)",
            )
            .bind(permission.tenant_id.as_uuid())
            .bind(resource_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
            if !exists {
                return Err(DomainError::Validation(
                    "resource does not exist in this tenant".into(),
                ));
            }
        }
        sqlx::query(
            "INSERT INTO permissions (id, tenant_id, resource_id, name, description, is_system, \
             created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(permission.id)
        .bind(permission.tenant_id.as_uuid())
        .bind(permission.resource_id)
        .bind(&permission.name)
        .bind(&permission.description)
        .bind(permission.is_system)
        .bind(permission.created_at)
        .bind(permission.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_write_err(e, "permission"))?;
        self.find_permission(permission.tenant_id, permission.id)
            .await?
            .ok_or_else(|| DomainError::Internal("permission vanished after insert".into()))
    }

    async fn delete_permission(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM permissions WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_role_permissions(
        &self,
        tenant_id: TenantId,
        role_id: Uuid,
    ) -> Result<Vec<Permission>, DomainError> {
        let rows: Vec<PermissionRow> = sqlx::query_as(concat!(
            "SELECT ",
            perm_cols!(),
            " FROM role_permissions rp \
             JOIN permissions p ON p.id = rp.permission_id \
             LEFT JOIN resources res ON res.id = p.resource_id \
             WHERE rp.tenant_id = $1 AND rp.role_id = $2 \
             ORDER BY res.identifier NULLS FIRST, lower(p.name)"
        ))
        .bind(tenant_id.as_uuid())
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Permission::from).collect())
    }

    async fn set_role_permissions(
        &self,
        tenant_id: TenantId,
        role_id: Uuid,
        permission_ids: &[Uuid],
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let role_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(role_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !role_exists {
            return Err(DomainError::NotFound(format!("role {role_id} not found")));
        }
        if !permission_ids.is_empty() {
            let found: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM permissions WHERE tenant_id = $1 AND id = ANY($2)",
            )
            .bind(tenant_id.as_uuid())
            .bind(permission_ids)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            if usize::try_from(found).unwrap_or(usize::MAX) != permission_ids.len() {
                return Err(DomainError::Validation(
                    "one or more permission ids do not exist in this tenant".into(),
                ));
            }
        }
        sqlx::query("DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let now = Utc::now();
        for pid in permission_ids {
            sqlx::query(
                "INSERT INTO role_permissions (tenant_id, role_id, permission_id, created_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(role_id)
            .bind(pid)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_write_err(e, "role permission"))?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn list_user_roles(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        let rows: Vec<RoleAssignmentRow> = sqlx::query_as(
            "SELECT r.id, r.tenant_id, r.client_id, r.name, r.display_name, r.description, \
             r.is_system, r.created_at, r.updated_at, ur.organization_id, ur.granted_by, \
             ur.created_at AS assigned_at \
             FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
             WHERE ur.tenant_id = $1 AND ur.user_id = $2 ORDER BY lower(r.name)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(RoleAssignment::from).collect())
    }

    async fn set_user_roles(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        organization_id: Option<OrganizationId>,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError> {
        let org = organization_id.map(|o| o.as_uuid());
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let user_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !user_exists {
            return Err(DomainError::NotFound(format!("user {user_id} not found")));
        }
        if let Some(oid) = org {
            let org_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM organizations WHERE tenant_id = $1 AND id = $2)",
            )
            .bind(tenant_id.as_uuid())
            .bind(oid)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            if !org_exists {
                return Err(DomainError::NotFound(format!(
                    "organization {oid} not found"
                )));
            }
        }
        Self::assert_roles_exist(&mut tx, tenant_id, role_ids).await?;
        sqlx::query(
            "DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2 \
             AND organization_id IS NOT DISTINCT FROM $3 AND source_idp_id IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(org)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let now = Utc::now();
        for rid in role_ids {
            sqlx::query(
                "INSERT INTO user_roles (id, tenant_id, user_id, role_id, organization_id, \
                 granted_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::now_v7())
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(rid)
            .bind(org)
            .bind(granted_by)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_write_err(e, "user role assignment"))?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn list_group_roles(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        let rows: Vec<RoleAssignmentRow> = sqlx::query_as(
            "SELECT r.id, r.tenant_id, r.client_id, r.name, r.display_name, r.description, \
             r.is_system, r.created_at, r.updated_at, gr.organization_id, gr.granted_by, \
             gr.created_at AS assigned_at \
             FROM group_roles gr JOIN roles r ON r.id = gr.role_id \
             WHERE gr.tenant_id = $1 AND gr.group_id = $2 ORDER BY lower(r.name)",
        )
        .bind(tenant_id.as_uuid())
        .bind(group_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(RoleAssignment::from).collect())
    }

    async fn set_group_roles(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
        organization_id: Option<OrganizationId>,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError> {
        let org = organization_id.map(|o| o.as_uuid());
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let group_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(group_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !group_exists {
            return Err(DomainError::NotFound(format!("group {group_id} not found")));
        }
        if let Some(oid) = org {
            let org_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM organizations WHERE tenant_id = $1 AND id = $2)",
            )
            .bind(tenant_id.as_uuid())
            .bind(oid)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            if !org_exists {
                return Err(DomainError::NotFound(format!(
                    "organization {oid} not found"
                )));
            }
        }
        Self::assert_roles_exist(&mut tx, tenant_id, role_ids).await?;
        sqlx::query(
            "DELETE FROM group_roles WHERE tenant_id = $1 AND group_id = $2 \
             AND organization_id IS NOT DISTINCT FROM $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(group_id.as_uuid())
        .bind(org)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let now = Utc::now();
        for rid in role_ids {
            sqlx::query(
                "INSERT INTO group_roles (id, tenant_id, group_id, role_id, organization_id, \
                 granted_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::now_v7())
            .bind(tenant_id.as_uuid())
            .bind(group_id.as_uuid())
            .bind(rid)
            .bind(org)
            .bind(granted_by)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_write_err(e, "group role assignment"))?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn list_client_roles(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Vec<Role>, DomainError> {
        let rows: Vec<RoleRow> = sqlx::query_as(concat!(
            "SELECT ",
            role_cols!(),
            " FROM client_roles cr JOIN roles r ON r.id = cr.role_id \
             WHERE cr.tenant_id = $1 AND cr.client_id = $2 ORDER BY lower(r.name)"
        ))
        .bind(tenant_id.as_uuid())
        .bind(client_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Role::from).collect())
    }

    async fn set_client_roles(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::assert_roles_exist(&mut tx, tenant_id, role_ids).await?;
        sqlx::query("DELETE FROM client_roles WHERE tenant_id = $1 AND client_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(client_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let now = Utc::now();
        for rid in role_ids {
            sqlx::query(
                "INSERT INTO client_roles (tenant_id, client_id, role_id, granted_by, created_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(client_id)
            .bind(rid)
            .bind(granted_by)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_write_err(e, "client role assignment"))?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn resolve_roles(&self, query: &RoleResolutionQuery) -> Result<Vec<Role>, DomainError> {
        let extra_names: Vec<String> = query
            .extra_role_names
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();
        let rows: Vec<RoleRow> = sqlx::query_as(concat!(
            "SELECT ",
            role_cols!(),
            " FROM roles r WHERE r.tenant_id = $1 \
             AND (r.client_id IS NULL OR r.client_id = $6) \
             AND r.id IN ( \
               SELECT ur.role_id FROM user_roles ur \
                 WHERE ur.tenant_id = $1 AND ur.user_id = $2 \
                   AND (ur.organization_id IS NULL OR ur.organization_id = $4) \
               UNION \
               SELECT gr.role_id FROM group_roles gr \
                 WHERE gr.tenant_id = $1 \
                   AND (gr.organization_id IS NULL OR gr.organization_id = $4) \
                   AND gr.group_id IN ( \
                     SELECT g.id FROM groups g WHERE g.tenant_id = $1 AND ( \
                       g.name = ANY($3) \
                       OR g.id IN (SELECT ug.group_id FROM user_groups ug \
                                   WHERE ug.tenant_id = $1 AND ug.user_id = $2))) \
               UNION \
               SELECT r2.id FROM roles r2 \
                 WHERE r2.tenant_id = $1 AND r2.client_id IS NULL \
                   AND lower(r2.name) = ANY($5) \
               UNION \
               SELECT cr.role_id FROM client_roles cr \
                 WHERE cr.tenant_id = $1 AND cr.client_id = $6 AND $7 \
             ) ORDER BY lower(r.name)"
        ))
        .bind(query.tenant_id.as_uuid())
        .bind(query.user_id.map(|u| u.as_uuid()))
        .bind(&query.group_names)
        .bind(query.organization_id.map(|o| o.as_uuid()))
        .bind(&extra_names)
        .bind(&query.client_id)
        .bind(query.include_client_assignments)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Role::from).collect())
    }

    async fn permissions_for_roles(
        &self,
        tenant_id: TenantId,
        role_ids: &[Uuid],
    ) -> Result<Vec<Permission>, DomainError> {
        if role_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<PermissionRow> = sqlx::query_as(concat!(
            "SELECT DISTINCT ",
            perm_cols!(),
            " FROM role_permissions rp \
             JOIN permissions p ON p.id = rp.permission_id \
             LEFT JOIN resources res ON res.id = p.resource_id \
             WHERE rp.tenant_id = $1 AND rp.role_id = ANY($2)"
        ))
        .bind(tenant_id.as_uuid())
        .bind(role_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(Permission::from).collect())
    }

    async fn sync_idp_roles(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        idp_id: Uuid,
        role_names: &[String],
    ) -> Result<(), DomainError> {
        let mut normalized: Vec<String> = Vec::with_capacity(role_names.len());
        for name in role_names {
            let trimmed = name.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && !normalized.contains(&trimmed) {
                normalized.push(trimmed);
            }
        }

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let user_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !user_exists {
            return Err(DomainError::NotFound(format!("user {user_id} not found")));
        }

        let target_ids: Vec<Uuid> = if normalized.is_empty() {
            Vec::new()
        } else {
            sqlx::query_scalar(
                "SELECT id FROM roles \
                 WHERE tenant_id = $1 AND client_id IS NULL AND lower(name) = ANY($2)",
            )
            .bind(tenant_id.as_uuid())
            .bind(&normalized)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        };

        // Remove stale IdP-managed tenant-wide role grants; manual and org-scoped rows stay intact.
        if target_ids.is_empty() {
            sqlx::query(
                "DELETE FROM user_roles \
                 WHERE tenant_id = $1 AND user_id = $2 \
                   AND source_idp_id = $3 AND organization_id IS NULL",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(idp_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "DELETE FROM user_roles \
                 WHERE tenant_id = $1 AND user_id = $2 \
                   AND source_idp_id = $3 AND organization_id IS NULL \
                   AND NOT (role_id = ANY($4))",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(idp_id)
            .bind(&target_ids)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        let now = Utc::now();
        let granted_by = format!("idp:{idp_id}");
        for rid in &target_ids {
            sqlx::query(
                "INSERT INTO user_roles \
                 (id, tenant_id, user_id, role_id, organization_id, granted_by, created_at, source_idp_id) \
                 VALUES ($1, $2, $3, $4, NULL, $5, $6, $7) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::now_v7())
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(*rid)
            .bind(&granted_by)
            .bind(now)
            .bind(idp_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_write_err(e, "idp role assignment"))?;
        }

        tx.commit().await.map_err(db_err)
    }
}
