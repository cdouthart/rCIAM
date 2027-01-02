use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use rciam_application::{
    CreatePermissionInput, CreateRoleInput, OrganizationService, PERM_RBAC_READ, PERM_RBAC_WRITE,
    RbacPrincipal, RbacService, RbacTarget, UpdateRoleInput,
};
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::rbac::{EffectiveRbac, Permission, Role, RoleAssignment};
use rciam_domain::values::ids::{GroupId, OrganizationId, UserId};

use crate::error::{AppError, ErrorResponseBody};
use crate::security::{Authorized, TenantAdmin};

#[derive(Debug, Clone, Deserialize)]
pub struct RolePathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub role_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PermissionPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub permission_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserIdPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GroupIdPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub group_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientIdPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub client_id: String,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ListPermissionsQuery {
    #[serde(default)]
    pub resource_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct EffectiveAccessQuery {
    #[serde(default)]
    pub client_id: Option<String>,
    /// Organization slug or UUID.
    #[serde(default)]
    pub organization: Option<String>,
    /// Comma-separated RFC 8707 resource indicators.
    #[serde(default)]
    pub resource: Option<String>,
    /// Space- or comma-separated scopes.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RoleDto {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub is_system: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Role> for RoleDto {
    fn from(r: Role) -> Self {
        Self {
            id: r.id,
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

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PermissionDto {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_identifier: Option<String>,
    pub name: String,
    pub description: String,
    pub is_system: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Permission> for PermissionDto {
    fn from(p: Permission) -> Self {
        Self {
            id: p.id,
            resource_id: p.resource_id,
            resource_identifier: p.resource_identifier,
            name: p.name,
            description: p.description,
            is_system: p.is_system,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RoleDetailDto {
    #[serde(flatten)]
    pub role: RoleDto,
    pub permissions: Vec<PermissionDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RoleAssignmentDto {
    pub role: RoleDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<RoleAssignment> for RoleAssignmentDto {
    fn from(a: RoleAssignment) -> Self {
        Self {
            role: RoleDto::from(a.role),
            organization_id: a.organization_id.map(|o| o.as_uuid()),
            granted_by: a.granted_by,
            created_at: a.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EffectiveRbacDto {
    pub roles: Vec<String>,
    pub client_roles: Vec<String>,
    pub permissions: Vec<String>,
    pub overage: bool,
}

impl From<EffectiveRbac> for EffectiveRbacDto {
    fn from(e: EffectiveRbac) -> Self {
        Self {
            roles: e.roles,
            client_roles: e.client_roles,
            permissions: e.permissions,
            overage: e.overage,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateRoleRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreatePermissionRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub resource_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SetRolePermissionsRequest {
    pub permission_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SetSubjectRolesRequest {
    pub role_ids: Vec<Uuid>,
    #[serde(default)]
    pub organization_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SetClientRolesRequest {
    pub role_ids: Vec<Uuid>,
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/roles",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant and client-scoped roles", body = [RoleDto]),
        (status = 403, description = "Forbidden", body = ErrorResponseBody)
    )
)]
pub async fn list_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
) -> Result<Json<Vec<RoleDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let roles = rbac.list_roles(&auth.tenant).await?;
    Ok(Json(roles.into_iter().map(RoleDto::from).collect()))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/roles",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = CreateRoleRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Created role", body = RoleDto),
        (status = 409, description = "Role already exists", body = ErrorResponseBody)
    )
)]
pub async fn create_role(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Json(body): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<RoleDto>), AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let created = rbac
        .create_role(
            &auth.tenant,
            CreateRoleInput {
                name: body.name,
                display_name: body.display_name,
                description: body.description,
                client_id: body.client_id,
            },
            Some(actor),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(RoleDto::from(created))))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/roles/{role_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("role_id" = Uuid, Path, description = "Role ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Role details and attached permissions", body = RoleDetailDto),
        (status = 404, description = "Role not found", body = ErrorResponseBody)
    )
)]
pub async fn get_role(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<RolePathParams>,
) -> Result<Json<RoleDetailDto>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let (role, perms) = rbac.get_role(&auth.tenant, params.role_id).await?;
    Ok(Json(RoleDetailDto {
        role: RoleDto::from(role),
        permissions: perms.into_iter().map(PermissionDto::from).collect(),
    }))
}

#[utoipa::path(
    patch,
    path = "/t/{tenant_slug}/admin/roles/{role_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("role_id" = Uuid, Path, description = "Role ID")
    ),
    request_body = UpdateRoleRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated role", body = RoleDto),
        (status = 404, description = "Role not found", body = ErrorResponseBody)
    )
)]
pub async fn update_role(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<RolePathParams>,
    Json(body): Json<UpdateRoleRequest>,
) -> Result<Json<RoleDto>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let updated = rbac
        .update_role(
            &auth.tenant,
            params.role_id,
            UpdateRoleInput {
                display_name: body.display_name,
                description: body.description,
            },
            Some(actor),
        )
        .await?;
    Ok(Json(RoleDto::from(updated)))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/roles/{role_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("role_id" = Uuid, Path, description = "Role ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Role deleted"),
        (status = 404, description = "Role not found", body = ErrorResponseBody)
    )
)]
pub async fn delete_role(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<RolePathParams>,
) -> Result<StatusCode, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    let actor = ActorRef::admin(&auth.principal.subject);
    rbac.delete_role(&auth.tenant, params.role_id, Some(actor))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/roles/{role_id}/permissions",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("role_id" = Uuid, Path, description = "Role ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Permissions attached to role", body = [PermissionDto]),
        (status = 404, description = "Role not found", body = ErrorResponseBody)
    )
)]
pub async fn list_role_permissions(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<RolePathParams>,
) -> Result<Json<Vec<PermissionDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let (_, perms) = rbac.get_role(&auth.tenant, params.role_id).await?;
    Ok(Json(perms.into_iter().map(PermissionDto::from).collect()))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/roles/{role_id}/permissions",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("role_id" = Uuid, Path, description = "Role ID")
    ),
    request_body = SetRolePermissionsRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated role permissions", body = [PermissionDto]),
        (status = 403, description = "Privilege escalation rejected", body = ErrorResponseBody)
    )
)]
pub async fn set_role_permissions(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<RolePathParams>,
    Json(body): Json<SetRolePermissionsRequest>,
) -> Result<Json<Vec<PermissionDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    rbac.assert_no_escalation_for_permissions(&auth.tenant, &auth.principal, &body.permission_ids)
        .await?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let perms = rbac
        .set_role_permissions(
            &auth.tenant,
            params.role_id,
            body.permission_ids,
            Some(actor),
        )
        .await?;
    Ok(Json(perms.into_iter().map(PermissionDto::from).collect()))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/permissions",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ListPermissionsQuery
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant permissions", body = [PermissionDto])
    )
)]
pub async fn list_permissions(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Query(query): Query<ListPermissionsQuery>,
) -> Result<Json<Vec<PermissionDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let perms = rbac
        .list_permissions(&auth.tenant, query.resource_id)
        .await?;
    Ok(Json(perms.into_iter().map(PermissionDto::from).collect()))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/permissions",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = CreatePermissionRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Created permission", body = PermissionDto),
        (status = 409, description = "Permission already exists", body = ErrorResponseBody)
    )
)]
pub async fn create_permission(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Json(body): Json<CreatePermissionRequest>,
) -> Result<(StatusCode, Json<PermissionDto>), AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let created = rbac
        .create_permission(
            &auth.tenant,
            CreatePermissionInput {
                name: body.name,
                description: body.description,
                resource_id: body.resource_id,
            },
            Some(actor),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(PermissionDto::from(created))))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/permissions/{permission_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("permission_id" = Uuid, Path, description = "Permission ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Permission deleted"),
        (status = 404, description = "Permission not found", body = ErrorResponseBody)
    )
)]
pub async fn delete_permission(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<PermissionPathParams>,
) -> Result<StatusCode, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    let actor = ActorRef::admin(&auth.principal.subject);
    rbac.delete_permission(&auth.tenant, params.permission_id, Some(actor))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users/{user_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Direct role assignments for user", body = [RoleAssignmentDto])
    )
)]
pub async fn list_user_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<UserIdPathParams>,
) -> Result<Json<Vec<RoleAssignmentDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let rows = rbac
        .list_user_roles(&auth.tenant, UserId::from_uuid(params.user_id))
        .await?;
    Ok(Json(
        rows.into_iter().map(RoleAssignmentDto::from).collect(),
    ))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/users/{user_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User ID")
    ),
    request_body = SetSubjectRolesRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated direct role assignments for user", body = [RoleAssignmentDto])
    )
)]
pub async fn set_user_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<UserIdPathParams>,
    Json(body): Json<SetSubjectRolesRequest>,
) -> Result<Json<Vec<RoleAssignmentDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    rbac.assert_no_escalation_for_roles(&auth.tenant, &auth.principal, &body.role_ids)
        .await?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let rows = rbac
        .set_user_roles(
            &auth.tenant,
            UserId::from_uuid(params.user_id),
            body.organization_id.map(OrganizationId::from_uuid),
            body.role_ids,
            Some(actor),
        )
        .await?;
    Ok(Json(
        rows.into_iter().map(RoleAssignmentDto::from).collect(),
    ))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users/{user_id}/effective-access",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User ID"),
        EffectiveAccessQuery
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Resolved effective roles and permissions", body = EffectiveRbacDto)
    )
)]
pub async fn get_user_effective_access(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<UserIdPathParams>,
    Query(query): Query<EffectiveAccessQuery>,
) -> Result<Json<EffectiveRbacDto>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let user_id = UserId::from_uuid(params.user_id);
    let organization = if let Some(raw_org) = query.organization.as_deref()
        && !raw_org.trim().is_empty()
    {
        let org = orgs
            .find_by_slug_or_id(auth.tenant.id, raw_org.trim())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{raw_org}' not found")))?;
        let member_roles = orgs
            .list_user_organizations(auth.tenant.id, user_id)
            .await?
            .into_iter()
            .find(|(o, _)| o.id == org.id)
            .map_or_else(Vec::new, |(_, roles)| roles);
        Some((org.id, member_roles))
    } else {
        None
    };
    let resources: Vec<String> = query
        .resource
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let scopes: Vec<String> = query
        .scope
        .as_deref()
        .map(|s| {
            s.split([',', ' '])
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let effective = rbac
        .resolve_effective(
            &auth.tenant,
            &RbacPrincipal {
                user_id: Some(user_id),
                group_names: Vec::new(),
                extra_role_names: Vec::new(),
                organization,
            },
            &RbacTarget {
                client_id: query.client_id.unwrap_or_default(),
                resources,
                scopes,
                client_assignments: false,
            },
        )
        .await?;
    Ok(Json(EffectiveRbacDto::from(effective)))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/groups/{group_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Role assignments for group", body = [RoleAssignmentDto])
    )
)]
pub async fn list_group_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<GroupIdPathParams>,
) -> Result<Json<Vec<RoleAssignmentDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let rows = rbac
        .list_group_roles(&auth.tenant, GroupId::from_uuid(params.group_id))
        .await?;
    Ok(Json(
        rows.into_iter().map(RoleAssignmentDto::from).collect(),
    ))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/groups/{group_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group ID")
    ),
    request_body = SetSubjectRolesRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated role assignments for group", body = [RoleAssignmentDto])
    )
)]
pub async fn set_group_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<GroupIdPathParams>,
    Json(body): Json<SetSubjectRolesRequest>,
) -> Result<Json<Vec<RoleAssignmentDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    rbac.assert_no_escalation_for_roles(&auth.tenant, &auth.principal, &body.role_ids)
        .await?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let rows = rbac
        .set_group_roles(
            &auth.tenant,
            GroupId::from_uuid(params.group_id),
            body.organization_id.map(OrganizationId::from_uuid),
            body.role_ids,
            Some(actor),
        )
        .await?;
    Ok(Json(
        rows.into_iter().map(RoleAssignmentDto::from).collect(),
    ))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Roles assigned to client for M2M tokens", body = [RoleDto])
    )
)]
pub async fn list_client_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<ClientIdPathParams>,
) -> Result<Json<Vec<RoleDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_READ)?;
    let roles = rbac
        .list_client_roles(&auth.tenant, &params.client_id)
        .await?;
    Ok(Json(roles.into_iter().map(RoleDto::from).collect()))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/roles",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client ID")
    ),
    request_body = SetClientRolesRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated roles assigned to client", body = [RoleDto])
    )
)]
pub async fn set_client_roles(
    auth: Authorized<TenantAdmin>,
    State(rbac): State<RbacService>,
    Path(params): Path<ClientIdPathParams>,
    Json(body): Json<SetClientRolesRequest>,
) -> Result<Json<Vec<RoleDto>>, AppError> {
    RbacService::require_permission(&auth.principal, PERM_RBAC_WRITE)?;
    rbac.assert_no_escalation_for_roles(&auth.tenant, &auth.principal, &body.role_ids)
        .await?;
    let actor = ActorRef::admin(&auth.principal.subject);
    let roles = rbac
        .set_client_roles(&auth.tenant, &params.client_id, body.role_ids, Some(actor))
        .await?;
    Ok(Json(roles.into_iter().map(RoleDto::from).collect()))
}
