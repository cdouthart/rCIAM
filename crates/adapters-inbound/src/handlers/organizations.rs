use axum::Json;
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::response::{Html, IntoResponse, Response};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use minijinja::context;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use rciam_application::{
    AuthService, CreateInvitationInput, CreateOrganizationInput, OrganizationService,
    UpdateOrganizationInput,
};
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::organization::{
    Organization, OrganizationIdpBinding, OrganizationInvitation, OrganizationMember,
    OrganizationMemberDetail,
};
use rciam_domain::models::tenant::{
    AuthLayout, BorderRadiusScale, ColorMode, FontFamily, OrganizationBrandingOverride, ThemePreset,
};

const MAX_INVITATION_BODY_BYTES: usize = 4096;
const MAX_INVITATION_TOKEN_LEN: usize = 512;

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}
use rciam_domain::values::ids::{OrganizationId, SessionId, UserId};

use crate::error::{AppError, ErrorResponseBody};
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::SESSION_COOKIE_NAME;
use crate::security::{Authorized, TenantAdmin};
use crate::templates::TemplateEngine;

#[derive(Debug, Clone, Deserialize)]
pub struct OrgPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub org_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OrgMemberPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub org_id: String,
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OrgIdpPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub org_id: String,
    pub idp_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OrgInvitationPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub org_id: String,
    pub invitation_id: Uuid,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ListOrganizationsQuery {
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ListOrganizationMembersQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Typed partial branding override DTO for organizations (rejects unknown fields).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OrganizationBrandingOverrideDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_alt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tagline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub preset: Option<ThemePreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub color_mode: Option<ColorMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub layout: Option<AuthLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub border_radius: Option<BorderRadiusScale>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub font_family: Option<FontFamily>,
}

impl From<OrganizationBrandingOverride> for OrganizationBrandingOverrideDto {
    fn from(b: OrganizationBrandingOverride) -> Self {
        Self {
            display_name: b.display_name,
            logo_url: b.logo_url,
            logo_alt: b.logo_alt,
            favicon_url: b.favicon_url,
            tagline: b.tagline,
            support_url: b.support_url,
            privacy_url: b.privacy_url,
            terms_url: b.terms_url,
            footer_text: b.footer_text,
            preset: b.preset,
            color_mode: b.color_mode,
            layout: b.layout,
            primary_color: b.primary_color,
            accent_color: b.accent_color,
            background_color: b.background_color,
            surface_color: b.surface_color,
            text_color: b.text_color,
            border_radius: b.border_radius,
            font_family: b.font_family,
        }
    }
}

impl From<OrganizationBrandingOverrideDto> for OrganizationBrandingOverride {
    fn from(b: OrganizationBrandingOverrideDto) -> Self {
        Self {
            display_name: b.display_name,
            logo_url: b.logo_url,
            logo_alt: b.logo_alt,
            favicon_url: b.favicon_url,
            tagline: b.tagline,
            support_url: b.support_url,
            privacy_url: b.privacy_url,
            terms_url: b.terms_url,
            footer_text: b.footer_text,
            preset: b.preset,
            color_mode: b.color_mode,
            layout: b.layout,
            primary_color: b.primary_color,
            accent_color: b.accent_color,
            background_color: b.background_color,
            surface_color: b.surface_color,
            text_color: b.text_color,
            border_radius: b.border_radius,
            font_family: b.font_family,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub verified_domains: Vec<String>,
    pub branding_override: Option<OrganizationBrandingOverrideDto>,
    pub metadata: serde_json::Map<String, serde_json::Value>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Organization> for OrganizationDto {
    fn from(o: Organization) -> Self {
        Self {
            id: o.id.as_uuid(),
            slug: o.slug,
            display_name: o.display_name,
            verified_domains: o.verified_domains,
            branding_override: o
                .branding_override
                .map(OrganizationBrandingOverrideDto::from),
            metadata: o.metadata,
            enabled: o.enabled,
            created_at: o.created_at,
            updated_at: o.updated_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOrganizationRequest {
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub verified_domains: Vec<String>,
    #[serde(default)]
    pub branding_override: Option<OrganizationBrandingOverrideDto>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateOrganizationRequest {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub verified_domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<OrganizationBrandingOverrideDto>)]
    pub branding_override: Option<Option<OrganizationBrandingOverrideDto>>,
    #[serde(default)]
    pub metadata: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationMemberDto {
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub roles: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<OrganizationMember> for OrganizationMemberDto {
    fn from(m: OrganizationMember) -> Self {
        Self {
            organization_id: m.organization_id.as_uuid(),
            user_id: m.user_id.as_uuid(),
            roles: m.roles,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationMemberDetailDto {
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub roles: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<OrganizationMemberDetail> for OrganizationMemberDetailDto {
    fn from(m: OrganizationMemberDetail) -> Self {
        Self {
            organization_id: m.organization_id.as_uuid(),
            user_id: m.user_id.as_uuid(),
            email: m.email,
            display_name: m.display_name,
            roles: m.roles,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationMembersPageDto {
    pub items: Vec<OrganizationMemberDetailDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AddOrganizationMemberRequest {
    pub user_id: Uuid,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateOrganizationMemberRequest {
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationIdpBindingDto {
    pub organization_id: Uuid,
    pub idp_id: Uuid,
    pub idp_slug: String,
    pub idp_display_name: String,
    pub idp_enabled: bool,
    pub auto_redirect: bool,
    pub created_at: DateTime<Utc>,
}

impl From<OrganizationIdpBinding> for OrganizationIdpBindingDto {
    fn from(b: OrganizationIdpBinding) -> Self {
        Self {
            organization_id: b.organization_id.as_uuid(),
            idp_id: b.idp_id,
            idp_slug: b.idp_slug,
            idp_display_name: b.idp_display_name,
            idp_enabled: b.idp_enabled,
            auto_redirect: b.auto_redirect,
            created_at: b.created_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct BindOrganizationIdpRequest {
    pub idp_id: Uuid,
    #[serde(default)]
    pub auto_redirect: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationInvitationDto {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub email: String,
    pub roles: Vec<String>,
    pub invited_by: Option<String>,
    pub status: String,
    pub expires_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<OrganizationInvitation> for OrganizationInvitationDto {
    fn from(i: OrganizationInvitation) -> Self {
        let status = i.status_at(Utc::now()).to_owned();
        Self {
            id: i.id,
            organization_id: i.organization_id.as_uuid(),
            email: i.email,
            roles: i.roles,
            invited_by: i.invited_by,
            status,
            expires_at: i.expires_at,
            accepted_at: i.accepted_at,
            revoked_at: i.revoked_at,
            created_at: i.created_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOrganizationInvitationRequest {
    pub email: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub send_email: Option<bool>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrganizationInvitationCreatedDto {
    #[serde(flatten)]
    pub invitation: OrganizationInvitationDto,
    /// Plaintext invitation token returned exactly once on creation.
    pub token: String,
    pub accept_url: String,
    pub email_sent: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcceptInvitationQuery {
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitationForm {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AcceptedInvitationDto {
    pub organization: OrganizationDto,
    pub member: OrganizationMemberDto,
}

async fn resolve_org_id(
    orgs: &OrganizationService,
    tenant_id: rciam_domain::values::ids::TenantId,
    raw: &str,
) -> Result<OrganizationId, AppError> {
    if let Ok(uuid) = Uuid::parse_str(raw.trim()) {
        return Ok(OrganizationId::from_uuid(uuid));
    }
    let org = orgs
        .find_by_slug_or_id(tenant_id, raw)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("organization '{raw}' not found")))?;
    Ok(org.id)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/organizations",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ListOrganizationsQuery
    ),
    responses(
        (status = 200, description = "Organizations list", body = Vec<OrganizationDto>),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn list_organizations(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Query(q): Query<ListOrganizationsQuery>,
) -> Result<Json<Vec<OrganizationDto>>, AppError> {
    let tenant = auth.tenant;
    let items = orgs.list_organizations(tenant.id, q.q.as_deref()).await?;
    Ok(Json(items.into_iter().map(OrganizationDto::from).collect()))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/organizations",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = CreateOrganizationRequest,
    responses(
        (status = 201, description = "Organization created", body = OrganizationDto),
        (status = 400, description = "Validation error", body = ErrorResponseBody),
        (status = 409, description = "Slug already exists", body = ErrorResponseBody)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn create_organization(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Json(body): Json<CreateOrganizationRequest>,
) -> Result<impl IntoResponse, AppError> {
    let tenant = auth.tenant;
    let branding_override = body
        .branding_override
        .map(OrganizationBrandingOverride::from);
    let created = orgs
        .create_organization(
            &tenant,
            CreateOrganizationInput {
                slug: body.slug,
                display_name: body.display_name,
                verified_domains: body.verified_domains,
                branding_override,
                metadata: body.metadata,
                enabled: body.enabled,
            },
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(OrganizationDto::from(created))))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    responses(
        (status = 200, description = "Organization details", body = OrganizationDto),
        (status = 404, description = "Organization not found", body = ErrorResponseBody)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn get_organization(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
) -> Result<Json<OrganizationDto>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let org = orgs.get_organization(tenant.id, org_id).await?;
    Ok(Json(OrganizationDto::from(org)))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    request_body = UpdateOrganizationRequest,
    responses(
        (status = 200, description = "Organization updated", body = OrganizationDto),
        (status = 400, description = "Validation error", body = ErrorResponseBody),
        (status = 404, description = "Organization not found", body = ErrorResponseBody)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn update_organization(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
    Json(body): Json<UpdateOrganizationRequest>,
) -> Result<Json<OrganizationDto>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let branding_override = body
        .branding_override
        .map(|opt| opt.map(OrganizationBrandingOverride::from));
    let updated = orgs
        .update_organization(
            &tenant,
            org_id,
            UpdateOrganizationInput {
                slug: body.slug,
                display_name: body.display_name,
                verified_domains: body.verified_domains,
                branding_override,
                metadata: body.metadata,
                enabled: body.enabled,
            },
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok(Json(OrganizationDto::from(updated)))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    responses(
        (status = 204, description = "Organization deleted"),
        (status = 404, description = "Organization not found", body = ErrorResponseBody)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn delete_organization(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
) -> Result<StatusCode, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    orgs.delete_organization(
        &tenant,
        org_id,
        Some(ActorRef::admin(auth.principal.subject.clone())),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/members",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug"),
        ListOrganizationMembersQuery
    ),
    responses(
        (status = 200, description = "Organization members page", body = OrganizationMembersPageDto)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn list_organization_members(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
    Query(q): Query<ListOrganizationMembersQuery>,
) -> Result<Json<OrganizationMembersPageDto>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    let (items, total) = orgs
        .list_members(tenant.id, org_id, q.q.as_deref(), limit, offset)
        .await?;
    Ok(Json(OrganizationMembersPageDto {
        items: items
            .into_iter()
            .map(OrganizationMemberDetailDto::from)
            .collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/members",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    request_body = AddOrganizationMemberRequest,
    responses(
        (status = 201, description = "Organization member added", body = OrganizationMemberDto)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn add_organization_member(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
    Json(body): Json<AddOrganizationMemberRequest>,
) -> Result<impl IntoResponse, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let saved = orgs
        .add_member(
            &tenant,
            org_id,
            UserId::from_uuid(body.user_id),
            &body.roles,
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(OrganizationMemberDto::from(saved)),
    ))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/members/{user_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    request_body = UpdateOrganizationMemberRequest,
    responses(
        (status = 200, description = "Organization member updated", body = OrganizationMemberDto)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn update_organization_member(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgMemberPathParams>,
    Json(body): Json<UpdateOrganizationMemberRequest>,
) -> Result<Json<OrganizationMemberDto>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let saved = orgs
        .update_member_roles(
            &tenant,
            org_id,
            UserId::from_uuid(params.user_id),
            &body.roles,
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok(Json(OrganizationMemberDto::from(saved)))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/members/{user_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    responses((status = 204, description = "Organization member removed")),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn remove_organization_member(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgMemberPathParams>,
) -> Result<StatusCode, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    orgs.remove_member(
        &tenant,
        org_id,
        UserId::from_uuid(params.user_id),
        Some(ActorRef::admin(auth.principal.subject.clone())),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/idps",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    responses(
        (status = 200, description = "Bound identity providers", body = Vec<OrganizationIdpBindingDto>)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn list_organization_idps(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
) -> Result<Json<Vec<OrganizationIdpBindingDto>>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let bindings = orgs.list_idps(tenant.id, org_id).await?;
    Ok(Json(
        bindings
            .into_iter()
            .map(OrganizationIdpBindingDto::from)
            .collect(),
    ))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/idps",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    request_body = BindOrganizationIdpRequest,
    responses(
        (status = 201, description = "Identity provider bound", body = OrganizationIdpBindingDto)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn bind_organization_idp(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
    Json(body): Json<BindOrganizationIdpRequest>,
) -> Result<impl IntoResponse, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let binding = orgs
        .bind_idp(
            &tenant,
            org_id,
            body.idp_id,
            body.auto_redirect,
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(OrganizationIdpBindingDto::from(binding)),
    ))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/idps/{idp_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug"),
        ("idp_id" = Uuid, Path, description = "Identity Provider UUID")
    ),
    responses((status = 204, description = "Identity provider unbound")),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn unbind_organization_idp(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgIdpPathParams>,
) -> Result<StatusCode, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    orgs.unbind_idp(
        &tenant,
        org_id,
        params.idp_id,
        Some(ActorRef::admin(auth.principal.subject.clone())),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/invitations",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    responses(
        (status = 200, description = "Organization invitations (tokens redacted)", body = Vec<OrganizationInvitationDto>)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn list_organization_invitations(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
) -> Result<Json<Vec<OrganizationInvitationDto>>, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let invs = orgs.list_invitations(tenant.id, org_id).await?;
    Ok(Json(
        invs.into_iter()
            .map(OrganizationInvitationDto::from)
            .collect(),
    ))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/invitations",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug")
    ),
    request_body = CreateOrganizationInvitationRequest,
    responses(
        (status = 201, description = "Invitation created (token shown once)", body = OrganizationInvitationCreatedDto)
    ),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn create_organization_invitation(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgPathParams>,
    Json(body): Json<CreateOrganizationInvitationRequest>,
) -> Result<impl IntoResponse, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    let created = orgs
        .create_invitation(
            &tenant,
            org_id,
            CreateInvitationInput {
                email: body.email,
                roles: body.roles,
                ttl_secs: body.ttl_secs,
                invited_by: Some(auth.principal.subject.clone()),
                send_email: body.send_email.unwrap_or(true),
            },
            Some(ActorRef::admin(auth.principal.subject.clone())),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(OrganizationInvitationCreatedDto {
            invitation: OrganizationInvitationDto::from(created.invitation),
            token: created.token,
            accept_url: created.accept_url,
            email_sent: created.email_sent,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/organizations/{org_id}/invitations/{invitation_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("org_id" = String, Path, description = "Organization UUID or slug"),
        ("invitation_id" = Uuid, Path, description = "Invitation UUID")
    ),
    responses((status = 204, description = "Invitation revoked")),
    security(("bearer_auth" = ["rciam:admin"]))
)]
pub async fn revoke_organization_invitation(
    auth: Authorized<TenantAdmin>,
    State(orgs): State<OrganizationService>,
    Path(params): Path<OrgInvitationPathParams>,
) -> Result<StatusCode, AppError> {
    let tenant = auth.tenant;
    let org_id = resolve_org_id(&orgs, tenant.id, &params.org_id).await?;
    orgs.revoke_invitation(
        &tenant,
        org_id,
        params.invitation_id,
        Some(ActorRef::admin(auth.principal.subject.clone())),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Hosted organization invitation acceptance screen (`GET /auth/invitations/accept?token=...`).
pub async fn accept_invitation_page(
    TenantContext(tenant): TenantContext,
    State(orgs): State<OrganizationService>,
    State(auth): State<AuthService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Query(q): Query<AcceptInvitationQuery>,
) -> Result<Response, AppError> {
    let raw_token = q.token.unwrap_or_default();
    let preview = orgs.preview_invitation(tenant.id, &raw_token).await;
    let signed_in = if let Some(sid_raw) = jar.get(SESSION_COOKIE_NAME).map(|c| c.value())
        && let Ok(sid_uuid) = Uuid::parse_str(sid_raw)
    {
        auth.get_active_session(&tenant, SessionId::from_uuid(sid_uuid))
            .await
            .ok()
            .flatten()
            .is_some()
    } else {
        false
    };

    let return_to = format!(
        "/t/{}/auth/invitations/accept?{}",
        tenant.slug.as_str(),
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &raw_token)
            .finish()
    );
    let encoded_return_to = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &return_to)
        .finish();

    match preview {
        Ok(p) => {
            let branding = OrganizationService::effective_branding(&tenant, Some(&p.organization));
            let now = Utc::now();
            let status = p.invitation.status_at(now);
            let error = if p.invitation.is_pending_at(now) {
                None
            } else {
                Some(format!("This invitation is no longer valid ({status})."))
            };
            let html = templates.render_with_branding(
                tenant.slug.as_str(),
                &branding,
                "invitation_accept.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    org_name => &p.organization.display_name,
                    org_slug => &p.organization.slug,
                    invite_email => &p.invitation.email,
                    roles => &p.invitation.roles,
                    token => &raw_token,
                    signed_in => signed_in,
                    can_accept => p.invitation.is_pending_at(now) && signed_in,
                    login_url => format!("/t/{}/auth/login?{encoded_return_to}", tenant.slug.as_str()),
                    error => error,
                },
            )?;
            Ok(Html(html).into_response())
        }
        Err(err) => {
            let html = templates.render_with_branding(
                tenant.slug.as_str(),
                &tenant.settings.branding,
                "invitation_accept.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    error => err.to_string(),
                    signed_in => signed_in,
                    can_accept => false,
                },
            )?;
            Ok((StatusCode::BAD_REQUEST, Html(html)).into_response())
        }
    }
}

/// Accepts an organization invitation (`POST /auth/invitations/accept`).
/// Supports both `application/json` and `application/x-www-form-urlencoded`.
pub async fn accept_invitation_submit(
    TenantContext(tenant): TenantContext,
    State(orgs): State<OrganizationService>,
    State(auth): State<AuthService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    req: Request,
) -> Result<Response, AppError> {
    let (parts, raw_body) = req.into_parts();
    let wants_json = parts
        .headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));

    let render_error = |status: StatusCode, msg: String| -> Result<Response, AppError> {
        let html = templates.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "invitation_accept.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => &tenant.display_name,
                error => msg,
                signed_in => false,
                can_accept => false,
            },
        )?;
        Ok((status, Html(html)).into_response())
    };

    let body = match axum::body::to_bytes(raw_body, MAX_INVITATION_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            let err = DomainError::Validation("invitation request body is too large".into());
            return if wants_json {
                Err(AppError(err))
            } else {
                render_error(StatusCode::PAYLOAD_TOO_LARGE, err.to_string())
            };
        }
    };

    let content_type = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });

    let token_res: Result<String, DomainError> = match content_type.as_deref() {
        Some("application/json") => {
            let json_req = Request::from_parts(parts, axum::body::Body::from(body));
            Json::<AcceptInvitationForm>::from_request(json_req, &())
                .await
                .map(|Json(f)| f.token)
                .map_err(|_| {
                    DomainError::Validation("invalid JSON invitation token payload".into())
                })
        }
        Some("application/x-www-form-urlencoded") | None => url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == "token")
            .map(|(_, v)| v.into_owned())
            .ok_or_else(|| {
                DomainError::Validation("missing invitation token in form payload".into())
            }),
        Some(_) => Err(DomainError::Validation(
            "unsupported Content-Type for invitation acceptance".into(),
        )),
    };

    let token = match token_res {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_INVITATION_TOKEN_LEN {
                let err = DomainError::Validation("invalid invitation token".into());
                return if wants_json {
                    Err(AppError(err))
                } else {
                    render_error(StatusCode::BAD_REQUEST, err.to_string())
                };
            }
            trimmed.to_owned()
        }
        Err(err) => {
            return if wants_json {
                Err(AppError(err))
            } else {
                render_error(StatusCode::BAD_REQUEST, err.to_string())
            };
        }
    };

    let sid_raw = match jar.get(SESSION_COOKIE_NAME).map(|c| c.value().to_owned()) {
        Some(sid) => sid,
        None => {
            let err = DomainError::Validation("sign in before accepting this invitation".into());
            return if wants_json {
                Err(AppError(err))
            } else {
                render_error(StatusCode::UNAUTHORIZED, err.to_string())
            };
        }
    };
    let sid_uuid = match Uuid::parse_str(&sid_raw) {
        Ok(id) => id,
        Err(_) => {
            let err = DomainError::Validation("invalid session cookie".into());
            return if wants_json {
                Err(AppError(err))
            } else {
                render_error(StatusCode::UNAUTHORIZED, err.to_string())
            };
        }
    };
    let session = match auth
        .get_active_session(&tenant, SessionId::from_uuid(sid_uuid))
        .await?
    {
        Some(s) => s,
        None => {
            let err = DomainError::Validation("active session required".into());
            return if wants_json {
                Err(AppError(err))
            } else {
                render_error(StatusCode::UNAUTHORIZED, err.to_string())
            };
        }
    };

    let (org, member) = match orgs.accept_invitation(&tenant, &session, &token).await {
        Ok(res) => res,
        Err(err) => {
            return if wants_json {
                Err(AppError(err))
            } else {
                let status = match &err {
                    DomainError::NotFound(_) => StatusCode::NOT_FOUND,
                    DomainError::OAuth { .. } => StatusCode::FORBIDDEN,
                    _ => StatusCode::BAD_REQUEST,
                };
                render_error(status, err.to_string())
            };
        }
    };

    if wants_json {
        return Ok((
            StatusCode::OK,
            Json(AcceptedInvitationDto {
                organization: OrganizationDto::from(org),
                member: OrganizationMemberDto::from(member),
            }),
        )
            .into_response());
    }
    let branding = OrganizationService::effective_branding(&tenant, Some(&org));
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &branding,
        "invitation_accept.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            org_name => &org.display_name,
            org_slug => &org.slug,
            message => format!("You have joined {}.", org.display_name),
            accepted => true,
            can_accept => false,
        },
    )?;
    Ok(Html(html).into_response())
}
