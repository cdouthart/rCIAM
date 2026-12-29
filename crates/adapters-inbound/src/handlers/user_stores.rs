use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::UserStoreService;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::federation::AttributeMappingRule;
use rciam_domain::models::user_store::{
    ExternalPostgresHashAlgorithm, ExternalPostgresUserStoreConfig, LdapGroupResolutionMode,
    LdapPasswordResetMode, LdapTlsMode, LdapUserStoreConfig, UserStore, UserStoreKind,
    UserStoreTestResult,
};

use crate::error::AppError;
use crate::handlers::admin::PathParams;
use crate::security::{Authorized, TenantAdmin};

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AttributeMappingRuleDto {
    pub source_claim: String,
    pub target_attribute: String,
}

impl From<AttributeMappingRule> for AttributeMappingRuleDto {
    fn from(r: AttributeMappingRule) -> Self {
        Self {
            source_claim: r.source_claim,
            target_attribute: r.target_attribute,
        }
    }
}

impl From<AttributeMappingRuleDto> for AttributeMappingRule {
    fn from(r: AttributeMappingRuleDto) -> Self {
        Self {
            source_claim: r.source_claim,
            target_attribute: r.target_attribute,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LdapUserStoreConfigDto {
    pub url: String,
    pub tls_mode: String,
    pub ca_cert_pem: Option<String>,
    pub connect_timeout_secs: u64,
    pub bind_dn: String,
    pub has_bind_password: bool,
    pub user_search_base: String,
    pub user_search_filter: String,
    pub external_id_attribute: String,
    pub username_attribute: String,
    pub email_attribute: String,
    pub display_name_attribute: String,
    pub extra_attributes: Vec<AttributeMappingRuleDto>,
    pub group_resolution_mode: String,
    pub member_of_attribute: String,
    pub group_search_base: Option<String>,
    pub group_search_filter: Option<String>,
    pub group_name_attribute: String,
    pub extract_cn_from_dn: bool,
    pub password_reset_mode: String,
    pub lldap_http_url: Option<String>,
    pub lldap_admin_user: Option<String>,
    pub has_lldap_admin_password: bool,
    pub self_service_reset_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LdapUserStoreConfigInput {
    pub url: String,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub tls_mode: Option<LdapTlsMode>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password: Option<String>,
    pub user_search_base: String,
    #[serde(default)]
    pub user_search_filter: Option<String>,
    #[serde(default)]
    pub external_id_attribute: Option<String>,
    #[serde(default)]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub email_attribute: Option<String>,
    #[serde(default)]
    pub display_name_attribute: Option<String>,
    #[serde(default)]
    pub extra_attributes: Vec<AttributeMappingRuleDto>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub group_resolution_mode: Option<LdapGroupResolutionMode>,
    #[serde(default)]
    pub member_of_attribute: Option<String>,
    #[serde(default)]
    pub group_search_base: Option<String>,
    #[serde(default)]
    pub group_search_filter: Option<String>,
    #[serde(default)]
    pub group_name_attribute: Option<String>,
    #[serde(default)]
    pub extract_cn_from_dn: Option<bool>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub password_reset_mode: Option<LdapPasswordResetMode>,
    #[serde(default)]
    pub lldap_http_url: Option<String>,
    #[serde(default)]
    pub lldap_admin_user: Option<String>,
    #[serde(default)]
    pub lldap_admin_password: Option<String>,
    #[serde(default)]
    pub self_service_reset_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExternalPostgresUserStoreConfigDto {
    pub has_connection_url: bool,
    pub lookup_query: String,
    pub groups_query: Option<String>,
    pub password_update_query: Option<String>,
    pub hash_algorithm: String,
    pub connect_timeout_secs: u64,
    pub self_service_reset_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ExternalPostgresUserStoreConfigInput {
    #[serde(default)]
    pub connection_url: Option<String>,
    pub lookup_query: String,
    #[serde(default)]
    pub groups_query: Option<String>,
    #[serde(default)]
    pub password_update_query: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub hash_algorithm: Option<ExternalPostgresHashAlgorithm>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    #[serde(default)]
    pub self_service_reset_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserStoreDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub kind: String,
    pub priority: i32,
    pub enabled: bool,
    pub allow_email_linking: bool,
    pub ldap: Option<LdapUserStoreConfigDto>,
    pub external_postgres: Option<ExternalPostgresUserStoreConfigDto>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertUserStoreRequest {
    #[serde(default)]
    pub slug: String,
    pub display_name: String,
    #[schema(value_type = String)]
    pub kind: UserStoreKind,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_email_linking: bool,
    #[serde(default)]
    pub ldap: Option<LdapUserStoreConfigInput>,
    #[serde(default)]
    pub external_postgres: Option<ExternalPostgresUserStoreConfigInput>,
}

const fn default_priority() -> i32 {
    100
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct TestUserStoreRequest {
    #[serde(default)]
    pub identifier: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserStoreTestResponseDto {
    pub success: bool,
    pub latency_ms: u64,
    pub message: String,
    #[schema(value_type = Option<Object>)]
    pub sample_user: Option<serde_json::Value>,
    pub resolved_dn: Option<String>,
}

impl From<UserStoreTestResult> for UserStoreTestResponseDto {
    fn from(r: UserStoreTestResult) -> Self {
        Self {
            success: r.success,
            latency_ms: r.latency_ms,
            message: r.message,
            sample_user: r.sample_user.and_then(|u| serde_json::to_value(u).ok()),
            resolved_dn: r.resolved_dn,
        }
    }
}

fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|val| val.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn store_to_dto(s: UserStore) -> UserStoreDto {
    UserStoreDto {
        id: s.id,
        slug: s.slug,
        display_name: s.display_name,
        kind: s.kind.as_str().to_owned(),
        priority: s.priority,
        enabled: s.enabled,
        allow_email_linking: s.allow_email_linking,
        ldap: s.ldap.map(|cfg| LdapUserStoreConfigDto {
            url: cfg.url,
            tls_mode: enum_str(&cfg.tls_mode),
            ca_cert_pem: cfg.ca_cert_pem,
            connect_timeout_secs: cfg.connect_timeout_secs,
            bind_dn: cfg.bind_dn,
            has_bind_password: cfg.bind_password.is_some(),
            user_search_base: cfg.user_search_base,
            user_search_filter: cfg.user_search_filter,
            external_id_attribute: cfg.external_id_attribute,
            username_attribute: cfg.username_attribute,
            email_attribute: cfg.email_attribute,
            display_name_attribute: cfg.display_name_attribute,
            extra_attributes: cfg.extra_attributes.into_iter().map(Into::into).collect(),
            group_resolution_mode: enum_str(&cfg.group_resolution_mode),
            member_of_attribute: cfg.member_of_attribute,
            group_search_base: cfg.group_search_base,
            group_search_filter: cfg.group_search_filter,
            group_name_attribute: cfg.group_name_attribute,
            extract_cn_from_dn: cfg.extract_cn_from_dn,
            password_reset_mode: enum_str(&cfg.password_reset_mode),
            lldap_http_url: cfg.lldap_http_url,
            lldap_admin_user: cfg.lldap_admin_user,
            has_lldap_admin_password: cfg.lldap_admin_password.is_some(),
            self_service_reset_url: cfg.self_service_reset_url,
        }),
        external_postgres: s
            .external_postgres
            .map(|cfg| ExternalPostgresUserStoreConfigDto {
                has_connection_url: cfg.connection_url.is_some(),
                lookup_query: cfg.lookup_query,
                groups_query: cfg.groups_query,
                password_update_query: cfg.password_update_query,
                hash_algorithm: enum_str(&cfg.hash_algorithm),
                connect_timeout_secs: cfg.connect_timeout_secs,
                self_service_reset_url: cfg.self_service_reset_url,
            }),
        created_at: s.created_at,
        updated_at: s.updated_at,
    }
}

fn input_to_store(
    tenant_id: rciam_domain::values::ids::TenantId,
    slug: String,
    req: UpsertUserStoreRequest,
) -> UserStore {
    let now = chrono::Utc::now();
    let ldap = req.ldap.map(|cfg| LdapUserStoreConfig {
        url: cfg.url,
        tls_mode: cfg.tls_mode.unwrap_or_default(),
        ca_cert_pem: cfg.ca_cert_pem,
        connect_timeout_secs: cfg.connect_timeout_secs.unwrap_or(5),
        bind_dn: cfg.bind_dn,
        bind_password: cfg
            .bind_password
            .filter(|s| !s.is_empty())
            .map(SecretString::from),
        user_search_base: cfg.user_search_base,
        user_search_filter: cfg
            .user_search_filter
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(|(uid={0})(mail={0}))".into()),
        external_id_attribute: cfg
            .external_id_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "entryUUID".into()),
        username_attribute: cfg
            .username_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "uid".into()),
        email_attribute: cfg
            .email_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "mail".into()),
        display_name_attribute: cfg
            .display_name_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "displayName".into()),
        extra_attributes: cfg.extra_attributes.into_iter().map(Into::into).collect(),
        group_resolution_mode: cfg.group_resolution_mode.unwrap_or_default(),
        member_of_attribute: cfg
            .member_of_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "memberOf".into()),
        group_search_base: cfg.group_search_base.filter(|s| !s.trim().is_empty()),
        group_search_filter: cfg.group_search_filter.filter(|s| !s.trim().is_empty()),
        group_name_attribute: cfg
            .group_name_attribute
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "cn".into()),
        extract_cn_from_dn: cfg.extract_cn_from_dn.unwrap_or(true),
        password_reset_mode: cfg.password_reset_mode.unwrap_or_default(),
        lldap_http_url: cfg.lldap_http_url.filter(|s| !s.trim().is_empty()),
        lldap_admin_user: cfg.lldap_admin_user.filter(|s| !s.trim().is_empty()),
        lldap_admin_password: cfg
            .lldap_admin_password
            .filter(|s| !s.is_empty())
            .map(SecretString::from),
        self_service_reset_url: cfg.self_service_reset_url.filter(|s| !s.trim().is_empty()),
    });

    let external_postgres = req
        .external_postgres
        .map(|cfg| ExternalPostgresUserStoreConfig {
            connection_url: cfg
                .connection_url
                .filter(|s| !s.is_empty())
                .map(SecretString::from),
            lookup_query: cfg.lookup_query,
            groups_query: cfg.groups_query.filter(|s| !s.trim().is_empty()),
            password_update_query: cfg.password_update_query.filter(|s| !s.trim().is_empty()),
            hash_algorithm: cfg.hash_algorithm.unwrap_or_default(),
            connect_timeout_secs: cfg.connect_timeout_secs.unwrap_or(5),
            self_service_reset_url: cfg.self_service_reset_url.filter(|s| !s.trim().is_empty()),
        });

    UserStore {
        id: Uuid::nil(),
        tenant_id,
        slug,
        display_name: req.display_name,
        kind: req.kind,
        priority: req.priority,
        enabled: req.enabled,
        allow_email_linking: req.allow_email_linking,
        ldap,
        external_postgres,
        created_at: now,
        updated_at: now,
    }
}

/// Lists all pluggable user stores configured for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/user-stores",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    responses((status = 200, description = "Tenant user stores", body = Vec<UserStoreDto>))
)]
pub async fn list_user_stores(
    auth: Authorized<TenantAdmin>,
    State(service): State<UserStoreService>,
) -> Result<Json<Vec<UserStoreDto>>, AppError> {
    let stores = service.list(auth.tenant.id).await?;
    Ok(Json(stores.into_iter().map(store_to_dto).collect()))
}

/// Creates a new pluggable user store for the tenant.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/user-stores",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertUserStoreRequest,
    responses((status = 201, description = "User store created", body = UserStoreDto))
)]
pub async fn create_user_store(
    auth: Authorized<TenantAdmin>,
    State(service): State<UserStoreService>,
    Json(req): Json<UpsertUserStoreRequest>,
) -> Result<impl IntoResponse, AppError> {
    let slug = req.slug.clone();
    let store = input_to_store(auth.tenant.id, slug, req);
    let created = service
        .create(
            &auth.tenant,
            store,
            Some(ActorRef::admin(&auth.principal.subject)),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(store_to_dto(created))))
}

fn extract_slug(params: &std::collections::HashMap<String, String>) -> Result<String, DomainError> {
    params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing slug path parameter".into()))
}

/// Gets a single user store by slug.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/user-stores/{slug}",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "User store slug"),
    ),
    responses((status = 200, description = "User store details", body = UserStoreDto))
)]
pub async fn get_user_store(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(service): State<UserStoreService>,
) -> Result<Json<UserStoreDto>, AppError> {
    let slug = extract_slug(&params)?;
    let store = service
        .get(auth.tenant.id, &slug)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("user store '{slug}' not found")))?;
    Ok(Json(store_to_dto(store)))
}

/// Updates an existing user store by slug (omitted secret fields preserve existing secrets).
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/user-stores/{slug}",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "User store slug"),
    ),
    request_body = UpsertUserStoreRequest,
    responses((status = 200, description = "User store updated", body = UserStoreDto))
)]
pub async fn update_user_store(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(service): State<UserStoreService>,
    Json(req): Json<UpsertUserStoreRequest>,
) -> Result<Json<UserStoreDto>, AppError> {
    let slug = extract_slug(&params)?;
    let store = input_to_store(auth.tenant.id, slug.clone(), req);
    let updated = service
        .update(
            &auth.tenant,
            &slug,
            store,
            Some(ActorRef::admin(&auth.principal.subject)),
        )
        .await?;
    Ok(Json(store_to_dto(updated)))
}

/// Deletes a user store by slug.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/user-stores/{slug}",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "User store slug"),
    ),
    responses((status = 204, description = "User store deleted"))
)]
pub async fn delete_user_store(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(service): State<UserStoreService>,
) -> Result<StatusCode, AppError> {
    let slug = extract_slug(&params)?;
    let deleted = service
        .delete(
            &auth.tenant,
            &slug,
            Some(ActorRef::admin(&auth.principal.subject)),
        )
        .await?;
    if !deleted {
        return Err(AppError::from(DomainError::NotFound(format!(
            "user store '{slug}' not found"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Tests connectivity, bind/auth, and optional user/group lookup for a user store.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/user-stores/{slug}/test",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "User store slug"),
    ),
    request_body = TestUserStoreRequest,
    responses((status = 200, description = "Test result", body = UserStoreTestResponseDto))
)]
pub async fn test_user_store(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(service): State<UserStoreService>,
    Json(req): Json<TestUserStoreRequest>,
) -> Result<Json<UserStoreTestResponseDto>, AppError> {
    let slug = extract_slug(&params)?;
    let res = service
        .test_connection(
            &auth.tenant,
            &slug,
            req.identifier.as_deref(),
            Some(ActorRef::admin(&auth.principal.subject)),
        )
        .await?;
    Ok(Json(res.into()))
}
