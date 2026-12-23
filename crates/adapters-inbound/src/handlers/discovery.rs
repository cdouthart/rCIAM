use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, HeaderName};

use rciam_application::AdminService;

use crate::dto::{DiscoveryResponse, ProtectedResourceMetadataResponse};
use crate::error::AppError;
use crate::extractors::TenantContext;

/// OIDC Discovery 1.0 (`/.well-known/openid-configuration`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/openid-configuration",
    tag = "discovery",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 200, description = "OIDC Discovery document", body = DiscoveryResponse),
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody),
        (status = 500, description = "Metadata unavailable", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn openid_configuration(
    TenantContext(tenant): TenantContext,
    State(admin): State<AdminService>,
) -> Result<([(HeaderName, &'static str); 1], Json<DiscoveryResponse>), AppError> {
    Ok((
        [(CACHE_CONTROL, "public, max-age=30")],
        Json(admin.discovery_document(&tenant).await?.into()),
    ))
}

/// RFC 8414 OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/oauth-authorization-server",
    tag = "discovery",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 200, description = "OAuth AS Metadata document", body = DiscoveryResponse),
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody),
        (status = 500, description = "Metadata unavailable", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn oauth_authorization_server(
    TenantContext(tenant): TenantContext,
    State(admin): State<AdminService>,
) -> Result<([(HeaderName, &'static str); 1], Json<DiscoveryResponse>), AppError> {
    Ok((
        [(CACHE_CONTROL, "public, max-age=30")],
        Json(admin.discovery_document(&tenant).await?.into()),
    ))
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`).
///
/// Enables MCP clients and other OAuth 2.1 resource-server consumers to discover
/// the tenant's authorization server issuer, supported scopes, and token methods.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/oauth-protected-resource",
    tag = "discovery",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 200, description = "OAuth 2.0 Protected Resource Metadata document", body = ProtectedResourceMetadataResponse),
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody),
        (status = 500, description = "Metadata unavailable", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn oauth_protected_resource(
    TenantContext(tenant): TenantContext,
    State(admin): State<AdminService>,
) -> Result<
    (
        [(HeaderName, &'static str); 1],
        Json<ProtectedResourceMetadataResponse>,
    ),
    AppError,
> {
    let doc = admin.discovery_document(&tenant).await?;
    let dpop_algs = if tenant.settings.dpop.enabled {
        doc.dpop_signing_alg_values_supported
    } else {
        Vec::new()
    };
    let issuer = doc.issuer.trim_end_matches('/').to_owned();
    let response = ProtectedResourceMetadataResponse {
        resource: issuer.clone(),
        authorization_servers: vec![issuer],
        scopes_supported: doc.scopes_supported,
        bearer_methods_supported: vec!["header".to_owned()],
        resource_documentation: None,
        dpop_signing_alg_values_supported: dpop_algs,
        dpop_bound_access_tokens_required: false,
    };
    Ok(([(CACHE_CONTROL, "public, max-age=30")], Json(response)))
}
