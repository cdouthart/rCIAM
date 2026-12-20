use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, HeaderName};

use rciam_application::AdminService;

use crate::dto::DiscoveryResponse;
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
