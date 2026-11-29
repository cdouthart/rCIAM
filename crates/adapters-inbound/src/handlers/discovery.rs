use axum::Json;
use axum::extract::State;

use rciam_application::{AdminService, build_oidc_discovery_with_global_scopes};
use rciam_domain::models::tenant::default_global_scopes;

use crate::dto::DiscoveryResponse;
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
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn openid_configuration(
    TenantContext(tenant): TenantContext,
    State(admin): State<AdminService>,
) -> Json<DiscoveryResponse> {
    let global_scopes = admin
        .list_global_scopes()
        .await
        .unwrap_or_else(|_| default_global_scopes());
    Json(build_oidc_discovery_with_global_scopes(&tenant, &global_scopes).into())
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
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn oauth_authorization_server(
    TenantContext(tenant): TenantContext,
    State(admin): State<AdminService>,
) -> Json<DiscoveryResponse> {
    let global_scopes = admin
        .list_global_scopes()
        .await
        .unwrap_or_else(|_| default_global_scopes());
    Json(build_oidc_discovery_with_global_scopes(&tenant, &global_scopes).into())
}

