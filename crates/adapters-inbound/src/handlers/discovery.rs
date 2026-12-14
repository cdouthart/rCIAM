use axum::Json;
use axum::extract::State;

use rciam_application::{AdminService, build_oidc_discovery_with_acr_values, list_builtin_flows};
use rciam_domain::models::tenant::{Tenant, default_global_scopes};

use crate::dto::DiscoveryResponse;
use crate::extractors::TenantContext;

async fn build_discovery(tenant: &Tenant, admin: &AdminService) -> DiscoveryResponse {
    let global_scopes = admin
        .list_global_scopes()
        .await
        .unwrap_or_else(|_| default_global_scopes());
    let mut acr_values: Vec<String> = list_builtin_flows(tenant.id)
        .into_iter()
        .filter(|f| f.enabled)
        .filter_map(|f| f.acr_value)
        .collect();
    if let Ok(custom_flows) = admin.list_auth_flows(tenant.id).await {
        for flow in custom_flows {
            if flow.enabled
                && let Some(acr) = flow.acr_value
                && !acr_values.contains(&acr)
            {
                acr_values.push(acr);
            }
        }
    }
    build_oidc_discovery_with_acr_values(tenant, &global_scopes, acr_values).into()
}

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
    Json(build_discovery(&tenant, &admin).await)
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
    Json(build_discovery(&tenant, &admin).await)
}
