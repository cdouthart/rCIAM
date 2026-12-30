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

/// WebAuthn Level 3 Related Origin Requests response (`GET /.well-known/webauthn`).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WebAuthnRelatedOriginsResponse {
    pub origins: Vec<String>,
}

/// Serves WebAuthn Level 3 Related Origin Requests metadata (`/.well-known/webauthn`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/webauthn",
    tag = "discovery",
    responses(
        (status = 200, description = "WebAuthn related origins", body = WebAuthnRelatedOriginsResponse)
    )
)]
pub async fn webauthn_related_origins(
    TenantContext(tenant): TenantContext,
) -> (
    [(HeaderName, &'static str); 1],
    Json<WebAuthnRelatedOriginsResponse>,
) {
    let origins = tenant.settings.authenticators.webauthn.related_origins;
    (
        [(CACHE_CONTROL, "public, max-age=300")],
        Json(WebAuthnRelatedOriginsResponse { origins }),
    )
}

/// Serves Apple Associated Domains metadata (`/.well-known/apple-app-site-association`)
/// for iOS/macOS native passkey `webcredentials`.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/apple-app-site-association",
    tag = "discovery",
    responses(
        (status = 200, description = "Apple App Site Association JSON")
    )
)]
pub async fn apple_app_site_association(
    TenantContext(tenant): TenantContext,
) -> ([(HeaderName, &'static str); 1], Json<serde_json::Value>) {
    let apps = tenant
        .settings
        .authenticators
        .webauthn
        .native_apps
        .apple_app_ids;
    (
        [(CACHE_CONTROL, "public, max-age=300")],
        Json(serde_json::json!({
            "webcredentials": { "apps": apps }
        })),
    )
}

/// Serves Android Digital Asset Links (`/.well-known/assetlinks.json`)
/// for Android Credential Manager / FIDO2 passkey sharing.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/assetlinks.json",
    tag = "discovery",
    responses(
        (status = 200, description = "Android Digital Asset Links JSON")
    )
)]
pub async fn android_asset_links(
    TenantContext(tenant): TenantContext,
) -> ([(HeaderName, &'static str); 1], Json<serde_json::Value>) {
    let native = &tenant.settings.authenticators.webauthn.native_apps;
    let statements: Vec<serde_json::Value> = native
        .android_package_names
        .iter()
        .map(|pkg| {
            serde_json::json!({
                "relation": ["delegate_permission/common.get_login_creds"],
                "target": {
                    "namespace": "android_app",
                    "package_name": pkg,
                    "sha256_cert_fingerprints": native.android_sha256_cert_fingerprints,
                }
            })
        })
        .collect();
    (
        [(CACHE_CONTROL, "public, max-age=300")],
        Json(serde_json::Value::Array(statements)),
    )
}
