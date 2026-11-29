use axum::Json;
use axum::extract::State;

use rciam_application::KeyManagerService;

use crate::dto::JwksResponse;
use crate::error::AppError;
use crate::extractors::TenantContext;

/// Per-tenant JSON Web Key Set (`/.well-known/jwks.json`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/.well-known/jwks.json",
    tag = "discovery",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 200, description = "Tenant JWKS", body = JwksResponse),
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn jwks(
    TenantContext(tenant): TenantContext,
    State(keys): State<KeyManagerService>,
) -> Result<Json<JwksResponse>, AppError> {
    let doc = keys.jwks_document(tenant.id).await?;
    Ok(Json(doc.into()))
}

