use std::collections::HashMap;

use axum::extract::{FromRef, FromRequestParts, Path};
use axum::http::header::HOST;
use axum::http::request::Parts;

use rciam_application::TenantService;
use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::web::TenantSlug;

use crate::error::AppError;

/// Extractor that resolves the active `Tenant` from either:
/// 1. Path parameter `/t/{tenant_slug}/...`, or
/// 2. Subdomain in the `Host` header (e.g. `acme.auth.example.com`).
#[derive(Debug, Clone)]
pub struct TenantContext(pub Tenant);

impl<S> FromRequestParts<S> for TenantContext
where
    S: Send + Sync,
    TenantService: FromRef<S>,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let path_slug = Path::<HashMap<String, String>>::from_request_parts(parts, state)
            .await
            .ok()
            .and_then(|Path(map)| map.get("tenant_slug").cloned());

        let slug = if let Some(raw_slug) = path_slug {
            TenantSlug::parse(raw_slug)?
        } else if let Some(host_val) = parts.headers.get(HOST).and_then(|v| v.to_str().ok()) {
            let host = host_val.split(':').next().unwrap_or(host_val);
            let first_label = host
                .split('.')
                .next()
                .filter(|lbl| {
                    !lbl.is_empty()
                        && *lbl != "localhost"
                        && !lbl.chars().all(|c| c.is_ascii_digit())
                })
                .ok_or(DomainError::TenantNotFound)?;
            TenantSlug::parse(first_label)?
        } else {
            return Err(AppError(DomainError::TenantNotFound));
        };

        let service = TenantService::from_ref(state);
        let tenant = service.resolve_active_by_slug(&slug).await?;
        Ok(Self(tenant))
    }
}
