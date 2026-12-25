use std::marker::PhantomData;

use axum::body::Body;
use axum::extract::{FromRef, FromRequestParts, State};
use axum::http::Request;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;

use rciam_application::{AdminService, TenantService};
use rciam_domain::error::DomainError;
use rciam_domain::models::security::{
    GLOBAL_ADMIN_POLICY, PrincipalClaims, RequestContext, SecurityPolicy, TENANT_ADMIN_POLICY,
};
use rciam_domain::models::tenant::Tenant;

use crate::error::AppError;
use crate::extractors::TenantContext;

/// Marker trait associating a type with a declarative [`SecurityPolicy`].
pub trait SecuritySpec: Send + Sync + 'static {
    const POLICY: SecurityPolicy;
}

/// Tenant-scoped administrative access (`rciam:admin` with tenant binding, or `rciam:admin:global`).
pub struct TenantAdmin;

impl SecuritySpec for TenantAdmin {
    const POLICY: SecurityPolicy = TENANT_ADMIN_POLICY;
}

/// Global administrative access (`rciam:admin:global`, cross-tenant).
pub struct GlobalAdmin;

impl SecuritySpec for GlobalAdmin {
    const POLICY: SecurityPolicy = GLOBAL_ADMIN_POLICY;
}

/// Declarative Axum extractor that verifies the bearer JWT against `S::POLICY`
/// and exposes both the resolved [`Tenant`] and verified [`PrincipalClaims`].
#[derive(Debug, Clone)]
pub struct Authorized<S: SecuritySpec> {
    pub tenant: Tenant,
    pub principal: PrincipalClaims,
    _spec: PhantomData<S>,
}

impl<S: SecuritySpec> Authorized<S> {
    /// Builds a pure-domain [`RequestContext`] to pass into downstream application services.
    #[must_use]
    pub fn context(&self) -> RequestContext {
        RequestContext::new(self.tenant.clone(), self.principal.clone())
    }
}

impl<St, S> FromRequestParts<St> for Authorized<S>
where
    St: Send + Sync,
    S: SecuritySpec,
    TenantService: FromRef<St>,
    AdminService: FromRef<St>,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let TenantContext(tenant) = TenantContext::from_request_parts(parts, state).await?;
        let (scheme, token) = extract_auth_from_headers(&parts.headers)?;
        let dpop_proof = parts
            .headers
            .get("DPoP")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let htu = format!(
            "{}{}",
            tenant
                .issuer
                .as_str()
                .trim_end_matches("/t/")
                .split("/t/")
                .next()
                .unwrap_or(tenant.issuer.as_str()),
            parts.uri.path()
        );
        let admin = AdminService::from_ref(state);
        let principal = admin
            .authorize_with_dpop(
                &tenant,
                scheme,
                token,
                dpop_proof,
                parts.method.as_str(),
                &htu,
                &S::POLICY,
            )
            .await?;
        tracing::debug!(
            sub = %principal.subject,
            tenant_slug = %tenant.slug.as_str(),
            tenant_id = %tenant.id,
            "request authorized"
        );
        Ok(Self {
            tenant,
            principal,
            _spec: PhantomData,
        })
    }
}

/// Reusable Axum route middleware for enforcing a [`SecurityPolicy`] at the router level.
///
/// On success, inserts [`PrincipalClaims`] and [`RequestContext`] into request extensions
/// for downstream handlers.
pub async fn require_security_policy<St>(
    State((state, policy)): State<(St, SecurityPolicy)>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AppError>
where
    St: Send + Sync + 'static,
    TenantService: FromRef<St>,
    AdminService: FromRef<St>,
{
    let (mut parts, body) = req.into_parts();
    let TenantContext(tenant) = TenantContext::from_request_parts(&mut parts, &state).await?;
    let (scheme, token) = extract_auth_from_headers(&parts.headers)?;
    let dpop_proof = parts
        .headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let htu = format!(
        "{}{}",
        tenant
            .issuer
            .as_str()
            .trim_end_matches("/t/")
            .split("/t/")
            .next()
            .unwrap_or(tenant.issuer.as_str()),
        parts.uri.path()
    );
    let admin = AdminService::from_ref(&state);
    let principal = admin
        .authorize_with_dpop(
            &tenant,
            scheme,
            token,
            dpop_proof,
            parts.method.as_str(),
            &htu,
            &policy,
        )
        .await?;
    tracing::debug!(
        sub = %principal.subject,
        tenant_slug = %tenant.slug.as_str(),
        tenant_id = %tenant.id,
        "request authorized"
    );
    let ctx = RequestContext::new(tenant, principal.clone());
    parts.extensions.insert(principal);
    parts.extensions.insert(ctx);
    req = Request::from_parts(parts, body);
    Ok(next.run(req).await)
}

fn extract_auth_from_headers(
    headers: &axum::http::HeaderMap,
) -> Result<(&'static str, &str), AppError> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::Unauthorized {
            code: "unauthorized".into(),
            description: "missing Authorization header".into(),
            www_authenticate: r#"Bearer realm="rciam""#.into(),
        })?;
    match raw.split_once(char::is_whitespace) {
        Some((scheme, t)) if scheme.eq_ignore_ascii_case("Bearer") && !t.trim().is_empty() => {
            Ok(("Bearer", t.trim()))
        }
        Some((scheme, t)) if scheme.eq_ignore_ascii_case("DPoP") && !t.trim().is_empty() => {
            Ok(("DPoP", t.trim()))
        }
        _ => Err(AppError(DomainError::Unauthorized {
            code: "invalid_token".into(),
            description: "missing Bearer or DPoP token".into(),
            www_authenticate: r#"Bearer realm="rciam""#.into(),
        })),
    }
}
