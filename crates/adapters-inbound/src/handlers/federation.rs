use std::collections::{BTreeMap, HashMap};

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;

use rciam_application::FederationService;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{SESSION_COOKIE_NAME, extract_required_tags};

#[derive(Debug, Deserialize)]
pub struct FederationStartQuery {
    pub return_to: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

#[derive(Debug, Deserialize)]
pub struct SamlAcsForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState")]
    pub relay_state: String,
}

fn idp_slug_from_path(params: &HashMap<String, String>) -> &str {
    params.get("idp_slug").map_or("", String::as_str)
}

fn safe_return_to(raw: Option<&str>, fallback: String) -> String {
    match raw {
        Some(r) if r.starts_with('/') && !r.starts_with("//") => r.to_owned(),
        _ => fallback,
    }
}

/// Initiates upstream OIDC Relying Party login (`GET /federation/oidc/{idp_slug}/login`).
pub async fn oidc_login(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    Query(q): Query<FederationStartQuery>,
) -> Result<Redirect, AppError> {
    let required_tags = extract_required_tags(q.return_to.as_deref(), &q.extra);
    let url = fed
        .start_oidc_login_with_tags(
            &tenant,
            idp_slug_from_path(&params),
            q.return_to,
            &required_tags,
        )
        .await?;
    Ok(Redirect::to(&url))
}

/// Upstream OIDC callback (`GET /federation/oidc/{idp_slug}/callback`).
pub async fn oidc_callback(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<(CookieJar, Redirect), AppError> {
    let (session, return_to) = fed
        .finish_oidc_login(&tenant, idp_slug_from_path(&params), &q.state, &q.code)
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE_NAME, session.id.as_uuid().to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    let dest = safe_return_to(
        return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );
    Ok((jar.add(cookie), Redirect::to(&dest)))
}

/// Initiates upstream SAML 2.0 SP login (`GET /federation/saml/{idp_slug}/login`).
pub async fn saml_login(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    Query(q): Query<FederationStartQuery>,
) -> Result<Redirect, AppError> {
    let required_tags = extract_required_tags(q.return_to.as_deref(), &q.extra);
    let url = fed
        .start_saml_login_with_tags(
            &tenant,
            idp_slug_from_path(&params),
            q.return_to,
            &required_tags,
        )
        .await?;
    Ok(Redirect::to(&url))
}

/// SAML 2.0 Assertion Consumer Service (`POST /federation/saml/{idp_slug}/acs`).
pub async fn saml_acs(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Form(form): Form<SamlAcsForm>,
) -> Result<(CookieJar, Redirect), AppError> {
    let (session, return_to) = fed
        .finish_saml_login(
            &tenant,
            idp_slug_from_path(&params),
            &form.relay_state,
            &form.saml_response,
        )
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE_NAME, session.id.as_uuid().to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    let dest = safe_return_to(
        return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );
    Ok((jar.add(cookie), Redirect::to(&dest)))
}

/// SAML 2.0 Service Provider Metadata XML (`GET /federation/saml/{idp_slug}/metadata`).
pub async fn saml_metadata(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
) -> Response {
    let xml = fed.sp_metadata_xml(&tenant, idp_slug_from_path(&params));
    ([(CONTENT_TYPE, "application/samlmetadata+xml")], xml).into_response()
}
