use std::collections::{BTreeMap, HashMap};

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::Deserialize;
use uuid::Uuid;

use rciam_application::{
    AuthFlowEngine, FederationCallbackOutcome, FederationCallbackResult, FederationService,
    FlowStepOutcome, OidcCallbackInput,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::ids::SessionId;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{
    FLOW_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, clear_flow_session_cookie, extract_required_tags,
};
use crate::templates::TemplateEngine;

#[derive(Debug, Deserialize)]
pub struct FederationStartQuery {
    pub return_to: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub error_uri: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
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

fn session_cookie(session_id: SessionId) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, session_id.as_uuid().to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build()
}

async fn finish_federation_callback(
    tenant: &Tenant,
    engine: &AuthFlowEngine,
    jar: CookieJar,
    result: FederationCallbackResult,
) -> Result<(CookieJar, Redirect), AppError> {
    let fallback = format!("/t/{}/account/security", tenant.slug);
    let dest = safe_return_to(result.return_to.as_deref(), fallback);

    let flow_sid = result.flow_session_id.or_else(|| {
        jar.get(FLOW_SESSION_COOKIE_NAME)
            .and_then(|c| Uuid::parse_str(c.value()).ok())
    });

    if let Some(flow_sid) = flow_sid {
        match engine
            .resume_from_federation(tenant, flow_sid, result)
            .await?
        {
            FlowStepOutcome::Completed(session) => {
                let jar = jar
                    .add(session_cookie(session.id))
                    .add(clear_flow_session_cookie());
                return Ok((jar, Redirect::to(&dest)));
            }
            FlowStepOutcome::Prompt(_) => {
                let login_url = format!("/t/{}/auth/login", tenant.slug);
                return Ok((jar, Redirect::to(&login_url)));
            }
            FlowStepOutcome::Redirect(url) => {
                return Ok((jar, Redirect::to(&url)));
            }
        }
    }

    let jar = jar.add(session_cookie(result.session.id));
    Ok((jar, Redirect::to(&dest)))
}

/// Upstream OIDC callback (`GET /federation/oidc/{idp_slug}/callback`).
pub async fn oidc_callback(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<Response, AppError> {
    let outcome = fed
        .handle_oidc_callback(
            &tenant,
            idp_slug_from_path(&params),
            OidcCallbackInput {
                code: q.code,
                state: q.state,
                error: q.error,
                error_description: q.error_description,
                error_uri: q.error_uri,
                extra_params: q.extra,
            },
        )
        .await?;

    match outcome {
        FederationCallbackOutcome::Login(result) => {
            Ok(finish_federation_callback(&tenant, &engine, jar, result)
                .await?
                .into_response())
        }
        FederationCallbackOutcome::DryRunCompleted {
            dry_run_id,
            idp_slug,
            success,
            ..
        } => {
            let html = templates
                .render_federation_dry_run_complete(&tenant, &idp_slug, dry_run_id, success)?;
            Ok((
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "text/html; charset=utf-8"),
                    (CACHE_CONTROL, "no-store"),
                ],
                html,
            )
                .into_response())
        }
    }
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
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Form(form): Form<SamlAcsForm>,
) -> Result<Response, AppError> {
    let outcome = fed
        .handle_saml_acs(
            &tenant,
            idp_slug_from_path(&params),
            &form.relay_state,
            &form.saml_response,
        )
        .await?;

    match outcome {
        FederationCallbackOutcome::Login(result) => {
            Ok(finish_federation_callback(&tenant, &engine, jar, result)
                .await?
                .into_response())
        }
        FederationCallbackOutcome::DryRunCompleted {
            dry_run_id,
            idp_slug,
            success,
            ..
        } => {
            let html = templates
                .render_federation_dry_run_complete(&tenant, &idp_slug, dry_run_id, success)?;
            Ok((
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "text/html; charset=utf-8"),
                    (CACHE_CONTROL, "no-store"),
                ],
                html,
            )
                .into_response())
        }
    }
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

#[derive(Debug, Deserialize)]
pub struct OidcBackchannelLogoutForm {
    pub logout_token: String,
}

#[derive(Debug, Deserialize)]
pub struct OidcFrontchannelLogoutQuery {
    pub iss: Option<String>,
    pub sid: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SamlSloParams {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: Option<String>,
    #[serde(rename = "SAMLResponse")]
    pub saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

fn session_id_from_jar(jar: &CookieJar) -> Option<SessionId> {
    jar.get(SESSION_COOKIE_NAME)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
        .map(SessionId::from_uuid)
}

/// OIDC Back-Channel Logout 1.0 (`POST /federation/oidc/{idp_slug}/backchannel-logout`).
pub async fn oidc_backchannel_logout(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    Form(form): Form<OidcBackchannelLogoutForm>,
) -> Result<StatusCode, AppError> {
    fed.handle_oidc_backchannel_logout(&tenant, idp_slug_from_path(&params), &form.logout_token)
        .await?;
    Ok(StatusCode::OK)
}

/// OIDC Front-Channel Logout 1.0 (`GET /federation/oidc/{idp_slug}/frontchannel-logout`).
pub async fn oidc_frontchannel_logout(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Query(q): Query<OidcFrontchannelLogoutQuery>,
) -> Result<StatusCode, AppError> {
    let cookie_sid = session_id_from_jar(&jar);
    fed.handle_oidc_frontchannel_logout(
        &tenant,
        idp_slug_from_path(&params),
        q.iss.as_deref(),
        q.sid.as_deref(),
        cookie_sid,
    )
    .await?;
    Ok(StatusCode::OK)
}

/// SAML 2.0 Single Logout via HTTP-Redirect (`GET /federation/saml/{idp_slug}/slo`).
pub async fn saml_slo_get(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Query(q): Query<SamlSloParams>,
) -> Result<Response, AppError> {
    let cookie_sid = session_id_from_jar(&jar);
    let redirect = fed
        .handle_saml_slo(
            &tenant,
            idp_slug_from_path(&params),
            q.saml_request.as_deref(),
            q.saml_response.as_deref(),
            q.relay_state.as_deref(),
            cookie_sid,
        )
        .await?;
    Ok(match redirect {
        Some(url) => Redirect::to(&url).into_response(),
        None => StatusCode::OK.into_response(),
    })
}

/// SAML 2.0 Single Logout via HTTP-POST (`POST /federation/saml/{idp_slug}/slo`).
pub async fn saml_slo_post(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    Path(params): Path<HashMap<String, String>>,
    jar: CookieJar,
    Form(form): Form<SamlSloParams>,
) -> Result<Response, AppError> {
    let cookie_sid = session_id_from_jar(&jar);
    let redirect = fed
        .handle_saml_slo(
            &tenant,
            idp_slug_from_path(&params),
            form.saml_request.as_deref(),
            form.saml_response.as_deref(),
            form.relay_state.as_deref(),
            cookie_sid,
        )
        .await?;
    Ok(match redirect {
        Some(url) => Redirect::to(&url).into_response(),
        None => StatusCode::OK.into_response(),
    })
}
