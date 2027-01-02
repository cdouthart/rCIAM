use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use minijinja::context;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{
    AuthFlowEngine, FederationCallbackOutcome, FederationCallbackResult, FederationService,
    FlowStepOutcome, OidcCallbackInput, RbacService,
};
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::federation::{FederationProtocol, UserFederatedIdentity};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::ids::{SessionId, UserId};

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{
    FLOW_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, build_session_cookie, clear_flow_session_cookie,
    extract_required_tags, extract_session_id, is_https_issuer, safe_return_to,
};
use crate::security::{Authorized, TenantAdmin};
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

async fn finish_federation_callback(
    tenant: &Tenant,
    engine: &AuthFlowEngine,
    jar: CookieJar,
    result: FederationCallbackResult,
) -> Result<(CookieJar, Redirect), AppError> {
    let fallback = format!("/t/{}/account/security", tenant.slug);
    let dest = safe_return_to(result.return_to.as_deref(), fallback);
    let secure = is_https_issuer(tenant);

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
                    .add(build_session_cookie(session.id, secure))
                    .remove(clear_flow_session_cookie(secure));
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

    let jar = jar.add(build_session_cookie(result.session.id, secure));
    Ok((jar, Redirect::to(&dest)))
}

async fn resolve_cookie_user_id(
    tenant: &Tenant,
    fed: &FederationService,
    jar: &CookieJar,
) -> Option<UserId> {
    let sid = session_id_from_jar(jar)?;
    fed.resolve_active_session_user_id(tenant, sid)
        .await
        .ok()
        .flatten()
}

#[allow(clippy::too_many_arguments)]
fn render_pending_link_page(
    templates: &TemplateEngine,
    tenant: &Tenant,
    status: StatusCode,
    token: &str,
    idp_display_name: &str,
    email: &str,
    email_verified: bool,
    has_password: bool,
    has_active_session_for_user: bool,
    error: Option<&str>,
) -> Result<Response, AppError> {
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "federation_link_confirm.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            pending_token => token,
            idp_display_name => idp_display_name,
            email => email,
            email_verified => email_verified,
            has_password => has_password,
            has_active_session_for_user => has_active_session_for_user,
            error => error,
        },
    )?;
    Ok((
        status,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response())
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
    let active_user_id = resolve_cookie_user_id(&tenant, &fed, &jar).await;
    let outcome = fed
        .handle_oidc_callback_with_session(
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
            active_user_id,
        )
        .await?;

    match outcome {
        FederationCallbackOutcome::Login(result) => {
            Ok(finish_federation_callback(&tenant, &engine, jar, result)
                .await?
                .into_response())
        }
        FederationCallbackOutcome::LinkCompleted {
            idp_slug,
            return_to,
        } => {
            let fallback = format!("/t/{}/account/security?linked={idp_slug}", tenant.slug);
            let dest = safe_return_to(return_to.as_deref(), fallback);
            Ok(Redirect::to(&dest).into_response())
        }
        FederationCallbackOutcome::PendingLinkConfirmation {
            token,
            idp_display_name,
            email,
            email_verified,
            has_password,
            has_active_session_for_user,
            ..
        } => render_pending_link_page(
            &templates,
            &tenant,
            StatusCode::OK,
            &token,
            &idp_display_name,
            &email,
            email_verified,
            has_password,
            has_active_session_for_user,
            None,
        ),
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
    let active_user_id = resolve_cookie_user_id(&tenant, &fed, &jar).await;
    let outcome = fed
        .handle_saml_acs_with_session(
            &tenant,
            idp_slug_from_path(&params),
            &form.relay_state,
            &form.saml_response,
            active_user_id,
        )
        .await?;

    match outcome {
        FederationCallbackOutcome::Login(result) => {
            Ok(finish_federation_callback(&tenant, &engine, jar, result)
                .await?
                .into_response())
        }
        FederationCallbackOutcome::LinkCompleted {
            idp_slug,
            return_to,
        } => {
            let fallback = format!("/t/{}/account/security?linked={idp_slug}", tenant.slug);
            let dest = safe_return_to(return_to.as_deref(), fallback);
            Ok(Redirect::to(&dest).into_response())
        }
        FederationCallbackOutcome::PendingLinkConfirmation {
            token,
            idp_display_name,
            email,
            email_verified,
            has_password,
            has_active_session_for_user,
            ..
        } => render_pending_link_page(
            &templates,
            &tenant,
            StatusCode::OK,
            &token,
            &idp_display_name,
            &email,
            email_verified,
            has_password,
            has_active_session_for_user,
            None,
        ),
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

/// DTO representing a persistent federated identity linked to a local user.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserFederatedIdentityDto {
    pub id: Uuid,
    pub idp_id: Uuid,
    pub idp_slug: Option<String>,
    pub idp_display_name: Option<String>,
    pub external_subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub linked_at: String,
    pub last_login_at: String,
}

impl From<UserFederatedIdentity> for UserFederatedIdentityDto {
    fn from(v: UserFederatedIdentity) -> Self {
        Self {
            id: v.id,
            idp_id: v.idp_id,
            idp_slug: v.idp_slug,
            idp_display_name: v.idp_display_name,
            external_subject: v.external_subject,
            email: v.email,
            email_verified: v.email_verified,
            linked_at: v.linked_at.to_rfc3339(),
            last_login_at: v.last_login_at.to_rfc3339(),
        }
    }
}

/// Summary of an enabled `jit_linked` IdP available for self-service linking.
#[derive(Debug, Serialize, ToSchema)]
pub struct LinkableIdpDto {
    pub slug: String,
    pub display_name: String,
    #[schema(value_type = String)]
    pub protocol: FederationProtocol,
    pub already_linked: bool,
}

/// Response for `GET /account/identities`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SelfServiceIdentitiesDto {
    pub linked: Vec<UserFederatedIdentityDto>,
    pub available_idps: Vec<LinkableIdpDto>,
    pub can_unlink_last: bool,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmPendingLinkForm {
    pub pending_token: String,
    pub password: Option<String>,
}

/// Confirms a pending federated account link (`POST /federation/link/confirm`).
pub async fn confirm_pending_link(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<ConfirmPendingLinkForm>,
) -> Result<Response, AppError> {
    let active_user_id = resolve_cookie_user_id(&tenant, &fed, &jar).await;
    let password = form
        .password
        .filter(|p| !p.is_empty())
        .map(SecretString::from);

    match fed
        .confirm_pending_link(
            &tenant,
            &form.pending_token,
            password.as_ref(),
            active_user_id,
        )
        .await
    {
        Ok(result) => Ok(finish_federation_callback(&tenant, &engine, jar, result)
            .await?
            .into_response()),
        Err(DomainError::Unauthorized { ref code, .. }) if code == "invalid_credentials" => {
            let view = fed
                .inspect_pending_link(&tenant, &form.pending_token, active_user_id)
                .await?;
            render_pending_link_page(
                &templates,
                &tenant,
                StatusCode::UNAUTHORIZED,
                &form.pending_token,
                &view.idp_display_name,
                &view.email,
                view.email_verified,
                view.has_password,
                view.has_active_session_for_user,
                Some("Incorrect password. Please try again."),
            )
        }
        Err(e) => Err(AppError::from(e)),
    }
}

/// Lists the authenticated user's linked federated identities and available `jit_linked` IdPs.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/account/identities",
    tag = "Self-Service",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    responses(
        (status = 200, description = "Connected federated identities", body = SelfServiceIdentitiesDto),
        (status = 403, description = "Active session required", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_self_service_identities(
    TenantContext(tenant): TenantContext,
    State(fed): State<FederationService>,
    jar: CookieJar,
) -> Result<Json<SelfServiceIdentitiesDto>, AppError> {
    let sid = extract_session_id(&jar)?;
    let summary = fed.list_self_service_identities(&tenant, sid).await?;
    Ok(Json(SelfServiceIdentitiesDto {
        linked: summary
            .linked
            .into_iter()
            .map(UserFederatedIdentityDto::from)
            .collect(),
        available_idps: summary
            .available_idps
            .into_iter()
            .map(|i| LinkableIdpDto {
                slug: i.slug,
                display_name: i.display_name,
                protocol: i.protocol,
                already_linked: i.already_linked,
            })
            .collect(),
        can_unlink_last: summary.can_unlink_last,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SelfServiceIdentityPath {
    pub identity_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct AdminUserIdentitiesPath {
    pub user_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct AdminUserIdentityPath {
    pub user_id: Uuid,
    pub identity_id: Uuid,
}

/// Unlinks a federated identity from the authenticated user's account.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/account/identities/{identity_id}",
    tag = "Self-Service",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("identity_id" = Uuid, Path, description = "Linked federated identity ID")
    ),
    responses(
        (status = 204, description = "Federated identity unlinked"),
        (status = 400, description = "Cannot unlink last sign-in method", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Identity not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn unlink_self_service_identity(
    TenantContext(tenant): TenantContext,
    Path(params): Path<SelfServiceIdentityPath>,
    State(fed): State<FederationService>,
    jar: CookieJar,
) -> Result<StatusCode, AppError> {
    let sid = extract_session_id(&jar)?;
    fed.unlink_self_service_identity(&tenant, sid, params.identity_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Initiates self-service linking of a `jit_linked` IdP (`GET /account/identities/link/{idp_slug}`).
pub async fn start_self_service_link(
    TenantContext(tenant): TenantContext,
    Path(params): Path<HashMap<String, String>>,
    State(fed): State<FederationService>,
    jar: CookieJar,
) -> Result<Redirect, AppError> {
    let sid = extract_session_id(&jar)?;
    let url = fed
        .start_self_service_link(&tenant, sid, idp_slug_from_path(&params))
        .await?;
    Ok(Redirect::to(&url))
}

/// Admin: lists federated identities linked to a user.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users/{user_id}/identities",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Linked federated identities", body = [UserFederatedIdentityDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "User not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn admin_list_user_identities(
    auth: Authorized<TenantAdmin>,
    Path(params): Path<AdminUserIdentitiesPath>,
    State(fed): State<FederationService>,
) -> Result<Json<Vec<UserFederatedIdentityDto>>, AppError> {
    RbacService::require_permission(&auth.principal, "users:read")?;
    let items = fed
        .admin_list_user_identities(&auth.tenant, UserId::from_uuid(params.user_id))
        .await?;
    Ok(Json(
        items
            .into_iter()
            .map(UserFederatedIdentityDto::from)
            .collect(),
    ))
}

/// Admin: unlinks a federated identity from a user and revokes IdP-synced grants.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/users/{user_id}/identities/{identity_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User ID"),
        ("identity_id" = Uuid, Path, description = "Linked federated identity ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Federated identity unlinked"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn admin_unlink_user_identity(
    auth: Authorized<TenantAdmin>,
    Path(params): Path<AdminUserIdentityPath>,
    State(fed): State<FederationService>,
) -> Result<StatusCode, AppError> {
    RbacService::require_permission(&auth.principal, "users:write")?;
    let actor = ActorRef::admin(auth.principal.subject.clone());
    fed.admin_unlink_user_identity(
        &auth.tenant,
        UserId::from_uuid(params.user_id),
        params.identity_id,
        actor,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
