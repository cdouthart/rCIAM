use std::collections::BTreeMap;
use std::fmt;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use minijinja::context;
use minijinja::value::Serde;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::audit::enrich_correlation;
use rciam_application::{
    AuthFlowEngine, AuthService, FlowPrompt, FlowStepOutcome, LoginOutcome,
    MfaEnrollmentSubmission, MfaService, StartFlowInput, StepSubmission,
};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::auth_flow::AuthenticatorKind;
use rciam_domain::models::federation::FederationProtocol;
use rciam_domain::models::mfa::MfaMethod;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::ids::{ClientId, SessionId};
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::templates::TemplateEngine;

pub const SESSION_COOKIE_NAME: &str = "rciam_sid";
pub const FLOW_SESSION_COOKIE_NAME: &str = "rciam_flow_sid";

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("tags", &self.tags)
            .field("return_to", &self.return_to)
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_mfa_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct LoginPageQuery {
    pub return_to: Option<String>,
    pub client_id: Option<String>,
    pub acr_values: Option<String>,
    pub organization: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub struct LoginFormInput {
    pub email: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub step_kind: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    pub return_to: Option<String>,
}

impl fmt::Debug for LoginFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginFormInput")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("step_kind", &self.step_kind)
            .field("node_id", &self.node_id)
            .field("return_to", &self.return_to)
            .finish()
    }
}

#[derive(Deserialize)]
pub struct MfaVerifyFormInput {
    #[serde(default)]
    pub pending_id: Option<Uuid>,
    #[serde(default)]
    pub flow_session_id: Option<Uuid>,
    #[serde(default)]
    pub node_id: Option<String>,
    pub method: String,
    pub code: String,
    pub return_to: Option<String>,
}

impl fmt::Debug for MfaVerifyFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyFormInput")
            .field("pending_id", &self.pending_id)
            .field("flow_session_id", &self.flow_session_id)
            .field("node_id", &self.node_id)
            .field("method", &self.method)
            .field("code", &"[REDACTED]")
            .field("return_to", &self.return_to)
            .finish()
    }
}

#[derive(Deserialize)]
pub struct MfaEnrollFormInput {
    #[serde(default)]
    pub flow_session_id: Option<Uuid>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    pub return_to: Option<String>,
}

impl fmt::Debug for MfaEnrollFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollFormInput")
            .field("flow_session_id", &self.flow_session_id)
            .field("node_id", &self.node_id)
            .field("action", &self.action)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("return_to", &self.return_to)
            .finish()
    }
}

#[derive(Deserialize)]
pub struct PasswordChangeFormInput {
    pub current_password: String,
    pub new_password: String,
}

impl fmt::Debug for PasswordChangeFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChangeFormInput")
            .field("current_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
pub struct TotpConfirmFormInput {
    pub code: String,
}

impl fmt::Debug for TotpConfirmFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfirmFormInput")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct PasskeyRegFinishInput {
    pub ceremony_id: Uuid,
    pub label: Option<String>,
    pub response: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginStartInput {
    pub email: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub flow_session_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginFinishInput {
    pub ceremony_id: Uuid,
    pub response: serde_json::Value,
}

pub(crate) fn is_https_issuer(tenant: &Tenant) -> bool {
    tenant.issuer.as_str().starts_with("https://")
}

pub(crate) fn build_session_cookie(sid: SessionId, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, sid.as_uuid().to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

pub(crate) fn clear_session_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

pub(crate) fn build_flow_session_cookie(flow_sid: Uuid, secure: bool) -> Cookie<'static> {
    Cookie::build((FLOW_SESSION_COOKIE_NAME, flow_sid.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

pub(crate) fn clear_flow_session_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((FLOW_SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

pub(crate) fn extract_flow_session_id(jar: &CookieJar) -> Option<Uuid> {
    let fid = jar
        .get(FLOW_SESSION_COOKIE_NAME)
        .and_then(|c| Uuid::parse_str(c.value()).ok());
    if let Some(id) = fid {
        enrich_correlation(|c| c.flow_id = Some(id));
    }
    fid
}

pub(crate) fn extract_session_id(jar: &CookieJar) -> Result<SessionId, AppError> {
    let raw = jar
        .get(SESSION_COOKIE_NAME)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "active session required".into(),
        })?;
    let uuid = Uuid::parse_str(&raw).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: "invalid session cookie".into(),
    })?;
    let sid = SessionId::from_uuid(uuid);
    enrich_correlation(|c| c.session_id = Some(sid));
    Ok(sid)
}

pub(crate) fn safe_return_to(raw: Option<&str>, fallback: String) -> String {
    match raw {
        Some(r) if r.starts_with('/') && !r.starts_with("//") => r.to_owned(),
        _ => fallback,
    }
}

const RESERVED_AUTH_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "prompt",
    "max_age",
    "display",
    "ui_locales",
    "claims_locales",
    "claims",
    "id_token_hint",
    "login_hint",
    "acr_values",
    "request",
    "request_uri",
    "registration",
    "resource",
    "dpop_jkt",
    "return_to",
    "idp",
    "user_code",
];

pub fn extract_required_tags(
    return_to: Option<&str>,
    extra: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    if let Some(raw) = return_to
        && let Some((_, query)) = raw.split_once('?')
    {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if !RESERVED_AUTH_PARAMS.contains(&k.as_ref()) && !v.is_empty() {
                tags.insert(k.into_owned(), v.into_owned());
            }
        }
    }
    for (k, v) in extra {
        if !RESERVED_AUTH_PARAMS.contains(&k.as_str()) && !v.is_empty() {
            tags.insert(k.clone(), v.clone());
        }
    }
    tags
}

fn extract_return_to_param(return_to: Option<&str>, key: &str) -> Option<String> {
    let raw = return_to?;
    let (_, query) = raw.split_once('?')?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, v)| k == key && !v.is_empty())
        .map(|(_, v)| v.into_owned())
}

fn extract_totp_secret(otpauth_uri: &str) -> Option<String> {
    let (_, query) = otpauth_uri.split_once('?')?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, v)| k == "secret" && !v.is_empty())
        .map(|(_, v)| v.into_owned())
}

async fn render_prompt_html(
    tenant: &Tenant,
    engine: &AuthFlowEngine,
    templates: &TemplateEngine,
    prompt: &FlowPrompt,
    return_to: &str,
    org_hint: Option<&str>,
    error: Option<&str>,
) -> Result<String, AppError> {
    let flow_sid_str = prompt.flow_session_id.to_string();
    let effective_return_to = prompt
        .metadata
        .get("organization_slug")
        .and_then(|v| v.as_str())
        .map(|slug| rciam_application::append_org_to_authorize_return_to(return_to, slug))
        .unwrap_or_else(|| return_to.to_owned());
    let return_to = effective_return_to.as_str();
    let return_to_encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", return_to)
        .finish();
    let branding = engine
        .effective_branding_for_flow(tenant, Some(prompt.flow_session_id), org_hint)
        .await;
    let login_identifier = prompt
        .metadata
        .get("login_identifier")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let has_primary = prompt.options.iter().any(|o| {
        matches!(
            o.kind,
            AuthenticatorKind::Password
                | AuthenticatorKind::Passkey
                | AuthenticatorKind::IdentityProvider
        )
    });

    if !has_primary
        && let Some(enroll_opt) = prompt
            .options
            .iter()
            .find(|o| o.kind == AuthenticatorKind::MfaEnrollment)
    {
        let otpauth_uri = prompt
            .metadata
            .get("otpauth_uri")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let totp_secret = otpauth_uri.as_deref().and_then(extract_totp_secret);
        let qr_svg = otpauth_uri.as_deref().and_then(crate::qr::render_qr_svg);
        let html = templates.render_with_branding(
            tenant.slug.as_str(),
            &branding,
            "mfa_enroll.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => &tenant.display_name,
                flow_session_id => flow_sid_str,
                node_id => enroll_opt.node_id.clone(),
                otpauth_uri => otpauth_uri,
                totp_secret => totp_secret,
                qr_svg => qr_svg,
                return_to => return_to,
                error => error,
            },
        )?;
        return Ok(html);
    }

    if !has_primary
        && let Some(mfa_opt) = prompt.options.iter().find(|o| {
            matches!(
                o.kind,
                AuthenticatorKind::Totp | AuthenticatorKind::EmailOtp
            )
        })
    {
        let default_method = match mfa_opt.kind {
            AuthenticatorKind::EmailOtp => "email_otp",
            _ => "totp",
        };
        let email_otp_sent = prompt
            .metadata
            .get("email_otp_sent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let html = templates.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "mfa.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => &tenant.display_name,
                flow_session_id => flow_sid_str,
                node_id => mfa_opt.node_id.clone(),
                method => default_method,
                email_otp_sent => email_otp_sent,
                return_to => return_to,
                error => error,
            },
        )?;
        return Ok(html);
    }

    if !has_primary
        && let Some(custom_opt) = prompt
            .options
            .iter()
            .find(|o| o.kind == AuthenticatorKind::CustomScript)
    {
        let title = "Additional Verification";
        let html = templates.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "custom_step.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => &tenant.display_name,
                flow_session_id => flow_sid_str,
                node_id => custom_opt.node_id.clone(),
                title => title,
                prompt_fields => Serde(&custom_opt.prompt_fields),
                return_to => return_to,
                error => error,
            },
        )?;
        return Ok(html);
    }

    if !has_primary
        && let Some(ident_opt) = prompt
            .options
            .iter()
            .find(|o| o.kind == AuthenticatorKind::Identifier)
    {
        let html = templates.render_with_branding(
            tenant.slug.as_str(),
            &branding,
            "identifier.html",
            context! {
                tenant_slug => tenant.slug.as_str(),
                tenant_name => &tenant.display_name,
                flow_session_id => flow_sid_str,
                node_id => ident_opt.node_id.clone(),
                return_to => return_to,
                error => error,
            },
        )?;
        return Ok(html);
    }

    let show_password = prompt
        .options
        .iter()
        .any(|o| o.kind == AuthenticatorKind::Password);
    let show_passkey = prompt
        .options
        .iter()
        .any(|o| o.kind == AuthenticatorKind::Passkey);
    let idp_views: Vec<serde_json::Value> = prompt
        .options
        .iter()
        .filter(|o| o.kind == AuthenticatorKind::IdentityProvider)
        .flat_map(|o| o.available_idps.iter())
        .map(|i| {
            let proto = match i.protocol {
                FederationProtocol::Oidc => "oidc",
                FederationProtocol::Saml2 => "saml",
            };
            serde_json::json!({
                "slug": i.slug,
                "display_name": i.display_name,
                "protocol": proto,
            })
        })
        .collect();

    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &branding,
        "login.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            flow_session_id => flow_sid_str,
            node_id => &prompt.node_id,
            return_to => return_to,
            return_to_encoded => return_to_encoded,
            login_identifier => login_identifier,
            show_password => show_password,
            show_passkey => show_passkey,
            idps => Serde(idp_views),
            self_registration_enabled => tenant.settings.self_registration.enabled,
            error => error,
        },
    )?;
    Ok(html)
}

async fn handle_flow_ui_outcome(
    tenant: &Tenant,
    engine: &AuthFlowEngine,
    templates: &TemplateEngine,
    jar: CookieJar,
    outcome: FlowStepOutcome,
    return_to: &str,
    status: StatusCode,
) -> Result<Response, AppError> {
    let mut current = outcome;
    if let FlowStepOutcome::Prompt(ref prompt) = current
        && !prompt.options.iter().any(|o| {
            matches!(
                o.kind,
                AuthenticatorKind::Password
                    | AuthenticatorKind::Passkey
                    | AuthenticatorKind::IdentityProvider
            )
        })
        && let Some(enroll_opt) = prompt
            .options
            .iter()
            .find(|o| o.kind == AuthenticatorKind::MfaEnrollment)
        && !prompt.metadata.contains_key("otpauth_uri")
        && let Ok(next) = engine
            .submit_step(
                tenant,
                prompt.flow_session_id,
                Some(&enroll_opt.node_id),
                StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp),
            )
            .await
    {
        current = next;
    }

    let secure = is_https_issuer(tenant);
    match current {
        FlowStepOutcome::Completed(session) => {
            let jar = jar
                .add(build_session_cookie(session.id, secure))
                .remove(clear_flow_session_cookie(secure));
            Ok((jar, Redirect::to(return_to)).into_response())
        }
        FlowStepOutcome::Redirect(url) => Ok((jar, Redirect::to(&url)).into_response()),
        FlowStepOutcome::Prompt(prompt) => {
            let jar = jar.add(build_flow_session_cookie(prompt.flow_session_id, secure));
            let org_hint = extract_return_to_param(Some(return_to), "organization");
            let html = render_prompt_html(
                tenant,
                engine,
                templates,
                &prompt,
                return_to,
                org_hint.as_deref(),
                None,
            )
            .await?;
            Ok((status, jar, Html(html)).into_response())
        }
    }
}

/// Interactive HTML login screen (`GET /auth/login`), driven by `AuthFlowEngine`.
pub async fn login_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
    State(engine): State<AuthFlowEngine>,
    jar: CookieJar,
    Query(q): Query<LoginPageQuery>,
) -> Result<Response, AppError> {
    let raw_required_tags = extract_required_tags(q.return_to.as_deref(), &q.extra);
    let required_tags = engine
        .filter_defined_tags(tenant.id, &raw_required_tags)
        .await?;
    let return_to = safe_return_to(
        q.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );

    let client_id_raw = q
        .client_id
        .or_else(|| extract_return_to_param(q.return_to.as_deref(), "client_id"));
    let client_id = client_id_raw.map(ClientId::parse).transpose()?;
    let acr_values = q
        .acr_values
        .or_else(|| extract_return_to_param(q.return_to.as_deref(), "acr_values"));
    let organization = q
        .organization
        .or_else(|| extract_return_to_param(q.return_to.as_deref(), "organization"));

    if let Some(flow_sid) = extract_flow_session_id(&jar)
        && let Ok(existing) = engine.get_active_flow_session(tenant.id, flow_sid).await
        && existing.client_id == client_id
        && existing.required_tags == required_tags
        && (acr_values.is_none() || existing.acr.as_deref() == acr_values.as_deref())
        && let Ok(outcome) = engine.get_prompt(&tenant, flow_sid).await
    {
        return handle_flow_ui_outcome(
            &tenant,
            &engine,
            &templates,
            jar,
            outcome,
            &return_to,
            StatusCode::OK,
        )
        .await;
    }

    let outcome = engine
        .start_flow(
            &tenant,
            StartFlowInput {
                client_id,
                acr_values,
                required_tags,
                return_to: q.return_to,
                organization,
            },
        )
        .await?;

    handle_flow_ui_outcome(
        &tenant,
        &engine,
        &templates,
        jar,
        outcome,
        &return_to,
        StatusCode::OK,
    )
    .await
}

/// Interactive HTML form login (`POST /auth/login/form`), driven by `AuthFlowEngine`.
pub async fn login_form(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<LoginFormInput>,
) -> Result<Response, AppError> {
    let identifier = form.email.trim().to_owned();
    let required_tags = extract_required_tags(form.return_to.as_deref(), &BTreeMap::new());
    let return_to = safe_return_to(
        form.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );

    let flow_sid = match extract_flow_session_id(&jar) {
        Some(sid) => sid,
        None => {
            let client_id = extract_return_to_param(form.return_to.as_deref(), "client_id")
                .map(ClientId::parse)
                .transpose()?;
            if let Some(ref cid) = client_id {
                let cid = cid.clone();
                enrich_correlation(|c| c.client_id = Some(cid));
            }
            let acr_values = extract_return_to_param(form.return_to.as_deref(), "acr_values");
            let organization = extract_return_to_param(form.return_to.as_deref(), "organization");
            match engine
                .start_flow(
                    &tenant,
                    StartFlowInput {
                        client_id,
                        acr_values,
                        required_tags,
                        return_to: form.return_to.clone(),
                        organization,
                    },
                )
                .await?
            {
                FlowStepOutcome::Prompt(p) => {
                    enrich_correlation(|c| c.flow_id = Some(p.flow_session_id));
                    p.flow_session_id
                }
                other => {
                    return handle_flow_ui_outcome(
                        &tenant,
                        &engine,
                        &templates,
                        jar,
                        other,
                        &return_to,
                        StatusCode::OK,
                    )
                    .await;
                }
            }
        }
    };

    let submission = if form.step_kind.as_deref() == Some("identifier") || form.password.is_none() {
        StepSubmission::IdentifierLogin { identifier }
    } else {
        StepSubmission::PasswordLogin {
            identifier,
            password: SecretString::from(form.password.unwrap_or_default()),
        }
    };

    match engine
        .submit_step(&tenant, flow_sid, form.node_id.as_deref(), submission)
        .await
    {
        Ok(outcome) => {
            handle_flow_ui_outcome(
                &tenant,
                &engine,
                &templates,
                jar,
                outcome,
                &return_to,
                StatusCode::OK,
            )
            .await
        }
        Err(err) => {
            if let Ok(FlowStepOutcome::Prompt(prompt)) = engine.get_prompt(&tenant, flow_sid).await
            {
                let org_hint = extract_return_to_param(Some(&return_to), "organization");
                let html = render_prompt_html(
                    &tenant,
                    &engine,
                    &templates,
                    &prompt,
                    &return_to,
                    org_hint.as_deref(),
                    Some(&err.to_string()),
                )
                .await?;
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    jar.add(build_flow_session_cookie(
                        flow_sid,
                        is_https_issuer(&tenant),
                    )),
                    Html(html),
                )
                    .into_response());
            }
            let org_hint = extract_return_to_param(Some(&return_to), "organization");
            let branding = engine
                .effective_branding_for_org(&tenant, org_hint.as_deref())
                .await;
            let html = templates.render_with_branding(
                tenant.slug.as_str(),
                &branding,
                "login.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    return_to => return_to,
                    error => err.to_string(),
                },
            )?;
            Ok((StatusCode::UNAUTHORIZED, Html(html)).into_response())
        }
    }
}

/// Completes MFA challenge (`POST /auth/mfa/verify`).
pub async fn mfa_verify_form(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<MfaVerifyFormInput>,
) -> Result<Response, AppError> {
    let return_to = safe_return_to(
        form.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );

    if let Some(flow_sid) = form
        .flow_session_id
        .or_else(|| extract_flow_session_id(&jar))
    {
        let submission = match form.method.as_str() {
            "email_otp" => StepSubmission::EmailOtp {
                code: Some(form.code),
            },
            "recovery_code" => StepSubmission::RecoveryCode { code: form.code },
            _ => StepSubmission::Totp { code: form.code },
        };
        let outcome = engine
            .submit_step(&tenant, flow_sid, form.node_id.as_deref(), submission)
            .await?;
        return handle_flow_ui_outcome(
            &tenant,
            &engine,
            &templates,
            jar,
            outcome,
            &return_to,
            StatusCode::OK,
        )
        .await;
    }

    let pending_id = form.pending_id.ok_or_else(|| {
        DomainError::Validation("missing flow session or pending MFA challenge".into())
    })?;
    let method = match form.method.as_str() {
        "email_otp" => MfaMethod::EmailOtp,
        _ => MfaMethod::Totp,
    };
    let session = mfa
        .complete_mfa_challenge(&tenant, pending_id, method, &form.code)
        .await?;
    Ok((
        jar.add(build_session_cookie(session.id, is_https_issuer(&tenant))),
        Redirect::to(&return_to),
    )
        .into_response())
}

/// Handles inline MFA enrollment during an authentication flow (`POST /auth/mfa/enroll`).
pub async fn mfa_enroll_form(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<MfaEnrollFormInput>,
) -> Result<Response, AppError> {
    let return_to = safe_return_to(
        form.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );
    let flow_sid = form
        .flow_session_id
        .or_else(|| extract_flow_session_id(&jar))
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "active authentication flow session required".into(),
        })?;

    let submission = match form.action.as_deref() {
        Some("start") => StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp),
        _ => {
            let code = form.code.unwrap_or_default();
            if code.trim().is_empty() {
                StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp)
            } else {
                StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::ConfirmTotp { code })
            }
        }
    };

    let outcome = engine
        .submit_step(&tenant, flow_sid, form.node_id.as_deref(), submission)
        .await?;
    handle_flow_ui_outcome(
        &tenant,
        &engine,
        &templates,
        jar,
        outcome,
        &return_to,
        StatusCode::OK,
    )
    .await
}

/// Handles interactive `CustomScript` step submissions (`POST /auth/flow/custom`).
pub async fn custom_step_form(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(mut fields): Form<BTreeMap<String, String>>,
) -> Result<Response, AppError> {
    let flow_sid_from_form = fields
        .remove("flow_session_id")
        .and_then(|s| Uuid::parse_str(&s).ok());
    let node_id = fields.remove("node_id");
    let return_to_raw = fields.remove("return_to");
    let return_to = safe_return_to(
        return_to_raw.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );

    let flow_sid = flow_sid_from_form
        .or_else(|| extract_flow_session_id(&jar))
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "active authentication flow session required".into(),
        })?;

    let inputs: serde_json::Map<String, serde_json::Value> = fields
        .into_iter()
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect();

    let outcome = engine
        .submit_step(
            &tenant,
            flow_sid,
            node_id.as_deref(),
            StepSubmission::CustomScript { inputs },
        )
        .await?;
    handle_flow_ui_outcome(
        &tenant,
        &engine,
        &templates,
        jar,
        outcome,
        &return_to,
        StatusCode::OK,
    )
    .await
}

/// JSON email/password login (`POST /auth/login`), MFA-aware.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/login",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authenticated or MFA required", body = LoginResponse),
        (status = 403, description = "Invalid credentials", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn login(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    jar: CookieJar,
    Json(body): Json<LoginRequest>,
) -> Result<(CookieJar, Json<LoginResponse>), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let password = SecretString::from(body.password);
    let required_tags = extract_required_tags(body.return_to.as_deref(), &body.tags);

    match mfa
        .login_with_mfa_check_and_tags(&tenant, &email, &password, &required_tags)
        .await?
    {
        LoginOutcome::Authenticated(session) => Ok((
            jar.add(build_session_cookie(session.id, is_https_issuer(&tenant))),
            Json(LoginResponse {
                session_id: Some(session.id.as_uuid()),
                user_id: session.user_id.map(|u| u.as_uuid()),
                mfa_required: false,
                pending_mfa_id: None,
            }),
        )),
        LoginOutcome::MfaRequired(pending) => Ok((
            jar,
            Json(LoginResponse {
                session_id: None,
                user_id: None,
                mfa_required: true,
                pending_mfa_id: Some(pending.id),
            }),
        )),
    }
}

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    pub post_logout_redirect_uri: Option<String>,
}

/// Browser-based logout (`GET /auth/logout`) that revokes the local session and, when the
/// session originated from an upstream IDP supporting RP-initiated logout / SAML SLO,
/// redirects to the upstream IDP logout endpoint.
pub async fn logout_redirect(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    State(fed): State<rciam_application::FederationService>,
    jar: CookieJar,
    Query(q): Query<LogoutQuery>,
) -> Result<(CookieJar, Redirect), AppError> {
    let mut upstream_url = None;
    if let Ok(sid) = extract_session_id(&jar) {
        upstream_url = fed
            .build_rp_initiated_logout_url(&tenant, sid, q.post_logout_redirect_uri.as_deref())
            .await?;
        auth.logout(tenant.id, sid).await?;
    }
    let removal = clear_session_cookie(is_https_issuer(&tenant));
    let fallback = safe_return_to(
        q.post_logout_redirect_uri.as_deref(),
        format!("/t/{}/auth/login", tenant.slug),
    );
    let dest = upstream_url.unwrap_or(fallback);
    Ok((jar.remove(removal), Redirect::to(&dest)))
}

/// Revokes the active session and clears the session cookie (`POST /auth/logout`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/logout",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    responses((status = 204, description = "Logged out"))
)]
pub async fn logout(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), AppError> {
    if let Ok(sid) = extract_session_id(&jar) {
        let _ = auth.logout_with_tenant(&tenant, sid).await?;
    }
    let removal = clear_session_cookie(is_https_issuer(&tenant));
    Ok((jar.remove(removal), StatusCode::NO_CONTENT))
}

/// Self-service password change screen (`GET /account/password`).
pub async fn password_page(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
) -> Result<Html<String>, AppError> {
    let sid = extract_session_id(&jar)?;
    mfa.require_active_session(&tenant, sid).await?;
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "account_password.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
        },
    )?;
    Ok(Html(html))
}

/// Self-service password change handler (`POST /account/password`).
pub async fn password_change(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<PasswordChangeFormInput>,
) -> Result<Html<String>, AppError> {
    let sid = extract_session_id(&jar)?;
    let res = mfa
        .change_password(
            tenant.id,
            sid,
            &SecretString::from(form.current_password),
            &SecretString::from(form.new_password),
        )
        .await;

    let (message, error) = match res {
        Ok(()) => (Some("Password updated successfully.".to_owned()), None),
        Err(e) => (None, Some(e.to_string())),
    };

    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "account_password.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            message => message,
            error => error,
        },
    )?;
    Ok(Html(html))
}

/// Account security screen (`GET /account/security`).
pub async fn security_page(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
) -> Result<Html<String>, AppError> {
    let sid = extract_session_id(&jar)?;
    let totp_enrolled = mfa.is_totp_enrolled(&tenant, sid).await?;
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            totp_enrolled => totp_enrolled,
        },
    )?;
    Ok(Html(html))
}

/// Starts TOTP enrollment (`POST /account/mfa/totp/start`).
pub async fn totp_start(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
) -> Result<Html<String>, AppError> {
    let sid = extract_session_id(&jar)?;
    let (secret, uri) = mfa.start_totp_enrollment(&tenant, sid).await?;
    let qr_svg = crate::qr::render_qr_svg(&uri);
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            otpauth_uri => uri,
            secret => secret.expose_secret(),
            qr_svg => qr_svg,
        },
    )?;
    Ok(Html(html))
}

/// Confirms TOTP enrollment (`POST /account/mfa/totp/confirm`).
pub async fn totp_confirm(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<TotpConfirmFormInput>,
) -> Result<Html<String>, AppError> {
    let sid = extract_session_id(&jar)?;
    mfa.confirm_totp_enrollment(tenant.id, sid, &form.code)
        .await?;
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            message => "TOTP authenticator enrolled.",
            totp_enrolled => true,
        },
    )?;
    Ok(Html(html))
}

fn rp_params(
    issuer: &rciam_domain::values::web::IssuerUrl,
) -> Result<(String, String), DomainError> {
    let parsed = url::Url::parse(issuer.as_str())
        .map_err(|e| DomainError::Internal(format!("invalid issuer URL: {e}")))?;
    let rp_id = parsed
        .host_str()
        .ok_or_else(|| DomainError::Internal("issuer missing host".into()))?
        .to_owned();
    let origin = parsed.origin().ascii_serialization();
    Ok((rp_id, origin))
}

/// Starts Passkey registration (`POST /account/passkeys/register/start`).
pub async fn passkey_reg_start(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    jar: CookieJar,
) -> Result<Json<serde_json::Value>, AppError> {
    let sid = extract_session_id(&jar)?;
    let (rp_id, origin) = rp_params(&tenant.issuer)?;
    let (ceremony_id, options) = mfa
        .start_passkey_registration(&tenant, sid, &rp_id, &origin)
        .await?;
    Ok(Json(serde_json::json!({
        "ceremony_id": ceremony_id,
        "options": options,
    })))
}

/// Finishes Passkey registration (`POST /account/passkeys/register/finish`).
pub async fn passkey_reg_finish(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    jar: CookieJar,
    Json(body): Json<PasskeyRegFinishInput>,
) -> Result<StatusCode, AppError> {
    let sid = extract_session_id(&jar)?;
    let (rp_id, origin) = rp_params(&tenant.issuer)?;
    mfa.finish_passkey_registration(
        tenant.id,
        sid,
        body.ceremony_id,
        &rp_id,
        &origin,
        body.label.unwrap_or_else(|| "Passkey".into()),
        body.response,
    )
    .await?;
    Ok(StatusCode::CREATED)
}

/// Starts passwordless Passkey login (`POST /auth/passkey/start`).
pub async fn passkey_login_start(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(engine): State<AuthFlowEngine>,
    jar: CookieJar,
    Json(body): Json<PasskeyLoginStartInput>,
) -> Result<Json<serde_json::Value>, AppError> {
    let email = EmailAddress::parse(body.email)?;
    let (rp_id, origin) = rp_params(&tenant.issuer)?;
    let client_id = match body.client_id {
        Some(raw) => Some(ClientId::parse(raw)?),
        None => {
            if let Some(flow_sid) = body
                .flow_session_id
                .or_else(|| extract_flow_session_id(&jar))
            {
                engine
                    .get_active_flow_session(tenant.id, flow_sid)
                    .await
                    .ok()
                    .and_then(|s| s.client_id)
            } else {
                None
            }
        }
    };
    let (ceremony_id, options) = mfa
        .start_passkey_login_for_client(tenant.id, &email, client_id.as_ref(), &rp_id, &origin)
        .await?;
    Ok(Json(serde_json::json!({
        "ceremony_id": ceremony_id,
        "options": options,
    })))
}

/// Finishes passwordless Passkey login (`POST /auth/passkey/finish`).
pub async fn passkey_login_finish(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    jar: CookieJar,
    Json(body): Json<PasskeyLoginFinishInput>,
) -> Result<(CookieJar, Json<LoginResponse>), AppError> {
    let (rp_id, origin) = rp_params(&tenant.issuer)?;
    let session = mfa
        .finish_passkey_login(&tenant, body.ceremony_id, &rp_id, &origin, body.response)
        .await?;
    Ok((
        jar.add(build_session_cookie(session.id, is_https_issuer(&tenant))),
        Json(LoginResponse {
            session_id: Some(session.id.as_uuid()),
            user_id: session.user_id.map(|u| u.as_uuid()),
            mfa_required: false,
            pending_mfa_id: None,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_required_tags_ignores_standard_oidc_authorize_params() {
        let return_to = "/t/conformance/oauth/authorize?client_id=oidf-client&redirect_uri=https%3A%2F%2Fexample.com%2Fcb&scope=openid&response_type=code&display=page&claims=%7B%22userinfo%22%3A%7B%7D%7D&claims_locales=se&request=eyJ&request_uri=urn%3Areq&resource=https%3A%2F%2Fapi.example.com";
        let tags = extract_required_tags(Some(return_to), &BTreeMap::new());
        assert!(tags.is_empty(), "expected no tags, got {tags:?}");
    }

    #[test]
    fn extract_required_tags_reads_custom_runtime_and_extra_tags() {
        let return_to = "/t/demo/oauth/authorize?client_id=c1&siteId=site1&display=popup";
        let extra = BTreeMap::from([
            ("region".to_owned(), "us-east".to_owned()),
            ("scope".to_owned(), "openid".to_owned()),
        ]);
        let tags = extract_required_tags(Some(return_to), &extra);
        assert_eq!(
            tags,
            BTreeMap::from([
                ("siteId".to_owned(), "site1".to_owned()),
                ("region".to_owned(), "us-east".to_owned()),
            ])
        );
    }

    #[test]
    fn session_and_flow_cookies_set_secure_attribute_only_for_https_issuers()
    -> Result<(), DomainError> {
        use chrono::Utc;
        use rciam_domain::models::tenant::TenantSettings;
        use rciam_domain::values::ids::TenantId;
        use rciam_domain::values::web::{IssuerUrl, TenantSlug};

        let make_tenant = |issuer: &str| -> Result<Tenant, DomainError> {
            Ok(Tenant {
                id: TenantId::new(),
                slug: TenantSlug::parse("dev")?,
                display_name: "Dev".into(),
                issuer: IssuerUrl::parse(issuer)?,
                enabled: true,
                settings: TenantSettings::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
        };

        let https_tenant = make_tenant("https://auth.example.com/t/dev")?;
        let http_tenant = make_tenant("http://localhost:8080/t/dev")?;
        assert!(is_https_issuer(&https_tenant));
        assert!(!is_https_issuer(&http_tenant));

        let sid = SessionId::new();
        let fid = Uuid::new_v4();

        for cookie in [
            build_session_cookie(sid, is_https_issuer(&https_tenant)),
            clear_session_cookie(is_https_issuer(&https_tenant)),
            build_flow_session_cookie(fid, is_https_issuer(&https_tenant)),
            clear_flow_session_cookie(is_https_issuer(&https_tenant)),
        ] {
            assert_eq!(cookie.secure(), Some(true));
            assert!(
                cookie.to_string().contains("Secure"),
                "expected Secure flag on HTTPS cookie: {cookie}"
            );
        }

        for cookie in [
            build_session_cookie(sid, is_https_issuer(&http_tenant)),
            clear_session_cookie(is_https_issuer(&http_tenant)),
            build_flow_session_cookie(fid, is_https_issuer(&http_tenant)),
            clear_flow_session_cookie(is_https_issuer(&http_tenant)),
        ] {
            assert_eq!(cookie.secure(), Some(false));
            assert!(
                !cookie.to_string().contains("Secure"),
                "unexpected Secure flag on HTTP cookie: {cookie}"
            );
        }
        Ok(())
    }

    #[test]
    fn auth_ui_dtos_redact_secrets_in_debug() {
        let login = LoginRequest {
            email: "a@example.com".into(),
            password: "pw_secret_login".into(),
            tags: BTreeMap::new(),
            return_to: None,
        };
        assert!(!format!("{login:?}").contains("pw_secret_login"));

        let pw_change = PasswordChangeFormInput {
            current_password: "pw_secret_cur".into(),
            new_password: "pw_secret_new".into(),
        };
        let pw_dbg = format!("{pw_change:?}");
        assert!(!pw_dbg.contains("pw_secret_cur"));
        assert!(!pw_dbg.contains("pw_secret_new"));
        assert!(pw_dbg.contains("[REDACTED]"));
    }
}
