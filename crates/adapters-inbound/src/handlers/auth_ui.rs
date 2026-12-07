use std::collections::BTreeMap;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use minijinja::context;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{AuthService, FederationService, LoginOutcome, MfaService};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::mfa::MfaMethod;
use rciam_domain::values::ids::SessionId;
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::templates::TemplateEngine;

pub const SESSION_COOKIE_NAME: &str = "rciam_sid";

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub return_to: Option<String>,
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
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginFormInput {
    pub email: String,
    pub password: String,
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MfaVerifyFormInput {
    pub pending_id: Uuid,
    pub method: String,
    pub code: String,
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PasswordChangeFormInput {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpConfirmFormInput {
    pub code: String,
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
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginFinishInput {
    pub ceremony_id: Uuid,
    pub response: serde_json::Value,
}

fn build_session_cookie(sid: SessionId) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, sid.as_uuid().to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build()
}

fn extract_session_id(jar: &CookieJar) -> Result<SessionId, AppError> {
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
    Ok(SessionId::from_uuid(uuid))
}

fn safe_return_to(raw: Option<&str>, fallback: String) -> String {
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
    "ui_locales",
    "id_token_hint",
    "login_hint",
    "acr_values",
    "return_to",
    "idp",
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

/// Interactive HTML login screen (`GET /auth/login`).
pub async fn login_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
    State(fed): State<FederationService>,
    Query(q): Query<LoginPageQuery>,
) -> Result<Html<String>, AppError> {
    let required_tags = extract_required_tags(q.return_to.as_deref(), &q.extra);
    let idps = fed
        .list_enabled_idps_for_tags(tenant.id, &required_tags)
        .await?;
    let idp_views: Vec<serde_json::Value> = idps
        .into_iter()
        .map(|i| {
            let proto = match i.protocol {
                rciam_domain::models::federation::FederationProtocol::Oidc => "oidc",
                rciam_domain::models::federation::FederationProtocol::Saml2 => "saml",
            };
            serde_json::json!({
                "slug": i.slug,
                "display_name": i.display_name,
                "protocol": proto,
            })
        })
        .collect();
    let return_to = q.return_to.unwrap_or_default();
    let return_to_encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &return_to)
        .finish();
    let html = templates.render(
        tenant.slug.as_str(),
        "login.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            return_to => return_to,
            return_to_encoded => return_to_encoded,
            idps => idp_views,
            self_registration_enabled => tenant.settings.self_registration.enabled,
        },
    )?;
    Ok(Html(html))
}

/// Interactive HTML form login (`POST /auth/login/form`).
pub async fn login_form(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<LoginFormInput>,
) -> Result<Response, AppError> {
    let email = EmailAddress::parse(form.email)?;
    let password = SecretString::from(form.password);
    let required_tags = extract_required_tags(form.return_to.as_deref(), &BTreeMap::new());
    let return_to = safe_return_to(
        form.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );

    match mfa
        .login_with_mfa_check_and_tags(&tenant, &email, &password, &required_tags)
        .await
    {
        Ok(LoginOutcome::Authenticated(session)) => Ok((
            jar.add(build_session_cookie(session.id)),
            Redirect::to(&return_to),
        )
            .into_response()),
        Ok(LoginOutcome::MfaRequired(pending)) => {
            let html = templates.render(
                tenant.slug.as_str(),
                "mfa.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    pending_id => pending.id.to_string(),
                    method => "totp",
                    return_to => return_to,
                },
            )?;
            Ok(Html(html).into_response())
        }
        Err(err) => {
            let html = templates.render(
                tenant.slug.as_str(),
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
    State(mfa): State<MfaService>,
    jar: CookieJar,
    Form(form): Form<MfaVerifyFormInput>,
) -> Result<(CookieJar, Redirect), AppError> {
    let method = match form.method.as_str() {
        "email_otp" => MfaMethod::EmailOtp,
        _ => MfaMethod::Totp,
    };
    let session = mfa
        .complete_mfa_challenge(tenant.id, form.pending_id, method, &form.code)
        .await?;
    let return_to = safe_return_to(
        form.return_to.as_deref(),
        format!("/t/{}/account/security", tenant.slug),
    );
    Ok((
        jar.add(build_session_cookie(session.id)),
        Redirect::to(&return_to),
    ))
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
            jar.add(build_session_cookie(session.id)),
            Json(LoginResponse {
                session_id: Some(session.id.as_uuid()),
                user_id: Some(session.user_id.as_uuid()),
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
        auth.logout(tenant.id, sid).await?;
    }
    let removal = Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    Ok((jar.remove(removal), StatusCode::NO_CONTENT))
}

/// Self-service password change screen (`GET /account/password`).
pub async fn password_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
) -> Result<Html<String>, AppError> {
    let _ = extract_session_id(&jar)?;
    let html = templates.render(
        tenant.slug.as_str(),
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

    let html = templates.render(
        tenant.slug.as_str(),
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
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
) -> Result<Html<String>, AppError> {
    let _ = extract_session_id(&jar)?;
    let html = templates.render(
        tenant.slug.as_str(),
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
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
    let html = templates.render(
        tenant.slug.as_str(),
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            otpauth_uri => uri,
            secret => secret.expose_secret(),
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
    let html = templates.render(
        tenant.slug.as_str(),
        "account_security.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            message => "TOTP authenticator enrolled.",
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
    Json(body): Json<PasskeyLoginStartInput>,
) -> Result<Json<serde_json::Value>, AppError> {
    let email = EmailAddress::parse(body.email)?;
    let (rp_id, origin) = rp_params(&tenant.issuer)?;
    let (ceremony_id, options) = mfa
        .start_passkey_login(tenant.id, &email, &rp_id, &origin)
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
        .finish_passkey_login(tenant.id, body.ceremony_id, &rp_id, &origin, body.response)
        .await?;
    Ok((
        jar.add(build_session_cookie(session.id)),
        Json(LoginResponse {
            session_id: Some(session.id.as_uuid()),
            user_id: Some(session.user_id.as_uuid()),
            mfa_required: false,
            pending_mfa_id: None,
        }),
    ))
}
