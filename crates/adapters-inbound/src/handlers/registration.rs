use std::fmt;

use axum::extract::{Query, State};
use axum::http::header::USER_AGENT;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use minijinja::context;
use minijinja::value::Serde;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use rciam_application::{RegisterUserInput, RegistrationService};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::tenant::CaptchaProvider;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::rate_limit::TrustedClientIp;
use crate::templates::TemplateEngine;

const GENERIC_PENDING_MSG: &str =
    "If your registration is eligible, please check your email to verify your account.";
const GENERIC_RESEND_MSG: &str =
    "If an unverified account exists for that email address, a verification email has been sent.";

#[derive(Debug, Deserialize)]
pub struct RegisterPageQuery {
    pub return_to: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct RegisterApiRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub password_confirm: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub given_name: String,
    pub family_name: String,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub gender: Option<String>,
    #[serde(default)]
    pub birthdate: Option<String>,
    #[serde(default)]
    pub zoneinfo: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub website_url: Option<String>,
    #[serde(default)]
    pub form_token: Option<String>,
    #[serde(default)]
    pub captcha_response: Option<String>,
    #[serde(default)]
    pub captcha_token: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

impl fmt::Debug for RegisterApiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterApiRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field(
                "password_confirm",
                &self.password_confirm.as_ref().map(|_| "[REDACTED]"),
            )
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisterApiResponse {
    pub status: &'static str,
    pub message: &'static str,
}

#[derive(Deserialize)]
pub struct RegisterFormInput {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub password_confirm: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub given_name: String,
    pub family_name: String,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub gender: Option<String>,
    #[serde(default)]
    pub birthdate: Option<String>,
    #[serde(default)]
    pub zoneinfo: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub website_url: Option<String>,
    #[serde(default)]
    pub form_token: Option<String>,
    #[serde(default)]
    pub captcha_response: Option<String>,
    #[serde(default)]
    pub captcha_token: Option<String>,
    #[serde(default, rename = "cf-turnstile-response")]
    pub cf_turnstile_response: Option<String>,
    #[serde(default, rename = "h-captcha-response")]
    pub h_captcha_response: Option<String>,
    #[serde(default, rename = "g-recaptcha-response")]
    pub g_recaptcha_response: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

impl fmt::Debug for RegisterFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterFormInput")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field(
                "password_confirm",
                &self.password_confirm.as_ref().map(|_| "[REDACTED]"),
            )
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: Option<String>,
    pub return_to: Option<String>,
}

impl fmt::Debug for VerifyEmailQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyEmailQuery")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("return_to", &self.return_to)
            .finish()
    }
}

#[derive(Deserialize, ToSchema)]
pub struct VerifyEmailApiRequest {
    pub token: String,
}

impl fmt::Debug for VerifyEmailApiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyEmailApiRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyEmailApiResponse {
    pub verified: bool,
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct ResendVerificationForm {
    pub email: String,
    #[serde(default)]
    pub return_to: Option<String>,
}

fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn captcha_provider_str(p: CaptchaProvider) -> &'static str {
    match p {
        CaptchaProvider::Builtin => "builtin",
        CaptchaProvider::Turnstile => "turnstile",
        CaptchaProvider::Hcaptcha => "hcaptcha",
        CaptchaProvider::Recaptcha => "recaptcha",
    }
}

fn render_register_html(
    templates: &TemplateEngine,
    tenant: &rciam_domain::models::tenant::Tenant,
    reg: &RegistrationService,
    return_to: &str,
    error: Option<&str>,
    message: Option<&str>,
) -> Result<String, AppError> {
    let challenge = reg.issue_form_challenge(tenant);
    let return_to_encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", return_to)
        .finish();
    let cap = &tenant.settings.self_registration.captcha;
    Ok(templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "register.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            return_to => return_to,
            return_to_encoded => return_to_encoded,
            password_policy => Serde(&tenant.settings.password_policy),
            form_token => challenge.form_token,
            captcha_enabled => cap.enabled,
            captcha_provider => captcha_provider_str(cap.provider),
            captcha_site_key => cap.site_key.as_deref().unwrap_or(""),
            captcha_question => challenge.captcha_question.unwrap_or_default(),
            captcha_token => challenge.captcha_token.unwrap_or_default(),
            error => error,
            message => message,
        },
    )?)
}

/// Interactive HTML self-registration page (`GET /auth/register`).
pub async fn register_page(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    State(templates): State<TemplateEngine>,
    Query(q): Query<RegisterPageQuery>,
) -> Result<Html<String>, AppError> {
    if !tenant.settings.self_registration.enabled {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "user self-registration is disabled for this tenant".into(),
        }));
    }
    let html = render_register_html(
        &templates,
        &tenant,
        &reg,
        q.return_to.as_deref().unwrap_or(""),
        None,
        None,
    )?;
    Ok(Html(html))
}

/// JSON self-registration endpoint (`POST /auth/register`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/register",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = RegisterApiRequest,
    responses(
        (status = 202, description = "Registration accepted (anti-enumeration response)", body = RegisterApiResponse),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Self-registration disabled or blocked", body = crate::error::ErrorResponseBody),
        (status = 429, description = "Rate limit exceeded", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn register_api(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    TrustedClientIp(client_ip): TrustedClientIp,
    headers: HeaderMap,
    Json(body): Json<RegisterApiRequest>,
) -> Result<(StatusCode, Json<RegisterApiResponse>), AppError> {
    let input = RegisterUserInput {
        email: body.email,
        password: SecretString::from(body.password),
        password_confirm: body.password_confirm,
        name: body.name,
        given_name: body.given_name,
        family_name: body.family_name,
        middle_name: body.middle_name,
        nickname: body.nickname,
        preferred_username: body.preferred_username,
        profile: body.profile,
        picture: body.picture,
        website: body.website,
        gender: body.gender,
        birthdate: body.birthdate,
        zoneinfo: body.zoneinfo,
        locale: body.locale,
        client_ip,
        user_agent: extract_user_agent(&headers),
        honeypot: body.website_url,
        form_token: body.form_token,
        captcha_response: body.captcha_response,
        captcha_token: body.captcha_token,
        return_to: body.return_to,
    };

    reg.register(&tenant, input).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RegisterApiResponse {
            status: "pending_verification",
            message: GENERIC_PENDING_MSG,
        }),
    ))
}

/// Interactive HTML form self-registration (`POST /auth/register/form`).
pub async fn register_form(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    State(templates): State<TemplateEngine>,
    TrustedClientIp(client_ip): TrustedClientIp,
    headers: HeaderMap,
    Form(form): Form<RegisterFormInput>,
) -> Result<Response, AppError> {
    if !tenant.settings.self_registration.enabled {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "user self-registration is disabled for this tenant".into(),
        }));
    }
    let return_to = form.return_to.clone().unwrap_or_default();
    let captcha_response = form
        .captcha_response
        .or(form.cf_turnstile_response)
        .or(form.h_captcha_response)
        .or(form.g_recaptcha_response);

    let input = RegisterUserInput {
        email: form.email,
        password: SecretString::from(form.password),
        password_confirm: form.password_confirm,
        name: form.name,
        given_name: form.given_name,
        family_name: form.family_name,
        middle_name: form.middle_name,
        nickname: form.nickname,
        preferred_username: form.preferred_username,
        profile: form.profile,
        picture: form.picture,
        website: form.website,
        gender: form.gender,
        birthdate: form.birthdate,
        zoneinfo: form.zoneinfo,
        locale: form.locale,
        client_ip,
        user_agent: extract_user_agent(&headers),
        honeypot: form.website_url,
        form_token: form.form_token,
        captcha_response,
        captcha_token: form.captcha_token,
        return_to: form.return_to,
    };

    match reg.register(&tenant, input).await {
        Ok(_) => {
            let html = render_register_html(
                &templates,
                &tenant,
                &reg,
                &return_to,
                None,
                Some(GENERIC_PENDING_MSG),
            )?;
            Ok(Html(html).into_response())
        }
        Err(DomainError::Validation(msg)) => {
            let html =
                render_register_html(&templates, &tenant, &reg, &return_to, Some(&msg), None)?;
            Ok((StatusCode::BAD_REQUEST, Html(html)).into_response())
        }
        Err(e) => Err(AppError(e)),
    }
}

/// Interactive email verification page (`GET /auth/verify-email`).
pub async fn verify_email_page(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    State(templates): State<TemplateEngine>,
    Query(q): Query<VerifyEmailQuery>,
) -> Result<Response, AppError> {
    let return_to = q.return_to.as_deref().unwrap_or("");
    let return_to_encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", return_to)
        .finish();

    let (status, error, message, show_resend) = if let Some(token) = q.token.as_deref() {
        match reg.verify_email(&tenant, token).await {
            Ok(_) => (
                StatusCode::OK,
                None,
                Some("Your email address has been verified. You can now sign in.".to_owned()),
                false,
            ),
            Err(e) => (StatusCode::BAD_REQUEST, Some(e.to_string()), None, true),
        }
    } else {
        (StatusCode::OK, None, None, true)
    };

    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "verify_email.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            return_to => return_to,
            return_to_encoded => return_to_encoded,
            error => error,
            message => message,
            show_resend => show_resend,
        },
    )?;
    Ok((status, Html(html)).into_response())
}

/// JSON email verification endpoint (`POST /auth/verify-email`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/verify-email",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = VerifyEmailApiRequest,
    responses(
        (status = 200, description = "Email verified", body = VerifyEmailApiResponse),
        (status = 400, description = "Invalid or expired token", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn verify_email_api(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    Json(body): Json<VerifyEmailApiRequest>,
) -> Result<Json<VerifyEmailApiResponse>, AppError> {
    let email = reg.verify_email(&tenant, &body.token).await?;
    Ok(Json(VerifyEmailApiResponse {
        verified: true,
        email: email.as_str().to_owned(),
    }))
}

/// Resend email verification link (`POST /auth/verify-email/resend`).
pub async fn resend_verification_form(
    TenantContext(tenant): TenantContext,
    State(reg): State<RegistrationService>,
    State(templates): State<TemplateEngine>,
    TrustedClientIp(client_ip): TrustedClientIp,
    Form(form): Form<ResendVerificationForm>,
) -> Result<Html<String>, AppError> {
    reg.resend_verification(&tenant, &form.email, client_ip, form.return_to.as_deref())
        .await?;
    let return_to = form.return_to.as_deref().unwrap_or("");
    let return_to_encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", return_to)
        .finish();
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "verify_email.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            return_to => return_to,
            return_to_encoded => return_to_encoded,
            message => GENERIC_RESEND_MSG,
            show_resend => false,
        },
    )?;
    Ok(Html(html))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_dtos_redact_secrets_in_debug() {
        let req = RegisterApiRequest {
            email: "a@example.com".into(),
            password: "reg_secret_pw".into(),
            password_confirm: Some("reg_secret_pw".into()),
            name: None,
            given_name: "A".into(),
            family_name: "B".into(),
            middle_name: None,
            nickname: None,
            preferred_username: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zoneinfo: None,
            locale: None,
            website_url: None,
            form_token: None,
            captcha_response: None,
            captcha_token: None,
            return_to: None,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("reg_secret_pw"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
