use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use minijinja::context;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

use rciam_application::{AccountRecoveryService, MfaService};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::values::ids::SessionId;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::SESSION_COOKIE_NAME;
use crate::templates::TemplateEngine;

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordResetRequestBody {
    #[serde(alias = "email")]
    pub identifier: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordResetConfirmBody {
    pub token: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ForgotUsernameBody {
    pub email: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GenericAckResponse {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
    pub count: usize,
}

#[derive(Debug, Default, Deserialize)]
pub struct ConfirmQuery {
    pub token: Option<String>,
}

fn origin_matches_issuer(raw_origin_or_referer: &str, issuer: &str) -> bool {
    let Ok(expected) = Url::parse(issuer) else {
        return false;
    };
    let Ok(actual) = Url::parse(raw_origin_or_referer) else {
        return false;
    };
    expected.scheme() == actual.scheme()
        && expected.host_str() == actual.host_str()
        && expected.port_or_known_default() == actual.port_or_known_default()
}

fn enforce_same_origin(headers: &HeaderMap, issuer: &str) -> Result<(), AppError> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return Err(AppError::from(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "cross-site request rejected".into(),
        }));
    }
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if !origin_matches_issuer(origin, issuer) {
            return Err(AppError::from(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "cross-origin request rejected".into(),
            }));
        }
        return Ok(());
    }
    if let Some(referer) = headers.get("referer").and_then(|v| v.to_str().ok())
        && !origin_matches_issuer(referer, issuer)
    {
        return Err(AppError::from(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "cross-origin request rejected".into(),
        }));
    }
    Ok(())
}

fn safe_reset_error_message(err: &DomainError) -> &'static str {
    match err {
        DomainError::Validation(msg) if msg.contains("at least") => {
            "Password must be at least 8 characters."
        }
        DomainError::Validation(_) | DomainError::NotFound(_) => {
            "The password reset link is invalid or has expired."
        }
        _ => "Unable to reset password right now. Please try again later.",
    }
}

/// Renders the password reset request page.
pub async fn password_reset_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
) -> Result<Html<String>, AppError> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "password_reset.html",
        context! {
            title => format!("Reset Password — {}", tenant.display_name),
            tenant_name => &tenant.display_name,
            tenant_slug => tenant.slug.as_str(),
            issuer_base => base,
            submitted => false,
        },
    )?;
    Ok(Html(html))
}

/// Handles the HTML password reset request form.
pub async fn password_reset_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    State(templates): State<TemplateEngine>,
    Form(input): Form<PasswordResetRequestBody>,
) -> Result<Html<String>, AppError> {
    let _ = recovery
        .request_password_reset(&tenant, &input.identifier)
        .await;
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "password_reset.html",
        context! {
            title => format!("Reset Password — {}", tenant.display_name),
            tenant_name => &tenant.display_name,
            tenant_slug => tenant.slug.as_str(),
            issuer_base => base,
            submitted => true,
        },
    )?;
    Ok(Html(html))
}

/// Enumeration-safe API endpoint to request a password reset email.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/password-reset",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = PasswordResetRequestBody,
    responses((status = 200, description = "Generic acknowledgment", body = GenericAckResponse))
)]
pub async fn password_reset_api(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Json(req): Json<PasswordResetRequestBody>,
) -> Json<GenericAckResponse> {
    let _ = recovery
        .request_password_reset(&tenant, &req.identifier)
        .await;
    Json(GenericAckResponse {
        ok: true,
        message:
            "If an account matches that identifier, password reset instructions have been sent."
                .into(),
    })
}

/// Renders the password reset confirmation page.
pub async fn password_reset_confirm_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
    Query(query): Query<ConfirmQuery>,
) -> Result<Html<String>, AppError> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let token = query.token.unwrap_or_default();
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "password_reset_confirm.html",
        context! {
            title => format!("Choose New Password — {}", tenant.display_name),
            tenant_name => &tenant.display_name,
            tenant_slug => tenant.slug.as_str(),
            issuer_base => base,
            token => token,
            completed => false,
        },
    )?;
    Ok(Html(html))
}

/// Handles the HTML password reset confirmation form.
pub async fn password_reset_confirm_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    State(templates): State<TemplateEngine>,
    Form(input): Form<PasswordResetConfirmBody>,
) -> Result<Html<String>, AppError> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let pw = SecretString::from(input.new_password);
    let html = match recovery
        .complete_password_reset(&tenant, &input.token, &pw)
        .await
    {
        Ok(()) => templates.render_with_branding(
            tenant.slug.as_str(),
            &tenant.settings.branding,
            "password_reset_confirm.html",
            context! {
                title => format!("Password Updated — {}", tenant.display_name),
                tenant_name => &tenant.display_name,
                tenant_slug => tenant.slug.as_str(),
                issuer_base => base,
                completed => true,
            },
        )?,
        Err(err) => {
            tracing::warn!(
                tenant = tenant.slug.as_str(),
                error = %err,
                "password reset confirmation failed"
            );
            templates.render_with_branding(
                tenant.slug.as_str(),
                &tenant.settings.branding,
                "password_reset_confirm.html",
                context! {
                    title => format!("Reset Failed — {}", tenant.display_name),
                    tenant_name => &tenant.display_name,
                    tenant_slug => tenant.slug.as_str(),
                    issuer_base => base,
                    token => input.token,
                    completed => false,
                    error => safe_reset_error_message(&err),
                },
            )?
        }
    };
    Ok(Html(html))
}

/// API endpoint to complete a password reset with a single-use token.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/password-reset/confirm",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = PasswordResetConfirmBody,
    responses((status = 200, description = "Password reset completed", body = GenericAckResponse))
)]
pub async fn password_reset_confirm_api(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Json(req): Json<PasswordResetConfirmBody>,
) -> Result<Json<GenericAckResponse>, AppError> {
    let pw = SecretString::from(req.new_password);
    recovery
        .complete_password_reset(&tenant, &req.token, &pw)
        .await?;
    Ok(Json(GenericAckResponse {
        ok: true,
        message: "Password has been reset successfully.".into(),
    }))
}

/// Renders the forgot-username request page.
pub async fn forgot_username_page(
    TenantContext(tenant): TenantContext,
    State(templates): State<TemplateEngine>,
) -> Result<Html<String>, AppError> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "forgot_username.html",
        context! {
            title => format!("Forgot Username — {}", tenant.display_name),
            tenant_name => &tenant.display_name,
            tenant_slug => tenant.slug.as_str(),
            issuer_base => base,
            submitted => false,
        },
    )?;
    Ok(Html(html))
}

/// Handles the HTML forgot-username form.
pub async fn forgot_username_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    State(templates): State<TemplateEngine>,
    Form(input): Form<ForgotUsernameBody>,
) -> Result<Html<String>, AppError> {
    let _ = recovery
        .request_username_reminder(&tenant, &input.email)
        .await;
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "forgot_username.html",
        context! {
            title => format!("Forgot Username — {}", tenant.display_name),
            tenant_name => &tenant.display_name,
            tenant_slug => tenant.slug.as_str(),
            issuer_base => base,
            submitted => true,
        },
    )?;
    Ok(Html(html))
}

/// Enumeration-safe API endpoint to request a username reminder email.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/forgot-username",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = ForgotUsernameBody,
    responses((status = 200, description = "Generic acknowledgment", body = GenericAckResponse))
)]
pub async fn forgot_username_api(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Json(req): Json<ForgotUsernameBody>,
) -> Json<GenericAckResponse> {
    let _ = recovery
        .request_username_reminder(&tenant, &req.email)
        .await;
    Json(GenericAckResponse {
        ok: true,
        message: "If an account matches that email address, your username reminder has been sent."
            .into(),
    })
}

/// Authenticated endpoint to regenerate single-use MFA recovery codes for the signed-in user.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/account/recovery-codes/regenerate",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    responses((status = 200, description = "Newly generated recovery codes (shown once)", body = RecoveryCodesResponse))
)]
pub async fn regenerate_recovery_codes(
    TenantContext(tenant): TenantContext,
    State(mfa): State<MfaService>,
    State(recovery): State<AccountRecoveryService>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
    enforce_same_origin(&headers, tenant.issuer.as_str())?;
    let sid = jar
        .get(SESSION_COOKIE_NAME)
        .and_then(|c| uuid::Uuid::parse_str(c.value()).ok())
        .map(SessionId::from_uuid)
        .ok_or_else(|| {
            AppError::from(DomainError::Unauthorized {
                code: "unauthorized".into(),
                description: "authentication required".into(),
                www_authenticate: "Bearer".into(),
            })
        })?;
    let session = mfa.require_active_session(&tenant, sid).await?;
    let user_id = session.user_id.ok_or_else(|| {
        AppError::from(DomainError::Validation(
            "recovery codes are available only for local or store-linked users".into(),
        ))
    })?;
    let codes = recovery.generate_recovery_codes(&tenant, user_id).await?;
    let count = codes.len();
    Ok((StatusCode::OK, Json(RecoveryCodesResponse { codes, count })))
}
