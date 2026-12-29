use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use rciam_application::{AccountRecoveryService, MfaService};
use rciam_domain::error::DomainError;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::SESSION_COOKIE_NAME;
use rciam_domain::values::ids::SessionId;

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

fn render_simple_page(title: &str, heading: &str, body_html: &str) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #f1f5f9; color: #0f172a; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
    .card {{ background: #fff; padding: 2rem; border-radius: 12px; box-shadow: 0 10px 25px rgba(15,23,42,0.08); width: 100%; max-width: 420px; }}
    h1 {{ margin-top: 0; font-size: 1.4rem; }}
    label {{ display: block; font-size: 0.9rem; font-weight: 500; margin-bottom: 0.35rem; }}
    input {{ width: 100%; box-sizing: border-box; padding: 0.65rem 0.75rem; border: 1px solid #cbd5e1; border-radius: 8px; margin-bottom: 1rem; font-size: 1rem; }}
    button {{ width: 100%; padding: 0.7rem; background: #2563eb; color: #fff; border: none; border-radius: 8px; font-size: 1rem; font-weight: 600; cursor: pointer; }}
    .msg {{ padding: 0.75rem; border-radius: 8px; margin-bottom: 1rem; font-size: 0.9rem; background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0; }}
    .err {{ padding: 0.75rem; border-radius: 8px; margin-bottom: 1rem; font-size: 0.9rem; background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }}
    a {{ color: #2563eb; text-decoration: none; font-size: 0.9rem; }}
    .links {{ margin-top: 1rem; text-align: center; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{heading}</h1>
    {body_html}
  </div>
</body>
</html>"#
    ))
}

/// Renders the password reset request page.
pub async fn password_reset_page(TenantContext(tenant): TenantContext) -> Html<String> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    render_simple_page(
        &format!("Reset Password — {}", tenant.display_name),
        "Reset your password",
        &format!(
            r#"<p>Enter your username or email address and we will send reset instructions if an account matches.</p>
<form method="post" action="{base}/auth/password-reset/form">
  <label for="identifier">Username or Email</label>
  <input id="identifier" name="identifier" type="text" required autocomplete="username" />
  <button type="submit">Send reset link</button>
</form>
<div class="links"><a href="{base}/auth/login">Back to sign in</a></div>"#
        ),
    )
}

/// Handles the HTML password reset request form.
pub async fn password_reset_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Form(input): Form<PasswordResetRequestBody>,
) -> Html<String> {
    let _ = recovery
        .request_password_reset(&tenant, &input.identifier)
        .await;
    let base = tenant.issuer.as_str().trim_end_matches('/');
    render_simple_page(
        &format!("Reset Password — {}", tenant.display_name),
        "Check your email",
        &format!(
            r#"<div class="msg">If an account matches that identifier, password reset instructions have been sent.</div>
<div class="links"><a href="{base}/auth/login">Back to sign in</a></div>"#
        ),
    )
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
    Query(query): Query<ConfirmQuery>,
) -> Html<String> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let token = query.token.unwrap_or_default();
    let escaped_token = token
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    render_simple_page(
        &format!("Choose New Password — {}", tenant.display_name),
        "Choose a new password",
        &format!(
            r#"<form method="post" action="{base}/auth/password-reset/confirm/form">
  <input type="hidden" name="token" value="{escaped_token}" />
  <label for="new_password">New Password (min 8 characters)</label>
  <input id="new_password" name="new_password" type="password" minlength="8" required autocomplete="new-password" />
  <button type="submit">Reset password</button>
</form>
<div class="links"><a href="{base}/auth/login">Back to sign in</a></div>"#
        ),
    )
}

/// Handles the HTML password reset confirmation form.
pub async fn password_reset_confirm_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Form(input): Form<PasswordResetConfirmBody>,
) -> Html<String> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    let pw = SecretString::from(input.new_password);
    match recovery
        .complete_password_reset(&tenant, &input.token, &pw)
        .await
    {
        Ok(()) => render_simple_page(
            &format!("Password Updated — {}", tenant.display_name),
            "Password updated",
            &format!(
                r#"<div class="msg">Your password has been updated. Existing sessions were signed out.</div>
<div class="links"><a href="{base}/auth/login">Sign in with your new password</a></div>"#
            ),
        ),
        Err(err) => render_simple_page(
            &format!("Reset Failed — {}", tenant.display_name),
            "Could not reset password",
            &format!(
                r#"<div class="err">{err}</div>
<div class="links"><a href="{base}/auth/password-reset">Request a new reset link</a></div>"#
            ),
        ),
    }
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
pub async fn forgot_username_page(TenantContext(tenant): TenantContext) -> Html<String> {
    let base = tenant.issuer.as_str().trim_end_matches('/');
    render_simple_page(
        &format!("Forgot Username — {}", tenant.display_name),
        "Forgot your username?",
        &format!(
            r#"<p>Enter the email address associated with your account and we will send your login username.</p>
<form method="post" action="{base}/auth/forgot-username/form">
  <label for="email">Email address</label>
  <input id="email" name="email" type="email" required autocomplete="email" />
  <button type="submit">Send reminder</button>
</form>
<div class="links"><a href="{base}/auth/login">Back to sign in</a></div>"#
        ),
    )
}

/// Handles the HTML forgot-username form.
pub async fn forgot_username_form(
    TenantContext(tenant): TenantContext,
    State(recovery): State<AccountRecoveryService>,
    Form(input): Form<ForgotUsernameBody>,
) -> Html<String> {
    let _ = recovery
        .request_username_reminder(&tenant, &input.email)
        .await;
    let base = tenant.issuer.as_str().trim_end_matches('/');
    render_simple_page(
        &format!("Forgot Username — {}", tenant.display_name),
        "Check your email",
        &format!(
            r#"<div class="msg">If an account matches that email address, your username reminder has been sent.</div>
<div class="links"><a href="{base}/auth/login">Back to sign in</a></div>"#
        ),
    )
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
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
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
