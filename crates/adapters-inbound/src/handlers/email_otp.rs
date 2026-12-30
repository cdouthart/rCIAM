use std::fmt;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{EmailOtpService, new_session};
use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::EmailOtpPurpose;
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{build_session_cookie, is_https_issuer};
use crate::rate_limit::TrustedClientIp;

const GENERIC_SEND_MESSAGE: &str =
    "If an eligible account exists for this address, a verification code has been sent.";

/// Request body for `POST /t/{tenant_slug}/auth/otp/email/send`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SendEmailOtpRequest {
    pub email: String,
    /// Purpose (`email_verification`, `login_otp`, `email_change`, `recovery`). Defaults to `login_otp`.
    pub purpose: Option<String>,
    pub login_tx_id: Option<Uuid>,
    pub locale: Option<String>,
}

/// Enumeration-safe acknowledgement for `POST /t/{tenant_slug}/auth/otp/email/send`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SendEmailOtpResponse {
    pub accepted: bool,
    pub message: String,
}

/// Request body for `POST /t/{tenant_slug}/auth/otp/email/verify`.
#[derive(Deserialize, ToSchema)]
pub struct VerifyEmailOtpRequest {
    pub email: String,
    pub code: String,
    /// Purpose (`email_verification`, `login_otp`, `email_change`, `recovery`). Defaults to `login_otp`.
    pub purpose: Option<String>,
    pub login_tx_id: Option<Uuid>,
}

impl fmt::Debug for VerifyEmailOtpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyEmailOtpRequest")
            .field("email", &self.email)
            .field("code", &"[REDACTED]")
            .field("purpose", &self.purpose)
            .field("login_tx_id", &self.login_tx_id)
            .finish()
    }
}

/// Response body for `POST /t/{tenant_slug}/auth/otp/email/verify`.
#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyEmailOtpResponse {
    pub verified: bool,
    pub session_id: Option<Uuid>,
    pub amr: Vec<String>,
    pub acr: Option<String>,
}

fn parse_purpose(raw: Option<&str>) -> Result<EmailOtpPurpose, DomainError> {
    match raw {
        None => Ok(EmailOtpPurpose::LoginOtp),
        Some(s) => EmailOtpPurpose::parse_str(s.trim()).ok_or_else(|| {
            DomainError::Validation(format!(
                "invalid Email OTP purpose '{s}'; expected email_verification, login_otp, email_change, or recovery"
            ))
        }),
    }
}

/// Dispatches a single-use Email OTP code (enumeration-safe; `login_otp` requires tenant feature flag).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/otp/email/send",
    tag = "Authentication",
    request_body = SendEmailOtpRequest,
    responses(
        (status = 202, description = "Request accepted (identical response regardless of account existence)", body = SendEmailOtpResponse),
        (status = 403, description = "Email OTP sign-in disabled for tenant", body = crate::error::ErrorResponseBody),
        (status = 429, description = "Rate limit or resend cooldown exceeded", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn send_email_otp(
    TenantContext(tenant): TenantContext,
    TrustedClientIp(client_ip): TrustedClientIp,
    State(otp): State<EmailOtpService>,
    Json(body): Json<SendEmailOtpRequest>,
) -> Result<(StatusCode, Json<SendEmailOtpResponse>), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let purpose = parse_purpose(body.purpose.as_deref())?;
    otp.send_code(
        &tenant,
        &email,
        purpose,
        body.login_tx_id,
        client_ip,
        body.locale.as_deref(),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(SendEmailOtpResponse {
            accepted: true,
            message: GENERIC_SEND_MESSAGE.to_owned(),
        }),
    ))
}

/// Verifies a single-use Email OTP code against its keyed HMAC binding.
///
/// For `login_otp`, issues a strictly **AAL1** session (`amr: ["otp_email"]`,
/// `acr: "urn:rciam:aal1"`) per NIST SP 800-63B-4.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/otp/email/verify",
    tag = "Authentication",
    request_body = VerifyEmailOtpRequest,
    responses(
        (status = 200, description = "Code verified", body = VerifyEmailOtpResponse),
        (status = 403, description = "Invalid, expired, exhausted, or disabled", body = crate::error::ErrorResponseBody),
        (status = 429, description = "Rate limit exceeded", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn verify_email_otp(
    TenantContext(tenant): TenantContext,
    TrustedClientIp(client_ip): TrustedClientIp,
    State(otp): State<EmailOtpService>,
    State(mfa): State<rciam_application::MfaService>,
    jar: CookieJar,
    Json(body): Json<VerifyEmailOtpRequest>,
) -> Result<(CookieJar, Json<VerifyEmailOtpResponse>), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let purpose = parse_purpose(body.purpose.as_deref())?;
    let user_id = otp
        .verify_code(
            &tenant,
            &email,
            purpose,
            body.login_tx_id,
            &body.code,
            client_ip,
        )
        .await?;

    if purpose == EmailOtpPurpose::LoginOtp {
        let mut session = new_session(&tenant, user_id, vec!["otp_email".into()]);
        session.acr = Some("urn:rciam:aal1".into());
        let sessions = mfa.sessions_repo();
        sessions.create(&session).await?;
        let jar = jar.add(build_session_cookie(session.id, is_https_issuer(&tenant)));
        return Ok((
            jar,
            Json(VerifyEmailOtpResponse {
                verified: true,
                session_id: Some(session.id.as_uuid()),
                amr: session.amr,
                acr: session.acr,
            }),
        ));
    }

    Ok((
        jar,
        Json(VerifyEmailOtpResponse {
            verified: true,
            session_id: None,
            amr: Vec::new(),
            acr: None,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_otp_dtos_redact_code_in_debug() {
        let req = VerifyEmailOtpRequest {
            email: "user@example.com".into(),
            code: "73829104".into(),
            purpose: Some("login_otp".into()),
            login_tx_id: None,
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("73829104"));
    }
}
