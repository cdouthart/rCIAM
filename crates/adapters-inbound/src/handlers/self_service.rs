use std::fmt;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{SelfServiceAuthenticatorService, hash_browser_binding};
use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::{AuthenticatorKind, AuthenticatorStatus};
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{build_session_cookie, extract_session_id, is_https_issuer};

const REG_TX_COOKIE: &str = "rciam_reg_tx";
const WEBAUTHN_ENROLL_TX_COOKIE: &str = "rciam_webauthn_enroll_tx";

fn tx_cookie(name: &'static str, value: String, _secure: bool) -> Cookie<'static> {
    Cookie::build((name, value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .path("/")
        .build()
}

fn clear_cookie(name: &'static str, _secure: bool) -> Cookie<'static> {
    let mut c = Cookie::build((name, String::new()))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .path("/")
        .build();
    c.make_removal();
    c
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SelfRegStartRequest {
    pub email: String,
    pub display_name: Option<String>,
    pub invitation_id: Option<Uuid>,
    pub locale: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SelfRegStartResponse {
    pub accepted: bool,
    pub message: String,
}

#[derive(Deserialize, ToSchema)]
pub struct SelfRegVerifyRequest {
    pub email: String,
    pub code: String,
}

impl fmt::Debug for SelfRegVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfRegVerifyRequest")
            .field("email", &self.email)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SelfRegVerifyResponse {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub mfa_enrollment_required: bool,
    pub recommended_methods: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthenticatorSummaryDto {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub status: String,
    pub synced: Option<bool>,
    pub device_bound: Option<bool>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub activated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<rciam_application::AuthenticatorSummary> for AuthenticatorSummaryDto {
    fn from(s: rciam_application::AuthenticatorSummary) -> Self {
        Self {
            id: s.id,
            kind: s.kind.as_str().to_owned(),
            name: s.name,
            status: s.status.as_str().to_owned(),
            synced: s.synced,
            device_bound: s.device_bound,
            created_at: s.created_at,
            activated_at: s.activated_at,
            last_used_at: s.last_used_at,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RenameAuthenticatorRequest {
    pub name: String,
}

#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct RemoveAuthenticatorQuery {
    pub revoke_sessions: Option<bool>,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RemoveAuthenticatorResponse {
    pub revoked_id: Uuid,
    pub kind: String,
    pub sessions_revoked: bool,
    /// Optional WebAuthn Signal API hint to drop revoked passkey from supporting password managers.
    pub credential_id_b64u: Option<String>,
    pub rp_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct TotpEnrollStartResponse {
    pub authenticator_id: Uuid,
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub qr_svg: Option<String>,
}

impl fmt::Debug for TotpEnrollStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollStartResponse")
            .field("authenticator_id", &self.authenticator_id)
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, ToSchema)]
pub struct TotpEnrollVerifyRequest {
    pub code: String,
}

impl fmt::Debug for TotpEnrollVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollVerifyRequest")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize, Default, ToSchema)]
pub struct WebAuthnEnrollOptionsRequest {
    #[serde(default)]
    pub security_key: bool,
}

#[derive(Serialize, ToSchema)]
pub struct WebAuthnEnrollOptionsResponse {
    pub challenge_id: Uuid,
    pub options: serde_json::Value,
}

impl fmt::Debug for WebAuthnEnrollOptionsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnEnrollOptionsResponse")
            .field("challenge_id", &self.challenge_id)
            .field("options", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, ToSchema)]
pub struct WebAuthnEnrollVerifyRequest {
    pub challenge_id: Uuid,
    #[serde(default)]
    pub security_key: bool,
    pub name: Option<String>,
    pub response: serde_json::Value,
}

impl fmt::Debug for WebAuthnEnrollVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnEnrollVerifyRequest")
            .field("challenge_id", &self.challenge_id)
            .field("security_key", &self.security_key)
            .field("name", &self.name)
            .field("response", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct EmailChangeStartRequest {
    pub new_email: String,
    pub locale: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct EmailChangeVerifyRequest {
    pub new_email: String,
    pub code: String,
}

impl fmt::Debug for EmailChangeVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailChangeVerifyRequest")
            .field("new_email", &self.new_email)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Starts email-first self-registration (creates a `registration_intent`, never a `users` row).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/register/start",
    tag = "Self-Registration",
    request_body = SelfRegStartRequest,
    responses(
        (status = 202, description = "Enumeration-safe acknowledgement", body = SelfRegStartResponse),
        (status = 403, description = "Self-registration disabled", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn register_start(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<SelfRegStartRequest>,
) -> Result<(CookieJar, (StatusCode, Json<SelfRegStartResponse>)), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let tx_token = Uuid::new_v4().to_string();
    let bind_hash = hash_browser_binding(&tx_token);
    svc.start_self_registration(
        &tenant,
        &email,
        body.display_name,
        body.invitation_id,
        Some(bind_hash),
        body.locale.as_deref(),
    )
    .await?;
    let jar = jar.add(tx_cookie(REG_TX_COOKIE, tx_token, is_https_issuer(&tenant)));
    Ok((
        jar,
        (
            StatusCode::ACCEPTED,
            Json(SelfRegStartResponse {
                accepted: true,
                message: "If eligible, a verification code has been sent to your email address."
                    .into(),
            }),
        ),
    ))
}

/// Verifies the email-first self-registration code, creates the user, and starts onboarding.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/register/verify",
    tag = "Self-Registration",
    request_body = SelfRegVerifyRequest,
    responses(
        (status = 200, description = "Account activated; enroll required MFA device", body = SelfRegVerifyResponse),
        (status = 403, description = "Invalid or expired code", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn register_verify(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<SelfRegVerifyRequest>,
) -> Result<(CookieJar, Json<SelfRegVerifyResponse>), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let bind_hash = jar
        .get(REG_TX_COOKIE)
        .map(|c| hash_browser_binding(c.value()));
    let outcome = svc
        .verify_self_registration(&tenant, &email, &body.code, bind_hash.as_deref())
        .await?;
    let https = is_https_issuer(&tenant);
    let jar = jar
        .add(clear_cookie(REG_TX_COOKIE, https))
        .add(build_session_cookie(outcome.session_id, https));
    Ok((
        jar,
        Json(SelfRegVerifyResponse {
            user_id: outcome.user_id.as_uuid(),
            session_id: outcome.session_id.as_uuid(),
            mfa_enrollment_required: outcome.mfa_enrollment_required,
            recommended_methods: outcome.recommended_methods,
        }),
    ))
}

/// Lists the authenticated user's authenticators (metadata only).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/account/authenticators",
    tag = "Self-Service",
    responses(
        (status = 200, description = "User authenticators", body = Vec<AuthenticatorSummaryDto>),
        (status = 403, description = "Active session required", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_authenticators(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
) -> Result<Json<Vec<AuthenticatorSummaryDto>>, AppError> {
    let sid = extract_session_id(&jar)?;
    let list = svc.list_authenticators(&tenant, sid).await?;
    Ok(Json(
        list.into_iter()
            .map(AuthenticatorSummaryDto::from)
            .collect(),
    ))
}

/// Renames a user-owned authenticator.
#[derive(Deserialize)]
pub struct AuthenticatorIdPath {
    id: Uuid,
}

#[utoipa::path(
    patch,
    path = "/t/{tenant_slug}/account/authenticators/{id}",
    tag = "Self-Service",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("id" = Uuid, Path, description = "Authenticator ID")
    ),
    request_body = RenameAuthenticatorRequest,
    responses(
        (status = 200, description = "Authenticator renamed", body = AuthenticatorSummaryDto),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn rename_authenticator(
    TenantContext(tenant): TenantContext,
    Path(AuthenticatorIdPath { id }): Path<AuthenticatorIdPath>,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<RenameAuthenticatorRequest>,
) -> Result<Json<AuthenticatorSummaryDto>, AppError> {
    let sid = extract_session_id(&jar)?;
    let updated = svc
        .rename_authenticator(&tenant, sid, id, &body.name)
        .await?;
    Ok(Json(AuthenticatorSummaryDto::from(updated)))
}

/// Revokes a user-owned authenticator (supports "lost device" session revocation).
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/account/authenticators/{id}",
    tag = "Self-Service",
    params(RemoveAuthenticatorQuery),
    responses(
        (status = 200, description = "Authenticator revoked", body = RemoveAuthenticatorResponse),
        (status = 400, description = "Last-factor guard violated", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Recent step-up authentication required", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn remove_authenticator(
    TenantContext(tenant): TenantContext,
    Path(AuthenticatorIdPath { id }): Path<AuthenticatorIdPath>,
    Query(q): Query<RemoveAuthenticatorQuery>,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
) -> Result<Json<RemoveAuthenticatorResponse>, AppError> {
    let sid = extract_session_id(&jar)?;
    let out = svc
        .remove_authenticator(
            &tenant,
            sid,
            id,
            q.revoke_sessions.unwrap_or(false),
            q.reason.as_deref(),
        )
        .await?;
    Ok(Json(RemoveAuthenticatorResponse {
        revoked_id: out.revoked_id,
        kind: out.kind.as_str().to_owned(),
        sessions_revoked: out.sessions_revoked,
        credential_id_b64u: out.credential_id_b64u,
        rp_id: out.rp_id,
    }))
}

/// Starts self-service TOTP enrollment.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/authenticators/totp/start",
    tag = "Self-Service",
    responses(
        (status = 200, description = "Pending TOTP secret and otpauth URI", body = TotpEnrollStartResponse)
    )
)]
pub async fn totp_enroll_start(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
) -> Result<Json<TotpEnrollStartResponse>, AppError> {
    let sid = extract_session_id(&jar)?;
    let (id, secret, uri) = svc.start_totp_enrollment(&tenant, sid).await?;
    let qr_svg = crate::qr::render_qr_svg(&uri);
    Ok(Json(TotpEnrollStartResponse {
        authenticator_id: id,
        secret_base32: secret.expose_secret().to_owned(),
        otpauth_uri: uri,
        qr_svg,
    }))
}

/// Confirms self-service TOTP enrollment.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/authenticators/totp/verify",
    tag = "Self-Service",
    request_body = TotpEnrollVerifyRequest,
    responses(
        (status = 204, description = "TOTP authenticator activated")
    )
)]
pub async fn totp_enroll_verify(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<TotpEnrollVerifyRequest>,
) -> Result<StatusCode, AppError> {
    let sid = extract_session_id(&jar)?;
    svc.confirm_totp_enrollment(&tenant, sid, &body.code)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts self-service WebAuthn L3 passkey or security key registration.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/authenticators/webauthn/options",
    tag = "Self-Service",
    request_body = WebAuthnEnrollOptionsRequest,
    responses(
        (status = 200, description = "WebAuthn registration options", body = WebAuthnEnrollOptionsResponse)
    )
)]
pub async fn webauthn_enroll_options(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<WebAuthnEnrollOptionsRequest>,
) -> Result<(CookieJar, Json<WebAuthnEnrollOptionsResponse>), AppError> {
    let sid = extract_session_id(&jar)?;
    let tx_token = Uuid::new_v4().to_string();
    let bind_hash = hash_browser_binding(&tx_token);
    let (challenge_id, options) = svc
        .start_webauthn_enrollment(&tenant, sid, body.security_key, Some(bind_hash))
        .await?;
    let jar = jar.add(tx_cookie(
        WEBAUTHN_ENROLL_TX_COOKIE,
        tx_token,
        is_https_issuer(&tenant),
    ));
    Ok((
        jar,
        Json(WebAuthnEnrollOptionsResponse {
            challenge_id,
            options,
        }),
    ))
}

/// Completes self-service WebAuthn L3 passkey or security key registration.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/authenticators/webauthn/verify",
    tag = "Self-Service",
    request_body = WebAuthnEnrollVerifyRequest,
    responses(
        (status = 201, description = "WebAuthn credential enrolled", body = AuthenticatorSummaryDto)
    )
)]
pub async fn webauthn_enroll_verify(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<WebAuthnEnrollVerifyRequest>,
) -> Result<(CookieJar, (StatusCode, Json<AuthenticatorSummaryDto>)), AppError> {
    let sid = extract_session_id(&jar)?;
    let bind_hash = jar
        .get(WEBAUTHN_ENROLL_TX_COOKIE)
        .map(|c| hash_browser_binding(c.value()));
    let summary = svc
        .finish_webauthn_enrollment(
            &tenant,
            sid,
            body.challenge_id,
            body.security_key,
            body.name,
            bind_hash.as_deref(),
            body.response,
        )
        .await?;
    let jar = jar.add(clear_cookie(
        WEBAUTHN_ENROLL_TX_COOKIE,
        is_https_issuer(&tenant),
    ));
    Ok((
        jar,
        (
            StatusCode::CREATED,
            Json(AuthenticatorSummaryDto::from(summary)),
        ),
    ))
}

/// Starts a verified email change (sends OTP to new address; requires step-up).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/email/change/start",
    tag = "Self-Service",
    request_body = EmailChangeStartRequest,
    responses(
        (status = 202, description = "Verification code sent to new address")
    )
)]
pub async fn email_change_start(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<EmailChangeStartRequest>,
) -> Result<StatusCode, AppError> {
    let sid = extract_session_id(&jar)?;
    let new_email = EmailAddress::parse(body.new_email)?;
    svc.start_email_change(&tenant, sid, &new_email, body.locale.as_deref())
        .await?;
    Ok(StatusCode::ACCEPTED)
}

/// Completes a verified email change and notifies the old address.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/account/email/change/verify",
    tag = "Self-Service",
    request_body = EmailChangeVerifyRequest,
    responses(
        (status = 204, description = "Email updated and old address notified")
    )
)]
pub async fn email_change_verify(
    TenantContext(tenant): TenantContext,
    State(svc): State<SelfServiceAuthenticatorService>,
    jar: CookieJar,
    Json(body): Json<EmailChangeVerifyRequest>,
) -> Result<StatusCode, AppError> {
    let sid = extract_session_id(&jar)?;
    let new_email = EmailAddress::parse(body.new_email)?;
    svc.verify_email_change(&tenant, sid, &new_email, &body.code)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[allow(dead_code)]
fn _keep_enums_used(_: AuthenticatorKind, _: AuthenticatorStatus, _: DomainError) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_service_dtos_redact_secrets_in_debug() {
        let reg = SelfRegVerifyRequest {
            email: "user@example.com".into(),
            code: "84729104".into(),
        };
        assert!(!format!("{reg:?}").contains("84729104"));

        let totp_start = TotpEnrollStartResponse {
            authenticator_id: Uuid::nil(),
            secret_base32: "JBSWY3DPEHPK3PXP".into(),
            otpauth_uri: "otpauth://totp/secret".into(),
            qr_svg: None,
        };
        let totp_start_dbg = format!("{totp_start:?}");
        assert!(!totp_start_dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(!totp_start_dbg.contains("otpauth://totp/secret"));

        let totp_verify = TotpEnrollVerifyRequest {
            code: "123456".into(),
        };
        assert!(!format!("{totp_verify:?}").contains("123456"));

        let wa_opts = WebAuthnEnrollOptionsResponse {
            challenge_id: Uuid::nil(),
            options: serde_json::json!({ "challenge": "enroll-secret-challenge" }),
        };
        assert!(!format!("{wa_opts:?}").contains("enroll-secret-challenge"));

        let wa_verify = WebAuthnEnrollVerifyRequest {
            challenge_id: Uuid::nil(),
            security_key: false,
            name: Some("Laptop".into()),
            response: serde_json::json!({ "attestationObject": "enroll-attestation-secret" }),
        };
        assert!(!format!("{wa_verify:?}").contains("enroll-attestation-secret"));

        let email_change = EmailChangeVerifyRequest {
            new_email: "new@example.com".into(),
            code: "99887766".into(),
        };
        assert!(!format!("{email_change:?}").contains("99887766"));
    }
}
