use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;

use crate::error::DomainError;
use crate::models::tenant::CaptchaPolicy;
use crate::values::ids::UserId;
use crate::values::web::EmailAddress;

/// Outbound port for RFC 6238 TOTP secret generation and code verification.
#[async_trait]
pub trait TotpProvider: Send + Sync {
    async fn generate_secret(
        &self,
        issuer: &str,
        account: &str,
    ) -> Result<(SecretString, String), DomainError>;

    async fn verify_code(
        &self,
        secret_base32: &SecretString,
        code: &str,
    ) -> Result<bool, DomainError>;
}

/// Outbound port for sending transactional emails (e.g., Email OTP, email verification).
#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send_otp(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        code: &str,
    ) -> Result<(), DomainError>;

    async fn send_verification_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        verify_url: &str,
        _token: &str,
    ) -> Result<(), DomainError> {
        self.send_otp(to, tenant_name, verify_url).await
    }

    /// Sends a 7-day advance warning email to a client admin before an automatic `client_secret` rotation.
    #[allow(clippy::too_many_arguments)]
    async fn send_client_secret_rotation_warning(
        &self,
        _to: &EmailAddress,
        _tenant_name: &str,
        _client_id: &str,
        _client_name: &str,
        _rotation_due_at: DateTime<Utc>,
        _policy: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Sends a notification email to a client admin at the time of a `client_secret` rotation.
    #[allow(clippy::too_many_arguments)]
    async fn send_client_secret_rotated(
        &self,
        _to: &EmailAddress,
        _tenant_name: &str,
        _client_id: &str,
        _client_name: &str,
        _rotated_at: DateTime<Utc>,
        _next_rotation_at: Option<DateTime<Utc>>,
        _policy: &str,
        _trigger: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Outbound port for verifying CAPTCHA responses during self-registration.
#[async_trait]
pub trait CaptchaVerifier: Send + Sync {
    async fn verify(
        &self,
        policy: &CaptchaPolicy,
        response_token: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<bool, DomainError>;
}

/// Outbound port for WebAuthn / Passkey registration and authentication ceremonies.
#[async_trait]
pub trait PasskeyProvider: Send + Sync {
    async fn start_registration(
        &self,
        rp_id: &str,
        rp_origin: &str,
        user_id: UserId,
        username: &str,
        exclude_passkeys: Vec<serde_json::Value>,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError>;

    async fn finish_registration(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
    ) -> Result<(String, serde_json::Value), DomainError>;

    async fn start_authentication(
        &self,
        rp_id: &str,
        rp_origin: &str,
        passkeys: Vec<serde_json::Value>,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError>;

    async fn finish_authentication(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
    ) -> Result<(), DomainError>;
}
