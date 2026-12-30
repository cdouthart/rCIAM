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

    /// Verifies a TOTP code and returns the matched 30-second RFC 6238 step when valid
    /// and strictly newer than `last_used_step` (preventing same-step replay).
    async fn verify_code_at_step(
        &self,
        secret_base32: &SecretString,
        code: &str,
        last_used_step: Option<i64>,
    ) -> Result<Option<i64>, DomainError> {
        if !self.verify_code(secret_base32, code).await? {
            return Ok(None);
        }
        let step = Utc::now().timestamp() / 30;
        if last_used_step.is_some_and(|prev| step <= prev) {
            return Ok(None);
        }
        Ok(Some(step))
    }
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

    async fn send_password_reset_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        reset_url: &str,
        _expires_in_minutes: i64,
    ) -> Result<(), DomainError> {
        self.send_otp(to, tenant_name, reset_url).await
    }

    async fn send_username_reminder_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        username: &str,
    ) -> Result<(), DomainError> {
        self.send_otp(to, tenant_name, username).await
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

    /// Completes WebAuthn passkey authentication and returns `Some((credential_id, updated_passkey_json))`
    /// when the matched credential's `signCount` or backup flags should be persisted.
    async fn finish_authentication_with_update(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
        _passkeys: Vec<serde_json::Value>,
    ) -> Result<Option<(String, serde_json::Value)>, DomainError> {
        self.finish_authentication(rp_id, rp_origin, response, state)
            .await?;
        Ok(None)
    }
}
