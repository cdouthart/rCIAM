use async_trait::async_trait;
use secrecy::SecretString;

use crate::error::DomainError;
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

/// Outbound port for sending transactional emails (e.g., Email OTP).
#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send_otp(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        code: &str,
    ) -> Result<(), DomainError>;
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

