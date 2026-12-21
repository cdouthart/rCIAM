pub mod smtp;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};

pub use smtp::{SmtpEmailConfig, SmtpEmailSender, SmtpTlsMode};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use url::Url;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

use rciam_domain::error::DomainError;
use rciam_domain::ports::mfa::{EmailSender, PasskeyProvider, TotpProvider};
use rciam_domain::values::ids::UserId;
use rciam_domain::values::web::EmailAddress;

/// RFC 6238 TOTP adapter powered by `totp-rs`.
#[derive(Clone, Default)]
pub struct TotpAdapter;

impl TotpAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn build_totp(
        secret_base32: &str,
        issuer: Option<String>,
        account: String,
    ) -> Result<Totp, DomainError> {
        let secret = Secret::try_from_base32(secret_base32)
            .map_err(|e| DomainError::Internal(format!("invalid TOTP secret: {e}")))?;
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret)
            .with_issuer(issuer)
            .with_account_name(account)
            .build()
            .map_err(|e| DomainError::Internal(format!("TOTP init failed: {e}")))
    }
}

#[async_trait]
impl TotpProvider for TotpAdapter {
    async fn generate_secret(
        &self,
        issuer: &str,
        account: &str,
    ) -> Result<(SecretString, String), DomainError> {
        let secret = Secret::generate();
        let encoded = secret.to_base32();
        let totp = Self::build_totp(&encoded, Some(issuer.to_owned()), account.to_owned())?;
        let uri = totp
            .to_url()
            .map_err(|e| DomainError::Internal(format!("TOTP URL failed: {e}")))?;
        Ok((SecretString::from(encoded), uri))
    }

    async fn verify_code(
        &self,
        secret_base32: &SecretString,
        code: &str,
    ) -> Result<bool, DomainError> {
        let totp = Self::build_totp(secret_base32.expose_secret(), None, "user".into())?;
        Ok(totp.check_current(code).is_some())
    }
}

/// Development/structured-log `EmailSender` adapter.
#[derive(Clone, Default)]
pub struct LoggingEmailSender;

impl LoggingEmailSender {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl EmailSender for LoggingEmailSender {
    async fn send_otp(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        code: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            otp_code = code,
            "dispatched Email OTP"
        );
        Ok(())
    }

    async fn send_verification_email(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        verify_url: &str,
        token: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            verify_url = verify_url,
            verification_token = token,
            "dispatched email verification link"
        );
        Ok(())
    }

    async fn send_client_secret_rotation_warning(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        client_id: &str,
        client_name: &str,
        rotation_due_at: DateTime<Utc>,
        policy: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            client_id = client_id,
            client_name = client_name,
            rotation_due_at = %rotation_due_at,
            policy = policy,
            "dispatched client_secret rotation warning email"
        );
        Ok(())
    }

    async fn send_client_secret_rotated(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        client_id: &str,
        client_name: &str,
        rotated_at: DateTime<Utc>,
        next_rotation_at: Option<DateTime<Utc>>,
        policy: &str,
        trigger: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            client_id = client_id,
            client_name = client_name,
            rotated_at = %rotated_at,
            next_rotation_at = ?next_rotation_at,
            policy = policy,
            trigger = trigger,
            "dispatched client_secret rotated notification email"
        );
        Ok(())
    }
}

/// WebAuthn / FIDO2 passkey adapter powered by `webauthn-rs`.
#[derive(Clone, Default)]
pub struct WebAuthnPasskeyProvider;

impl WebAuthnPasskeyProvider {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn build_webauthn(rp_id: &str, rp_origin: &str) -> Result<Webauthn, DomainError> {
        let origin = Url::parse(rp_origin)
            .map_err(|e| DomainError::Validation(format!("invalid rp_origin URL: {e}")))?;
        WebauthnBuilder::new(rp_id, &origin)
            .map_err(|e| DomainError::Internal(format!("webauthn builder error: {e}")))?
            .rp_name("rCIAM")
            .build()
            .map_err(|e| DomainError::Internal(format!("webauthn build error: {e}")))
    }
}

#[async_trait]
impl PasskeyProvider for WebAuthnPasskeyProvider {
    async fn start_registration(
        &self,
        rp_id: &str,
        rp_origin: &str,
        user_id: UserId,
        username: &str,
        exclude_passkeys: Vec<serde_json::Value>,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
        let webauthn = Self::build_webauthn(rp_id, rp_origin)?;
        let existing: Vec<Passkey> = exclude_passkeys
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::Internal(format!("corrupt stored passkey: {e}")))?;
        let exclude_ids = if existing.is_empty() {
            None
        } else {
            Some(existing.into_iter().map(|p| p.cred_id().clone()).collect())
        };

        let (ccr, reg_state) = webauthn
            .start_passkey_registration(user_id.as_uuid(), username, username, exclude_ids)
            .map_err(|e| DomainError::Internal(format!("passkey reg start failed: {e}")))?;

        let challenge_json = serde_json::to_value(&ccr)
            .map_err(|e| DomainError::Internal(format!("serialize ccr: {e}")))?;
        let state_json = serde_json::to_value(&reg_state)
            .map_err(|e| DomainError::Internal(format!("serialize reg_state: {e}")))?;
        Ok((challenge_json, state_json))
    }

    async fn finish_registration(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
    ) -> Result<(String, serde_json::Value), DomainError> {
        let webauthn = Self::build_webauthn(rp_id, rp_origin)?;
        let reg_cred: RegisterPublicKeyCredential =
            serde_json::from_value(response).map_err(|e| {
                DomainError::Validation(format!("invalid passkey registration payload: {e}"))
            })?;
        let reg_state: PasskeyRegistration = serde_json::from_value(state)
            .map_err(|e| DomainError::Internal(format!("corrupt passkey reg state: {e}")))?;

        let passkey = webauthn
            .finish_passkey_registration(&reg_cred, &reg_state)
            .map_err(|e| DomainError::Validation(format!("passkey registration failed: {e}")))?;

        let cred_id = serde_json::to_string(passkey.cred_id())
            .map_err(|e| DomainError::Internal(format!("serialize cred_id: {e}")))?;
        let passkey_json = serde_json::to_value(&passkey)
            .map_err(|e| DomainError::Internal(format!("serialize passkey: {e}")))?;
        Ok((cred_id, passkey_json))
    }

    async fn start_authentication(
        &self,
        rp_id: &str,
        rp_origin: &str,
        passkeys: Vec<serde_json::Value>,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
        let webauthn = Self::build_webauthn(rp_id, rp_origin)?;
        let creds: Vec<Passkey> = passkeys
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::Internal(format!("corrupt stored passkey: {e}")))?;

        let (rcr, auth_state) = webauthn
            .start_passkey_authentication(&creds)
            .map_err(|e| DomainError::Internal(format!("passkey auth start failed: {e}")))?;

        let challenge_json = serde_json::to_value(&rcr)
            .map_err(|e| DomainError::Internal(format!("serialize rcr: {e}")))?;
        let state_json = serde_json::to_value(&auth_state)
            .map_err(|e| DomainError::Internal(format!("serialize auth_state: {e}")))?;
        Ok((challenge_json, state_json))
    }

    async fn finish_authentication(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
    ) -> Result<(), DomainError> {
        let webauthn = Self::build_webauthn(rp_id, rp_origin)?;
        let auth_cred: PublicKeyCredential = serde_json::from_value(response)
            .map_err(|e| DomainError::Validation(format!("invalid passkey assertion: {e}")))?;
        let auth_state: PasskeyAuthentication = serde_json::from_value(state)
            .map_err(|e| DomainError::Internal(format!("corrupt passkey auth state: {e}")))?;

        webauthn
            .finish_passkey_authentication(&auth_cred, &auth_state)
            .map_err(|e| DomainError::Validation(format!("passkey authentication failed: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn totp_generate_and_verify_current_code() {
        let totp = TotpAdapter::new();
        let (secret, uri) = totp
            .generate_secret("rCIAM", "alice@example.com")
            .await
            .unwrap();
        assert!(uri.starts_with("otpauth://totp/"));

        let checker =
            TotpAdapter::build_totp(secret.expose_secret(), None, "alice@example.com".into())
                .unwrap();
        let code = checker.generate_current().to_string();
        assert!(totp.verify_code(&secret, &code).await.unwrap());
        assert!(!totp.verify_code(&secret, "000000").await.unwrap());
    }
}
