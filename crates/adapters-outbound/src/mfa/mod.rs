pub mod mds;
pub mod smtp;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Utc};
pub use mds::{FidoMdsEntry, FidoMdsPolicyVerifier};
use secrecy::{ExposeSecret, SecretString};

pub use smtp::{SmtpEmailConfig, SmtpEmailSender, SmtpTlsMode};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use url::Url;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    SecurityKeyAuthentication, SecurityKeyRegistration, Webauthn, WebauthnBuilder,
};

use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::{WebAuthnAuthOutcome, WebAuthnRegistrationOutcome};
use rciam_domain::ports::mfa::{
    EmailOtpTemplateContext, EmailSender, PasskeyProvider, TotpProvider,
};
use rciam_domain::values::ids::UserId;
use rciam_domain::values::web::EmailAddress;

const MAX_WEBAUTHN_CRED_ID_BYTES: usize = 1024;
const MAX_WEBAUTHN_USER_HANDLE_BYTES: usize = 64;

/// Ensures WebAuthn registration ceremonies request a discoverable (resident) credential so
/// passwordless / conditional UI sign-in (`allowCredentials: []`) can locate the enrolled key.
/// `webauthn-rs`'s `start_passkey_registration` and `start_securitykey_registration` default to
/// `residentKey: "discouraged"` / `requireResidentKey: false`.
fn enforce_discoverable_resident_key(options: &mut serde_json::Value) {
    let Some(public_key) = options
        .get_mut("publicKey")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    // CTAP2 / WebAuthn rejects `credProtect: userVerificationRequired` when
    // `userVerification` is `"preferred"` or `"discouraged"`. Align UV when
    // `webauthn-rs` requests that extension.
    let cred_protect_requires_uv = public_key
        .get("extensions")
        .and_then(|e| e.get("credentialProtectionPolicy"))
        .and_then(serde_json::Value::as_str)
        == Some("userVerificationRequired");
    let selection = public_key
        .entry("authenticatorSelection")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(obj) = selection.as_object_mut() {
        obj.insert("residentKey".to_owned(), serde_json::json!("required"));
        obj.insert("requireResidentKey".to_owned(), serde_json::json!(true));
        if cred_protect_requires_uv {
            obj.insert("userVerification".to_owned(), serde_json::json!("required"));
        }
    }
}

fn decode_webauthn_bytes(
    value: &serde_json::Value,
    field_name: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    match value {
        serde_json::Value::String(s) => {
            let max_encoded_len = (max_decoded_bytes * 4).div_ceil(3) + 4;
            if s.len() > max_encoded_len {
                return Err(DomainError::Validation(format!(
                    "invalid passkey assertion: {field_name} exceeds maximum length"
                )));
            }
            let decoded = if s.ends_with('=') {
                base64::engine::general_purpose::URL_SAFE
                    .decode(s)
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
            } else {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            }
            .map_err(|e| {
                DomainError::Validation(format!(
                    "invalid passkey assertion: invalid base64 for {field_name}: {e}"
                ))
            })?;
            if decoded.len() > max_decoded_bytes {
                return Err(DomainError::Validation(format!(
                    "invalid passkey assertion: {field_name} exceeds maximum length"
                )));
            }
            Ok(decoded)
        }
        serde_json::Value::Array(arr) => {
            if arr.len() > max_decoded_bytes {
                return Err(DomainError::Validation(format!(
                    "invalid passkey assertion: {field_name} exceeds maximum length"
                )));
            }
            arr.iter()
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| {
                            DomainError::Validation(format!(
                                "invalid passkey assertion: invalid byte in {field_name}"
                            ))
                        })
                })
                .collect()
        }
        _ => Err(DomainError::Validation(format!(
            "invalid passkey assertion: {field_name} must be a base64 string or byte array"
        ))),
    }
}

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
    fn check_matched_step(
        matched_u64: Option<u64>,
        last_used_step: Option<i64>,
    ) -> Result<Option<i64>, DomainError> {
        let Some(matched_u64) = matched_u64 else {
            return Ok(None);
        };
        let matched_step = i64::try_from(matched_u64)
            .map_err(|_| DomainError::Internal("TOTP step overflow".into()))?;
        if last_used_step.is_none_or(|prev| matched_step > prev) {
            Ok(Some(matched_step))
        } else {
            Ok(None)
        }
    }

    #[cfg(test)]
    fn verify_code_at_unix_time(
        &self,
        secret_base32: &SecretString,
        code: &str,
        unix_secs: u64,
        last_used_step: Option<i64>,
    ) -> Result<Option<i64>, DomainError> {
        let totp = Self::build_totp(secret_base32.expose_secret(), None, "user".into())?;
        Self::check_matched_step(totp.check(code, unix_secs), last_used_step)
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

    async fn verify_code_at_step(
        &self,
        secret_base32: &SecretString,
        code: &str,
        last_used_step: Option<i64>,
    ) -> Result<Option<i64>, DomainError> {
        let totp = Self::build_totp(secret_base32.expose_secret(), None, "user".into())?;
        Self::check_matched_step(totp.check_current(code), last_used_step)
    }
}

/// Development/structured-log `EmailSender` adapter.
#[derive(Clone, Default)]
pub struct LoggingEmailSender {
    log_sensitive_payloads: bool,
}

impl LoggingEmailSender {
    #[must_use]
    pub fn new() -> Self {
        Self {
            log_sensitive_payloads: false,
        }
    }

    /// Enables or disables logging of sensitive OTP codes and verification tokens/URLs.
    #[must_use]
    pub const fn with_sensitive_logging(mut self, enabled: bool) -> Self {
        self.log_sensitive_payloads = enabled;
        self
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
        let otp_code = if self.log_sensitive_payloads {
            code
        } else {
            "[REDACTED]"
        };
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            otp_code = otp_code,
            "dispatched Email OTP"
        );
        Ok(())
    }

    async fn send_email_otp_templated(
        &self,
        to: &EmailAddress,
        ctx: &EmailOtpTemplateContext,
    ) -> Result<(), DomainError> {
        let otp_code = if self.log_sensitive_payloads {
            ctx.code.as_str()
        } else {
            "[REDACTED]"
        };
        tracing::info!(
            recipient_redacted = %mask_email_for_log(to.as_str()),
            tenant = %ctx.tenant_name,
            purpose = ctx.purpose.as_str(),
            expires_in_minutes = ctx.expires_in_minutes,
            otp_code = otp_code,
            "dispatched templated Email OTP"
        );
        Ok(())
    }

    async fn send_security_notice(
        &self,
        to: &EmailAddress,
        tenant_name: &str,
        subject: &str,
        _body: &str,
    ) -> Result<(), DomainError> {
        tracing::info!(
            recipient_redacted = %mask_email_for_log(to.as_str()),
            tenant = tenant_name,
            subject = subject,
            "dispatched security notification email"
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
        let (logged_url, logged_token) = if self.log_sensitive_payloads {
            (verify_url, token)
        } else {
            ("[REDACTED]", "[REDACTED]")
        };
        tracing::info!(
            recipient = %to,
            tenant = tenant_name,
            verify_url = logged_url,
            verification_token = logged_token,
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

fn extract_webauthn_metadata(
    passkey_json: &serde_json::Value,
    reg_cred: &RegisterPublicKeyCredential,
) -> (Option<uuid::Uuid>, Vec<String>, Option<String>, bool) {
    let aaguid = passkey_json
        .pointer("/cred/attestation/metadata/aaguid")
        .or_else(|| passkey_json.pointer("/cred/aaguid"))
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    let transports = reg_cred
        .response
        .transports
        .as_ref()
        .map(|list| {
            list.iter()
                .map(|t| format!("{t:?}").to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let attestation_format = passkey_json
        .pointer("/cred/attestation/fmt")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let attestation_verified = passkey_json
        .pointer("/cred/attestation/data")
        .and_then(|v| v.as_object())
        .is_some_and(|m| {
            m.contains_key("Basic") || m.contains_key("AttCA") || m.contains_key("AnonCA")
        });
    (aaguid, transports, attestation_format, attestation_verified)
}

fn mask_email_for_log(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let prefix: String = local.chars().take(1).collect();
            format!("{prefix}***@{domain}")
        }
        None => "***".to_owned(),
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

    fn build_webauthn_multi(
        rp_id: &str,
        rp_name: &str,
        allowed_origins: &[String],
    ) -> Result<Webauthn, DomainError> {
        let (first, rest) = allowed_origins.split_first().ok_or_else(|| {
            DomainError::Validation("at least one allowed WebAuthn origin is required".into())
        })?;
        let primary = Url::parse(first)
            .map_err(|e| DomainError::Validation(format!("invalid WebAuthn origin URL: {e}")))?;
        let mut builder = WebauthnBuilder::new(rp_id, &primary)
            .map_err(|e| DomainError::Internal(format!("webauthn builder error: {e}")))?
            .rp_name(rp_name);
        for extra in rest {
            let url = Url::parse(extra).map_err(|e| {
                DomainError::Validation(format!("invalid WebAuthn origin URL: {e}"))
            })?;
            builder = builder.append_allowed_origin(&url);
        }
        builder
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

    async fn finish_authentication_with_update(
        &self,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
        state: serde_json::Value,
        passkeys: Vec<serde_json::Value>,
    ) -> Result<Option<(String, serde_json::Value)>, DomainError> {
        let webauthn = Self::build_webauthn(rp_id, rp_origin)?;
        let auth_cred: PublicKeyCredential = serde_json::from_value(response)
            .map_err(|e| DomainError::Validation(format!("invalid passkey assertion: {e}")))?;
        let auth_state: PasskeyAuthentication = serde_json::from_value(state)
            .map_err(|e| DomainError::Internal(format!("corrupt passkey auth state: {e}")))?;

        let auth_result = webauthn
            .finish_passkey_authentication(&auth_cred, &auth_state)
            .map_err(|e| DomainError::Validation(format!("passkey authentication failed: {e}")))?;

        let mut creds: Vec<Passkey> = passkeys
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::Internal(format!("corrupt stored passkey: {e}")))?;

        for cred in &mut creds {
            if let Some(true) = cred.update_credential(&auth_result) {
                let cred_id = serde_json::to_string(cred.cred_id())
                    .map_err(|e| DomainError::Internal(format!("serialize cred_id: {e}")))?;
                let passkey_json = serde_json::to_value(&*cred)
                    .map_err(|e| DomainError::Internal(format!("serialize passkey: {e}")))?;
                return Ok(Some((cred_id, passkey_json)));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_registration_l3(
        &self,
        rp_id: &str,
        rp_name: &str,
        allowed_origins: &[String],
        user_handle_uuid: uuid::Uuid,
        username: &str,
        display_name: &str,
        exclude_passkeys: Vec<serde_json::Value>,
        is_security_key: bool,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
        let webauthn = Self::build_webauthn_multi(rp_id, rp_name, allowed_origins)?;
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

        let options = if is_security_key {
            let (ccr, reg_state) = webauthn
                .start_securitykey_registration(
                    user_handle_uuid,
                    username,
                    display_name,
                    exclude_ids,
                    None,
                    None,
                )
                .map_err(|e| {
                    DomainError::Internal(format!("security key reg start failed: {e}"))
                })?;
            let mut val = serde_json::to_value(&ccr)
                .map_err(|e| DomainError::Internal(format!("serialize ccr: {e}")))?;
            enforce_discoverable_resident_key(&mut val);
            let state = serde_json::to_value(&reg_state)
                .map_err(|e| DomainError::Internal(format!("serialize reg_state: {e}")))?;
            (val, state)
        } else {
            let (ccr, reg_state) = webauthn
                .start_passkey_registration(user_handle_uuid, username, display_name, exclude_ids)
                .map_err(|e| DomainError::Internal(format!("passkey reg start failed: {e}")))?;
            let mut val = serde_json::to_value(&ccr)
                .map_err(|e| DomainError::Internal(format!("serialize ccr: {e}")))?;
            enforce_discoverable_resident_key(&mut val);
            let state = serde_json::to_value(&reg_state)
                .map_err(|e| DomainError::Internal(format!("serialize reg_state: {e}")))?;
            (val, state)
        };
        Ok(options)
    }

    async fn finish_registration_l3(
        &self,
        rp_id: &str,
        rp_name: &str,
        allowed_origins: &[String],
        response: serde_json::Value,
        state: serde_json::Value,
        is_security_key: bool,
    ) -> Result<WebAuthnRegistrationOutcome, DomainError> {
        let webauthn = Self::build_webauthn_multi(rp_id, rp_name, allowed_origins)?;
        let reg_cred: RegisterPublicKeyCredential =
            serde_json::from_value(response).map_err(|e| {
                DomainError::Validation(format!("invalid WebAuthn registration payload: {e}"))
            })?;

        if is_security_key {
            let reg_state: SecurityKeyRegistration = serde_json::from_value(state)
                .map_err(|e| DomainError::Internal(format!("corrupt security key state: {e}")))?;
            let sk = webauthn
                .finish_securitykey_registration(&reg_cred, &reg_state)
                .map_err(|e| {
                    DomainError::Validation(format!("security key registration failed: {e}"))
                })?;
            let cred_id = sk.cred_id().to_vec();
            let passkey_json = serde_json::to_value(&sk)
                .map_err(|e| DomainError::Internal(format!("serialize security key: {e}")))?;
            let (aaguid, transports, attestation_format, attestation_verified) =
                extract_webauthn_metadata(&passkey_json, &reg_cred);
            Ok(WebAuthnRegistrationOutcome {
                credential_id: cred_id,
                passkey_json,
                backup_eligible: false,
                backup_state: false,
                aaguid,
                transports,
                attestation_format,
                attestation_verified,
            })
        } else {
            let reg_state: PasskeyRegistration = serde_json::from_value(state)
                .map_err(|e| DomainError::Internal(format!("corrupt passkey reg state: {e}")))?;
            let passkey = webauthn
                .finish_passkey_registration(&reg_cred, &reg_state)
                .map_err(|e| {
                    DomainError::Validation(format!("passkey registration failed: {e}"))
                })?;
            let cred_id = passkey.cred_id().to_vec();
            let passkey_json = serde_json::to_value(&passkey)
                .map_err(|e| DomainError::Internal(format!("serialize passkey: {e}")))?;
            let backup_eligible = passkey_json
                .pointer("/cred/backup_eligible")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let backup_state = passkey_json
                .pointer("/cred/backup_state")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let (aaguid, transports, attestation_format, attestation_verified) =
                extract_webauthn_metadata(&passkey_json, &reg_cred);
            Ok(WebAuthnRegistrationOutcome {
                credential_id: cred_id,
                passkey_json,
                backup_eligible,
                backup_state,
                aaguid,
                transports,
                attestation_format,
                attestation_verified,
            })
        }
    }

    async fn start_discoverable_authentication_l3(
        &self,
        rp_id: &str,
        rp_name: &str,
        allowed_origins: &[String],
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
        let webauthn = Self::build_webauthn_multi(rp_id, rp_name, allowed_origins)?;
        let (rcr, auth_state) = webauthn
            .start_discoverable_authentication()
            .map_err(|e| DomainError::Internal(format!("discoverable auth start failed: {e}")))?;
        Ok((
            serde_json::to_value(&rcr)
                .map_err(|e| DomainError::Internal(format!("serialize rcr: {e}")))?,
            serde_json::to_value(&auth_state)
                .map_err(|e| DomainError::Internal(format!("serialize auth_state: {e}")))?,
        ))
    }

    fn identify_discoverable_credential(
        &self,
        response: &serde_json::Value,
    ) -> Result<(uuid::Uuid, Vec<u8>), DomainError> {
        let obj = response.as_object().ok_or_else(|| {
            DomainError::Validation("invalid passkey assertion: expected object".into())
        })?;
        let raw_id_val = obj.get("rawId").ok_or_else(|| {
            DomainError::Validation("invalid passkey assertion: missing rawId".into())
        })?;
        let cred_id = decode_webauthn_bytes(raw_id_val, "rawId", MAX_WEBAUTHN_CRED_ID_BYTES)?;
        if cred_id.is_empty() {
            return Err(DomainError::Validation(
                "invalid passkey assertion: empty rawId".into(),
            ));
        }

        let user_handle_val = obj
            .get("response")
            .and_then(serde_json::Value::as_object)
            .and_then(|r| r.get("userHandle"))
            .filter(|v| !v.is_null())
            .ok_or_else(|| {
                DomainError::Validation("assertion missing valid opaque user handle".into())
            })?;
        let user_handle_bytes = decode_webauthn_bytes(
            user_handle_val,
            "response.userHandle",
            MAX_WEBAUTHN_USER_HANDLE_BYTES,
        )?;
        let user_uuid = uuid::Uuid::from_slice(&user_handle_bytes).map_err(|_| {
            DomainError::Validation("assertion missing valid opaque user handle".into())
        })?;
        Ok((user_uuid, cred_id))
    }

    async fn finish_discoverable_authentication_l3(
        &self,
        rp_id: &str,
        rp_name: &str,
        allowed_origins: &[String],
        response: serde_json::Value,
        state: serde_json::Value,
        passkeys: Vec<serde_json::Value>,
    ) -> Result<WebAuthnAuthOutcome, DomainError> {
        let webauthn = Self::build_webauthn_multi(rp_id, rp_name, allowed_origins)?;
        let auth_cred: PublicKeyCredential = serde_json::from_value(response)
            .map_err(|e| DomainError::Validation(format!("invalid passkey assertion: {e}")))?;
        let auth_state: DiscoverableAuthentication = serde_json::from_value(state)
            .map_err(|e| DomainError::Internal(format!("corrupt discoverable state: {e}")))?;

        let mut creds: Vec<Passkey> = passkeys
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::Internal(format!("corrupt stored passkey: {e}")))?;
        let discoverable: Vec<DiscoverableKey> =
            creds.iter().cloned().map(DiscoverableKey::from).collect();

        let auth_result = webauthn
            .finish_discoverable_authentication(&auth_cred, auth_state, &discoverable)
            .map_err(|e| {
                DomainError::Validation(format!("discoverable passkey auth failed: {e}"))
            })?;

        let mut updated_passkey_json = None;
        for cred in &mut creds {
            if let Some(true) = cred.update_credential(&auth_result) {
                updated_passkey_json = serde_json::to_value(&*cred).ok();
                break;
            }
        }

        let _ = std::marker::PhantomData::<SecurityKeyAuthentication>;
        Ok(WebAuthnAuthOutcome {
            credential_id: auth_result.cred_id().to_vec(),
            user_handle: auth_cred.get_user_unique_id().map(<[u8]>::to_vec),
            sign_count: i64::from(auth_result.counter()),
            user_verified: auth_result.user_verified(),
            backup_eligible: auth_result.backup_eligible(),
            backup_state: auth_result.backup_state(),
            updated_passkey_json,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    struct BufGuard(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufWriter {
        type Writer = BufGuard;
        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(self.0.clone())
        }
    }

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

    #[tokio::test]
    async fn totp_same_step_replay_rejected_and_next_step_accepted() {
        let totp = TotpAdapter::new();
        let (secret, _) = totp
            .generate_secret("rCIAM", "alice@example.com")
            .await
            .unwrap();
        let checker =
            TotpAdapter::build_totp(secret.expose_secret(), None, "alice@example.com".into())
                .unwrap();

        let t1 = 1_700_000_010u64;
        let step1 = i64::try_from(t1 / 30).unwrap();
        let code1 = checker.generate(t1).to_string();

        let matched = totp
            .verify_code_at_unix_time(&secret, &code1, t1, None)
            .unwrap();
        assert_eq!(matched, Some(step1));

        // Same-step replay is rejected
        let replay = totp
            .verify_code_at_unix_time(&secret, &code1, t1, Some(step1))
            .unwrap();
        assert_eq!(replay, None);

        // Even within skew (t1 + 30s, where code1 is still in [origin-1..=origin+1]),
        // replaying code1 at step1 is still rejected because matched_step <= last_used_step!
        let skew_replay = totp
            .verify_code_at_unix_time(&secret, &code1, t1 + 30, Some(step1))
            .unwrap();
        assert_eq!(skew_replay, None);

        // Next step's code is accepted
        let t2 = t1 + 30;
        let step2 = i64::try_from(t2 / 30).unwrap();
        let code2 = checker.generate(t2).to_string();
        let accepted = totp
            .verify_code_at_unix_time(&secret, &code2, t2, Some(step1))
            .unwrap();
        assert_eq!(accepted, Some(step2));
    }

    #[tokio::test]
    async fn logging_email_sender_redacts_sensitive_payloads_by_default() {
        let buf = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let email = EmailAddress::parse("alice@example.com").unwrap();
        let sender = LoggingEmailSender::new();
        sender.send_otp(&email, "Acme", "839201").await.unwrap();
        sender
            .send_verification_email(
                &email,
                "Acme",
                "https://auth.example.com/verify?token=secret-tok-123",
                "secret-tok-123",
            )
            .await
            .unwrap();

        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!logs.contains("839201"), "OTP leaked in logs: {logs}");
        assert!(
            !logs.contains("secret-tok-123"),
            "verification token leaked in logs: {logs}"
        );
        assert!(logs.contains("[REDACTED]"), "expected [REDACTED] in {logs}");
    }

    #[tokio::test]
    async fn logging_email_sender_logs_payloads_when_explicitly_enabled() {
        let buf = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let email = EmailAddress::parse("alice@example.com").unwrap();
        let sender = LoggingEmailSender::new().with_sensitive_logging(true);
        sender.send_otp(&email, "Acme", "839201").await.unwrap();
        sender
            .send_verification_email(
                &email,
                "Acme",
                "https://auth.example.com/verify?token=secret-tok-123",
                "secret-tok-123",
            )
            .await
            .unwrap();

        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("839201"));
        assert!(logs.contains("secret-tok-123"));
    }

    #[test]
    fn identify_discoverable_credential_accepts_valid_encodings_and_rejects_invalid_inputs() {
        let provider = WebAuthnPasskeyProvider::new();
        let user_uuid = uuid::Uuid::new_v4();
        let cred_id = vec![0x01, 0xab, 0xcd, 0xef, 0x42];

        let unpadded = serde_json::json!({
            "rawId": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&cred_id),
            "response": {
                "userHandle": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user_uuid.as_bytes()),
            }
        });
        assert_eq!(
            provider
                .identify_discoverable_credential(&unpadded)
                .unwrap(),
            (user_uuid, cred_id.clone())
        );

        let padded = serde_json::json!({
            "rawId": base64::engine::general_purpose::URL_SAFE.encode(&cred_id),
            "response": {
                "userHandle": base64::engine::general_purpose::URL_SAFE.encode(user_uuid.as_bytes()),
            }
        });
        assert_eq!(
            provider.identify_discoverable_credential(&padded).unwrap(),
            (user_uuid, cred_id.clone())
        );

        let byte_array = serde_json::json!({
            "rawId": &cred_id,
            "response": {
                "userHandle": user_uuid.as_bytes().to_vec(),
            }
        });
        assert_eq!(
            provider
                .identify_discoverable_credential(&byte_array)
                .unwrap(),
            (user_uuid, cred_id.clone())
        );

        let missing_handle = serde_json::json!({
            "rawId": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&cred_id),
            "response": {}
        });
        assert!(matches!(
            provider.identify_discoverable_credential(&missing_handle),
            Err(DomainError::Validation(_))
        ));

        let wrong_len_handle = serde_json::json!({
            "rawId": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&cred_id),
            "response": {
                "userHandle": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1_u8, 2, 3]),
            }
        });
        assert!(matches!(
            provider.identify_discoverable_credential(&wrong_len_handle),
            Err(DomainError::Validation(_))
        ));

        let empty_raw_id = serde_json::json!({
            "rawId": "",
            "response": {
                "userHandle": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user_uuid.as_bytes()),
            }
        });
        assert!(matches!(
            provider.identify_discoverable_credential(&empty_raw_id),
            Err(DomainError::Validation(_))
        ));

        let oversized_raw_id = serde_json::json!({
            "rawId": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![7_u8; MAX_WEBAUTHN_CRED_ID_BYTES + 1]),
            "response": {
                "userHandle": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user_uuid.as_bytes()),
            }
        });
        assert!(matches!(
            provider.identify_discoverable_credential(&oversized_raw_id),
            Err(DomainError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn start_registration_l3_requests_discoverable_resident_key() {
        let provider = WebAuthnPasskeyProvider::new();
        let origins = vec!["http://localhost:8080".to_owned()];
        for is_security_key in [false, true] {
            let (options, _state) = provider
                .start_registration_l3(
                    "localhost",
                    "rCIAM Test",
                    &origins,
                    uuid::Uuid::new_v4(),
                    "user@example.test",
                    "Test User",
                    Vec::new(),
                    is_security_key,
                )
                .await
                .unwrap();
            let sel = options
                .pointer("/publicKey/authenticatorSelection")
                .unwrap();
            assert_eq!(
                sel.get("residentKey").and_then(serde_json::Value::as_str),
                Some("required"),
                "security_key={is_security_key}"
            );
            assert_eq!(
                sel.get("requireResidentKey")
                    .and_then(serde_json::Value::as_bool),
                Some(true),
                "security_key={is_security_key}"
            );
            assert_eq!(
                sel.get("userVerification")
                    .and_then(serde_json::Value::as_str),
                Some("required"),
                "security_key={is_security_key}"
            );
        }
    }
}
