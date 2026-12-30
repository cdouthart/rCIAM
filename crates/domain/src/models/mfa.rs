use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::values::ids::{SessionId, TenantId, UserId};

/// Supported multi-factor authentication methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    Totp,
    EmailOtp,
    RecoveryCode,
}

/// Unified authenticator device kind stored in `authenticators`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticatorKind {
    Totp,
    Passkey,
    SecurityKey,
    EmailOtp,
}

impl AuthenticatorKind {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Passkey => "passkey",
            Self::SecurityKey => "security_key",
            Self::EmailOtp => "email_otp",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "totp" => Some(Self::Totp),
            "passkey" => Some(Self::Passkey),
            "security_key" => Some(Self::SecurityKey),
            "email_otp" => Some(Self::EmailOtp),
            _ => None,
        }
    }

    /// Returns `true` for phishing-resistant WebAuthn authenticators.
    #[must_use]
    pub const fn is_phishing_resistant(&self) -> bool {
        matches!(self, Self::Passkey | Self::SecurityKey)
    }

    /// Returns `true` if this authenticator kind satisfies strong MFA device requirements
    /// (Email OTP is explicitly excluded per NIST SP 800-63B-4).
    #[must_use]
    pub const fn is_strong_mfa_device(&self) -> bool {
        matches!(self, Self::Totp | Self::Passkey | Self::SecurityKey)
    }
}

/// Lifecycle state of an authenticator device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticatorStatus {
    Pending,
    Active,
    Suspended,
    Revoked,
}

impl AuthenticatorStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Unified authenticator record representing any enrolled factor for a user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authenticator {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub kind: AuthenticatorKind,
    pub name: String,
    pub status: AuthenticatorStatus,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub suspended_at: Option<DateTime<Utc>>,
    pub suspended_by: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<String>,
    pub status_reason: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Extended WebAuthn credential metadata linked 1:1 to an `Authenticator`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub authenticator_id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    #[serde(default)]
    pub public_key_cose: Vec<u8>,
    pub passkey_json: serde_json::Value,
    pub algorithm: i32,
    pub sign_count: i64,
    pub aaguid: Option<Uuid>,
    #[serde(default)]
    pub transports: Vec<String>,
    pub uv_capable: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub attestation_format: Option<String>,
    pub attestation_verified: bool,
    pub user_handle: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

/// NIST SP 800-63B-4 Authenticator Assurance Level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    Aal1,
    Aal2,
    Aal3,
}

impl AssuranceLevel {
    #[must_use]
    pub const fn as_acr_urn(&self) -> &'static str {
        match self {
            Self::Aal1 => "urn:rciam:aal1",
            Self::Aal2 => "urn:rciam:aal2",
            Self::Aal3 => "urn:rciam:aal3",
        }
    }
}

/// Cryptographically verified authentication factor used to derive `amr` and `acr` claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifiedFactor {
    Password,
    EmailOtp,
    Totp,
    RecoveryCode,
    Passkey {
        uv: bool,
        device_bound: bool,
        attested: bool,
    },
    SecurityKey {
        uv: bool,
        attested: bool,
    },
}

/// Computes canonical OIDC `amr` values and NIST SP 800-63B-4 `acr` URN strictly
/// from the factors that were actually verified during authentication.
///
/// # Assurance Invariants
/// - `EmailOtp` emits `"otp_email"` (never `"otp"`) and **never** contributes to AAL2 or AAL3.
/// - `Password + Totp` achieves `urn:rciam:aal2`.
/// - `Passkey` with user verification (`uv = true`) achieves `urn:rciam:aal2`, or
///   `urn:rciam:aal3` when device-bound and attested.
/// - `SecurityKey` combined with `Password` (or with `uv = true`) achieves `urn:rciam:aal2`,
///   or `urn:rciam:aal3` when `uv = true && attested = true`.
#[must_use]
pub fn compute_amr_and_acr(factors: &[VerifiedFactor]) -> (Vec<String>, Option<String>) {
    if factors.is_empty() {
        return (Vec::new(), None);
    }

    let mut amr: Vec<String> = Vec::new();
    let push_unique = |list: &mut Vec<String>, val: &str| {
        if !list.iter().any(|existing| existing == val) {
            list.push(val.to_owned());
        }
    };

    let mut has_pwd = false;
    let mut has_totp = false;
    let mut has_recovery = false;
    let mut has_passkey_uv = false;
    let mut has_passkey_no_uv = false;
    let mut has_security_key = false;
    let mut has_security_key_uv = false;
    let mut has_aal3_hardware = false;

    for factor in factors {
        match *factor {
            VerifiedFactor::Password => {
                has_pwd = true;
                push_unique(&mut amr, "pwd");
            }
            VerifiedFactor::EmailOtp => {
                // Distinct AMR value so consumers never conflate Email OTP with TOTP.
                push_unique(&mut amr, "otp_email");
            }
            VerifiedFactor::Totp => {
                has_totp = true;
                push_unique(&mut amr, "otp");
            }
            VerifiedFactor::RecoveryCode => {
                has_recovery = true;
                push_unique(&mut amr, "mfa");
            }
            VerifiedFactor::Passkey {
                uv,
                device_bound,
                attested,
            } => {
                push_unique(&mut amr, "fido");
                if device_bound {
                    push_unique(&mut amr, "hwk");
                }
                if uv {
                    has_passkey_uv = true;
                    push_unique(&mut amr, "uv");
                    if device_bound && attested {
                        has_aal3_hardware = true;
                    }
                } else {
                    has_passkey_no_uv = true;
                }
            }
            VerifiedFactor::SecurityKey { uv, attested } => {
                has_security_key = true;
                push_unique(&mut amr, "hwk");
                if uv {
                    has_security_key_uv = true;
                    push_unique(&mut amr, "uv");
                    if attested {
                        has_aal3_hardware = true;
                    }
                }
            }
        }
    }

    let is_multi_factor = (has_pwd
        && (has_totp || has_recovery || has_passkey_no_uv || has_security_key))
        || (has_pwd && (has_passkey_uv || has_security_key_uv));

    if is_multi_factor {
        push_unique(&mut amr, "mfa");
    }

    let acr = if has_aal3_hardware {
        AssuranceLevel::Aal3
    } else if has_passkey_uv
        || has_security_key_uv
        || (has_pwd && (has_totp || has_recovery || has_passkey_no_uv || has_security_key))
    {
        AssuranceLevel::Aal2
    } else {
        AssuranceLevel::Aal1
    };

    (amr, Some(acr.as_acr_urn().to_owned()))
}

/// User TOTP authenticator enrollment.
#[derive(Debug, Clone)]
pub struct TotpEnrollment {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub secret_base32: SecretString,
    pub verified: bool,
    pub last_used_step: Option<i64>,
    pub created_at: DateTime<Utc>,
}

/// Purpose bound to an Email OTP challenge so codes cannot be replayed across flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailOtpPurpose {
    EmailVerification,
    LoginOtp,
    EmailChange,
    Recovery,
}

impl EmailOtpPurpose {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EmailVerification => "email_verification",
            Self::LoginOtp => "login_otp",
            Self::EmailChange => "email_change",
            Self::Recovery => "recovery",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "email_verification" => Some(Self::EmailVerification),
            "login_otp" => Some(Self::LoginOtp),
            "email_change" => Some(Self::EmailChange),
            "recovery" => Some(Self::Recovery),
            _ => None,
        }
    }
}

/// Outcome of an atomic Email OTP verification attempt.
#[derive(Debug, Clone)]
pub enum EmailOtpVerifyResult {
    Verified(EmailOtpChallenge),
    InvalidCode { remaining_attempts: u32 },
    ExhaustedOrExpired,
}

/// Short-lived keyed-HMAC Email OTP challenge.
#[derive(Debug, Clone)]
pub struct EmailOtpChallenge {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub purpose: EmailOtpPurpose,
    pub destination_email: Option<String>,
    pub login_tx_id: Option<Uuid>,
    pub code_hash: String,
    pub attempt_count: u32,
    pub max_attempts: u32,
    pub invalidated_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Intermediate login state after primary password auth when MFA is required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaPendingSession {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub methods: Vec<MfaMethod>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Stored WebAuthn / Passkey credential for a user.
#[derive(Debug, Clone)]
pub struct PasskeyCredential {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub credential_id: String,
    pub label: String,
    pub passkey_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Ephemeral WebAuthn registration or authentication ceremony state.
#[derive(Debug, Clone)]
pub struct WebAuthnCeremonyState {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: Option<UserId>,
    pub kind: String,
    pub state_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Kind of WebAuthn Level 3 ceremony bound to a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnCeremonyKind {
    PasskeyRegistration,
    SecurityKeyRegistration,
    DiscoverableAuthentication,
    SecondFactorAuthentication,
}

impl WebAuthnCeremonyKind {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PasskeyRegistration => "passkey_registration",
            Self::SecurityKeyRegistration => "security_key_registration",
            Self::DiscoverableAuthentication => "discoverable_authentication",
            Self::SecondFactorAuthentication => "second_factor_authentication",
        }
    }

    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "passkey_registration" => Some(Self::PasskeyRegistration),
            "security_key_registration" => Some(Self::SecurityKeyRegistration),
            "discoverable_authentication" => Some(Self::DiscoverableAuthentication),
            "second_factor_authentication" => Some(Self::SecondFactorAuthentication),
            _ => None,
        }
    }
}

/// Short-lived, browser-bound, atomically consumed WebAuthn challenge (`webauthn_challenges`).
#[derive(Debug, Clone)]
pub struct WebAuthnChallenge {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: Option<UserId>,
    pub ceremony_kind: WebAuthnCeremonyKind,
    pub rp_id: String,
    pub origin: String,
    pub browser_binding_hash: Option<String>,
    pub state_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Verified output of a WebAuthn registration ceremony.
#[derive(Debug, Clone)]
pub struct WebAuthnRegistrationOutcome {
    pub credential_id: Vec<u8>,
    pub passkey_json: serde_json::Value,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub aaguid: Option<Uuid>,
    pub transports: Vec<String>,
    pub attestation_format: Option<String>,
    pub attestation_verified: bool,
}

/// Verified output of a WebAuthn authentication assertion ceremony.
#[derive(Debug, Clone)]
pub struct WebAuthnAuthOutcome {
    pub credential_id: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub sign_count: i64,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub updated_passkey_json: Option<serde_json::Value>,
}

/// Pre-verification self-registration intent (`registration_intents`).
///
/// Prevents pre-registration takeover: no `users` row or authenticator exists
/// until email verification completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationIntent {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub email: String,
    pub display_name: Option<String>,
    #[serde(default)]
    pub attributes: serde_json::Value,
    pub invitation_id: Option<Uuid>,
    pub browser_binding_hash: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Enumeration-safe result of initiating email-first self-registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfRegistrationStartOutcome {
    pub accepted: bool,
}

/// Outcome of verifying an email-first self-registration code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfRegistrationVerifyOutcome {
    pub user_id: UserId,
    pub session_id: SessionId,
    pub mfa_enrollment_required: bool,
    pub recommended_methods: Vec<String>,
}

/// Single-use, short-lived admin-issued enrollment invitation (`enrollment_invitations`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentInvitation {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub channel: String,
    pub destination: String,
    pub token_hmac: String,
    pub issued_by: String,
    pub reason: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn compute_amr_and_acr_enforces_nist_aal_boundaries() {
        // Email OTP alone or with password NEVER reaches AAL2.
        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::EmailOtp]);
        assert_eq!(amr, vec!["otp_email"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal1"));

        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::Password, VerifiedFactor::EmailOtp]);
        assert_eq!(amr, vec!["pwd", "otp_email"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal1"));

        // Password + TOTP reaches AAL2.
        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::Password, VerifiedFactor::Totp]);
        assert_eq!(amr, vec!["pwd", "otp", "mfa"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal2"));

        // Synced passkey with UV reaches AAL2 (phishing-resistant).
        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::Passkey {
            uv: true,
            device_bound: false,
            attested: false,
        }]);
        assert_eq!(amr, vec!["fido", "uv"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal2"));

        // Device-bound attested passkey with UV reaches AAL3.
        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::Passkey {
            uv: true,
            device_bound: true,
            attested: true,
        }]);
        assert_eq!(amr, vec!["fido", "hwk", "uv"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal3"));

        // Password + roaming security key (no UV) reaches AAL2.
        let (amr, acr) = compute_amr_and_acr(&[
            VerifiedFactor::Password,
            VerifiedFactor::SecurityKey {
                uv: false,
                attested: false,
            },
        ]);
        assert_eq!(amr, vec!["pwd", "hwk", "mfa"]);
        assert_eq!(acr.as_deref(), Some("urn:rciam:aal2"));

        assert_eq!(compute_amr_and_acr(&[]), (Vec::new(), None));
    }
}
