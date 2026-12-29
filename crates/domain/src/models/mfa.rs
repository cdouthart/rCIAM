use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::values::ids::{TenantId, UserId};

/// Supported multi-factor authentication methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    Totp,
    EmailOtp,
    RecoveryCode,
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

/// Short-lived hashed Email OTP challenge.
#[derive(Debug, Clone)]
pub struct EmailOtpChallenge {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub code_hash: String,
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
