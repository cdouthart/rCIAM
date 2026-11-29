use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::values::ids::{KeyId, TenantId};

/// Supported JWS signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    EdDSA,
    RS256,
    ES256,
}

impl SigningAlgorithm {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
        }
    }
}

/// Signing key lifecycle state for zero-downtime key rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Currently used to sign new tokens and published in JWKS.
    Active,
    /// No longer used to sign new tokens, but still published in JWKS for verification.
    Retiring,
    /// Removed from JWKS and no longer valid.
    Retired,
}

impl KeyStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }
}

/// Per-tenant cryptographic signing key.
#[derive(Debug, Clone)]
pub struct SigningKey {
    pub id: KeyId,
    pub tenant_id: TenantId,
    pub algorithm: SigningAlgorithm,
    pub status: KeyStatus,
    pub public_jwk: serde_json::Value,
    pub private_pkcs8_pem: SecretString,
    pub created_at: DateTime<Utc>,
    pub retires_at: Option<DateTime<Utc>>,
}

