use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::values::ids::{KeyId, TenantId};

/// Supported JWS signing algorithms (classical + post-quantum NIST FIPS 204 ML-DSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    EdDSA,
    RS256,
    ES256,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl SigningAlgorithm {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    #[must_use]
    pub fn from_alg_str(s: &str) -> Option<Self> {
        match s {
            "EdDSA" => Some(Self::EdDSA),
            "RS256" => Some(Self::RS256),
            "ES256" => Some(Self::ES256),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }
}

/// Supported JWE key encapsulation algorithms (post-quantum NIST FIPS 203 ML-KEM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    #[serde(rename = "ML-KEM-512")]
    MlKem512,
    #[serde(rename = "ML-KEM-768")]
    MlKem768,
    #[serde(rename = "ML-KEM-1024")]
    MlKem1024,
}

impl EncryptionAlgorithm {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        true
    }

    #[must_use]
    pub fn from_alg_str(s: &str) -> Option<Self> {
        match s {
            "ML-KEM-512" => Some(Self::MlKem512),
            "ML-KEM-768" => Some(Self::MlKem768),
            "ML-KEM-1024" => Some(Self::MlKem1024),
            _ => None,
        }
    }
}

/// JWK `use` purpose for tenant keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUse {
    Sig,
    Enc,
}

impl KeyUse {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sig => "sig",
            Self::Enc => "enc",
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

/// Per-tenant cryptographic encryption (KEM) key.
#[derive(Debug, Clone)]
pub struct EncryptionKey {
    pub id: KeyId,
    pub tenant_id: TenantId,
    pub algorithm: EncryptionAlgorithm,
    pub status: KeyStatus,
    pub public_jwk: serde_json::Value,
    pub private_pkcs8_pem: SecretString,
    pub created_at: DateTime<Utc>,
    pub retires_at: Option<DateTime<Utc>>,
}
