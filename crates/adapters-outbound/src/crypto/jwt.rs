use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::key::{EncryptionAlgorithm, EncryptionKey, SigningAlgorithm};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

pub use rciam_jwt::{
    JweContentEncryption, JweKeyManagementAlg, JwtError, JwtHeader, JwtValidation,
    find_jwk_in_list, is_jwe_compact,
};

/// Supported JWS header `alg` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwsAlgorithm {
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

impl JwsAlgorithm {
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
    pub fn from_signing_alg(alg: SigningAlgorithm) -> Self {
        match alg {
            SigningAlgorithm::EdDSA => Self::EdDSA,
            SigningAlgorithm::RS256 => Self::RS256,
            SigningAlgorithm::ES256 => Self::ES256,
            SigningAlgorithm::MlDsa44 => Self::MlDsa44,
            SigningAlgorithm::MlDsa65 => Self::MlDsa65,
            SigningAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

fn to_jws_alg(alg: SigningAlgorithm) -> rciam_jwt::JwsAlgorithm {
    match alg {
        SigningAlgorithm::EdDSA => rciam_jwt::JwsAlgorithm::EdDSA,
        SigningAlgorithm::RS256 => rciam_jwt::JwsAlgorithm::RS256,
        SigningAlgorithm::ES256 => rciam_jwt::JwsAlgorithm::ES256,
        SigningAlgorithm::MlDsa44 => rciam_jwt::JwsAlgorithm::MlDsa44,
        SigningAlgorithm::MlDsa65 => rciam_jwt::JwsAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87 => rciam_jwt::JwsAlgorithm::MlDsa87,
    }
}

fn from_jws_alg(alg: rciam_jwt::JwsAlgorithm) -> SigningAlgorithm {
    match alg {
        rciam_jwt::JwsAlgorithm::EdDSA => SigningAlgorithm::EdDSA,
        rciam_jwt::JwsAlgorithm::RS256 => SigningAlgorithm::RS256,
        rciam_jwt::JwsAlgorithm::ES256 => SigningAlgorithm::ES256,
        rciam_jwt::JwsAlgorithm::MlDsa44 => SigningAlgorithm::MlDsa44,
        rciam_jwt::JwsAlgorithm::MlDsa65 => SigningAlgorithm::MlDsa65,
        rciam_jwt::JwsAlgorithm::MlDsa87 => SigningAlgorithm::MlDsa87,
    }
}

fn to_jwe_alg(alg: EncryptionAlgorithm) -> JweKeyManagementAlg {
    match alg {
        EncryptionAlgorithm::MlKem512 => JweKeyManagementAlg::MlKem512,
        EncryptionAlgorithm::MlKem768 => JweKeyManagementAlg::MlKem768,
        EncryptionAlgorithm::MlKem1024 => JweKeyManagementAlg::MlKem1024,
    }
}

fn from_jwe_alg(alg: JweKeyManagementAlg) -> EncryptionAlgorithm {
    match alg {
        JweKeyManagementAlg::MlKem512 => EncryptionAlgorithm::MlKem512,
        JweKeyManagementAlg::MlKem768 => EncryptionAlgorithm::MlKem768,
        JweKeyManagementAlg::MlKem1024 => EncryptionAlgorithm::MlKem1024,
    }
}

fn jwt_err_to_domain(err: JwtError) -> DomainError {
    match err {
        JwtError::InvalidToken(msg) => DomainError::Validation(msg),
        JwtError::Internal(msg) => DomainError::Internal(msg),
    }
}

/// Parsed private signing key backed by `rciam-jwt`.
#[derive(Clone)]
pub struct ParsedEncodingKey(pub rciam_jwt::ParsedEncodingKey);

impl ParsedEncodingKey {
    pub fn from_pkcs8_pem(alg: SigningAlgorithm, pem: &str) -> Result<Self, DomainError> {
        rciam_jwt::ParsedEncodingKey::from_pkcs8_pem(to_jws_alg(alg), pem)
            .map(Self)
            .map_err(jwt_err_to_domain)
    }

    pub fn detect_from_pkcs8_pem(pem: &str) -> Result<(SigningAlgorithm, Self), DomainError> {
        rciam_jwt::ParsedEncodingKey::detect_from_pkcs8_pem(pem)
            .map(|(alg, key)| (from_jws_alg(alg), Self(key)))
            .map_err(jwt_err_to_domain)
    }

    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self.0.algorithm() {
            rciam_jwt::JwsAlgorithm::EdDSA => SigningAlgorithm::EdDSA,
            rciam_jwt::JwsAlgorithm::RS256 => SigningAlgorithm::RS256,
            rciam_jwt::JwsAlgorithm::ES256 => SigningAlgorithm::ES256,
            rciam_jwt::JwsAlgorithm::MlDsa44 => SigningAlgorithm::MlDsa44,
            rciam_jwt::JwsAlgorithm::MlDsa65 => SigningAlgorithm::MlDsa65,
            rciam_jwt::JwsAlgorithm::MlDsa87 => SigningAlgorithm::MlDsa87,
        }
    }

    pub fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, DomainError> {
        self.0.sign(signing_input).map_err(jwt_err_to_domain)
    }
}

/// Parsed public verifying key backed by `rciam-jwt`.
#[derive(Clone)]
pub struct ParsedDecodingKey(pub rciam_jwt::ParsedDecodingKey);

impl ParsedDecodingKey {
    pub fn from_jwk(jwk: &serde_json::Value) -> Result<Self, String> {
        rciam_jwt::ParsedDecodingKey::from_jwk(jwk)
            .map(Self)
            .map_err(|e| e.to_string())
    }

    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self.0.algorithm() {
            rciam_jwt::JwsAlgorithm::EdDSA => SigningAlgorithm::EdDSA,
            rciam_jwt::JwsAlgorithm::RS256 => SigningAlgorithm::RS256,
            rciam_jwt::JwsAlgorithm::ES256 => SigningAlgorithm::ES256,
            rciam_jwt::JwsAlgorithm::MlDsa44 => SigningAlgorithm::MlDsa44,
            rciam_jwt::JwsAlgorithm::MlDsa65 => SigningAlgorithm::MlDsa65,
            rciam_jwt::JwsAlgorithm::MlDsa87 => SigningAlgorithm::MlDsa87,
        }
    }

    pub fn verify(&self, signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
        self.0
            .verify(signing_input, sig_bytes)
            .map_err(|e| e.to_string())
    }
}

/// Decodes the protected header of a compact JWS or JWE token without verifying.
pub fn decode_header(token: &str) -> Result<JwtHeader, String> {
    rciam_jwt::decode_header(token).map_err(|e| e.to_string())
}

/// Signs a JSON claims payload into a compact JWS string (`header.payload.signature`).
pub fn encode_jws(
    header: &JwtHeader,
    claims: &serde_json::Value,
    key: &ParsedEncodingKey,
) -> Result<String, DomainError> {
    rciam_jwt::encode_jws(header, claims, &key.0).map_err(jwt_err_to_domain)
}

/// Verifies a compact JWS string and validates claims according to `validation`.
pub fn decode_jws(
    token: &str,
    key: &ParsedDecodingKey,
    validation: &JwtValidation,
) -> Result<serde_json::Value, String> {
    rciam_jwt::decode_jws(token, &key.0, validation).map_err(|e| e.to_string())
}

/// Encrypts `plaintext` into a JWE Compact Serialization using ML-KEM (`ML-KEM-512|768|1024`) + `A256GCM`.
pub fn encrypt_jwe_ml_kem(
    recipient_jwk: &serde_json::Value,
    plaintext: &[u8],
    cty: Option<&str>,
) -> Result<String, DomainError> {
    rciam_jwt::encrypt_jwe_compact(recipient_jwk, plaintext, cty).map_err(jwt_err_to_domain)
}

/// Decrypts a JWE Compact Serialization (`ML-KEM-*` + `A256GCM`) using a matching `EncryptionKey`.
pub fn decrypt_jwe_ml_kem(keys: &[EncryptionKey], jwe: &str) -> Result<Vec<u8>, DomainError> {
    let parsed = rciam_jwt::parse_jwe_compact(jwe).map_err(|e| DomainError::OAuth {
        code: OAuthErrorCode::InvalidRequest,
        description: e.to_string(),
    })?;
    let enc_alg = from_jwe_alg(parsed.alg);
    let key = match &parsed.header.kid {
        Some(kid) => keys
            .iter()
            .find(|k| k.id.as_str() == kid && k.algorithm == enc_alg),
        None => keys.iter().find(|k| k.algorithm == enc_alg),
    }
    .ok_or_else(|| DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: "matching encryption key not found for JWE".into(),
    })?;

    rciam_jwt::decrypt_jwe_with_pem(&parsed, key.private_pkcs8_pem.expose_secret()).map_err(|e| {
        match e {
            JwtError::Internal(msg) => DomainError::Internal(msg),
            JwtError::InvalidToken(msg) => {
                let code = if msg.starts_with("invalid JWE ")
                    || msg.starts_with("invalid ML-KEM ciphertext length")
                    || msg == "JWE iv must be 12 bytes"
                {
                    OAuthErrorCode::InvalidRequest
                } else {
                    OAuthErrorCode::AccessDenied
                };
                DomainError::OAuth {
                    code,
                    description: msg,
                }
            }
        }
    })
}

/// Generates a new ML-KEM keypair, returning `(public_key_bytes, pkcs8_pem)`.
pub fn generate_ml_kem_keypair(alg: EncryptionAlgorithm) -> Result<(Vec<u8>, String), DomainError> {
    rciam_jwt::generate_ml_kem_keypair(to_jwe_alg(alg)).map_err(jwt_err_to_domain)
}
