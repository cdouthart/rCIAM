//! Pure JWS/JWK/JWE cryptographic helpers for rCIAM.
//!
//! This crate intentionally avoids database, HTTP, Redis, scripting, and domain-model
//! dependencies so downstream services such as `rciam-bff` can verify JWTs without
//! pulling in `rciam-adapters-outbound`.

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ed25519_dalek::{
    Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, EncodedVerifyingKey as MlDsaEncodedVk, MlDsa44, MlDsa65,
    MlDsa87, MlDsaParams, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Encapsulate, KeyExport, TryDecapsulate, TryKeyInit};
use ml_kem::{Kem, MlKem512, MlKem768, MlKem1024};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::sha2::Sha256 as RsaSha256;
use rsa::signature::SignatureEncoding as RsaSignatureEncoding;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const DEFAULT_LEEWAY_SECS: i64 = 60;

/// Errors returned by JWS/JWK/JWE operations in `rciam-jwt`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("{0}")]
    InvalidToken(String),
    #[error("{0}")]
    Internal(String),
}

/// Supported JWS header `alg` values (classical + post-quantum NIST FIPS 204 ML-DSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Supported JWE key management (`alg`) values (post-quantum NIST FIPS 203 ML-KEM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JweKeyManagementAlg {
    #[serde(rename = "ML-KEM-512")]
    MlKem512,
    #[serde(rename = "ML-KEM-768")]
    MlKem768,
    #[serde(rename = "ML-KEM-1024")]
    MlKem1024,
}

impl JweKeyManagementAlg {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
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

/// Supported JWE content encryption (`enc`) values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JweContentEncryption {
    A256GCM,
}

impl JweContentEncryption {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::A256GCM => "A256GCM",
        }
    }

    #[must_use]
    pub fn from_enc_str(s: &str) -> Option<Self> {
        match s {
            "A256GCM" => Some(Self::A256GCM),
            _ => None,
        }
    }
}

/// Decoded JWS/JWE protected header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<serde_json::Value>,
}

/// Parsed private signing key backed by RustCrypto.
#[derive(Clone)]
pub enum ParsedEncodingKey {
    EdDSA(EdSigningKey),
    RS256(Box<RsaSigningKey<RsaSha256>>),
    ES256(P256SigningKey),
    MlDsa44(Box<MlDsaSigningKey<MlDsa44>>),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
    MlDsa87(Box<MlDsaSigningKey<MlDsa87>>),
}

impl ParsedEncodingKey {
    pub fn from_pkcs8_pem(alg: JwsAlgorithm, pem: &str) -> Result<Self, JwtError> {
        match alg {
            JwsAlgorithm::EdDSA => {
                let sk = EdSigningKey::from_pkcs8_pem(pem)
                    .map_err(|e| JwtError::Internal(format!("invalid EdDSA PKCS#8 PEM: {e}")))?;
                Ok(Self::EdDSA(sk))
            }
            JwsAlgorithm::RS256 => {
                let rsa_key = RsaPrivateKey::from_pkcs8_pem(pem)
                    .map_err(|e| JwtError::Internal(format!("invalid RS256 PKCS#8 PEM: {e}")))?;
                Ok(Self::RS256(Box::new(RsaSigningKey::<RsaSha256>::new(
                    rsa_key,
                ))))
            }
            JwsAlgorithm::ES256 => {
                let ec_key = P256SigningKey::from_pkcs8_pem(pem)
                    .map_err(|e| JwtError::Internal(format!("invalid ES256 PKCS#8 PEM: {e}")))?;
                Ok(Self::ES256(ec_key))
            }
            JwsAlgorithm::MlDsa44 => {
                let sk = MlDsaSigningKey::<MlDsa44>::from_pkcs8_pem(pem).map_err(|e| {
                    JwtError::Internal(format!("invalid ML-DSA-44 PKCS#8 PEM: {e}"))
                })?;
                Ok(Self::MlDsa44(Box::new(sk)))
            }
            JwsAlgorithm::MlDsa65 => {
                let sk = MlDsaSigningKey::<MlDsa65>::from_pkcs8_pem(pem).map_err(|e| {
                    JwtError::Internal(format!("invalid ML-DSA-65 PKCS#8 PEM: {e}"))
                })?;
                Ok(Self::MlDsa65(Box::new(sk)))
            }
            JwsAlgorithm::MlDsa87 => {
                let sk = MlDsaSigningKey::<MlDsa87>::from_pkcs8_pem(pem).map_err(|e| {
                    JwtError::Internal(format!("invalid ML-DSA-87 PKCS#8 PEM: {e}"))
                })?;
                Ok(Self::MlDsa87(Box::new(sk)))
            }
        }
    }

    pub fn detect_from_pkcs8_pem(pem: &str) -> Result<(JwsAlgorithm, Self), JwtError> {
        for alg in [
            JwsAlgorithm::MlDsa65,
            JwsAlgorithm::MlDsa44,
            JwsAlgorithm::MlDsa87,
            JwsAlgorithm::EdDSA,
            JwsAlgorithm::ES256,
            JwsAlgorithm::RS256,
        ] {
            if let Ok(key) = Self::from_pkcs8_pem(alg, pem) {
                return Ok((alg, key));
            }
        }
        Err(JwtError::InvalidToken(
            "unsupported or invalid PKCS#8 PEM private key".into(),
        ))
    }

    #[must_use]
    pub const fn algorithm(&self) -> JwsAlgorithm {
        match self {
            Self::EdDSA(_) => JwsAlgorithm::EdDSA,
            Self::RS256(_) => JwsAlgorithm::RS256,
            Self::ES256(_) => JwsAlgorithm::ES256,
            Self::MlDsa44(_) => JwsAlgorithm::MlDsa44,
            Self::MlDsa65(_) => JwsAlgorithm::MlDsa65,
            Self::MlDsa87(_) => JwsAlgorithm::MlDsa87,
        }
    }

    pub fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, JwtError> {
        match self {
            Self::EdDSA(sk) => {
                let sig: EdSignature = sk.sign(signing_input);
                Ok(sig.to_bytes().to_vec())
            }
            Self::RS256(sk) => {
                let sig: RsaSignature = rsa::signature::Signer::sign(sk.as_ref(), signing_input);
                Ok(sig.to_vec())
            }
            Self::ES256(sk) => {
                let sig: P256Signature = sk.sign(signing_input);
                Ok(sig.to_bytes().to_vec())
            }
            Self::MlDsa44(sk) => {
                let sig = sk.sign(signing_input);
                Ok(sig.encode().to_vec())
            }
            Self::MlDsa65(sk) => {
                let sig = sk.sign(signing_input);
                Ok(sig.encode().to_vec())
            }
            Self::MlDsa87(sk) => {
                let sig = sk.sign(signing_input);
                Ok(sig.encode().to_vec())
            }
        }
    }
}

/// Parsed public verifying key backed by RustCrypto.
#[derive(Clone)]
pub enum ParsedDecodingKey {
    EdDSA(EdVerifyingKey),
    RS256(Box<RsaVerifyingKey<RsaSha256>>),
    ES256(P256VerifyingKey),
    MlDsa44(Box<MlDsaVerifyingKey<MlDsa44>>),
    MlDsa65(Box<MlDsaVerifyingKey<MlDsa65>>),
    MlDsa87(Box<MlDsaVerifyingKey<MlDsa87>>),
}

impl ParsedDecodingKey {
    pub fn from_jwk(jwk: &serde_json::Value) -> Result<Self, JwtError> {
        let obj = jwk
            .as_object()
            .ok_or_else(|| JwtError::InvalidToken("JWK must be a JSON object".into()))?;
        let kty = obj
            .get("kty")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JwtError::InvalidToken("JWK missing 'kty'".into()))?;

        match kty {
            "OKP" => {
                let crv = obj
                    .get("crv")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("OKP JWK missing 'crv'".into()))?;
                if crv != "Ed25519" {
                    return Err(JwtError::InvalidToken(format!(
                        "unsupported OKP curve '{crv}'"
                    )));
                }
                let x = obj
                    .get("x")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("OKP JWK missing 'x'".into()))?;
                let bytes = URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid OKP 'x': {e}")))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| JwtError::InvalidToken("Ed25519 'x' must be 32 bytes".into()))?;
                let vk = EdVerifyingKey::from_bytes(&arr).map_err(|e| {
                    JwtError::InvalidToken(format!("invalid Ed25519 public key: {e}"))
                })?;
                Ok(Self::EdDSA(vk))
            }
            "EC" => {
                let crv = obj
                    .get("crv")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("EC JWK missing 'crv'".into()))?;
                if crv != "P-256" {
                    return Err(JwtError::InvalidToken(format!(
                        "unsupported EC curve '{crv}'"
                    )));
                }
                let x = obj
                    .get("x")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("EC JWK missing 'x'".into()))?;
                let y = obj
                    .get("y")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("EC JWK missing 'y'".into()))?;
                let xb = URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid EC 'x': {e}")))?;
                let yb = URL_SAFE_NO_PAD
                    .decode(y)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid EC 'y': {e}")))?;
                if xb.len() != 32 || yb.len() != 32 {
                    return Err(JwtError::InvalidToken(
                        "P-256 coordinates must be 32 bytes each".into(),
                    ));
                }
                let mut uncompressed = Vec::with_capacity(65);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&xb);
                uncompressed.extend_from_slice(&yb);
                let vk = P256VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|e| {
                    JwtError::InvalidToken(format!("invalid P-256 public key: {e}"))
                })?;
                Ok(Self::ES256(vk))
            }
            "RSA" => {
                let n = obj
                    .get("n")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("RSA JWK missing 'n'".into()))?;
                let e = obj
                    .get("e")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("RSA JWK missing 'e'".into()))?;
                let nb = URL_SAFE_NO_PAD
                    .decode(n)
                    .map_err(|err| JwtError::InvalidToken(format!("invalid RSA 'n': {err}")))?;
                let eb = URL_SAFE_NO_PAD
                    .decode(e)
                    .map_err(|err| JwtError::InvalidToken(format!("invalid RSA 'e': {err}")))?;
                let pub_key = rsa::PublicKey::new_with_size_limits(
                    rsa::BoxedUint::from_be_slice_vartime(&nb),
                    rsa::BoxedUint::from_be_slice_vartime(&eb),
                    0..=4096,
                )
                .map_err(|err| JwtError::InvalidToken(format!("invalid RSA public key: {err}")))?;
                Ok(Self::RS256(Box::new(RsaVerifyingKey::<RsaSha256>::new(
                    pub_key,
                ))))
            }
            "AKP" => {
                let alg = obj
                    .get("alg")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("AKP JWK missing 'alg'".into()))?;
                let pub_b64 = obj
                    .get("pub")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| JwtError::InvalidToken("AKP JWK missing 'pub'".into()))?;
                let pub_bytes = URL_SAFE_NO_PAD
                    .decode(pub_b64)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid AKP 'pub': {e}")))?;
                match alg {
                    "ML-DSA-44" => {
                        let vk = decode_mldsa_vk::<MlDsa44>(&pub_bytes)?;
                        Ok(Self::MlDsa44(Box::new(vk)))
                    }
                    "ML-DSA-65" => {
                        let vk = decode_mldsa_vk::<MlDsa65>(&pub_bytes)?;
                        Ok(Self::MlDsa65(Box::new(vk)))
                    }
                    "ML-DSA-87" => {
                        let vk = decode_mldsa_vk::<MlDsa87>(&pub_bytes)?;
                        Ok(Self::MlDsa87(Box::new(vk)))
                    }
                    other => Err(JwtError::InvalidToken(format!(
                        "unsupported AKP signing alg '{other}'"
                    ))),
                }
            }
            other => Err(JwtError::InvalidToken(format!(
                "unsupported JWK kty '{other}'"
            ))),
        }
    }

    #[must_use]
    pub const fn algorithm(&self) -> JwsAlgorithm {
        match self {
            Self::EdDSA(_) => JwsAlgorithm::EdDSA,
            Self::RS256(_) => JwsAlgorithm::RS256,
            Self::ES256(_) => JwsAlgorithm::ES256,
            Self::MlDsa44(_) => JwsAlgorithm::MlDsa44,
            Self::MlDsa65(_) => JwsAlgorithm::MlDsa65,
            Self::MlDsa87(_) => JwsAlgorithm::MlDsa87,
        }
    }

    pub fn verify(&self, signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), JwtError> {
        match self {
            Self::EdDSA(vk) => {
                let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    JwtError::InvalidToken("invalid Ed25519 signature length".into())
                })?;
                let sig = EdSignature::from_bytes(&arr);
                vk.verify_strict(signing_input, &sig).map_err(|e| {
                    JwtError::InvalidToken(format!("Ed25519 signature verification failed: {e}"))
                })
            }
            Self::RS256(vk) => {
                let sig = RsaSignature::try_from(sig_bytes)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid RS256 signature: {e}")))?;
                rsa::signature::Verifier::verify(vk.as_ref(), signing_input, &sig).map_err(|e| {
                    JwtError::InvalidToken(format!("RS256 signature verification failed: {e}"))
                })
            }
            Self::ES256(vk) => {
                let sig = P256Signature::from_slice(sig_bytes)
                    .map_err(|e| JwtError::InvalidToken(format!("invalid ES256 signature: {e}")))?;
                vk.verify(signing_input, &sig).map_err(|e| {
                    JwtError::InvalidToken(format!("ES256 signature verification failed: {e}"))
                })
            }
            Self::MlDsa44(vk) => verify_mldsa::<MlDsa44>(vk, signing_input, sig_bytes),
            Self::MlDsa65(vk) => verify_mldsa::<MlDsa65>(vk, signing_input, sig_bytes),
            Self::MlDsa87(vk) => verify_mldsa::<MlDsa87>(vk, signing_input, sig_bytes),
        }
    }
}

fn decode_mldsa_vk<P: MlDsaParams>(bytes: &[u8]) -> Result<MlDsaVerifyingKey<P>, JwtError> {
    let arr = MlDsaEncodedVk::<P>::try_from(bytes).map_err(|_| {
        JwtError::InvalidToken(format!("invalid ML-DSA public key length {}", bytes.len()))
    })?;
    Ok(MlDsaVerifyingKey::<P>::decode(&arr))
}

fn verify_mldsa<P: MlDsaParams>(
    vk: &MlDsaVerifyingKey<P>,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), JwtError> {
    let arr = MlDsaEncodedSig::<P>::try_from(sig_bytes).map_err(|_| {
        JwtError::InvalidToken(format!(
            "invalid ML-DSA signature length {}",
            sig_bytes.len()
        ))
    })?;
    let sig = MlDsaSignature::<P>::decode(&arr)
        .ok_or_else(|| JwtError::InvalidToken("malformed ML-DSA signature".into()))?;
    vk.verify(msg, &sig)
        .map_err(|e| JwtError::InvalidToken(format!("ML-DSA signature verification failed: {e}")))
}

/// Validation constraints for JWT claims verification.
#[derive(Debug, Clone, Default)]
pub struct JwtValidation {
    pub expected_alg: String,
    pub expected_issuers: Vec<String>,
    pub expected_audiences: Vec<String>,
    pub expected_sub: Option<String>,
    pub validate_exp: bool,
    pub validate_aud: bool,
    pub required_spec_claims: Vec<String>,
}

impl JwtValidation {
    #[must_use]
    pub fn new(expected_alg: impl Into<String>) -> Self {
        Self {
            expected_alg: expected_alg.into(),
            expected_issuers: Vec::new(),
            expected_audiences: Vec::new(),
            expected_sub: None,
            validate_exp: true,
            validate_aud: true,
            required_spec_claims: vec!["exp".into()],
        }
    }
}

/// Decodes the protected header of a compact JWS or JWE token without verifying.
pub fn decode_header(token: &str) -> Result<JwtHeader, JwtError> {
    let first = token
        .split('.')
        .next()
        .ok_or_else(|| JwtError::InvalidToken("empty JWT".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(first)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT header base64url: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT header JSON: {e}")))
}

/// Returns `true` if `token` has 5 dot-separated parts (JWE Compact Serialization).
#[must_use]
pub fn is_jwe_compact(token: &str) -> bool {
    token.split('.').count() == 5
}

/// Finds a matching JWK in a JWKS array.
#[must_use]
pub fn find_jwk_in_list<'a>(
    jwks: &'a [serde_json::Value],
    kid: Option<&str>,
) -> Option<&'a serde_json::Value> {
    match kid {
        Some(k) => jwks
            .iter()
            .find(|j| j.get("kid").and_then(|v| v.as_str()) == Some(k)),
        None if jwks.len() == 1 => jwks.first(),
        None => None,
    }
}

/// Signs a JSON claims payload into a compact JWS string (`header.payload.signature`).
pub fn encode_jws(
    header: &JwtHeader,
    claims: &serde_json::Value,
    key: &ParsedEncodingKey,
) -> Result<String, JwtError> {
    let hdr_bytes = serde_json::to_vec(header)
        .map_err(|e| JwtError::Internal(format!("serialize JWT header: {e}")))?;
    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| JwtError::Internal(format!("serialize JWT claims: {e}")))?;

    let hdr_b64 = URL_SAFE_NO_PAD.encode(hdr_bytes);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig = key.sign(signing_input.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a compact JWS string and validates claims according to `validation`.
pub fn decode_jws(
    token: &str,
    key: &ParsedDecodingKey,
    validation: &JwtValidation,
) -> Result<serde_json::Value, JwtError> {
    let mut parts = token.split('.');
    let h_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("missing JWT header".into()))?;
    let p_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("missing JWT payload".into()))?;
    let s_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("missing JWT signature".into()))?;
    if parts.next().is_some() {
        return Err(JwtError::InvalidToken("JWT has too many segments".into()));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT header encoding: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT header JSON: {e}")))?;

    if header.alg != validation.expected_alg || header.alg != key.algorithm().as_str() {
        return Err(JwtError::InvalidToken(format!(
            "JWT algorithm mismatch: header '{}' vs key '{}'",
            header.alg,
            key.algorithm().as_str()
        )));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT signature encoding: {e}")))?;
    let signing_input = format!("{h_b64}.{p_b64}");
    key.verify(signing_input.as_bytes(), &sig_bytes)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT payload encoding: {e}")))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWT payload JSON: {e}")))?;

    validate_claims(&claims, validation)?;
    Ok(claims)
}

fn validate_claims(claims: &serde_json::Value, v: &JwtValidation) -> Result<(), JwtError> {
    let obj = claims
        .as_object()
        .ok_or_else(|| JwtError::InvalidToken("JWT claims must be a JSON object".into()))?;

    for req in &v.required_spec_claims {
        if !obj.contains_key(req) {
            return Err(JwtError::InvalidToken(format!(
                "missing required claim '{req}'"
            )));
        }
    }

    let now = Utc::now().timestamp();
    if let Some(exp_val) = obj.get("exp") {
        let exp = exp_val
            .as_i64()
            .ok_or_else(|| JwtError::InvalidToken("JWT 'exp' claim must be an integer".into()))?;
        if v.validate_exp && now > exp.saturating_add(DEFAULT_LEEWAY_SECS) {
            return Err(JwtError::InvalidToken("JWT has expired".into()));
        }
    }
    if let Some(nbf_val) = obj.get("nbf") {
        let nbf = nbf_val
            .as_i64()
            .ok_or_else(|| JwtError::InvalidToken("JWT 'nbf' claim must be an integer".into()))?;
        if now.saturating_add(DEFAULT_LEEWAY_SECS) < nbf {
            return Err(JwtError::InvalidToken("JWT is not yet valid (nbf)".into()));
        }
    }
    if let Some(iat_val) = obj.get("iat")
        && iat_val.as_i64().is_none()
    {
        return Err(JwtError::InvalidToken(
            "JWT 'iat' claim must be an integer".into(),
        ));
    }

    if !v.expected_issuers.is_empty() {
        let iss = obj
            .get("iss")
            .and_then(|x| x.as_str())
            .ok_or_else(|| JwtError::InvalidToken("missing 'iss' claim".into()))?;
        if !v.expected_issuers.iter().any(|e| e == iss) {
            return Err(JwtError::InvalidToken("invalid 'iss' claim".into()));
        }
    }

    if let Some(ref expected_sub) = v.expected_sub {
        let sub = obj
            .get("sub")
            .and_then(|x| x.as_str())
            .ok_or_else(|| JwtError::InvalidToken("missing 'sub' claim".into()))?;
        if sub != expected_sub {
            return Err(JwtError::InvalidToken("invalid 'sub' claim".into()));
        }
    }

    if v.validate_aud && !v.expected_audiences.is_empty() {
        let aud_val = obj
            .get("aud")
            .ok_or_else(|| JwtError::InvalidToken("missing 'aud' claim".into()))?;
        let matches = match aud_val {
            serde_json::Value::String(s) => v.expected_audiences.iter().any(|e| e == s),
            serde_json::Value::Array(arr) => arr.iter().any(|item| {
                item.as_str()
                    .is_some_and(|s| v.expected_audiences.iter().any(|e| e == s))
            }),
            _ => false,
        };
        if !matches {
            return Err(JwtError::InvalidToken("invalid 'aud' claim".into()));
        }
    }

    Ok(())
}

/// Derives a 256-bit AES-GCM content encryption key from an ML-KEM shared secret.
fn derive_jwe_cek(shared_secret: &[u8], alg: &str) -> Result<[u8; 32], JwtError> {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
    let info = format!("{alg}:A256GCM");
    let mut cek = [0u8; 32];
    hkdf.expand(info.as_bytes(), &mut cek)
        .map_err(|e| JwtError::Internal(format!("HKDF-SHA256 CEK derivation failed: {e}")))?;
    Ok(cek)
}

/// Recipient decryption key material passed to [`decrypt_jwe_compact`].
pub struct JweDecryptionKey<'a> {
    pub kid: &'a str,
    pub alg: JweKeyManagementAlg,
    pub private_pkcs8_pem: &'a secrecy::SecretString,
}

/// Encrypts `plaintext` into a JWE Compact Serialization using ML-KEM (`ML-KEM-512|768|1024`) + `A256GCM`.
pub fn encrypt_jwe_compact(
    recipient_jwk: &serde_json::Value,
    plaintext: &[u8],
    cty: Option<&str>,
) -> Result<String, JwtError> {
    let obj = recipient_jwk
        .as_object()
        .ok_or_else(|| JwtError::InvalidToken("recipient JWK must be a JSON object".into()))?;
    let kty = obj
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JwtError::InvalidToken("recipient JWK missing 'kty'".into()))?;
    if kty != "AKP" {
        return Err(JwtError::InvalidToken(format!(
            "unsupported encryption JWK kty '{kty}' (expected 'AKP')"
        )));
    }
    let alg = obj
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JwtError::InvalidToken("recipient JWK missing 'alg'".into()))?;
    let pub_b64 = obj
        .get("pub")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JwtError::InvalidToken("recipient JWK missing 'pub'".into()))?;
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(pub_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid recipient JWK 'pub': {e}")))?;
    let kid = obj.get("kid").and_then(|v| v.as_str()).map(str::to_owned);

    let (kem_ct, shared_secret): (Vec<u8>, Vec<u8>) = match JweKeyManagementAlg::from_alg_str(alg) {
        Some(JweKeyManagementAlg::MlKem512) => encapsulate_with_kem::<MlKem512>(&pub_bytes)?,
        Some(JweKeyManagementAlg::MlKem768) => encapsulate_with_kem::<MlKem768>(&pub_bytes)?,
        Some(JweKeyManagementAlg::MlKem1024) => encapsulate_with_kem::<MlKem1024>(&pub_bytes)?,
        None => {
            return Err(JwtError::InvalidToken(format!(
                "unsupported JWE encryption algorithm '{alg}'"
            )));
        }
    };

    let cek = derive_jwe_cek(&shared_secret, alg)?;
    let cipher = Aes256Gcm::new(&cek.into());
    let nonce = Nonce::generate();

    let header = JwtHeader {
        alg: alg.to_owned(),
        typ: Some("JWT".to_owned()),
        kid,
        cty: cty.map(str::to_owned),
        enc: Some(JweContentEncryption::A256GCM.as_str().to_owned()),
        jwk: None,
    };
    let hdr_bytes = serde_json::to_vec(&header)
        .map_err(|e| JwtError::Internal(format!("serialize JWE header: {e}")))?;
    let hdr_b64 = URL_SAFE_NO_PAD.encode(&hdr_bytes);

    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: hdr_b64.as_bytes(),
            },
        )
        .map_err(|e| JwtError::Internal(format!("AES-256-GCM encryption failed: {e}")))?;

    if sealed.len() < 16 {
        return Err(JwtError::Internal("AES-GCM output too short".into()));
    }
    let split = sealed.len() - 16;
    let (ciphertext, tag) = sealed.split_at(split);

    Ok(format!(
        "{}.{}.{}.{}.{}",
        hdr_b64,
        URL_SAFE_NO_PAD.encode(&kem_ct),
        URL_SAFE_NO_PAD.encode(nonce.as_slice()),
        URL_SAFE_NO_PAD.encode(ciphertext),
        URL_SAFE_NO_PAD.encode(tag),
    ))
}

fn encapsulate_with_kem<K>(pub_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), JwtError>
where
    K: Kem,
    K::EncapsulationKey: TryKeyInit,
{
    let ek_arr = ml_kem::array::Array::try_from(pub_bytes).map_err(|_| {
        JwtError::InvalidToken(format!(
            "invalid ML-KEM public key length {}",
            pub_bytes.len()
        ))
    })?;
    let ek = K::EncapsulationKey::new(&ek_arr)
        .map_err(|e| JwtError::InvalidToken(format!("invalid ML-KEM encapsulation key: {e:?}")))?;
    let (ct, ss) = ek.encapsulate();
    Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
}

/// Parsed JWE Compact Serialization segments ready for key lookup and decryption.
pub struct ParsedJweCompact<'a> {
    pub header_b64: &'a str,
    pub header: JwtHeader,
    pub alg: JweKeyManagementAlg,
    pub encrypted_key_b64: &'a str,
    pub iv_b64: &'a str,
    pub ciphertext_b64: &'a str,
    pub tag_b64: &'a str,
}

/// Parses and validates the protected header and 5-segment structure of a compact JWE.
pub fn parse_jwe_compact(jwe: &str) -> Result<ParsedJweCompact<'_>, JwtError> {
    let mut parts = jwe.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("malformed JWE: missing header".into()))?;
    let encrypted_key_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("malformed JWE: missing encrypted_key".into()))?;
    let iv_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("malformed JWE: missing iv".into()))?;
    let ciphertext_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("malformed JWE: missing ciphertext".into()))?;
    let tag_b64 = parts
        .next()
        .ok_or_else(|| JwtError::InvalidToken("malformed JWE: missing tag".into()))?;
    if parts.next().is_some() {
        return Err(JwtError::InvalidToken(
            "malformed JWE: too many segments".into(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE header encoding: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE header JSON: {e}")))?;

    if header
        .enc
        .as_deref()
        .and_then(JweContentEncryption::from_enc_str)
        != Some(JweContentEncryption::A256GCM)
    {
        return Err(JwtError::InvalidToken(format!(
            "unsupported JWE enc '{:?}'",
            header.enc
        )));
    }

    let alg = JweKeyManagementAlg::from_alg_str(&header.alg)
        .ok_or_else(|| JwtError::InvalidToken(format!("unsupported JWE alg '{}'", header.alg)))?;

    Ok(ParsedJweCompact {
        header_b64,
        header,
        alg,
        encrypted_key_b64,
        iv_b64,
        ciphertext_b64,
        tag_b64,
    })
}

/// Decrypts a JWE Compact Serialization (`ML-KEM-*` + `A256GCM`) using a matching recipient key.
pub fn decrypt_jwe_compact(keys: &[JweDecryptionKey<'_>], jwe: &str) -> Result<Vec<u8>, JwtError> {
    let parsed = parse_jwe_compact(jwe)?;
    let key = match &parsed.header.kid {
        Some(kid) => keys.iter().find(|k| k.kid == kid && k.alg == parsed.alg),
        None => keys.iter().find(|k| k.alg == parsed.alg),
    }
    .ok_or_else(|| JwtError::InvalidToken("matching encryption key not found for JWE".into()))?;

    decrypt_jwe_with_pem(&parsed, key.private_pkcs8_pem.expose_secret())
}

/// Decrypts a pre-parsed JWE Compact Serialization with the selected recipient PKCS#8 PEM key.
pub fn decrypt_jwe_with_pem(
    parsed: &ParsedJweCompact<'_>,
    private_pkcs8_pem: &str,
) -> Result<Vec<u8>, JwtError> {
    let kem_ct = URL_SAFE_NO_PAD
        .decode(parsed.encrypted_key_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE encrypted_key: {e}")))?;
    let iv = URL_SAFE_NO_PAD
        .decode(parsed.iv_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE iv: {e}")))?;
    let ct = URL_SAFE_NO_PAD
        .decode(parsed.ciphertext_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE ciphertext: {e}")))?;
    let tag = URL_SAFE_NO_PAD
        .decode(parsed.tag_b64)
        .map_err(|e| JwtError::InvalidToken(format!("invalid JWE tag: {e}")))?;

    let shared_secret = match parsed.alg {
        JweKeyManagementAlg::MlKem512 => {
            decapsulate_with_kem::<MlKem512>(private_pkcs8_pem, &kem_ct)?
        }
        JweKeyManagementAlg::MlKem768 => {
            decapsulate_with_kem::<MlKem768>(private_pkcs8_pem, &kem_ct)?
        }
        JweKeyManagementAlg::MlKem1024 => {
            decapsulate_with_kem::<MlKem1024>(private_pkcs8_pem, &kem_ct)?
        }
    };

    let cek = derive_jwe_cek(&shared_secret, &parsed.header.alg)?;
    let cipher = Aes256Gcm::new(&cek.into());
    let nonce_arr: [u8; 12] = iv
        .try_into()
        .map_err(|_| JwtError::InvalidToken("JWE iv must be 12 bytes".into()))?;
    let nonce = Nonce::from(nonce_arr);

    let mut combined = Vec::with_capacity(ct.len() + tag.len());
    combined.extend_from_slice(&ct);
    combined.extend_from_slice(&tag);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &combined,
                aad: parsed.header_b64.as_bytes(),
            },
        )
        .map_err(|e| JwtError::InvalidToken(format!("JWE decryption failed: {e}")))
}

fn decapsulate_with_kem<K>(pem: &str, kem_ct: &[u8]) -> Result<Vec<u8>, JwtError>
where
    K: Kem,
    K::DecapsulationKey: DecodePrivateKey,
{
    let dk = K::DecapsulationKey::from_pkcs8_pem(pem)
        .map_err(|e| JwtError::Internal(format!("invalid ML-KEM PKCS#8 PEM: {e}")))?;
    let ct_arr = ml_kem::array::Array::try_from(kem_ct).map_err(|_| {
        JwtError::InvalidToken(format!("invalid ML-KEM ciphertext length {}", kem_ct.len()))
    })?;
    let ss = dk
        .try_decapsulate(&ct_arr)
        .map_err(|e| JwtError::InvalidToken(format!("ML-KEM decapsulation failed: {e:?}")))?;
    Ok(ss.as_slice().to_vec())
}

/// Generates a new ML-KEM keypair, returning `(public_key_bytes, pkcs8_pem)`.
pub fn generate_ml_kem_keypair(alg: JweKeyManagementAlg) -> Result<(Vec<u8>, String), JwtError> {
    match alg {
        JweKeyManagementAlg::MlKem512 => gen_kem::<MlKem512>(),
        JweKeyManagementAlg::MlKem768 => gen_kem::<MlKem768>(),
        JweKeyManagementAlg::MlKem1024 => gen_kem::<MlKem1024>(),
    }
}

fn gen_kem<K>() -> Result<(Vec<u8>, String), JwtError>
where
    K: Kem,
    K::DecapsulationKey: EncodePrivateKey,
    K::EncapsulationKey: KeyExport,
{
    let (dk, ek) = K::generate_keypair();
    let pub_bytes = ek.to_bytes().as_slice().to_vec();
    let pem = dk
        .to_pkcs8_pem(pkcs8::LineEnding::LF)
        .map_err(|e| JwtError::Internal(format!("ML-KEM PKCS#8 PEM encode failed: {e}")))?
        .to_string();
    Ok((pub_bytes, pem))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_claims_rejects_non_integer_exp_nbf_and_iat() {
        let mut validation = JwtValidation::new("EdDSA");
        validation.validate_aud = false;
        let future = Utc::now().timestamp() + 300;
        let bad_values = vec![
            serde_json::Value::Null,
            serde_json::json!("9999999999"),
            serde_json::json!(1_700_000_000.5),
            serde_json::json!(true),
            serde_json::json!({}),
            serde_json::json!([future]),
        ];

        for bad in &bad_values {
            let err = validate_claims(&serde_json::json!({ "exp": bad }), &validation)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("'exp' claim must be an integer"),
                "unexpected error for exp={bad}: {err}"
            );

            let err_nbf = validate_claims(
                &serde_json::json!({ "exp": future, "nbf": bad }),
                &validation,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err_nbf.contains("'nbf' claim must be an integer"),
                "unexpected error for nbf={bad}: {err_nbf}"
            );

            let err_iat = validate_claims(
                &serde_json::json!({ "exp": future, "iat": bad }),
                &validation,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err_iat.contains("'iat' claim must be an integer"),
                "unexpected error for iat={bad}: {err_iat}"
            );
        }

        assert!(validate_claims(&serde_json::json!({ "exp": future }), &validation).is_ok());
    }

    #[test]
    fn jws_ed25519_roundtrip_and_tamper_rejection() {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let sk = EdSigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let enc_key = ParsedEncodingKey::EdDSA(sk);
        let dec_key = ParsedDecodingKey::from_jwk(&serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k1",
            "x": URL_SAFE_NO_PAD.encode(vk.as_bytes()),
        }))
        .unwrap();

        let header = JwtHeader {
            alg: JwsAlgorithm::EdDSA.as_str().to_owned(),
            typ: Some("JWT".to_owned()),
            kid: Some("k1".to_owned()),
            cty: None,
            enc: None,
            jwk: None,
        };
        let claims = serde_json::json!({
            "iss": "https://issuer.example",
            "aud": "https://api.example",
            "sub": "user-123",
            "exp": Utc::now().timestamp() + 300,
        });

        let token = encode_jws(&header, &claims, &enc_key).unwrap();
        let parsed_header = decode_header(&token).unwrap();
        assert_eq!(parsed_header.alg, "EdDSA");
        assert_eq!(parsed_header.kid.as_deref(), Some("k1"));

        let mut validation = JwtValidation::new("EdDSA");
        validation.expected_issuers = vec!["https://issuer.example".into()];
        validation.expected_audiences = vec!["https://api.example".into()];
        validation.expected_sub = Some("user-123".into());
        let verified = decode_jws(&token, &dec_key, &validation).unwrap();
        assert_eq!(verified["sub"], "user-123");

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged_payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"admin","exp":9999999999}"#);
        parts[1] = &forged_payload;
        let tampered = parts.join(".");
        assert!(decode_jws(&tampered, &dec_key, &validation).is_err());
    }

    #[test]
    fn jwe_ml_kem_768_roundtrip_and_find_jwk() {
        let (pub_bytes, priv_pem) = generate_ml_kem_keypair(JweKeyManagementAlg::MlKem768).unwrap();
        let jwk = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-KEM-768",
            "kid": "enc-1",
            "pub": URL_SAFE_NO_PAD.encode(&pub_bytes),
        });
        assert!(find_jwk_in_list(std::slice::from_ref(&jwk), Some("enc-1")).is_some());
        assert!(find_jwk_in_list(std::slice::from_ref(&jwk), Some("other")).is_none());

        let plaintext = b"signed.jwt.payload";
        let jwe = encrypt_jwe_compact(&jwk, plaintext, Some("JWT")).unwrap();
        assert!(is_jwe_compact(&jwe));

        let secret = secrecy::SecretString::from(priv_pem);
        let keys = [JweDecryptionKey {
            kid: "enc-1",
            alg: JweKeyManagementAlg::MlKem768,
            private_pkcs8_pem: &secret,
        }];
        let decrypted = decrypt_jwe_compact(&keys, &jwe).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
