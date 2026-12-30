pub mod hibp;
pub mod jwt;

pub use self::hibp::HibpKAnonymityChecker;

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ed25519_dalek::SigningKey as EdSigningKey;
use ml_dsa::{
    Generate as _, Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
    SigningKey as MlDsaSigningKey,
};
use p256::ecdsa::SigningKey as P256SigningKey;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::traits::PublicKeyParts;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use signature::Signer;
use tokio::sync::Semaphore;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::key::{
    EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
};
use rciam_domain::models::token::DpopProofClaims;
use rciam_domain::ports::crypto::{ClientJwksFetcher, SecretHasher, TokenSigner};
use rciam_domain::values::ids::{ClientId, KeyId, TenantId};
use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};

use self::jwt::{
    JwtHeader, JwtValidation, ParsedDecodingKey, ParsedEncodingKey, decode_header, decode_jws,
    decrypt_jwe_ml_kem, encode_jws, encrypt_jwe_ml_kem, find_jwk_in_list, generate_ml_kem_keypair,
};

const MAX_KEY_CACHE_ENTRIES: usize = 512;

/// Pure-RustCrypto cryptography adapter powered by `ml-dsa`, `ml-kem`, `aes-gcm`, `ed25519-dalek`,
/// `p256`, `rsa`, and `argon2`.
#[derive(Clone)]
pub struct CryptoProvider {
    argon2_semaphore: Arc<Semaphore>,
    encoding_key_cache: Arc<RwLock<HashMap<String, ParsedEncodingKey>>>,
    decoding_key_cache: Arc<RwLock<HashMap<String, ParsedDecodingKey>>>,
}

impl Default for CryptoProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoProvider {
    #[must_use]
    pub fn new() -> Self {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get() * 2)
            .unwrap_or(8)
            .max(4);
        Self {
            argon2_semaphore: Arc::new(Semaphore::new(permits)),
            encoding_key_cache: Arc::new(RwLock::new(HashMap::new())),
            decoding_key_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn sha256_hex_bytes(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        digest.iter().fold(String::with_capacity(64), |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02x}");
            acc
        })
    }

    fn cache_insert<V: Clone>(cache: &RwLock<HashMap<String, V>>, key: String, value: V) {
        let mut guard = cache.write().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_KEY_CACHE_ENTRIES
            && !guard.contains_key(&key)
            && let Some(evict_key) = guard.keys().next().cloned()
        {
            guard.remove(&evict_key);
        }
        guard.insert(key, value);
    }

    fn encoding_key_for(&self, key: &SigningKey) -> Result<ParsedEncodingKey, DomainError> {
        use secrecy::ExposeSecret;
        let pem = key.private_pkcs8_pem.expose_secret();
        let cache_key = format!(
            "{}:{:?}:{}",
            key.id.as_str(),
            key.algorithm,
            Self::sha256_hex_bytes(pem.as_bytes())
        );

        {
            let guard = self
                .encoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(&cache_key) {
                return Ok(cached.clone());
            }
        }

        let encoding_key = ParsedEncodingKey::from_pkcs8_pem(key.algorithm, pem)?;
        Self::cache_insert(&self.encoding_key_cache, cache_key, encoding_key.clone());
        Ok(encoding_key)
    }

    fn decoding_key_for_jwk(&self, jwk: &serde_json::Value) -> Result<ParsedDecodingKey, String> {
        let cache_key = serde_json::to_vec(jwk).ok().map(|bytes| {
            let kid = jwk.get("kid").and_then(|v| v.as_str()).unwrap_or("");
            format!("{kid}:{}", Self::sha256_hex_bytes(&bytes))
        });

        if let Some(ref key) = cache_key {
            let guard = self
                .decoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(key) {
                return Ok(cached.clone());
            }
        }

        let decoding_key = ParsedDecodingKey::from_jwk(jwk)?;
        if let Some(key) = cache_key {
            Self::cache_insert(&self.decoding_key_cache, key, decoding_key.clone());
        }
        Ok(decoding_key)
    }

    /// Generates an ephemeral Ed25519 PKCS#8 keypair for testing DPoP proofs.
    pub fn generate_test_ed25519_pkcs8() -> Result<Vec<u8>, DomainError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|e| DomainError::Internal(format!("getrandom failed: {e}")))?;
        let sk = EdSigningKey::from_bytes(&seed);
        let doc = sk
            .to_pkcs8_der()
            .map_err(|e| DomainError::Internal(format!("ed25519 pkcs8 encode failed: {e}")))?;
        Ok(doc.as_bytes().to_vec())
    }

    /// Signs a compact RFC 9449 `dpop+jwt` proof and returns `(proof_jwt, jkt)` for tests.
    pub fn build_test_dpop_proof(
        pkcs8_der: &[u8],
        htm: &str,
        htu: &str,
        jti: &str,
        ath: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        let sk = EdSigningKey::from_pkcs8_der(pkcs8_der)
            .map_err(|e| DomainError::Internal(format!("invalid ed25519 pkcs8: {e}")))?;
        let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
        let jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        });
        let jwk_map = jwk
            .as_object()
            .ok_or_else(|| DomainError::Internal("jwk not an object".into()))?;
        let jkt = compute_jwk_thumbprint(jwk_map)?;
        let hdr = serde_json::json!({ "typ": "dpop+jwt", "alg": "EdDSA", "jwk": jwk });
        let mut payload = serde_json::json!({
            "jti": jti,
            "htm": htm,
            "htu": htu,
            "iat": Utc::now().timestamp(),
        });
        if let Some(a) = ath {
            payload["ath"] = serde_json::Value::String(a.to_owned());
        }
        let h_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&hdr).map_err(|e| DomainError::Internal(e.to_string()))?);
        let p_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&payload).map_err(|e| DomainError::Internal(e.to_string()))?,
        );
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = sk.sign(signing_input.as_bytes());
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        Ok((jwt, jkt))
    }
}

fn generate_mldsa_keypair_and_jwk<P: MlDsaParams>(
    alg_str: &str,
    kid: &KeyId,
) -> Result<(serde_json::Value, String), DomainError>
where
    MlDsaSigningKey<P>: EncodePrivateKey,
{
    let sk = MlDsaSigningKey::<P>::generate();
    let pub_bytes = sk.verifying_key().encode();
    let pub_b64 = URL_SAFE_NO_PAD.encode(pub_bytes.as_slice());
    let pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| DomainError::Internal(format!("{alg_str} PKCS#8 PEM encode failed: {e}")))?
        .to_string();
    let jwk = serde_json::json!({
        "kty": "AKP",
        "use": "sig",
        "alg": alg_str,
        "kid": kid.as_str(),
        "pub": pub_b64,
    });
    Ok((jwk, pem))
}

#[async_trait]
impl TokenSigner for CryptoProvider {
    async fn generate_signing_key(
        &self,
        tenant_id: TenantId,
        key_id: KeyId,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        let (public_jwk, pem) = match algorithm {
            SigningAlgorithm::EdDSA => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed)
                    .map_err(|e| DomainError::Internal(format!("getrandom failed: {e}")))?;
                let sk = EdSigningKey::from_bytes(&seed);
                let x_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
                let jwk = serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": key_id.as_str(),
                    "x": x_b64,
                });
                let pem = sk
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| DomainError::Internal(format!("Ed25519 PKCS#8 failed: {e}")))?
                    .to_string();
                (jwk, pem)
            }
            SigningAlgorithm::ES256 => {
                let sk = P256SigningKey::generate();
                let vk = sk.verifying_key();
                let point = vk.to_sec1_point(false);
                let x_b64 = URL_SAFE_NO_PAD.encode(
                    point
                        .x()
                        .ok_or_else(|| DomainError::Internal("P-256 missing x".into()))?,
                );
                let y_b64 = URL_SAFE_NO_PAD.encode(
                    point
                        .y()
                        .ok_or_else(|| DomainError::Internal("P-256 missing y".into()))?,
                );
                let jwk = serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "use": "sig",
                    "alg": "ES256",
                    "kid": key_id.as_str(),
                    "x": x_b64,
                    "y": y_b64,
                });
                let pem = sk
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| DomainError::Internal(format!("ES256 PKCS#8 failed: {e}")))?
                    .to_string();
                (jwk, pem)
            }
            SigningAlgorithm::RS256 => {
                let sk = tokio::task::spawn_blocking(|| {
                    let mut rng = getrandom::SysRng;
                    RsaPrivateKey::new(&mut rng, 2048)
                })
                .await
                .map_err(|e| DomainError::Internal(format!("RSA keygen task failed: {e}")))?
                .map_err(|e| DomainError::Internal(format!("RSA keygen failed: {e}")))?;
                let pub_key = sk.to_public_key();
                let jwk = serde_json::json!({
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": key_id.as_str(),
                    "n": URL_SAFE_NO_PAD.encode(pub_key.n_bytes()),
                    "e": URL_SAFE_NO_PAD.encode(pub_key.e_bytes()),
                });
                let pem = sk
                    .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                    .map_err(|e| DomainError::Internal(format!("RSA PKCS#8 failed: {e}")))?
                    .to_string();
                (jwk, pem)
            }
            SigningAlgorithm::MlDsa44 => {
                generate_mldsa_keypair_and_jwk::<MlDsa44>("ML-DSA-44", &key_id)?
            }
            SigningAlgorithm::MlDsa65 => {
                generate_mldsa_keypair_and_jwk::<MlDsa65>("ML-DSA-65", &key_id)?
            }
            SigningAlgorithm::MlDsa87 => {
                generate_mldsa_keypair_and_jwk::<MlDsa87>("ML-DSA-87", &key_id)?
            }
        };

        Ok(SigningKey {
            id: key_id,
            tenant_id,
            algorithm,
            status: KeyStatus::Active,
            public_jwk,
            private_pkcs8_pem: SecretString::from(pem),
            created_at: Utc::now(),
            retires_at: None,
        })
    }

    async fn generate_encryption_key(
        &self,
        tenant_id: TenantId,
        key_id: KeyId,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        let (pub_bytes, pem) = generate_ml_kem_keypair(algorithm)?;
        let public_jwk = serde_json::json!({
            "kty": "AKP",
            "use": "enc",
            "alg": algorithm.as_str(),
            "kid": key_id.as_str(),
            "pub": URL_SAFE_NO_PAD.encode(pub_bytes),
        });

        Ok(EncryptionKey {
            id: key_id,
            tenant_id,
            algorithm,
            status: KeyStatus::Active,
            public_jwk,
            private_pkcs8_pem: SecretString::from(pem),
            created_at: Utc::now(),
            retires_at: None,
        })
    }

    async fn sign_jwt(
        &self,
        key: &SigningKey,
        claims: &serde_json::Value,
    ) -> Result<String, DomainError> {
        self.sign_jwt_with_typ(key, "JWT", claims).await
    }

    async fn sign_jwt_with_typ(
        &self,
        key: &SigningKey,
        typ: &str,
        claims: &serde_json::Value,
    ) -> Result<String, DomainError> {
        let encoding_key = self.encoding_key_for(key)?;
        let header = JwtHeader {
            alg: key.algorithm.as_str().to_owned(),
            typ: Some(typ.to_owned()),
            kid: Some(key.id.as_str().to_owned()),
            cty: None,
            enc: None,
            jwk: None,
        };
        encode_jws(&header, claims, &encoding_key)
    }

    async fn verify_id_token_hint(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError> {
        if token.split('.').count() == 5 {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "encrypted id_token_hint is not supported".into(),
            });
        }
        let header = decode_header(token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid id_token_hint header: {e}"),
        })?;
        let jwk =
            find_jwk_in_list(jwks, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "id_token_hint signing key not found".into(),
            })?;
        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::Internal(format!("unsupported JWK: {e}")))?;
        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![expected_issuer.to_owned()];
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims = vec!["iss".into(), "sub".into(), "aud".into()];
        decode_jws(token, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid id_token_hint: {e}"),
        })
    }

    async fn encrypt_jwe(
        &self,
        recipient_jwk: &serde_json::Value,
        plaintext: &[u8],
        cty: Option<&str>,
    ) -> Result<String, DomainError> {
        encrypt_jwe_ml_kem(recipient_jwk, plaintext, cty)
    }

    async fn decrypt_jwe(&self, keys: &[EncryptionKey], jwe: &str) -> Result<Vec<u8>, DomainError> {
        decrypt_jwe_ml_kem(keys, jwe)
    }

    async fn verify_private_key_jwt(
        &self,
        jwks: &serde_json::Value,
        assertion: &str,
        expected_client_id: &ClientId,
        expected_audiences: &[String],
    ) -> Result<(), DomainError> {
        self.verify_private_key_jwt_claims(jwks, assertion, expected_client_id, expected_audiences)
            .await
            .map(|_| ())
    }

    async fn verify_private_key_jwt_claims(
        &self,
        jwks: &serde_json::Value,
        assertion: &str,
        expected_client_id: &ClientId,
        expected_audiences: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(assertion).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: format!("invalid client_assertion header: {e}"),
        })?;

        let keys =
            jwks.get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "invalid client JWKS: missing keys array".into(),
                })?;

        let jwk =
            find_jwk_in_list(keys, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "matching JWK not found for client_assertion".into(),
            })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("unsupported client JWK: {e}"),
            })?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![expected_client_id.as_str().to_owned()];
        validation.expected_audiences = expected_audiences.to_vec();
        validation.expected_sub = Some(expected_client_id.as_str().to_owned());
        validation.required_spec_claims = vec![
            "exp".into(),
            "iss".into(),
            "sub".into(),
            "aud".into(),
            "jti".into(),
        ];

        let claims =
            decode_jws(assertion, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("client_assertion verification failed: {e}"),
            })?;

        validate_assertion_jti_and_lifetime(&claims, OAuthErrorCode::InvalidClient)?;
        Ok(claims)
    }

    async fn verify_bearer_jwt(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let audiences = [expected_issuer.to_owned()];
        self.verify_bearer_jwt_with_audiences(jwks, token, expected_issuer, &audiences)
            .await
    }

    async fn verify_bearer_jwt_with_audiences(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
        expected_audiences: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid bearer token header: {e}"),
        })?;

        let jwk =
            find_jwk_in_list(jwks, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "signing key not found".into(),
            })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::Internal(format!("unsupported JWK: {e}")))?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![expected_issuer.to_owned()];
        validation.expected_audiences = if expected_audiences.is_empty() {
            vec![expected_issuer.to_owned()]
        } else {
            expected_audiences.to_vec()
        };
        validation.required_spec_claims = vec!["exp".into(), "iss".into(), "sub".into()];

        decode_jws(token, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("invalid or expired bearer token: {e}"),
        })
    }

    async fn verify_jwt_assertion(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
    ) -> Result<serde_json::Value, DomainError> {
        self.verify_jwt_assertion_inner(jwks, assertion, expected_audience, &[], false)
            .await
    }

    async fn verify_jwt_assertion_with_issuers(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
        expected_issuers: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        self.verify_jwt_assertion_inner(jwks, assertion, expected_audience, expected_issuers, true)
            .await
    }

    async fn verify_software_statement(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidSoftwareStatement,
            description: format!("invalid software_statement header: {e}"),
        })?;

        let jwk =
            find_jwk_in_list(jwks, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidSoftwareStatement,
                description: "matching JWK not found for software_statement".into(),
            })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidSoftwareStatement,
                description: format!("unsupported JWK for software_statement: {e}"),
            })?;

        let mut validation = JwtValidation::new(header.alg);
        validation.validate_aud = false;
        validation.validate_exp = true;

        decode_jws(token, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidSoftwareStatement,
            description: format!("software_statement verification failed: {e}"),
        })
    }

    async fn verify_exchange_subject_token(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!("invalid token header: {e}"),
        })?;

        let jwk =
            find_jwk_in_list(jwks, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "matching JWK not found for token".into(),
            })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("unsupported JWK: {e}"),
            })?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![expected_issuer.to_owned()];
        validation.validate_aud = false;
        validation.required_spec_claims = vec!["exp".into(), "iss".into(), "sub".into()];

        decode_jws(token, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!("token verification failed: {e}"),
        })
    }

    async fn verify_dpop_proof(
        &self,
        proof_jwt: &str,
        expected_htm: &str,
        expected_htu: &str,
        expected_ath: Option<&str>,
        allowed_algs: &[String],
        max_age_secs: u64,
    ) -> Result<DpopProofClaims, DomainError> {
        let header = decode_header(proof_jwt).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: format!("invalid DPoP proof header: {e}"),
        })?;

        if header.typ.as_deref() != Some("dpop+jwt") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof typ must be 'dpop+jwt'".into(),
            });
        }

        let alg_name = header.alg.clone();
        if matches!(alg_name.as_str(), "HS256" | "HS384" | "HS512") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "symmetric algorithms are not allowed for DPoP".into(),
            });
        }
        if !allowed_algs.is_empty() && !allowed_algs.iter().any(|a| a == &alg_name) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("DPoP algorithm '{alg_name}' is not allowed"),
            });
        }

        let raw_jwk_val = header.jwk.as_ref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP proof header missing jwk".into(),
        })?;
        let raw_jwk = raw_jwk_val.as_object().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP proof header jwk must be an object".into(),
        })?;
        for priv_field in ["d", "p", "q", "dp", "dq", "qi", "oth", "priv"] {
            if raw_jwk.contains_key(priv_field) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: "DPoP jwk must not contain private key parameters".into(),
                });
            }
        }
        let jkt = compute_jwk_thumbprint(raw_jwk)?;

        let decoding_key =
            self.decoding_key_for_jwk(raw_jwk_val)
                .map_err(|e| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: format!("unsupported DPoP jwk: {e}"),
                })?;

        let mut validation = JwtValidation::new(header.alg);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        let claims =
            decode_jws(proof_jwt, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("DPoP proof signature verification failed: {e}"),
            })?;

        let jti = claims
            .get("jti")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof missing jti".into(),
            })?
            .to_owned();

        let htm = claims
            .get("htm")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof missing htm".into(),
            })?
            .to_owned();
        if !htm.eq_ignore_ascii_case(expected_htm) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof htm mismatch".into(),
            });
        }

        let htu = claims
            .get("htu")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof missing htu".into(),
            })?
            .to_owned();
        if normalize_htu(&htu) != normalize_htu(expected_htu) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof htu mismatch".into(),
            });
        }

        let iat = claims
            .get("iat")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof missing iat".into(),
            })?;
        let now = Utc::now().timestamp();
        let max_age = i64::try_from(max_age_secs).unwrap_or(60);
        if iat < now.saturating_sub(max_age.saturating_add(5)) || iat > now.saturating_add(30) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof iat is outside acceptable window".into(),
            });
        }

        let ath = claims
            .get("ath")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if let Some(exp_ath) = expected_ath
            && ath.as_deref() != Some(exp_ath)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof ath mismatch".into(),
            });
        }

        let nonce = claims
            .get("nonce")
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        Ok(DpopProofClaims {
            jkt,
            jti,
            htm,
            htu,
            iat,
            ath,
            nonce,
        })
    }

    fn sha256_hex(&self, input: &str) -> String {
        Self::sha256_hex_bytes(input.as_bytes())
    }

    fn sha256_base64url(&self, input: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes()))
    }

    fn verify_pkce_s256(&self, verifier: &CodeVerifier, challenge: &PkceChallenge) -> bool {
        let digest = Sha256::digest(verifier.as_str().as_bytes());
        URL_SAFE_NO_PAD.encode(digest) == challenge.as_str()
    }
}

#[async_trait]
impl SecretHasher for CryptoProvider {
    async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
        use secrecy::ExposeSecret;
        let queued_at = std::time::Instant::now();
        let _permit = self
            .argon2_semaphore
            .acquire()
            .await
            .map_err(|e| DomainError::Internal(format!("argon2 semaphore closed: {e}")))?;
        tracing::debug!(
            operation = "hash",
            wait_seconds = queued_at.elapsed().as_secs_f64(),
            "argon2 permit acquired"
        );
        let secret = secret.clone();
        let hash = tokio::task::spawn_blocking(move || {
            Argon2::default()
                .hash_password(secret.expose_secret().as_bytes())
                .map(|h| h.to_string())
                .map_err(|e| DomainError::Internal(format!("argon2 hash failed: {e}")))
        })
        .await
        .map_err(|e| DomainError::Internal(format!("argon2 task join failed: {e}")))??;
        Ok(SecretString::from(hash))
    }

    async fn verify_secret(
        &self,
        secret: &SecretString,
        hash: &SecretString,
    ) -> Result<bool, DomainError> {
        use secrecy::ExposeSecret;
        let queued_at = std::time::Instant::now();
        let _permit = self
            .argon2_semaphore
            .acquire()
            .await
            .map_err(|e| DomainError::Internal(format!("argon2 semaphore closed: {e}")))?;
        tracing::debug!(
            operation = "verify",
            wait_seconds = queued_at.elapsed().as_secs_f64(),
            "argon2 permit acquired"
        );
        let secret = secret.clone();
        let hash = hash.clone();
        tokio::task::spawn_blocking(move || {
            let parsed = PasswordHash::new(hash.expose_secret())
                .map_err(|e| DomainError::Internal(format!("invalid stored argon2 hash: {e}")))?;
            Ok(Argon2::default()
                .verify_password(secret.expose_secret().as_bytes(), &parsed)
                .is_ok())
        })
        .await
        .map_err(|e| DomainError::Internal(format!("argon2 task join failed: {e}")))?
    }
}

fn validate_assertion_jti_and_lifetime(
    claims: &serde_json::Value,
    error_code: OAuthErrorCode,
) -> Result<(), DomainError> {
    const MAX_LIFETIME_SECS: i64 = 300;
    const SKEW_SECS: i64 = 60;

    let jti_ok = claims
        .get("jti")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if !jti_ok {
        return Err(DomainError::OAuth {
            code: error_code,
            description: "assertion missing non-empty jti claim".into(),
        });
    }

    let now = Utc::now().timestamp();
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| DomainError::OAuth {
            code: error_code,
            description: "assertion missing integer exp claim".into(),
        })?;
    if exp > now.saturating_add(MAX_LIFETIME_SECS + SKEW_SECS) {
        return Err(DomainError::OAuth {
            code: error_code,
            description: "assertion exp exceeds maximum lifetime of 300 seconds".into(),
        });
    }

    if let Some(iat_val) = claims.get("iat") {
        let iat = iat_val.as_i64().ok_or_else(|| DomainError::OAuth {
            code: error_code,
            description: "assertion iat claim must be an integer".into(),
        })?;
        if iat > now.saturating_add(SKEW_SECS) {
            return Err(DomainError::OAuth {
                code: error_code,
                description: "assertion iat is in the future".into(),
            });
        }
        if exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
            return Err(DomainError::OAuth {
                code: error_code,
                description: "assertion lifetime (exp - iat) exceeds 300 seconds".into(),
            });
        }
    }

    Ok(())
}

impl CryptoProvider {
    async fn verify_jwt_assertion_inner(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
        expected_issuers: &[String],
        strict: bool,
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(assertion).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!("invalid assertion header: {e}"),
        })?;

        let jwk =
            find_jwk_in_list(jwks, header.kid.as_deref()).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "matching JWK not found for assertion".into(),
            })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("unsupported JWK: {e}"),
            })?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = expected_issuers.to_vec();
        validation.expected_audiences = vec![expected_audience.to_owned()];
        validation.required_spec_claims = if strict {
            vec![
                "exp".into(),
                "iss".into(),
                "sub".into(),
                "aud".into(),
                "jti".into(),
            ]
        } else {
            vec!["exp".into(), "iss".into(), "sub".into(), "aud".into()]
        };

        let claims =
            decode_jws(assertion, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("JWT assertion verification failed: {e}"),
            })?;

        if strict {
            validate_assertion_jti_and_lifetime(&claims, OAuthErrorCode::InvalidGrant)?;
        }

        Ok(claims)
    }
}

fn compute_jwk_thumbprint(
    jwk: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, DomainError> {
    let kty = jwk
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP jwk missing kty".into(),
        })?;
    let req = |name: &str| -> Result<&str, DomainError> {
        jwk.get(name)
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("DPoP jwk missing '{name}'"),
            })
    };
    let canonical = match kty {
        "OKP" => serde_json::json!({
            "crv": req("crv")?,
            "kty": "OKP",
            "x": req("x")?,
        }),
        "EC" => serde_json::json!({
            "crv": req("crv")?,
            "kty": "EC",
            "x": req("x")?,
            "y": req("y")?,
        }),
        "RSA" => serde_json::json!({
            "e": req("e")?,
            "kty": "RSA",
            "n": req("n")?,
        }),
        "AKP" => serde_json::json!({
            "alg": req("alg")?,
            "kty": "AKP",
            "pub": req("pub")?,
        }),
        other => {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("unsupported DPoP jwk kty '{other}'"),
            });
        }
    };
    let serialized = serde_json::to_string(&canonical)
        .map_err(|e| DomainError::Internal(format!("serialize JWK thumbprint: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(serialized.as_bytes())))
}

fn normalize_htu(raw: &str) -> &str {
    raw.split(['?', '#']).next().unwrap_or(raw)
}

const DEFAULT_CLIENT_JWKS_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_CLIENT_JWKS_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Clone)]
struct CachedClientJwks {
    jwks: serde_json::Value,
    expires_at: std::time::Instant,
}

/// SSRF-safe, bounded TTL-cached HTTP fetcher for `client.jwks_uri`.
pub struct HttpClientJwksFetcher {
    http: crate::http_ssrf::SsrfHttpClient,
    cache: tokio::sync::RwLock<HashMap<String, CachedClientJwks>>,
    ttl: std::time::Duration,
    max_entries: usize,
    allow_localhost: bool,
}

impl Default for HttpClientJwksFetcher {
    fn default() -> Self {
        Self::new(std::time::Duration::from_secs(
            DEFAULT_CLIENT_JWKS_CACHE_TTL_SECS,
        ))
    }
}

impl HttpClientJwksFetcher {
    #[must_use]
    pub fn new(ttl: std::time::Duration) -> Self {
        Self::with_max_entries(ttl, DEFAULT_CLIENT_JWKS_CACHE_MAX_ENTRIES)
    }

    #[must_use]
    pub fn with_max_entries(ttl: std::time::Duration, max_entries: usize) -> Self {
        Self {
            http: crate::http_ssrf::SsrfHttpClient::new(),
            cache: tokio::sync::RwLock::new(HashMap::new()),
            ttl,
            max_entries: max_entries.max(1),
            allow_localhost: false,
        }
    }

    /// Opt-in flag allowing loopback `jwks_uri` targets (`localhost` / `127.0.0.1` / `[::1]`) for local tests.
    #[must_use]
    pub const fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    async fn insert_cache(&self, key: String, jwks: serde_json::Value) {
        let now = std::time::Instant::now();
        let expires_at = now + self.ttl;
        let mut cache = self.cache.write().await;
        if cache.len() >= self.max_entries && !cache.contains_key(&key) {
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= self.max_entries
                && let Some(earliest_key) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&earliest_key);
            }
        }
        cache.insert(key, CachedClientJwks { jwks, expires_at });
    }
}

#[async_trait]
impl ClientJwksFetcher for HttpClientJwksFetcher {
    async fn fetch_jwks(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<serde_json::Value, DomainError> {
        let uri = jwks_uri.trim();
        if uri.is_empty() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client jwks_uri is empty".into(),
            });
        }

        if !force_refresh
            && let Some(entry) = self.cache.read().await.get(uri)
            && entry.expires_at > std::time::Instant::now()
        {
            return Ok(entry.jwks.clone());
        }

        let policy =
            crate::http_ssrf::SsrfPolicy::strict().with_allow_localhost(self.allow_localhost);
        let resp = self
            .http
            .send(crate::http_ssrf::SsrfHttpRequest::get(uri), &policy)
            .await
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("failed to fetch client jwks_uri: {e}"),
            })?;

        if !resp.status.is_success() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("client jwks_uri returned HTTP {}", resp.status),
            });
        }

        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("invalid client JWKS JSON: {e}"),
            })?;

        if !value["keys"].is_array() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "invalid client JWKS: missing keys array".into(),
            });
        }

        self.insert_cache(uri.to_owned(), value.clone()).await;
        Ok(value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn eddsa_keygen_sign_and_private_key_jwt_roundtrip() {
        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let key_id = KeyId::parse("key-1").unwrap();
        let key = crypto
            .generate_signing_key(tenant_id, key_id, SigningAlgorithm::EdDSA)
            .await
            .unwrap();

        let client_id = ClientId::parse("svc-client").unwrap();
        let aud = "http://localhost:8080/t/dev/oauth/token".to_owned();
        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": client_id.as_str(),
            "sub": client_id.as_str(),
            "aud": aud,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        });

        let jwt = crypto.sign_jwt(&key, &claims).await.unwrap();
        let jwks = serde_json::json!({ "keys": [key.public_jwk] });

        crypto
            .verify_private_key_jwt(&jwks, &jwt, &client_id, &[aud])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rs256_keygen_sign_and_private_key_jwt_roundtrip() {
        let crypto = CryptoProvider::new();
        let key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("rsa-key").unwrap(),
                SigningAlgorithm::RS256,
            )
            .await
            .unwrap();
        let client_id = ClientId::parse("svc-client").unwrap();
        let aud = "https://auth.example.com/token".to_owned();
        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": client_id.as_str(),
            "sub": client_id.as_str(),
            "aud": aud,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let jwt = crypto.sign_jwt(&key, &claims).await.unwrap();
        let jwks = serde_json::json!({ "keys": [key.public_jwk] });
        crypto
            .verify_private_key_jwt(&jwks, &jwt, &client_id, &[aud])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn post_quantum_mldsa_all_variants_sign_and_verify() {
        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let issuer = "https://auth.example.com/t/pq".to_owned();
        let now = Utc::now().timestamp();

        for alg in [
            SigningAlgorithm::MlDsa44,
            SigningAlgorithm::MlDsa65,
            SigningAlgorithm::MlDsa87,
        ] {
            let key_id = KeyId::parse(format!("pq-{}", alg.as_str().to_lowercase())).unwrap();
            let key = crypto
                .generate_signing_key(tenant_id, key_id, alg)
                .await
                .unwrap();
            assert_eq!(key.public_jwk["kty"], "AKP");
            assert_eq!(key.public_jwk["alg"], alg.as_str());
            assert_eq!(key.public_jwk["use"], "sig");

            let claims = serde_json::json!({
                "iss": issuer,
                "sub": "user-pq",
                "aud": issuer,
                "iat": now,
                "exp": now + 60,
            });
            let jwt = crypto.sign_jwt(&key, &claims).await.unwrap();
            let verified = crypto
                .verify_bearer_jwt(std::slice::from_ref(&key.public_jwk), &jwt, &issuer)
                .await
                .unwrap();
            assert_eq!(verified["sub"], "user-pq");
        }
    }

    #[tokio::test]
    async fn post_quantum_mlkem_jwe_encrypt_decrypt_nested_jwt_roundtrip() {
        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let sig_key = crypto
            .generate_signing_key(
                tenant_id,
                KeyId::parse("pq-sig-65").unwrap(),
                SigningAlgorithm::MlDsa65,
            )
            .await
            .unwrap();

        for enc_alg in [
            EncryptionAlgorithm::MlKem512,
            EncryptionAlgorithm::MlKem768,
            EncryptionAlgorithm::MlKem1024,
        ] {
            let enc_key = crypto
                .generate_encryption_key(
                    tenant_id,
                    KeyId::parse(format!("pq-enc-{}", enc_alg.as_str().to_lowercase())).unwrap(),
                    enc_alg,
                )
                .await
                .unwrap();
            assert_eq!(enc_key.public_jwk["kty"], "AKP");
            assert_eq!(enc_key.public_jwk["alg"], enc_alg.as_str());
            assert_eq!(enc_key.public_jwk["use"], "enc");

            let now = Utc::now().timestamp();
            let claims = serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "fed-user-1",
                "aud": "client-1",
                "iat": now,
                "exp": now + 60,
            });
            let signed_jwt = crypto.sign_jwt(&sig_key, &claims).await.unwrap();
            let jwe = crypto
                .encrypt_jwe(&enc_key.public_jwk, signed_jwt.as_bytes(), Some("JWT"))
                .await
                .unwrap();
            assert_eq!(jwe.split('.').count(), 5);

            let decrypted = crypto
                .decrypt_jwe(std::slice::from_ref(&enc_key), &jwe)
                .await
                .unwrap();
            let inner_jwt = String::from_utf8(decrypted).unwrap();
            assert_eq!(inner_jwt, signed_jwt);
        }
    }

    #[tokio::test]
    async fn argon2_secret_hash_and_verify() {
        let crypto = CryptoProvider::new();
        let secret = SecretString::from("super-secret-value".to_owned());
        let hash = crypto.hash_secret(&secret).await.unwrap();
        assert!(crypto.verify_secret(&secret, &hash).await.unwrap());
        let wrong = SecretString::from("wrong".to_owned());
        assert!(!crypto.verify_secret(&wrong, &hash).await.unwrap());
    }

    #[tokio::test]
    async fn concurrent_argon2_hash_and_verify() {
        let crypto = CryptoProvider::new();
        let mut join_set = tokio::task::JoinSet::new();

        for i in 0..16 {
            let provider = crypto.clone();
            join_set.spawn(async move {
                let secret = SecretString::from(format!("concurrent-secret-{i}"));
                let hash = provider.hash_secret(&secret).await.unwrap();
                assert!(provider.verify_secret(&secret, &hash).await.unwrap());
                let wrong = SecretString::from(format!("wrong-secret-{i}"));
                assert!(!provider.verify_secret(&wrong, &hash).await.unwrap());
            });
        }

        while let Some(res) = join_set.join_next().await {
            res.unwrap();
        }
    }

    #[tokio::test]
    async fn cached_sign_jwt_and_verify_roundtrip() {
        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let key_id = KeyId::parse("cached-key-1").unwrap();
        let key = crypto
            .generate_signing_key(tenant_id, key_id, SigningAlgorithm::EdDSA)
            .await
            .unwrap();

        let issuer = "https://auth.example.com/t/dev".to_owned();
        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": issuer,
            "sub": "user-123",
            "aud": issuer,
            "iat": now,
            "exp": now + 60,
        });

        let jwt1 = crypto.sign_jwt(&key, &claims).await.unwrap();
        assert_eq!(
            crypto
                .encoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );

        let jwt2 = crypto.sign_jwt(&key, &claims).await.unwrap();
        assert_eq!(
            crypto
                .encoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );

        let jwks = vec![key.public_jwk.clone()];
        let verified1 = crypto
            .verify_bearer_jwt(&jwks, &jwt1, &issuer)
            .await
            .unwrap();
        assert_eq!(verified1["sub"], "user-123");
        assert_eq!(
            crypto
                .decoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );

        let verified2 = crypto
            .verify_jwt_assertion(&jwks, &jwt2, &issuer)
            .await
            .unwrap();
        assert_eq!(verified2["sub"], "user-123");
        assert_eq!(
            crypto
                .decoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn verify_software_statement_requires_and_enforces_exp() {
        let crypto = CryptoProvider::new();
        let key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("ssa-key").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks = vec![key.public_jwk.clone()];
        let now = Utc::now().timestamp();

        let no_exp = crypto
            .sign_jwt(&key, &serde_json::json!({ "client_name": "NoExp" }))
            .await
            .unwrap();
        assert!(
            crypto
                .verify_software_statement(&jwks, &no_exp)
                .await
                .is_err()
        );

        let expired = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({ "client_name": "Expired", "exp": now - 120 }),
            )
            .await
            .unwrap();
        assert!(
            crypto
                .verify_software_statement(&jwks, &expired)
                .await
                .is_err()
        );

        let valid = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({ "client_name": "Valid", "exp": now + 120 }),
            )
            .await
            .unwrap();
        let claims = crypto
            .verify_software_statement(&jwks, &valid)
            .await
            .unwrap();
        assert_eq!(claims["client_name"], "Valid");
    }

    #[tokio::test]
    async fn verify_private_key_jwt_enforces_jti_and_300s_max_lifetime() {
        let crypto = CryptoProvider::new();
        let key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("pkjwt-key").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks = serde_json::json!({ "keys": [key.public_jwk] });
        let client_id = ClientId::parse("svc-client").unwrap();
        let aud = "https://auth.example.com/oauth/token".to_owned();
        let now = Utc::now().timestamp();

        let missing_jti = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({
                    "iss": "svc-client",
                    "sub": "svc-client",
                    "aud": aud,
                    "iat": now,
                    "exp": now + 60,
                }),
            )
            .await
            .unwrap();
        assert!(
            crypto
                .verify_private_key_jwt_claims(
                    &jwks,
                    &missing_jti,
                    &client_id,
                    std::slice::from_ref(&aud)
                )
                .await
                .is_err()
        );

        let too_long_exp = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({
                    "iss": "svc-client",
                    "sub": "svc-client",
                    "aud": aud,
                    "iat": now,
                    "exp": now + 600,
                    "jti": "jti-too-long",
                }),
            )
            .await
            .unwrap();
        assert!(
            crypto
                .verify_private_key_jwt_claims(
                    &jwks,
                    &too_long_exp,
                    &client_id,
                    std::slice::from_ref(&aud)
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn sign_jwt_with_typ_and_verify_id_token_hint_accepts_expired_token() {
        let crypto = CryptoProvider::new();
        let key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("logout-key").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks = vec![key.public_jwk.clone()];
        let issuer = "https://auth.example.com/t/acme".to_owned();
        let now = Utc::now().timestamp();

        let logout_jwt = crypto
            .sign_jwt_with_typ(
                &key,
                "logout+jwt",
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "user-1",
                    "aud": "spa-client",
                    "iat": now,
                    "exp": now + 120,
                    "jti": "jti-1",
                    "events": {
                        "http://schemas.openid.net/event/backchannel-logout": {}
                    }
                }),
            )
            .await
            .unwrap();
        let hdr = decode_header(&logout_jwt).unwrap();
        assert_eq!(hdr.typ.as_deref(), Some("logout+jwt"));

        // Expired ID token hint MUST still be accepted per OIDC RP-Initiated Logout 1.0 §2.
        let expired_id_token = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "user-1",
                    "aud": "spa-client",
                    "iat": now - 7200,
                    "exp": now - 3600,
                }),
            )
            .await
            .unwrap();
        let claims = crypto
            .verify_id_token_hint(&jwks, &expired_id_token, &issuer)
            .await
            .unwrap();
        assert_eq!(claims["sub"], "user-1");

        // Wrong issuer is rejected.
        assert!(
            crypto
                .verify_id_token_hint(&jwks, &expired_id_token, "https://evil.example.com")
                .await
                .is_err()
        );

        // Tampered signature is rejected.
        let mut parts: Vec<&str> = expired_id_token.split('.').collect();
        parts[2] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let tampered = parts.join(".");
        assert!(
            crypto
                .verify_id_token_hint(&jwks, &tampered, &issuer)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verify_bearer_jwt_with_audiences_accepts_resource_audience_and_rejects_unlisted() {
        let crypto = CryptoProvider::new();
        let key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("rfc8707-key").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks = vec![key.public_jwk.clone()];
        let issuer = "https://auth.example.com/t/acme".to_owned();
        let resource = "https://api.example.com".to_owned();
        let now = Utc::now().timestamp();
        let jwt = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "user-1",
                    "aud": resource,
                    "iat": now,
                    "exp": now + 300,
                }),
            )
            .await
            .unwrap();

        // Standard verify_bearer_jwt rejects resource-targeted token because aud != issuer.
        assert!(
            crypto
                .verify_bearer_jwt(&jwks, &jwt, &issuer)
                .await
                .is_err()
        );

        // verify_bearer_jwt_with_audiences succeeds when resource is in allowed_audiences.
        let claims = crypto
            .verify_bearer_jwt_with_audiences(
                &jwks,
                &jwt,
                &issuer,
                &[issuer.clone(), resource.clone()],
            )
            .await
            .unwrap();
        assert_eq!(claims["sub"], "user-1");

        // Unregistered/wrong audience is rejected.
        assert!(
            crypto
                .verify_bearer_jwt_with_audiences(
                    &jwks,
                    &jwt,
                    &issuer,
                    &[issuer.clone(), "https://other.example.com".to_owned()],
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn http_client_jwks_fetcher_caches_supports_force_refresh_and_blocks_ssrf() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let strict_fetcher = HttpClientJwksFetcher::new(std::time::Duration::from_secs(300));
        let local_fetcher = HttpClientJwksFetcher::new(std::time::Duration::from_secs(300))
            .with_allow_localhost(true);

        // Cloud metadata IP MUST be blocked even when allow_localhost is true.
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/jwks.json",
            "https://169.254.169.254/jwks.json",
            "http://10.0.0.1/jwks.json",
        ] {
            let err1 = strict_fetcher.fetch_jwks(bad_url, false).await.unwrap_err();
            assert!(matches!(
                err1,
                DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    ..
                }
            ));
            let err2 = local_fetcher.fetch_jwks(bad_url, false).await.unwrap_err();
            assert!(matches!(
                err2,
                DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    ..
                }
            ));
        }

        let crypto = CryptoProvider::new();
        let k1 = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("k1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let k2 = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("k2").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();

        let current_body = Arc::new(RwLock::new(
            serde_json::json!({ "keys": [k1.public_jwk.clone()] }).to_string(),
        ));
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_state = current_body.clone();
        let hits_state = hits.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                hits_state.fetch_add(1, Ordering::SeqCst);
                let payload = body_state.read().unwrap().clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let url = format!("http://{addr}/jwks.json");

        // Strict fetcher blocks localhost.
        assert!(strict_fetcher.fetch_jwks(&url, false).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // First fetch populates cache.
        let doc1 = local_fetcher.fetch_jwks(&url, false).await.unwrap();
        assert_eq!(doc1["keys"][0]["kid"], "k1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Second fetch with force_refresh=false hits cache without network call.
        let doc2 = local_fetcher.fetch_jwks(&url, false).await.unwrap();
        assert_eq!(doc2["keys"][0]["kid"], "k1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Rotate key on remote server; force_refresh=true refreshes cache.
        *current_body.write().unwrap() =
            serde_json::json!({ "keys": [k2.public_jwk.clone()] }).to_string();
        let doc3 = local_fetcher.fetch_jwks(&url, true).await.unwrap();
        assert_eq!(doc3["keys"][0]["kid"], "k2");
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Invalid JWKS payload without `keys` array is rejected.
        *current_body.write().unwrap() = serde_json::json!({ "not_keys": [] }).to_string();
        assert!(local_fetcher.fetch_jwks(&url, true).await.is_err());
    }
}
