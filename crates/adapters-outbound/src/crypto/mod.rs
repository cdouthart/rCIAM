use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use async_trait::async_trait;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Semaphore;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::key::{KeyStatus, SigningAlgorithm, SigningKey};
use rciam_domain::models::token::DpopProofClaims;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::values::ids::{ClientId, KeyId, TenantId};
use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
use sha2::{Digest, Sha256};

const MAX_KEY_CACHE_ENTRIES: usize = 512;

/// Cryptography adapter powered by `aws-lc-rs`, `jsonwebtoken`, and `argon2`.
#[derive(Clone)]
pub struct CryptoProvider {
    argon2_semaphore: Arc<Semaphore>,
    encoding_key_cache: Arc<RwLock<HashMap<String, EncodingKey>>>,
    decoding_key_cache: Arc<RwLock<HashMap<String, DecodingKey>>>,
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

    fn encoding_key_for(&self, key: &SigningKey) -> Result<(Algorithm, EncodingKey), DomainError> {
        let alg = match key.algorithm {
            SigningAlgorithm::EdDSA => Algorithm::EdDSA,
            SigningAlgorithm::RS256 => Algorithm::RS256,
            SigningAlgorithm::ES256 => Algorithm::ES256,
        };

        let pem_bytes = key.private_pkcs8_pem.expose_secret().as_bytes();
        let cache_key = format!(
            "{}:{:?}:{}",
            key.id.as_str(),
            key.algorithm,
            Self::sha256_hex_bytes(pem_bytes)
        );

        {
            let guard = self
                .encoding_key_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(&cache_key) {
                return Ok((alg, cached.clone()));
            }
        }

        let encoding_key = match key.algorithm {
            SigningAlgorithm::EdDSA => EncodingKey::from_ed_pem(pem_bytes)
                .map_err(|e| DomainError::Internal(format!("invalid EdDSA PEM: {e}")))?,
            SigningAlgorithm::RS256 => EncodingKey::from_rsa_pem(pem_bytes)
                .map_err(|e| DomainError::Internal(format!("invalid RS256 PEM: {e}")))?,
            SigningAlgorithm::ES256 => EncodingKey::from_ec_pem(pem_bytes)
                .map_err(|e| DomainError::Internal(format!("invalid ES256 PEM: {e}")))?,
        };

        Self::cache_insert(&self.encoding_key_cache, cache_key, encoding_key.clone());
        Ok((alg, encoding_key))
    }

    fn decoding_key_for_jwk(&self, jwk: &Jwk) -> Result<DecodingKey, jsonwebtoken::errors::Error> {
        let cache_key = serde_json::to_vec(jwk).ok().map(|bytes| {
            let kid = jwk.common.key_id.as_deref().unwrap_or("");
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

        let decoding_key = DecodingKey::from_jwk(jwk)?;
        if let Some(key) = cache_key {
            Self::cache_insert(&self.decoding_key_cache, key, decoding_key.clone());
        }
        Ok(decoding_key)
    }

    /// Generates an ephemeral Ed25519 PKCS#8 keypair for testing DPoP proofs.
    pub fn generate_test_ed25519_pkcs8() -> Result<Vec<u8>, DomainError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| DomainError::Internal(format!("ed25519 keygen failed: {e}")))?;
        Ok(doc.as_ref().to_vec())
    }

    /// Signs a compact RFC 9449 `dpop+jwt` proof and returns `(proof_jwt, jkt)` for tests.
    pub fn build_test_dpop_proof(
        pkcs8_der: &[u8],
        htm: &str,
        htu: &str,
        jti: &str,
        ath: Option<&str>,
    ) -> Result<(String, String), DomainError> {
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
            .map_err(|e| DomainError::Internal(format!("invalid ed25519 pkcs8: {e}")))?;
        let x = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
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
        let sig = kp.sign(signing_input.as_bytes());
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        Ok((jwt, jkt))
    }
}

#[async_trait]
impl TokenSigner for CryptoProvider {
    async fn generate_signing_key(
        &self,
        tenant_id: TenantId,
        key_id: KeyId,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        if algorithm != SigningAlgorithm::EdDSA {
            return Err(DomainError::Validation(format!(
                "key generation currently supports EdDSA only, got {algorithm:?}"
            )));
        }

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| DomainError::Internal(format!("Ed25519 keygen failed: {e}")))?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|e| DomainError::Internal(format!("Ed25519 parse failed: {e}")))?;

        let x_b64 = URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref());
        let public_jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": key_id.as_str(),
            "x": x_b64,
        });

        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(pkcs8.as_ref())
        );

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

    async fn sign_jwt(
        &self,
        key: &SigningKey,
        claims: &serde_json::Value,
    ) -> Result<String, DomainError> {
        let (alg, encoding_key) = self.encoding_key_for(key)?;

        let mut header = Header::new(alg);
        header.kid = Some(key.id.as_str().to_owned());

        encode(&header, claims, &encoding_key)
            .map_err(|e| DomainError::Internal(format!("JWT signing failed: {e}")))
    }

    async fn verify_private_key_jwt(
        &self,
        jwks: &serde_json::Value,
        assertion: &str,
        expected_client_id: &ClientId,
        expected_audiences: &[String],
    ) -> Result<(), DomainError> {
        let header = decode_header(assertion).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: format!("invalid client_assertion header: {e}"),
        })?;

        let jwk_set: JwkSet =
            serde_json::from_value(jwks.clone()).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("invalid client JWKS: {e}"),
            })?;

        let jwk = match &header.kid {
            Some(kid) => jwk_set.find(kid),
            None if jwk_set.keys.len() == 1 => jwk_set.keys.first(),
            None => None,
        }
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "matching JWK not found for client_assertion".into(),
        })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("unsupported client JWK: {e}"),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[expected_client_id.as_str()]);
        validation.set_audience(expected_audiences);
        validation.sub = Some(expected_client_id.as_str().to_owned());
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        decode::<serde_json::Value>(assertion, &decoding_key, &validation).map_err(|e| {
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("client_assertion verification failed: {e}"),
            }
        })?;

        Ok(())
    }

    async fn verify_bearer_jwt(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid bearer token header: {e}"),
        })?;

        let jwk_set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": jwks }))
            .map_err(|e| DomainError::Internal(format!("invalid tenant JWKS: {e}")))?;

        let jwk = match &header.kid {
            Some(kid) => jwk_set.find(kid),
            None if jwk_set.keys.len() == 1 => jwk_set.keys.first(),
            None => None,
        }
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "signing key not found".into(),
        })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::Internal(format!("unsupported JWK: {e}")))?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[expected_issuer]);
        validation.set_audience(&[expected_issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);

        let data = decode::<serde_json::Value>(token, &decoding_key, &validation).map_err(|e| {
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("invalid or expired bearer token: {e}"),
            }
        })?;

        Ok(data.claims)
    }

    async fn verify_jwt_assertion(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let header = decode_header(assertion).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!("invalid assertion header: {e}"),
        })?;

        let jwk_set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": jwks }))
            .map_err(|e| DomainError::Internal(format!("invalid JWKS: {e}")))?;

        let jwk = match &header.kid {
            Some(kid) => jwk_set.find(kid),
            None if jwk_set.keys.len() == 1 => jwk_set.keys.first(),
            None => None,
        }
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "matching JWK not found for assertion".into(),
        })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("unsupported JWK: {e}"),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[expected_audience]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        let data =
            decode::<serde_json::Value>(assertion, &decoding_key, &validation).map_err(|e| {
                DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: format!("JWT assertion verification failed: {e}"),
                }
            })?;

        Ok(data.claims)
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

        let jwk_set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": jwks }))
            .map_err(|e| DomainError::Internal(format!("invalid software statement JWKS: {e}")))?;

        let jwk = match &header.kid {
            Some(kid) => jwk_set.find(kid),
            None if jwk_set.keys.len() == 1 => jwk_set.keys.first(),
            None => None,
        }
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidSoftwareStatement,
            description: "matching JWK not found for software_statement".into(),
        })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidSoftwareStatement,
                description: format!("unsupported JWK for software_statement: {e}"),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.validate_aud = false;
        validation.validate_exp = true;
        validation.set_required_spec_claims(&[] as &[&str]);

        let data = decode::<serde_json::Value>(token, &decoding_key, &validation).map_err(|e| {
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidSoftwareStatement,
                description: format!("software_statement verification failed: {e}"),
            }
        })?;

        Ok(data.claims)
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

        let jwk_set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": jwks }))
            .map_err(|e| DomainError::Internal(format!("invalid JWKS: {e}")))?;

        let jwk = match &header.kid {
            Some(kid) => jwk_set.find(kid),
            None if jwk_set.keys.len() == 1 => jwk_set.keys.first(),
            None => None,
        }
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "matching JWK not found for token".into(),
        })?;

        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("unsupported JWK: {e}"),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[expected_issuer]);
        validation.validate_aud = false;
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);

        let data = decode::<serde_json::Value>(token, &decoding_key, &validation).map_err(|e| {
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: format!("token verification failed: {e}"),
            }
        })?;

        Ok(data.claims)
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

        let alg_name = format!("{:?}", header.alg);
        if matches!(
            header.alg,
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
        ) {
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

        let raw_hdr_b64 = proof_jwt
            .split('.')
            .next()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "malformed DPoP proof JWT".into(),
            })?;
        let raw_hdr_bytes =
            URL_SAFE_NO_PAD
                .decode(raw_hdr_b64)
                .map_err(|e| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: format!("invalid DPoP header encoding: {e}"),
                })?;
        let raw_hdr_json: serde_json::Value =
            serde_json::from_slice(&raw_hdr_bytes).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("invalid DPoP header JSON: {e}"),
            })?;
        let raw_jwk = raw_hdr_json
            .get("jwk")
            .and_then(|v| v.as_object())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof header missing jwk".into(),
            })?;
        for priv_field in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            if raw_jwk.contains_key(priv_field) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: "DPoP jwk must not contain private key parameters".into(),
                });
            }
        }
        let jkt = compute_jwk_thumbprint(raw_jwk)?;

        let jwk = header.jwk.as_ref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP proof header missing jwk".into(),
        })?;
        let decoding_key = self
            .decoding_key_for_jwk(jwk)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: format!("unsupported DPoP jwk: {e}"),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        let data =
            decode::<serde_json::Value>(proof_jwt, &decoding_key, &validation).map_err(|e| {
                DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: format!("DPoP proof signature verification failed: {e}"),
                }
            })?;
        let claims = &data.claims;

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
        let _permit = self
            .argon2_semaphore
            .acquire()
            .await
            .map_err(|e| DomainError::Internal(format!("argon2 semaphore closed: {e}")))?;
        let secret = secret.clone();
        let hash = tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            Argon2::default()
                .hash_password(secret.expose_secret().as_bytes(), &salt)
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
        let _permit = self
            .argon2_semaphore
            .acquire()
            .await
            .map_err(|e| DomainError::Internal(format!("argon2 semaphore closed: {e}")))?;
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
}
