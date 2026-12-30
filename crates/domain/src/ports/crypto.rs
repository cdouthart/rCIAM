use async_trait::async_trait;
use secrecy::SecretString;

use crate::error::DomainError;
use crate::models::key::{EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey};
use crate::models::token::DpopProofClaims;
use crate::values::ids::{ClientId, KeyId, TenantId};
use crate::values::oauth::{CodeVerifier, PkceChallenge};

/// Outbound port for key generation, JWT signing, and client assertion verification.
#[async_trait]
pub trait TokenSigner: Send + Sync {
    /// Generates a new keypair for the given tenant and algorithm.
    async fn generate_signing_key(
        &self,
        tenant_id: TenantId,
        key_id: KeyId,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError>;

    /// Generates a new post-quantum encryption (ML-KEM) keypair for the given tenant and algorithm.
    async fn generate_encryption_key(
        &self,
        tenant_id: TenantId,
        key_id: KeyId,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError>;

    /// Signs a JSON claims payload into a compact JWS string using the given key.
    async fn sign_jwt(
        &self,
        key: &SigningKey,
        claims: &serde_json::Value,
    ) -> Result<String, DomainError>;

    /// Signs a JSON claims payload into a compact JWS string with an explicit `typ` header
    /// (e.g., `"logout+jwt"` for OIDC Back-Channel Logout 1.0 tokens).
    async fn sign_jwt_with_typ(
        &self,
        key: &SigningKey,
        _typ: &str,
        claims: &serde_json::Value,
    ) -> Result<String, DomainError> {
        self.sign_jwt(key, claims).await
    }

    /// Verifies an OIDC `id_token_hint` JWT against tenant public JWKS.
    /// Per OIDC RP-Initiated Logout 1.0 Section 2, expired ID tokens MUST still be accepted
    /// as long as the signature and issuer are valid.
    async fn verify_id_token_hint(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError> {
        self.verify_bearer_jwt(jwks, token, expected_issuer).await
    }

    /// Encrypts `plaintext` (e.g., a signed JWT when `cty = Some("JWT")`, or JSON claims)
    /// into a compact JWE string (`ML-KEM-*` + `A256GCM`) for `recipient_jwk`.
    async fn encrypt_jwe(
        &self,
        recipient_jwk: &serde_json::Value,
        plaintext: &[u8],
        cty: Option<&str>,
    ) -> Result<String, DomainError>;

    /// Decrypts a compact JWE string using the matching `EncryptionKey` from `keys`.
    async fn decrypt_jwe(&self, keys: &[EncryptionKey], jwe: &str) -> Result<Vec<u8>, DomainError>;

    /// Verifies a `private_key_jwt` client assertion against a client's JWK Set.
    async fn verify_private_key_jwt(
        &self,
        jwks: &serde_json::Value,
        assertion: &str,
        expected_client_id: &ClientId,
        expected_audiences: &[String],
    ) -> Result<(), DomainError>;

    /// Verifies a `private_key_jwt` client assertion and returns its decoded claims.
    async fn verify_private_key_jwt_claims(
        &self,
        jwks: &serde_json::Value,
        assertion: &str,
        expected_client_id: &ClientId,
        expected_audiences: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        self.verify_private_key_jwt(jwks, assertion, expected_client_id, expected_audiences)
            .await?;
        Ok(serde_json::json!({}))
    }

    /// Verifies a bearer JWT issued by this tenant against its public JWKS.
    async fn verify_bearer_jwt(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError>;

    /// Verifies a bearer JWT issued by this tenant against its public JWKS and a set of
    /// acceptable audiences (e.g., tenant issuer plus registered RFC 8707 resource URIs).
    async fn verify_bearer_jwt_with_audiences(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
        expected_audiences: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        if expected_audiences.is_empty()
            || expected_audiences.iter().all(|aud| aud == expected_issuer)
        {
            return self.verify_bearer_jwt(jwks, token, expected_issuer).await;
        }
        let claims = self
            .verify_exchange_subject_token(jwks, token, expected_issuer)
            .await?;
        let aud_matches = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => expected_audiences.iter().any(|e| e == s),
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|item| {
                item.as_str()
                    .is_some_and(|s| expected_audiences.iter().any(|e| e == s))
            }),
            _ => false,
        };
        if !aud_matches {
            return Err(DomainError::OAuth {
                code: crate::error::OAuthErrorCode::AccessDenied,
                description: "invalid bearer token audience".into(),
            });
        }
        Ok(claims)
    }

    /// Verifies a JWT assertion (RFC 7523 / RFC 8693) against a JWK set and expected audience.
    async fn verify_jwt_assertion(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
    ) -> Result<serde_json::Value, DomainError>;

    /// Verifies a JWT assertion (RFC 7523) against a JWK set, expected audience,
    /// and allowed issuers.
    async fn verify_jwt_assertion_with_issuers(
        &self,
        jwks: &[serde_json::Value],
        assertion: &str,
        expected_audience: &str,
        expected_issuers: &[String],
    ) -> Result<serde_json::Value, DomainError> {
        let claims = self
            .verify_jwt_assertion(jwks, assertion, expected_audience)
            .await?;
        if !expected_issuers.is_empty() {
            let iss =
                claims
                    .get("iss")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DomainError::OAuth {
                        code: crate::error::OAuthErrorCode::InvalidGrant,
                        description: "assertion missing iss claim".into(),
                    })?;
            if !expected_issuers.iter().any(|e| e == iss) {
                return Err(DomainError::OAuth {
                    code: crate::error::OAuthErrorCode::InvalidGrant,
                    description: "invalid assertion iss claim".into(),
                });
            }
        }
        Ok(claims)
    }

    /// Verifies a tenant-issued subject/actor token for RFC 8693 Token Exchange
    /// (validating signature, expiry, subject, and `iss`, while allowing resource audiences).
    async fn verify_exchange_subject_token(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
        expected_issuer: &str,
    ) -> Result<serde_json::Value, DomainError>;

    /// Verifies an RFC 7591 `software_statement` JWT against a trusted JWK set.
    async fn verify_software_statement(
        &self,
        jwks: &[serde_json::Value],
        token: &str,
    ) -> Result<serde_json::Value, DomainError>;

    /// Verifies an RFC 9449 DPoP proof JWT (`typ: dpop+jwt`) and returns its claims
    /// along with the RFC 7638 JWK SHA-256 thumbprint (`jkt`).
    #[allow(clippy::too_many_arguments)]
    async fn verify_dpop_proof(
        &self,
        proof_jwt: &str,
        expected_htm: &str,
        expected_htu: &str,
        expected_ath: Option<&str>,
        allowed_algs: &[String],
        max_age_secs: u64,
    ) -> Result<DpopProofClaims, DomainError>;

    /// Computes a deterministic SHA-256 hex digest (for auth codes and refresh tokens).
    fn sha256_hex(&self, input: &str) -> String;

    /// Computes a base64url-encoded SHA-256 digest (for RFC 9449 DPoP `ath` claims).
    fn sha256_base64url(&self, input: &str) -> String;

    /// Verifies an RFC 7636 PKCE `S256` code verifier against a stored challenge.
    fn verify_pkce_s256(&self, verifier: &CodeVerifier, challenge: &PkceChallenge) -> bool;
}

/// Outbound port for hashing and verifying client secrets / passwords.
#[async_trait]
pub trait SecretHasher: Send + Sync {
    async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError>;
    async fn verify_secret(
        &self,
        secret: &SecretString,
        hash: &SecretString,
    ) -> Result<bool, DomainError>;
}

/// Outbound port for SSRF-safe, cached resolution of an OAuth client's `jwks_uri`.
#[async_trait]
pub trait ClientJwksFetcher: Send + Sync {
    async fn fetch_jwks(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<serde_json::Value, DomainError>;
}

/// Outcome of checking a candidate password against a breached-password corpus (e.g., HIBP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreachCheckResult {
    NotBreached,
    Breached { count: u64 },
    Unavailable,
}

/// Outbound port for privacy-preserving breached-password screening (k-anonymity).
#[async_trait]
pub trait PasswordBreachChecker: Send + Sync {
    async fn check_password(
        &self,
        password: &SecretString,
        timeout: std::time::Duration,
    ) -> BreachCheckResult;
}

/// Default no-op breached-password checker used when external screening is not configured.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPasswordBreachChecker;

#[async_trait]
impl PasswordBreachChecker for NoopPasswordBreachChecker {
    async fn check_password(
        &self,
        _password: &SecretString,
        _timeout: std::time::Duration,
    ) -> BreachCheckResult {
        BreachCheckResult::NotBreached
    }
}
