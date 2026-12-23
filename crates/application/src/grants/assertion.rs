use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::federation::FederationProtocol;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::federation::{SamlAssertionVerifier, TrustedSamlCertificate};
use rciam_domain::ports::repositories::FederationRepository;
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding, resolve_aud_claim,
};
use crate::keys::KeyManagerService;

/// `urn:ietf:params:oauth:grant-type:jwt-bearer` handler (RFC 7523).
#[derive(Clone)]
pub struct JwtBearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
}

impl JwtBearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self { keys, signer }
    }
}

#[async_trait]
impl GrantHandler for JwtBearerGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::JwtBearer
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let assertion = ctx.assertion.as_deref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "assertion is required".into(),
        })?;

        let mut jwks = self.keys.jwks_document(ctx.tenant.id).await?.keys;
        if let Some(client_jwks) = &ctx.client.jwks
            && let Some(arr) = client_jwks.get("keys").and_then(|v| v.as_array())
        {
            jwks.extend(arr.iter().cloned());
        }

        let claims = self
            .signer
            .verify_jwt_assertion(
                &jwks,
                assertion,
                &ctx.tenant.issuer.endpoint("/oauth/token"),
            )
            .await?;

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion missing sub claim".into(),
            })?;

        issue_assertion_token(&self.keys, &self.signer, &ctx, sub).await
    }
}

/// `urn:ietf:params:oauth:grant-type:saml2-bearer` handler (RFC 7522).
#[derive(Clone)]
pub struct Saml2BearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    saml_verifier: Option<Arc<dyn SamlAssertionVerifier>>,
    federation_repo: Option<Arc<dyn FederationRepository>>,
}

impl Saml2BearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            saml_verifier: None,
            federation_repo: None,
        }
    }

    /// Injects the outbound XML-DSig SAML assertion verifier (required; fails closed if omitted).
    #[must_use]
    pub fn with_saml_verifier(mut self, verifier: Arc<dyn SamlAssertionVerifier>) -> Self {
        self.saml_verifier = Some(verifier);
        self
    }

    /// Injects the tenant federation repository so assertions signed by the tenant's enabled
    /// SAML 2.0 identity providers are accepted in addition to client `jwks` `x5c` certificates.
    #[must_use]
    pub fn with_federation_repo(mut self, repo: Arc<dyn FederationRepository>) -> Self {
        self.federation_repo = Some(repo);
        self
    }

    async fn collect_trusted_certificates(
        &self,
        ctx: &TokenRequestContext,
    ) -> Result<Vec<TrustedSamlCertificate>, DomainError> {
        let mut trusted = Vec::new();

        // 1. Client-configured X.509 certificates from client.jwks[*].x5c[0] (RFC 7517 Section 4.7).
        if let Some(client_jwks) = &ctx.client.jwks
            && let Some(keys) = client_jwks.get("keys").and_then(|v| v.as_array())
        {
            for jwk in keys {
                if let Some(leaf_x5c) = jwk
                    .get("x5c")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    trusted.push(TrustedSamlCertificate {
                        certificate_pem: leaf_x5c.to_owned(),
                        expected_issuer: None,
                    });
                }
            }
        }

        // 2. Tenant's enabled SAML 2.0 identity providers.
        if let Some(fed_repo) = &self.federation_repo {
            let idps = fed_repo.list_idps(ctx.tenant.id).await?;
            for idp in idps {
                if idp.enabled
                    && idp.protocol == FederationProtocol::Saml2
                    && let Some(saml) = idp.saml
                    && !saml.idp_certificate_pem.trim().is_empty()
                {
                    let expected_issuer = (!saml.entity_id.trim().is_empty())
                        .then(|| saml.entity_id.trim().to_owned());
                    trusted.push(TrustedSamlCertificate {
                        certificate_pem: saml.idp_certificate_pem,
                        expected_issuer,
                    });
                }
            }
        }

        Ok(trusted)
    }
}

#[async_trait]
impl GrantHandler for Saml2BearerGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::Saml2Bearer
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let verifier = self
            .saml_verifier
            .as_ref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML 2.0 assertion signature verifier is not configured".into(),
            })?;

        let assertion = ctx.assertion.as_deref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "assertion is required".into(),
        })?;

        let cleaned: String = assertion
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let xml_bytes = URL_SAFE_NO_PAD
            .decode(&cleaned)
            .or_else(|_| STANDARD.decode(&cleaned))
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid base64url SAML assertion".into(),
            })?;
        let xml = String::from_utf8(xml_bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "SAML assertion is not valid UTF-8".into(),
        })?;

        let trusted_certs = self.collect_trusted_certificates(&ctx).await?;
        if trusted_certs.is_empty() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description:
                    "no trusted X.509 certificates configured for SAML 2.0 bearer assertion verification"
                        .into(),
            });
        }

        let expected_audiences = vec![
            ctx.tenant.issuer.endpoint("/oauth/token"),
            ctx.tenant.issuer.as_str().to_owned(),
        ];
        let replay_scope = format!("saml2-bearer:{}", ctx.tenant.id.as_uuid());

        let verified = verifier
            .verify_saml_bearer_assertion(&xml, &trusted_certs, &expected_audiences, &replay_scope)
            .await?;

        issue_assertion_token(&self.keys, &self.signer, &ctx, &verified.subject).await
    }
}

async fn issue_assertion_token(
    keys: &KeyManagerService,
    signer: &Arc<dyn TokenSigner>,
    ctx: &TokenRequestContext,
    sub: &str,
) -> Result<TokenResponse, DomainError> {
    let scope_str = match &ctx.requested_scopes {
        Some(req) => {
            for s in req.iter() {
                if !ctx.client.allowed_scopes.contains(s) {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidScope,
                        description: format!("scope '{s}' is not allowed for client"),
                    });
                }
            }
            ScopeSet::to_space_delimited(req)
        }
        None => ScopeSet::to_space_delimited(&ctx.client.allowed_scopes),
    };

    let signing_key = keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
    let now = Utc::now().timestamp();
    let ttl = ctx.tenant.settings.access_token_ttl_secs;
    let exp = now.saturating_add(i64::try_from(ttl).unwrap_or(900));

    let mut claims = serde_json::json!({
        "iss": ctx.tenant.issuer.as_str(),
        "sub": sub,
        "aud": resolve_aud_claim(&ctx.tenant, &ctx.resources),
        "iat": now,
        "exp": exp,
        "jti": Uuid::new_v4().to_string(),
        "client_id": ctx.client.id.as_str(),
        "tenant_id": ctx.tenant.id.as_uuid().to_string(),
        "tenant_slug": ctx.tenant.slug.as_str(),
        "scope": scope_str,
    });
    let token_type = apply_dpop_binding(&mut claims, ctx.dpop_jkt.as_deref());
    let access_token = signer.sign_jwt(&signing_key, &claims).await?;

    Ok(TokenResponse {
        access_token,
        token_type,
        expires_in: ttl,
        scope: (!scope_str.is_empty()).then_some(scope_str),
        refresh_token: None,
        id_token: None,
        issued_token_type: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use chrono::{DateTime, Duration};
    use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::ports::federation::VerifiedSamlBearerAssertion;
    use rciam_domain::ports::repositories::KeyRepository;
    use rciam_domain::values::ids::{ClientId, KeyId, TenantId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    struct StubKeys;
    #[async_trait]
    impl KeyRepository for StubKeys {
        async fn list_valid(&self, _tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active(&self, _tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Option<SigningKey>, DomainError> {
            Ok(None)
        }
        async fn save(&self, _key: &SigningKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate(
            &self,
            _tenant_id: TenantId,
            _key_id: &KeyId,
            _retires_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn update_status(
            &self,
            _tenant_id: TenantId,
            _key_id: &KeyId,
            _status: KeyStatus,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_valid_encryption_keys(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active_encryption_keys(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active_encryption_key(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Option<EncryptionKey>, DomainError> {
            Ok(None)
        }
        async fn save_encryption_key(&self, _key: &EncryptionKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate_encryption_key(
            &self,
            _tenant_id: TenantId,
            _key_id: &KeyId,
            _retires_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    struct StubSigner;
    #[async_trait]
    impl TokenSigner for StubSigner {
        async fn generate_signing_key(
            &self,
            tenant_id: TenantId,
            key_id: KeyId,
            algorithm: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            Ok(SigningKey {
                id: key_id,
                tenant_id,
                algorithm,
                status: KeyStatus::Active,
                public_jwk: serde_json::json!({}),
                private_pkcs8_pem: secrecy::SecretString::from("pem"),
                created_at: Utc::now(),
                retires_at: None,
            })
        }
        async fn generate_encryption_key(
            &self,
            _tenant_id: TenantId,
            _key_id: KeyId,
            _algorithm: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn sign_jwt(
            &self,
            _key: &SigningKey,
            claims: &serde_json::Value,
        ) -> Result<String, DomainError> {
            Ok(format!("tok:{}", claims["sub"].as_str().unwrap_or("")))
        }
        async fn encrypt_jwe(
            &self,
            _recipient_jwk: &serde_json::Value,
            _plaintext: &[u8],
            _cty: Option<&str>,
        ) -> Result<String, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn decrypt_jwe(
            &self,
            _keys: &[EncryptionKey],
            _jwe: &str,
        ) -> Result<Vec<u8>, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_private_key_jwt(
            &self,
            _jwks: &serde_json::Value,
            _assertion: &str,
            _expected_client_id: &ClientId,
            _expected_audiences: &[String],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn verify_bearer_jwt(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
            _expected_issuer: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_jwt_assertion(
            &self,
            _jwks: &[serde_json::Value],
            _assertion: &str,
            _expected_audience: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_exchange_subject_token(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
            _expected_issuer: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_software_statement(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_dpop_proof(
            &self,
            _proof_jwt: &str,
            _expected_htm: &str,
            _expected_htu: &str,
            _expected_ath: Option<&str>,
            _allowed_algs: &[String],
            _max_age_secs: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        fn sha256_hex(&self, _input: &str) -> String {
            String::new()
        }
        fn sha256_base64url(&self, _input: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _verifier: &CodeVerifier, _challenge: &PkceChallenge) -> bool {
            false
        }
    }

    struct RecordingVerifier {
        seen_certs: Mutex<Vec<String>>,
        allow: bool,
    }

    #[async_trait]
    impl SamlAssertionVerifier for RecordingVerifier {
        async fn verify_saml_bearer_assertion(
            &self,
            _xml: &str,
            trusted_certificates: &[TrustedSamlCertificate],
            _expected_audiences: &[String],
            _replay_scope: &str,
        ) -> Result<VerifiedSamlBearerAssertion, DomainError> {
            let mut guard = self.seen_certs.lock().unwrap();
            *guard = trusted_certificates
                .iter()
                .map(|c| c.certificate_pem.clone())
                .collect();
            if self.allow {
                Ok(VerifiedSamlBearerAssertion {
                    assertion_id: "_a1".into(),
                    issuer: "https://idp.example.com".into(),
                    subject: "alice@example.com".into(),
                    not_on_or_after: Utc::now() + Duration::minutes(5),
                })
            } else {
                Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "invalid signature".into(),
                })
            }
        }
    }

    fn sample_ctx(
        client_jwks: Option<serde_json::Value>,
        assertion_xml: &str,
    ) -> TokenRequestContext {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let mut grants = BTreeSet::new();
        grants.insert(GrantType::Saml2Bearer);
        let scopes = ScopeSet::parse_space_delimited("openid").unwrap();
        let client = Client {
            id: ClientId::parse("c1").unwrap(),
            tenant_id: tenant.id,
            name: "C1".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: None,
            jwks: client_jwks,
            jwks_uri: None,
            redirect_uris: vec![],
            allowed_grants: grants,
            allowed_scopes: scopes,
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        TokenRequestContext {
            tenant,
            client,
            requested_scopes: None,
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: None,
            device_code: None,
            subject_token: None,
            subject_token_type: None,
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: vec![],
            resource_ttl_secs: None,
            resource_token_contract: None,
            assertion: Some(URL_SAFE_NO_PAD.encode(assertion_xml.as_bytes())),
            dpop_jkt: None,
        }
    }

    #[tokio::test]
    async fn saml2_bearer_fails_closed_without_verifier_or_trusted_certs_and_succeeds_when_verified()
     {
        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let keys = KeyManagerService::new(Arc::new(StubKeys), signer.clone());

        // 1. Fails closed when no verifier is configured
        let unconfigured = Saml2BearerGrantHandler::new(keys.clone(), signer.clone());
        let err = unconfigured
            .handle(sample_ctx(None, "<saml:Assertion/>"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                ..
            }
        ));

        // 2. Fails closed when verifier is configured but no trusted certs exist
        let verifier = Arc::new(RecordingVerifier {
            seen_certs: Mutex::new(Vec::new()),
            allow: true,
        });
        let handler = Saml2BearerGrantHandler::new(keys.clone(), signer.clone())
            .with_saml_verifier(verifier.clone());
        let err = handler
            .handle(sample_ctx(None, "<saml:Assertion/>"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                ..
            }
        ));

        // 3. Uses client jwks x5c leaf cert and issues token when verifier accepts
        let jwks = serde_json::json!({
            "keys": [{ "kty": "RSA", "x5c": ["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"] }]
        });
        let resp = handler
            .handle(sample_ctx(Some(jwks), "<saml:Assertion/>"))
            .await
            .unwrap();
        assert_eq!(resp.access_token, "tok:alice@example.com");
        assert_eq!(
            *verifier.seen_certs.lock().unwrap(),
            vec!["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A".to_owned()]
        );

        // 4. Fails closed when verifier rejects signature
        let rejecting = Arc::new(RecordingVerifier {
            seen_certs: Mutex::new(Vec::new()),
            allow: false,
        });
        let reject_handler =
            Saml2BearerGrantHandler::new(keys, signer).with_saml_verifier(rejecting);
        let jwks2 = serde_json::json!({
            "keys": [{ "kty": "RSA", "x5c": ["CERTDATA"] }]
        });
        assert!(
            reject_handler
                .handle(sample_ctx(Some(jwks2), "<saml:Assertion/>"))
                .await
                .is_err()
        );
    }
}
