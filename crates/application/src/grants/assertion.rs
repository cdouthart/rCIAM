use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::federation::FederationProtocol;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::federation::{SamlAssertionVerifier, TrustedSamlCertificate};
use rciam_domain::ports::repositories::{FederationRepository, TokenRepository};
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding, apply_token_contract,
    resolve_aud_claim,
};
use crate::keys::KeyManagerService;

/// `urn:ietf:params:oauth:grant-type:jwt-bearer` handler (RFC 7523).
#[derive(Clone)]
pub struct JwtBearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    tokens: Option<Arc<dyn TokenRepository>>,
    contracts: Option<TokenContractService>,
}

impl JwtBearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            tokens: None,
            contracts: None,
        }
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenRepository>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_token_contracts(mut self, contracts: TokenContractService) -> Self {
        self.contracts = Some(contracts);
        self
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
        let expected_audience = ctx.tenant.issuer.endpoint("/oauth/token");

        let client_keys: Vec<serde_json::Value> = ctx
            .client
            .jwks
            .as_ref()
            .and_then(|j| j.get("keys"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let claims = if !client_keys.is_empty() {
            let client_issuers = vec![ctx.client.id.as_str().to_owned()];
            match self
                .signer
                .verify_jwt_assertion_with_issuers(
                    &client_keys,
                    assertion,
                    &expected_audience,
                    &client_issuers,
                )
                .await
            {
                Ok(claims) => claims,
                Err(client_err) => {
                    let tenant_keys = self.keys.jwks_document(ctx.tenant.id).await?.keys;
                    if tenant_keys.is_empty() {
                        return Err(client_err);
                    }
                    let tenant_issuers = vec![ctx.tenant.issuer.as_str().to_owned()];
                    self.signer
                        .verify_jwt_assertion_with_issuers(
                            &tenant_keys,
                            assertion,
                            &expected_audience,
                            &tenant_issuers,
                        )
                        .await?
                }
            }
        } else {
            let tenant_keys = self.keys.jwks_document(ctx.tenant.id).await?.keys;
            let tenant_issuers = vec![ctx.tenant.issuer.as_str().to_owned()];
            self.signer
                .verify_jwt_assertion_with_issuers(
                    &tenant_keys,
                    assertion,
                    &expected_audience,
                    &tenant_issuers,
                )
                .await?
        };

        let jti = claims
            .get("jti")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion missing non-empty jti claim".into(),
            })?
            .to_owned();

        let now_ts = Utc::now().timestamp();
        let exp_ts = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion missing integer exp claim".into(),
            })?;
        if exp_ts > now_ts.saturating_add(360) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion exp exceeds maximum lifetime of 300 seconds".into(),
            });
        }
        if let Some(iat_val) = claims.get("iat") {
            let iat_ts = iat_val.as_i64().ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion iat claim must be an integer".into(),
            })?;
            if iat_ts > now_ts.saturating_add(60) || exp_ts.saturating_sub(iat_ts) > 300 {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "assertion iat/lifetime is invalid or exceeds 300 seconds".into(),
                });
            }
        }

        if let Some(tokens) = &self.tokens {
            let expires_at = DateTime::from_timestamp(exp_ts.saturating_add(60), 0)
                .unwrap_or_else(|| Utc::now() + Duration::seconds(360));
            let iss = claims
                .get("iss")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ctx.client.id.as_str());
            let scope_key = format!("jwt_bearer:{iss}");
            let fresh = tokens
                .consume_assertion_jti(ctx.tenant.id, &scope_key, &jti, expires_at)
                .await?;
            if !fresh {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "JWT assertion jti replay detected".into(),
                });
            }
        }

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion missing sub claim".into(),
            })?;

        issue_assertion_token(
            &self.keys,
            &self.signer,
            self.contracts.as_ref(),
            GrantType::JwtBearer,
            &ctx,
            sub,
        )
        .await
    }
}

/// `urn:ietf:params:oauth:grant-type:saml2-bearer` handler (RFC 7522).
#[derive(Clone)]
pub struct Saml2BearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    saml_verifier: Option<Arc<dyn SamlAssertionVerifier>>,
    federation_repo: Option<Arc<dyn FederationRepository>>,
    contracts: Option<TokenContractService>,
}

impl Saml2BearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            saml_verifier: None,
            federation_repo: None,
            contracts: None,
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

    #[must_use]
    pub fn with_token_contracts(mut self, contracts: TokenContractService) -> Self {
        self.contracts = Some(contracts);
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

        issue_assertion_token(
            &self.keys,
            &self.signer,
            self.contracts.as_ref(),
            GrantType::Saml2Bearer,
            &ctx,
            &verified.subject,
        )
        .await
    }
}

async fn issue_assertion_token(
    keys: &KeyManagerService,
    signer: &Arc<dyn TokenSigner>,
    contracts: Option<&TokenContractService>,
    grant_type: GrantType,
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
    let access_ttl = ctx
        .resource_ttl_secs
        .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
    let exp = now.saturating_add(i64::try_from(access_ttl).unwrap_or(900));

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
    let scope_list: Vec<String> = scope_str.split_whitespace().map(str::to_owned).collect();
    apply_token_contract(
        contracts,
        &ctx.tenant,
        &ctx.client,
        ctx.resource_token_contract.as_ref(),
        grant_type,
        &scope_list,
        None,
        &[],
        &mut claims,
        None,
    )
    .await?;
    let token_type = apply_dpop_binding(&mut claims, ctx.dpop_jkt.as_deref());
    let access_token = signer.sign_jwt(&signing_key, &claims).await?;

    Ok(TokenResponse {
        access_token,
        token_type,
        expires_in: access_ttl,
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
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: grants,
            allowed_scopes: scopes,
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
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

    struct KeysetAwareSigner {
        client_kid: String,
        tenant_kid: String,
        iat_offset: i64,
        exp_offset: i64,
    }

    #[async_trait]
    impl TokenSigner for KeysetAwareSigner {
        async fn generate_signing_key(
            &self,
            tenant_id: TenantId,
            key_id: KeyId,
            algorithm: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            StubSigner
                .generate_signing_key(tenant_id, key_id, algorithm)
                .await
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            key: &SigningKey,
            claims: &serde_json::Value,
        ) -> Result<String, DomainError> {
            StubSigner.sign_jwt(key, claims).await
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            unreachable!()
        }
        async fn verify_private_key_jwt(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_jwt_assertion_with_issuers(
            &self,
            jwks: &[serde_json::Value],
            assertion: &str,
            _expected_audience: &str,
            expected_issuers: &[String],
        ) -> Result<serde_json::Value, DomainError> {
            // Format: "<kid>|<iss>|<jti>"
            let mut parts = assertion.split('|');
            let kid = parts.next().unwrap_or("");
            let iss = parts.next().unwrap_or("");
            let jti = parts.next().unwrap_or("");
            let has_key = jwks
                .iter()
                .any(|j| j.get("kid").and_then(|v| v.as_str()) == Some(kid));
            if !has_key || !expected_issuers.iter().any(|e| e == iss) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "keyset/issuer mismatch".into(),
                });
            }
            let _ = (&self.client_kid, &self.tenant_kid);
            let now = Utc::now().timestamp();
            Ok(serde_json::json!({
                "iss": iss,
                "sub": "alice",
                "jti": jti,
                "iat": now + self.iat_offset,
                "exp": now + self.exp_offset,
            }))
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unreachable!()
        }
        fn sha256_hex(&self, input: &str) -> String {
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct InMemoryAssertionTokens {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl rciam_domain::ports::repositories::TokenRepository for InMemoryAssertionTokens {
        async fn save_auth_code(
            &self,
            _: &rciam_domain::models::token::AuthorizationCode,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_auth_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::AuthorizationCode>, DomainError> {
            Ok(None)
        }
        async fn save_refresh_token(
            &self,
            _: &rciam_domain::models::token::RefreshTokenRecord,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::RefreshTokenRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_refresh_token(
            &self,
            _: TenantId,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn revoke_refresh_token_family(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_session(
            &self,
            _: TenantId,
            _: rciam_domain::values::ids::SessionId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_user(
            &self,
            _: TenantId,
            _: rciam_domain::values::ids::UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_device_code(
            &self,
            _: &rciam_domain::models::token::DeviceCodeRecord,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_device_code_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn find_device_code_by_user_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_approved_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<Option<rciam_domain::models::token::DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn authorize_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: Option<rciam_domain::values::ids::UserId>,
            _: Option<rciam_domain::values::ids::SessionId>,
            _: bool,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn consume_dpop_jti(
            &self,
            _: TenantId,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn consume_assertion_jti(
            &self,
            _: TenantId,
            scope_key: &str,
            jti: &str,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.seen.lock().unwrap();
            let k = format!("{scope_key}:{jti}");
            if guard.contains(&k) {
                return Ok(false);
            }
            guard.push(k);
            Ok(true)
        }
        async fn save_par(
            &self,
            _: &rciam_domain::models::token::PushedAuthorizationRequest,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::PushedAuthorizationRequest>, DomainError>
        {
            Ok(None)
        }
        async fn consume_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::token::PushedAuthorizationRequest>, DomainError>
        {
            Ok(None)
        }
    }

    struct OneKeyRepo(SigningKey);
    #[async_trait]
    impl KeyRepository for OneKeyRepo {
        async fn list_valid(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn list_active(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn get_active(&self, _: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(Some(self.0.clone()))
        }
        async fn save(&self, _: &SigningKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate(
            &self,
            _: TenantId,
            _: &KeyId,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn update_status(
            &self,
            _: TenantId,
            _: &KeyId,
            _: KeyStatus,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_valid_encryption_keys(
            &self,
            _: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active_encryption_keys(
            &self,
            _: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active_encryption_key(
            &self,
            _: TenantId,
        ) -> Result<Option<EncryptionKey>, DomainError> {
            Ok(None)
        }
        async fn save_encryption_key(&self, _: &EncryptionKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate_encryption_key(
            &self,
            _: TenantId,
            _: &KeyId,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn jwt_bearer_isolates_keyset_issuers_and_blocks_jti_replay() {
        let mut base_ctx = sample_ctx(
            Some(serde_json::json!({ "keys": [{ "kid": "client-k1" }] })),
            "",
        );
        let tenant_key = SigningKey {
            id: KeyId::parse("tenant-k1").unwrap(),
            tenant_id: base_ctx.tenant.id,
            algorithm: SigningAlgorithm::EdDSA,
            status: KeyStatus::Active,
            public_jwk: serde_json::json!({ "kid": "tenant-k1" }),
            private_pkcs8_pem: secrecy::SecretString::from("pem"),
            created_at: Utc::now(),
            retires_at: None,
        };
        let signer: Arc<dyn TokenSigner> = Arc::new(KeysetAwareSigner {
            client_kid: "client-k1".into(),
            tenant_kid: "tenant-k1".into(),
            iat_offset: 0,
            exp_offset: 120,
        });
        let keys = KeyManagerService::new(Arc::new(OneKeyRepo(tenant_key)), signer.clone());
        let tokens = Arc::new(InMemoryAssertionTokens {
            seen: Mutex::new(Vec::new()),
        });
        let handler = JwtBearerGrantHandler::new(keys.clone(), signer).with_tokens(tokens.clone());

        // Cross-keyset issuer spoofing: client key asserting tenant issuer must fail
        base_ctx.assertion = Some(format!(
            "client-k1|{}|jti-spoof",
            base_ctx.tenant.issuer.as_str()
        ));
        assert!(handler.handle(base_ctx.clone()).await.is_err());

        // Tenant key asserting client_id issuer must fail
        base_ctx.assertion = Some("tenant-k1|c1|jti-spoof2".into());
        assert!(handler.handle(base_ctx.clone()).await.is_err());

        // Client key asserting client_id succeeds once, then replay is rejected
        base_ctx.assertion = Some("client-k1|c1|jti-good-1".into());
        let resp = handler.handle(base_ctx.clone()).await.unwrap();
        assert_eq!(resp.access_token, "tok:alice");
        assert!(handler.handle(base_ctx.clone()).await.is_err());

        // Tenant key asserting tenant.issuer succeeds
        base_ctx.assertion = Some(format!(
            "tenant-k1|{}|jti-good-2",
            base_ctx.tenant.issuer.as_str()
        ));
        let resp2 = handler.handle(base_ctx).await.unwrap();
        assert_eq!(resp2.access_token, "tok:alice");

        // Excessive lifetime (>300s) rejected
        let long_signer: Arc<dyn TokenSigner> = Arc::new(KeysetAwareSigner {
            client_kid: "client-k1".into(),
            tenant_kid: "tenant-k1".into(),
            iat_offset: 0,
            exp_offset: 500,
        });
        let long_handler = JwtBearerGrantHandler::new(keys, long_signer).with_tokens(tokens);
        let mut long_ctx = sample_ctx(
            Some(serde_json::json!({ "keys": [{ "kid": "client-k1" }] })),
            "",
        );
        long_ctx.assertion = Some("client-k1|c1|jti-long".into());
        assert!(long_handler.handle(long_ctx).await.is_err());
    }

    #[tokio::test]
    async fn assertion_grants_honor_resource_ttl_secs_and_resource_token_contract() {
        use rciam_domain::models::token_contract::{
            ClaimSource, ClaimType, ContractClaimRule, ContractRef, TokenContract, TokenTarget,
        };
        use rciam_domain::ports::repositories::TokenContractRepository;

        struct StubContractRepo(TokenContract);
        #[async_trait]
        impl TokenContractRepository for StubContractRepo {
            async fn find_by_slug(
                &self,
                tid: Option<TenantId>,
                slug: &str,
            ) -> Result<Option<TokenContract>, DomainError> {
                Ok((self.0.tenant_id == tid && self.0.slug == slug).then(|| self.0.clone()))
            }
            async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError> {
                Ok(vec![])
            }
            async fn list_for_tenant(
                &self,
                _: TenantId,
            ) -> Result<Vec<TokenContract>, DomainError> {
                Ok(vec![self.0.clone()])
            }
            async fn upsert(&self, c: &TokenContract) -> Result<TokenContract, DomainError> {
                Ok(c.clone())
            }
            async fn delete(&self, _: Option<TenantId>, _: &str) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        struct ClaimCapturingSigner {
            last_claims: Mutex<Option<serde_json::Value>>,
        }
        #[async_trait]
        impl TokenSigner for ClaimCapturingSigner {
            async fn generate_signing_key(
                &self,
                tid: TenantId,
                kid: KeyId,
                alg: SigningAlgorithm,
            ) -> Result<SigningKey, DomainError> {
                StubSigner.generate_signing_key(tid, kid, alg).await
            }
            async fn generate_encryption_key(
                &self,
                _: TenantId,
                _: KeyId,
                _: EncryptionAlgorithm,
            ) -> Result<EncryptionKey, DomainError> {
                unreachable!()
            }
            async fn sign_jwt(
                &self,
                _: &SigningKey,
                claims: &serde_json::Value,
            ) -> Result<String, DomainError> {
                *self.last_claims.lock().unwrap() = Some(claims.clone());
                Ok("signed-assertion-tok".into())
            }
            async fn encrypt_jwe(
                &self,
                _: &serde_json::Value,
                _: &[u8],
                _: Option<&str>,
            ) -> Result<String, DomainError> {
                unreachable!()
            }
            async fn decrypt_jwe(
                &self,
                _: &[EncryptionKey],
                _: &str,
            ) -> Result<Vec<u8>, DomainError> {
                unreachable!()
            }
            async fn verify_private_key_jwt(
                &self,
                _: &serde_json::Value,
                _: &str,
                _: &ClientId,
                _: &[String],
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn verify_bearer_jwt(
                &self,
                _: &[serde_json::Value],
                _: &str,
                _: &str,
            ) -> Result<serde_json::Value, DomainError> {
                unreachable!()
            }
            async fn verify_jwt_assertion(
                &self,
                _: &[serde_json::Value],
                _: &str,
                _: &str,
            ) -> Result<serde_json::Value, DomainError> {
                Ok(serde_json::json!({
                    "iss": "c1",
                    "sub": "svc-user",
                    "jti": "jti-1",
                    "iat": Utc::now().timestamp(),
                    "exp": Utc::now().timestamp() + 60,
                }))
            }
            async fn verify_exchange_subject_token(
                &self,
                _: &[serde_json::Value],
                _: &str,
                _: &str,
            ) -> Result<serde_json::Value, DomainError> {
                unreachable!()
            }
            async fn verify_software_statement(
                &self,
                _: &[serde_json::Value],
                _: &str,
            ) -> Result<serde_json::Value, DomainError> {
                unreachable!()
            }
            async fn verify_dpop_proof(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: Option<&str>,
                _: &[String],
                _: u64,
            ) -> Result<DpopProofClaims, DomainError> {
                unreachable!()
            }
            fn sha256_hex(&self, input: &str) -> String {
                input.to_owned()
            }
            fn sha256_base64url(&self, _: &str) -> String {
                String::new()
            }
            fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
                false
            }
        }

        let jwks = serde_json::json!({
            "keys": [{ "kty": "RSA", "kid": "k1", "x5c": ["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"] }]
        });
        let mut ctx = sample_ctx(Some(jwks), "<saml:Assertion/>");
        let now = Utc::now();
        let contract = TokenContract {
            id: Uuid::new_v4(),
            tenant_id: Some(ctx.tenant.id),
            slug: "assertion-res-contract".into(),
            display_name: "Assertion Resource".into(),
            extends: None,
            claims: vec![ContractClaimRule {
                name: "resource_role".into(),
                target: TokenTarget::AccessToken,
                claim_type: ClaimType::String,
                required: true,
                required_scope: None,
                source: ClaimSource::Static(serde_json::json!("billing-reader")),
            }],
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let contracts = TokenContractService::new(Arc::new(StubContractRepo(contract)));
        ctx.resources = vec!["https://billing.example.com".into()];
        ctx.resource_ttl_secs = Some(240);
        ctx.resource_token_contract = Some(ContractRef::tenant("assertion-res-contract"));

        let signer = Arc::new(ClaimCapturingSigner {
            last_claims: Mutex::new(None),
        });
        let signer_dyn: Arc<dyn TokenSigner> = signer.clone();
        let keys = KeyManagerService::new(Arc::new(StubKeys), signer_dyn.clone());

        // 1. SAML2 Bearer honors resource_ttl_secs & resource_token_contract
        let saml_handler = Saml2BearerGrantHandler::new(keys.clone(), signer_dyn.clone())
            .with_saml_verifier(Arc::new(RecordingVerifier {
                seen_certs: Mutex::new(Vec::new()),
                allow: true,
            }))
            .with_token_contracts(contracts.clone());
        let saml_resp = saml_handler.handle(ctx.clone()).await.unwrap();
        assert_eq!(saml_resp.expires_in, 240);
        let saml_claims = signer.last_claims.lock().unwrap().clone().unwrap();
        assert_eq!(saml_claims["resource_role"], "billing-reader");
        assert_eq!(saml_claims["aud"], "https://billing.example.com");

        // 2. JWT Bearer honors resource_ttl_secs & resource_token_contract
        ctx.resource_ttl_secs = Some(150);
        let jwt_handler =
            JwtBearerGrantHandler::new(keys, signer_dyn).with_token_contracts(contracts);
        let jwt_resp = jwt_handler.handle(ctx).await.unwrap();
        assert_eq!(jwt_resp.expires_in, 150);
        let jwt_claims = signer.last_claims.lock().unwrap().clone().unwrap();
        assert_eq!(jwt_claims["resource_role"], "billing-reader");
    }
}
