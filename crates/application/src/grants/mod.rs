pub mod assertion;
pub mod authorization_code;
pub mod client_credentials;
pub mod device_code;
pub mod refresh_token;
pub mod token_exchange;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use secrecy::SecretString;
use serde::Serialize;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token_contract::ContractRef;
use rciam_domain::models::user::User;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CimdResolver, ClientRepository, ResourceRepository, TokenRepository,
};
use rciam_domain::values::ids::ClientId;
use rciam_domain::values::oauth::{CodeVerifier, GrantType, ScopeSet};
use rciam_domain::values::web::RedirectUri;

const JWT_BEARER_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

use crate::contracts::TokenContractService;
use crate::hooks::HookPipeline;
use crate::resources::ResourcePolicyService;

/// Normalized input to `/oauth/token` after inbound parsing.
#[derive(Debug, Clone)]
pub struct TokenRequestInput {
    pub grant_type: GrantType,
    pub client_id: Option<ClientId>,
    pub client_secret: Option<SecretString>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub scope: Option<ScopeSet>,
    pub code: Option<String>,
    pub redirect_uri: Option<RedirectUri>,
    pub code_verifier: Option<CodeVerifier>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub audience: Option<String>,
    pub resources: Vec<String>,
    pub assertion: Option<String>,
    pub dpop_proof: Option<String>,
    pub http_method: Option<String>,
    pub http_uri: Option<String>,
}

/// Authenticated execution context passed to a `GrantHandler`.
#[derive(Debug, Clone)]
pub struct TokenRequestContext {
    pub tenant: Tenant,
    pub client: Client,
    pub requested_scopes: Option<ScopeSet>,
    pub code: Option<String>,
    pub redirect_uri: Option<RedirectUri>,
    pub code_verifier: Option<CodeVerifier>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub audience: Option<String>,
    pub resources: Vec<String>,
    pub resource_ttl_secs: Option<u64>,
    pub resource_token_contract: Option<ContractRef>,
    pub assertion: Option<String>,
    pub dpop_jkt: Option<String>,
}

/// Standard RFC 6749 Section 5.1 token response.
#[derive(Debug, Clone, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<&'static str>,
}

/// Extensible OAuth 2.0 grant handler port.
#[async_trait]
pub trait GrantHandler: Send + Sync {
    fn grant_type(&self) -> GrantType;
    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError>;
}

/// Registry mapping `GrantType` -> `Arc<dyn GrantHandler>`.
#[derive(Clone, Default)]
pub struct GrantRegistry {
    handlers: HashMap<GrantType, Arc<dyn GrantHandler>>,
}

impl GrantRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, handler: Arc<dyn GrantHandler>) {
        self.handlers.insert(handler.grant_type(), handler);
    }

    #[must_use]
    pub fn get(&self, grant_type: &GrantType) -> Option<&Arc<dyn GrantHandler>> {
        self.handlers.get(grant_type)
    }
}

/// Orchestrates client authentication, policy checks, and `GrantHandler` dispatch.
#[derive(Clone)]
pub struct TokenService {
    clients: Arc<dyn ClientRepository>,
    cimd: Arc<dyn CimdResolver>,
    tokens: Arc<dyn TokenRepository>,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    registry: GrantRegistry,
    resource_policy: ResourcePolicyService,
}

impl TokenService {
    #[must_use]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        cimd: Arc<dyn CimdResolver>,
        tokens: Arc<dyn TokenRepository>,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
        registry: GrantRegistry,
    ) -> Self {
        Self {
            clients,
            cimd,
            tokens,
            signer,
            hasher,
            registry,
            resource_policy: ResourcePolicyService::without_repo(),
        }
    }

    #[must_use]
    pub fn with_resources(mut self, repo: Arc<dyn ResourceRepository>) -> Self {
        self.resource_policy = ResourcePolicyService::new(repo);
        self
    }

    pub async fn exchange_token(
        &self,
        tenant: Tenant,
        input: TokenRequestInput,
    ) -> Result<TokenResponse, DomainError> {
        if !tenant.settings.allowed_grants.contains(&input.grant_type) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnsupportedGrantType,
                description: format!(
                    "grant_type '{}' is not enabled for tenant",
                    input.grant_type
                ),
            });
        }

        let client_id = input.client_id.clone().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "client_id is required".into(),
        })?;

        let client = match self.clients.find(tenant.id, &client_id).await? {
            Some(c) => c,
            None if client_id.is_cimd() => self.cimd.resolve(&tenant, &client_id).await?,
            None => {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "unknown client".into(),
                });
            }
        };

        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }

        self.authenticate_client(&tenant, &client, &input).await?;

        if !client.allowed_grants.contains(&input.grant_type) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: format!("client is not authorized for grant '{}'", input.grant_type),
            });
        }

        let dpop_jkt = self
            .verify_dpop_for_token_request(&tenant, &client, &input)
            .await?;
        let validated_resources = self
            .resource_policy
            .validate_request(
                &tenant,
                &client,
                Some(input.grant_type.clone()),
                input.scope.as_ref(),
                &input.resources,
            )
            .await?;

        let handler = self
            .registry
            .get(&input.grant_type)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::UnsupportedGrantType,
                description: format!("unsupported grant_type '{}'", input.grant_type),
            })?;

        handler
            .handle(TokenRequestContext {
                tenant,
                client,
                requested_scopes: input.scope,
                code: input.code,
                redirect_uri: input.redirect_uri,
                code_verifier: input.code_verifier,
                refresh_token: input.refresh_token,
                device_code: input.device_code,
                subject_token: input.subject_token,
                subject_token_type: input.subject_token_type,
                actor_token: input.actor_token,
                actor_token_type: input.actor_token_type,
                audience: input.audience,
                resources: validated_resources.identifiers,
                resource_ttl_secs: validated_resources.min_ttl_secs,
                resource_token_contract: validated_resources.token_contract,
                assertion: input.assertion,
                dpop_jkt,
            })
            .await
    }

    /// Computes a deterministic time-bucketed `DPoP-Nonce` for `tenant`.
    #[must_use]
    pub fn dpop_nonce_for_tenant(&self, tenant: &Tenant) -> String {
        let bucket = Utc::now().timestamp() / 300;
        self.dpop_nonce_for_bucket(tenant, bucket)
    }

    fn dpop_nonce_for_bucket(&self, tenant: &Tenant, bucket: i64) -> String {
        let raw = format!("dpop-nonce:{}:{bucket}", tenant.id.as_uuid());
        self.signer.sha256_hex(&raw)
    }

    async fn verify_dpop_for_token_request(
        &self,
        tenant: &Tenant,
        client: &Client,
        input: &TokenRequestInput,
    ) -> Result<Option<String>, DomainError> {
        let policy = &tenant.settings.dpop;
        let requires_dpop = client.dpop_bound_access_tokens
            || (client.kind == ClientKind::Public && policy.require_dpop_for_public_clients);

        let Some(proof) = input.dpop_proof.as_deref() else {
            if requires_dpop {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidDpopProof,
                    description: "DPoP proof header is required".into(),
                });
            }
            return Ok(None);
        };

        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "DPoP is disabled for this tenant".into(),
            });
        }

        let htm = input.http_method.as_deref().unwrap_or("POST");
        let fallback_htu = tenant.issuer.endpoint("/oauth/token");
        let htu = input.http_uri.as_deref().unwrap_or(&fallback_htu);
        let claims = self
            .signer
            .verify_dpop_proof(
                proof,
                htm,
                htu,
                None,
                &policy.allowed_algs,
                policy.proof_max_age_secs,
            )
            .await?;

        if policy.require_nonce {
            let bucket = Utc::now().timestamp() / 300;
            let expected_cur = self.dpop_nonce_for_bucket(tenant, bucket);
            let expected_prev = self.dpop_nonce_for_bucket(tenant, bucket - 1);
            let nonce_ok = claims
                .nonce
                .as_deref()
                .is_some_and(|n| n == expected_cur || n == expected_prev);
            if !nonce_ok {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::UseDpopNonce,
                    description: "DPoP nonce is missing or expired".into(),
                });
            }
        }

        let ttl = i64::try_from(policy.proof_max_age_secs)
            .unwrap_or(60)
            .saturating_add(60);
        let fresh = self
            .tokens
            .consume_dpop_jti(tenant.id, &claims.jti, Utc::now() + Duration::seconds(ttl))
            .await?;
        if !fresh {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof jti replay detected".into(),
            });
        }

        Ok(Some(claims.jkt))
    }

    /// Revokes a refresh token by raw token value (RFC 7009).
    pub async fn revoke_token(&self, tenant: &Tenant, raw_token: &str) -> Result<(), DomainError> {
        let token_hash = self.signer.sha256_hex(raw_token);
        self.tokens
            .revoke_refresh_token_by_hash(tenant.id, &token_hash)
            .await
    }

    async fn authenticate_client(
        &self,
        tenant: &Tenant,
        client: &Client,
        input: &TokenRequestInput,
    ) -> Result<(), DomainError> {
        match client.auth_method {
            ClientAuthMethod::None => {
                if client.kind != ClientKind::Public {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "confidential client requires authentication".into(),
                    });
                }
                Ok(())
            }
            ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
                let provided = input
                    .client_secret
                    .as_ref()
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "client_secret is required".into(),
                    })?;
                let stored_hash =
                    client
                        .secret_hash
                        .as_ref()
                        .ok_or_else(|| DomainError::OAuth {
                            code: OAuthErrorCode::InvalidClient,
                            description: "client has no configured secret".into(),
                        })?;
                if !self.hasher.verify_secret(provided, stored_hash).await? {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "invalid client credentials".into(),
                    });
                }
                Ok(())
            }
            ClientAuthMethod::PrivateKeyJwt => {
                if input.client_assertion_type.as_deref() != Some(JWT_BEARER_ASSERTION_TYPE) {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "invalid or missing client_assertion_type".into(),
                    });
                }
                let assertion =
                    input
                        .client_assertion
                        .as_deref()
                        .ok_or_else(|| DomainError::OAuth {
                            code: OAuthErrorCode::InvalidClient,
                            description: "client_assertion is required".into(),
                        })?;
                let jwks = client.jwks.as_ref().ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client has no registered JWKS for private_key_jwt".into(),
                })?;
                let audiences = vec![
                    tenant.issuer.endpoint("/oauth/token"),
                    tenant.issuer.as_str().to_owned(),
                ];
                self.signer
                    .verify_private_key_jwt(jwks, assertion, &client.id, &audiences)
                    .await
            }
        }
    }
}

/// Downscopes requested `resources` against previously granted `granted_resources`
/// (RFC 8707 §2-3).
pub fn downscope_resources(
    requested: &[String],
    granted: &[String],
) -> Result<Vec<String>, DomainError> {
    if requested.is_empty() {
        return Ok(granted.to_vec());
    }
    if granted.is_empty() {
        return Ok(requested.to_vec());
    }
    for r in requested {
        if !granted.iter().any(|g| g == r) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidTarget,
                description: format!("resource '{r}' was not granted during authorization"),
            });
        }
    }
    Ok(requested.to_vec())
}

/// Builds the JWT `aud` claim from RFC 8707 `resources`, defaulting to the tenant issuer.
#[must_use]
pub fn resolve_aud_claim(tenant: &Tenant, resources: &[String]) -> serde_json::Value {
    match resources {
        [] => serde_json::Value::String(tenant.issuer.as_str().to_owned()),
        [single] => serde_json::Value::String(single.clone()),
        many => serde_json::json!(many),
    }
}

/// Embeds `cnf.jkt` in `claims` when DPoP is active and returns the OAuth `token_type`.
pub fn apply_dpop_binding(claims: &mut serde_json::Value, dpop_jkt: Option<&str>) -> &'static str {
    if let Some(jkt) = dpop_jkt
        && let Some(obj) = claims.as_object_mut()
    {
        obj.insert("cnf".into(), serde_json::json!({ "jkt": jkt }));
        "DPoP"
    } else {
        "Bearer"
    }
}

/// Evaluates the effective `TokenContract` (if configured) and merges claims into `access_claims` / `id_claims`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_token_contract(
    contracts: Option<&TokenContractService>,
    tenant: &Tenant,
    client: &Client,
    grant_type: GrantType,
    scopes: &[String],
    user: Option<&User>,
    groups: &[String],
    access_claims: &mut serde_json::Value,
    id_claims: Option<&mut serde_json::Value>,
) -> Result<(), DomainError> {
    let Some(service) = contracts else {
        return Ok(());
    };
    let auth_ctx = TokenContractService::build_auth_context(
        tenant,
        client,
        Some(grant_type.as_str()),
        scopes.to_vec(),
        user,
        groups.to_vec(),
        None,
    );
    let evaluated = service
        .resolve_and_evaluate(tenant, client, &auth_ctx)
        .await?;
    HookPipeline::merge_custom_claims(access_claims, &evaluated.access_token_claims);
    if let Some(id_target) = id_claims {
        HookPipeline::merge_custom_claims(id_target, &evaluated.id_token_claims);
    }
    Ok(())
}

/// Validates RFC 9449 sender-constrained access token binding (`cnf.jkt`, `DPoP` scheme, and `ath`)
/// on resource endpoints such as `/oauth/userinfo` and `/admin/*`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_dpop_resource_binding(
    signer: &dyn TokenSigner,
    tenant: &Tenant,
    claims: &serde_json::Value,
    auth_scheme: &str,
    access_token: &str,
    dpop_proof: Option<&str>,
    htm: &str,
    htu: &str,
) -> Result<(), DomainError> {
    let bound_jkt = claims
        .get("cnf")
        .and_then(|c| c.get("jkt"))
        .and_then(|v| v.as_str());

    let Some(expected_jkt) = bound_jkt else {
        if auth_scheme.eq_ignore_ascii_case("DPoP") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP scheme used with non-DPoP-bound token".into(),
            });
        }
        return Ok(());
    };

    if !auth_scheme.eq_ignore_ascii_case("DPoP") {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP-bound token requires Authorization: DPoP scheme".into(),
        });
    }

    let proof = dpop_proof.ok_or_else(|| DomainError::OAuth {
        code: OAuthErrorCode::InvalidDpopProof,
        description: "DPoP proof header is required for DPoP-bound token".into(),
    })?;

    let expected_ath = signer.sha256_base64url(access_token);
    let policy = &tenant.settings.dpop;
    let verified = signer
        .verify_dpop_proof(
            proof,
            htm,
            htu,
            Some(&expected_ath),
            &policy.allowed_algs,
            policy.proof_max_age_secs,
        )
        .await?;

    if verified.jkt != expected_jkt {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidDpopProof,
            description: "DPoP proof key thumbprint does not match token cnf.jkt".into(),
        });
    }

    Ok(())
}

/// Finds a post-quantum encryption JWK (`use == "enc"`, `kty == "AKP"`, `ML-KEM-*`) in `client.jwks`.
#[must_use]
pub fn find_client_encryption_jwk(client: &Client) -> Option<&serde_json::Value> {
    let keys = client.jwks.as_ref()?.get("keys")?.as_array()?;
    keys.iter().find(|jwk| {
        jwk.get("use").and_then(|v| v.as_str()) == Some("enc")
            && jwk.get("kty").and_then(|v| v.as_str()) == Some("AKP")
            && jwk
                .get("alg")
                .and_then(|v| v.as_str())
                .is_some_and(|a| a.starts_with("ML-KEM-"))
    })
}

/// Signs an ID token with `signing_key`, and if `client` publishes a post-quantum encryption JWK
/// (`use: "enc"`), wraps the signed JWT in a nested JWE (`cty: "JWT"`).
pub async fn sign_and_maybe_encrypt_id_token(
    signer: &dyn TokenSigner,
    client: &Client,
    signing_key: &rciam_domain::models::key::SigningKey,
    id_claims: &serde_json::Value,
) -> Result<String, DomainError> {
    let signed = signer.sign_jwt(signing_key, id_claims).await?;
    if let Some(enc_jwk) = find_client_encryption_jwk(client) {
        signer
            .encrypt_jwe(enc_jwk, signed.as_bytes(), Some("JWT"))
            .await
    } else {
        Ok(signed)
    }
}

/// If `token` is a JWE Compact Serialization (5 segments), decrypts it using `keys`.
pub async fn maybe_decrypt_jwe_token(
    signer: &dyn TokenSigner,
    keys: &crate::keys::KeyManagerService,
    tenant_id: rciam_domain::values::ids::TenantId,
    token: &str,
) -> Result<String, DomainError> {
    if token.split('.').count() != 5 {
        return Ok(token.to_owned());
    }
    let enc_keys = keys.list_valid_encryption_keys(tenant_id).await?;
    let bytes = signer.decrypt_jwe(&enc_keys, token).await?;
    String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: "decrypted token is not valid UTF-8".into(),
    })
}
