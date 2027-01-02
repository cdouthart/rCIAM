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
use hmac::{Hmac, KeyInit, Mac};
use secrecy::SecretString;
use serde::Serialize;
use sha2::{Digest, Sha256};

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::client::{Client, ClientKind};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token_contract::ContractRef;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{ClientJwksFetcher, SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CimdResolver, ClientRepository, ResourceRepository, SessionRepository, TokenRepository,
    UserRepository,
};
use rciam_domain::values::ids::{ClientId, SessionId, UserId};
use rciam_domain::values::oauth::{CodeVerifier, GrantType, ScopeSet};
use rciam_domain::values::web::RedirectUri;

use crate::audit::NoopAuditPublisher;
use crate::contracts::TokenContractService;
use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;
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

/// Standard RFC 7662 OAuth 2.0 Token Introspection response.
#[derive(Debug, Clone, Serialize)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

impl IntrospectionResponse {
    #[must_use]
    pub fn inactive() -> Self {
        Self {
            active: false,
            scope: None,
            client_id: None,
            sub: None,
            exp: None,
            iat: None,
            iss: None,
            token_type: None,
            sid: None,
        }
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
    resources: Option<Arc<dyn ResourceRepository>>,
    resource_policy: ResourcePolicyService,
    sessions: Option<Arc<dyn SessionRepository>>,
    keys: Option<KeyManagerService>,
    jwks_fetcher: Option<Arc<dyn ClientJwksFetcher>>,
    audit: Arc<dyn AuditPublisher>,
    dpop_nonce_secret: [u8; 32],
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
            resources: None,
            resource_policy: ResourcePolicyService::without_repo(),
            sessions: None,
            keys: None,
            jwks_fetcher: None,
            audit: Arc::new(NoopAuditPublisher),
            dpop_nonce_secret: generate_dpop_nonce_secret(),
        }
    }

    #[must_use]
    pub fn with_dpop_nonce_secret(mut self, secret: [u8; 32]) -> Self {
        self.dpop_nonce_secret = secret;
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_resources(mut self, repo: Arc<dyn ResourceRepository>) -> Self {
        self.resources = Some(repo.clone());
        self.resource_policy = ResourcePolicyService::new(repo);
        self
    }

    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionRepository>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    #[must_use]
    pub fn with_keys(mut self, keys: KeyManagerService) -> Self {
        self.keys = Some(keys);
        self
    }

    #[must_use]
    pub fn with_jwks_fetcher(mut self, fetcher: Arc<dyn ClientJwksFetcher>) -> Self {
        self.jwks_fetcher = Some(fetcher);
        self
    }

    pub async fn exchange_token(
        &self,
        tenant: Tenant,
        input: TokenRequestInput,
    ) -> Result<TokenResponse, DomainError> {
        let grant_type = input.grant_type.to_string();
        let started = std::time::Instant::now();
        let result = self.exchange_token_inner(tenant, input).await;
        let (outcome, error_code) = match &result {
            Ok(_) => ("success", "none"),
            Err(DomainError::OAuth { code, .. }) => ("error", code.as_str()),
            Err(DomainError::Validation(_)) => ("error", "validation_error"),
            Err(DomainError::Unauthorized { .. }) => ("error", "unauthorized"),
            Err(DomainError::RateLimited { .. }) => ("error", "rate_limited"),
            Err(DomainError::TokenReplayDetected { .. }) => ("error", "token_replay_detected"),
            Err(DomainError::HookRejected(_)) => ("error", "hook_rejected"),
            Err(_) => ("error", "internal_error"),
        };
        metrics::counter!(
            "rciam_oauth_grants_total",
            "grant_type" => grant_type.clone(),
            "outcome" => outcome,
            "error_code" => error_code,
        )
        .increment(1);
        metrics::histogram!(
            "rciam_oauth_grant_duration_seconds",
            "grant_type" => grant_type,
            "outcome" => outcome,
        )
        .record(started.elapsed().as_secs_f64());
        result
    }

    async fn exchange_token_inner(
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

        let client_id = match input.client_id.clone() {
            Some(id) => id,
            None => crate::client_auth::extract_unverified_client_id_from_jwt_assertion(
                input.client_assertion_type.as_deref(),
                input.client_assertion.as_deref(),
            )
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client_id is required".into(),
            })?,
        };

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

        let grant_type_str = input.grant_type.to_string();
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let client_id_for_audit = client.id.clone();
        let dpop_bound = dpop_jkt.is_some();

        let resp = handler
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
            .await?;

        let scopes = resp
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::client(&client_id_for_audit)),
            AuditDetails::AccessTokenIssued {
                client_id: client_id_for_audit,
                user_id: None,
                grant_type: grant_type_str,
                scopes,
                dpop_bound,
            },
        ));
        Ok(resp)
    }

    /// Computes a keyed HMAC-SHA256 time-bucketed `DPoP-Nonce` for `tenant`.
    #[must_use]
    pub fn dpop_nonce_for_tenant(&self, tenant: &Tenant) -> String {
        let bucket = Utc::now().timestamp() / 300;
        self.dpop_nonce_for_bucket(tenant, bucket)
    }

    fn dpop_nonce_for_bucket(&self, tenant: &Tenant, bucket: i64) -> String {
        compute_dpop_nonce(&self.dpop_nonce_secret, tenant.id, bucket)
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
            let nonce_ok = claims
                .nonce
                .as_deref()
                .is_some_and(|n| is_valid_dpop_nonce(&self.dpop_nonce_secret, tenant.id, n));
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
        let existing = self
            .tokens
            .find_refresh_token_by_hash(tenant.id, &token_hash)
            .await?;
        self.tokens
            .revoke_refresh_token_by_hash(tenant.id, &token_hash)
            .await?;
        if let Some(record) = existing {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                Some(ActorRef::client(&record.client_id)),
                AuditDetails::TokenRevoked {
                    client_id: record.client_id,
                    token_type_hint: Some("refresh_token".into()),
                },
            ));
        }
        Ok(())
    }

    /// Introspects an access or refresh token (RFC 7662) and updates session activity.
    #[allow(clippy::too_many_arguments)]
    pub async fn introspect_token(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        client_secret: Option<&SecretString>,
        client_assertion_type: Option<&str>,
        client_assertion: Option<&str>,
        raw_token: &str,
        token_type_hint: Option<&str>,
    ) -> Result<IntrospectionResponse, DomainError> {
        let client = self
            .clients
            .find(tenant.id, client_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "unknown client".into(),
            })?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }
        let audiences = vec![
            tenant.issuer.endpoint("/oauth/introspect"),
            tenant.issuer.endpoint("/oauth/token"),
            tenant.issuer.as_str().to_owned(),
        ];
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        crate::client_auth::authenticate_client_with_options(
            &client,
            client_secret,
            client_assertion_type,
            client_assertion,
            &audiences,
            self.hasher.as_ref(),
            self.signer.as_ref(),
            tenant_ref.clone(),
            self.audit.as_ref(),
            Some(self.tokens.as_ref()),
            self.jwks_fetcher.as_deref(),
        )
        .await?;

        let emit_introspect = |active: bool| {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref.clone(),
                Some(ActorRef::client(&client.id)),
                AuditDetails::TokenIntrospected {
                    client_id: client.id.clone(),
                    active,
                },
            ));
        };

        if token_type_hint != Some("access_token") {
            let token_hash = self.signer.sha256_hex(raw_token);
            if let Some(record) = self
                .tokens
                .find_refresh_token_by_hash(tenant.id, &token_hash)
                .await?
            {
                let now = Utc::now();
                if record.revoked_at.is_some()
                    || record.used_at.is_some()
                    || record.expires_at <= now
                {
                    emit_introspect(false);
                    return Ok(IntrospectionResponse::inactive());
                }
                let session =
                    if let (Some(sid), Some(sessions)) = (record.session_id, &self.sessions) {
                        let session = crate::session::validate_and_touch_session(
                            sessions.as_ref(),
                            Some(self.tokens.as_ref()),
                            tenant,
                            sid,
                        )
                        .await?;
                        if session.is_none() {
                            emit_introspect(false);
                            return Ok(IntrospectionResponse::inactive());
                        }
                        session
                    } else {
                        None
                    };
                let subject = record.user_id.or_else(|| {
                    session
                        .as_ref()
                        .and_then(|s| s.federated_identity.as_ref())
                        .map(|identity| identity.principal_id)
                });
                if subject.is_none() {
                    emit_introspect(false);
                    return Ok(IntrospectionResponse::inactive());
                }
                emit_introspect(true);
                return Ok(IntrospectionResponse {
                    active: true,
                    scope: Some(record.scope.to_space_delimited()),
                    client_id: Some(record.client_id.as_str().to_owned()),
                    sub: subject.map(|u| u.as_uuid().to_string()),
                    exp: Some(record.expires_at.timestamp()),
                    iat: Some(record.created_at.timestamp()),
                    iss: Some(tenant.issuer.as_str().to_owned()),
                    token_type: Some("refresh_token".into()),
                    sid: record.session_id.map(|s| s.as_uuid().to_string()),
                });
            }
        }

        if token_type_hint != Some("refresh_token")
            && let Some(keys) = &self.keys
        {
            let jwks = keys.jwks_document(tenant.id).await?;
            let effective =
                maybe_decrypt_jwe_token(self.signer.as_ref(), keys, tenant.id, raw_token)
                    .await
                    .unwrap_or_else(|_| raw_token.to_owned());
            let mut allowed_audiences = vec![tenant.issuer.as_str().to_owned()];
            if let Some(resources) = &self.resources {
                for res in resources.list_for_tenant(tenant.id).await? {
                    if res.enabled {
                        let uri = res.identifier.as_str();
                        if !allowed_audiences.iter().any(|existing| existing == uri) {
                            allowed_audiences.push(uri.to_owned());
                        }
                    }
                }
            }
            if let Ok(claims) = self
                .signer
                .verify_bearer_jwt_with_audiences(
                    &jwks.keys,
                    &effective,
                    tenant.issuer.as_str(),
                    &allowed_audiences,
                )
                .await
            {
                let sid_str = claims
                    .get("sid")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                if let Some(ref sid_raw) = sid_str
                    && let Ok(sid_uuid) = uuid::Uuid::parse_str(sid_raw)
                    && let Some(sessions) = &self.sessions
                    && crate::session::validate_and_touch_session(
                        sessions.as_ref(),
                        Some(self.tokens.as_ref()),
                        tenant,
                        SessionId::from_uuid(sid_uuid),
                    )
                    .await?
                    .is_none()
                {
                    emit_introspect(false);
                    return Ok(IntrospectionResponse::inactive());
                }
                emit_introspect(true);
                return Ok(IntrospectionResponse {
                    active: true,
                    scope: claims
                        .get("scope")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    client_id: claims
                        .get("client_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    sub: claims
                        .get("sub")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    exp: claims.get("exp").and_then(serde_json::Value::as_i64),
                    iat: claims.get("iat").and_then(serde_json::Value::as_i64),
                    iss: claims
                        .get("iss")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    token_type: Some("Bearer".into()),
                    sid: sid_str,
                });
            }
        }

        emit_introspect(false);
        Ok(IntrospectionResponse::inactive())
    }

    async fn authenticate_client(
        &self,
        tenant: &Tenant,
        client: &Client,
        input: &TokenRequestInput,
    ) -> Result<(), DomainError> {
        let audiences = vec![
            tenant.issuer.endpoint("/oauth/token"),
            tenant.issuer.as_str().to_owned(),
        ];
        crate::client_auth::authenticate_client_with_options(
            client,
            input.client_secret.as_ref(),
            input.client_assertion_type.as_deref(),
            input.client_assertion.as_deref(),
            &audiences,
            self.hasher.as_ref(),
            self.signer.as_ref(),
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            self.audit.as_ref(),
            Some(self.tokens.as_ref()),
            self.jwks_fetcher.as_deref(),
        )
        .await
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
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidTarget,
            description: "no resources were granted during authorization".into(),
        });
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

/// Resolves `(User, group_names, Option<upstream_claims>)` for either a local user
/// (`user_id = Some(...)`) or a transient federated session (`user_id = None`).
pub async fn resolve_principal(
    users: &dyn UserRepository,
    sessions: Option<&dyn SessionRepository>,
    tokens: Option<&dyn TokenRepository>,
    tenant: &Tenant,
    user_id: Option<UserId>,
    session_id: Option<SessionId>,
) -> Result<
    (
        User,
        Vec<String>,
        Option<serde_json::Map<String, serde_json::Value>>,
    ),
    DomainError,
> {
    let (user, groups, _mapped_roles, upstream) =
        resolve_principal_with_rbac_hints(users, sessions, tokens, tenant, user_id, session_id)
            .await?;
    Ok((user, groups, upstream))
}

/// Resolves `(User, group_names, mapped_role_names, Option<upstream_claims>)` for either a
/// local/store user (`user_id = Some(...)`) or a transient federated session (`user_id = None`).
///
/// For transient federated sessions, `group_names` and `mapped_role_names` come from the
/// IdP `rbac_mapping` stored on the session at login.
pub async fn resolve_principal_with_rbac_hints(
    users: &dyn UserRepository,
    sessions: Option<&dyn SessionRepository>,
    tokens: Option<&dyn TokenRepository>,
    tenant: &Tenant,
    user_id: Option<UserId>,
    session_id: Option<SessionId>,
) -> Result<
    (
        User,
        Vec<String>,
        Vec<String>,
        Option<serde_json::Map<String, serde_json::Value>>,
    ),
    DomainError,
> {
    if let Some(uid) = user_id {
        let user = users
            .find_by_id(tenant.id, uid)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "user not found".into(),
            })?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        let groups = users
            .list_groups_for_user(tenant.id, user.id)
            .await?
            .into_iter()
            .map(|g| g.name)
            .collect();
        return Ok((user, groups, Vec::new(), None));
    }

    let sid = session_id.ok_or_else(|| DomainError::OAuth {
        code: OAuthErrorCode::InvalidGrant,
        description: "federated session is missing".into(),
    })?;
    let session_repo = sessions.ok_or_else(|| {
        DomainError::Internal("session repository is required for federated tokens".into())
    })?;
    let session = crate::session::validate_and_touch_session(session_repo, tokens, tenant, sid)
        .await?
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "federated session is expired or revoked".into(),
        })?;
    let fed = session
        .federated_identity
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "session missing federated identity".into(),
        })?;
    let upstream_claims = if fed.upstream_claims.is_empty() {
        None
    } else {
        Some(fed.upstream_claims.clone())
    };
    let groups = fed.groups.clone();
    let mapped_roles = fed.mapped_roles.clone();
    let user = fed
        .to_transient_user(tenant.id)
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "invalid federated identity email".into(),
        })?;
    Ok((user, groups, mapped_roles, upstream_claims))
}

/// Evaluates the effective `TokenContract` (if configured) and merges claims into `access_claims` / `id_claims`.
///
/// Precedence: `resource_token_contract > client.token_contract > tenant.settings.default_token_contract`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_token_contract(
    contracts: Option<&TokenContractService>,
    tenant: &Tenant,
    client: &Client,
    resource_token_contract: Option<&ContractRef>,
    grant_type: GrantType,
    scopes: &[String],
    user: Option<&User>,
    groups: &[String],
    access_claims: &mut serde_json::Value,
    id_claims: Option<&mut serde_json::Value>,
) -> Result<(), DomainError> {
    apply_token_contract_with_upstream(
        contracts,
        tenant,
        client,
        resource_token_contract,
        grant_type,
        scopes,
        user,
        groups,
        None,
        access_claims,
        id_claims,
    )
    .await
}

/// Evaluates the effective `TokenContract` with optional federated `upstream_claims`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_token_contract_with_upstream(
    contracts: Option<&TokenContractService>,
    tenant: &Tenant,
    client: &Client,
    resource_token_contract: Option<&ContractRef>,
    grant_type: GrantType,
    scopes: &[String],
    user: Option<&User>,
    groups: &[String],
    upstream_claims: Option<serde_json::Map<String, serde_json::Value>>,
    access_claims: &mut serde_json::Value,
    id_claims: Option<&mut serde_json::Value>,
) -> Result<(), DomainError> {
    apply_token_contract_with_org(
        contracts,
        tenant,
        client,
        resource_token_contract,
        grant_type,
        scopes,
        user,
        groups,
        upstream_claims,
        None,
        access_claims,
        id_claims,
    )
    .await
}

/// Evaluates the effective `TokenContract` with optional federated `upstream_claims`
/// and optional B2B `org` context.
#[allow(clippy::too_many_arguments)]
pub async fn apply_token_contract_with_org(
    contracts: Option<&TokenContractService>,
    tenant: &Tenant,
    client: &Client,
    resource_token_contract: Option<&ContractRef>,
    grant_type: GrantType,
    scopes: &[String],
    user: Option<&User>,
    groups: &[String],
    upstream_claims: Option<serde_json::Map<String, serde_json::Value>>,
    org: Option<rciam_domain::models::auth_context::OrgContext>,
    access_claims: &mut serde_json::Value,
    id_claims: Option<&mut serde_json::Value>,
) -> Result<(), DomainError> {
    apply_token_contract_full(
        contracts,
        tenant,
        client,
        resource_token_contract,
        grant_type,
        scopes,
        user,
        groups,
        upstream_claims,
        org,
        None,
        access_claims,
        id_claims,
    )
    .await
}

/// Evaluates the effective `TokenContract` with optional federated `upstream_claims`,
/// B2B `org` context, and resolved `EffectiveRbac`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_token_contract_full(
    contracts: Option<&TokenContractService>,
    tenant: &Tenant,
    client: &Client,
    resource_token_contract: Option<&ContractRef>,
    grant_type: GrantType,
    scopes: &[String],
    user: Option<&User>,
    groups: &[String],
    upstream_claims: Option<serde_json::Map<String, serde_json::Value>>,
    org: Option<rciam_domain::models::auth_context::OrgContext>,
    rbac: Option<&rciam_domain::models::rbac::EffectiveRbac>,
    access_claims: &mut serde_json::Value,
    id_claims: Option<&mut serde_json::Value>,
) -> Result<(), DomainError> {
    let Some(service) = contracts else {
        return Ok(());
    };
    let effective_client: std::borrow::Cow<'_, Client> = match resource_token_contract {
        Some(contract_ref) => {
            let mut overridden = client.clone();
            overridden.token_contract = Some(contract_ref.clone());
            std::borrow::Cow::Owned(overridden)
        }
        None => std::borrow::Cow::Borrowed(client),
    };
    let mut auth_ctx = TokenContractService::build_auth_context(
        tenant,
        &effective_client,
        Some(grant_type.as_str()),
        scopes.to_vec(),
        user,
        groups.to_vec(),
        upstream_claims,
    );
    auth_ctx.org = org;
    if let Some(r) = rbac {
        auth_ctx.roles = r.roles.clone();
        auth_ctx.client_roles = r.client_roles.clone();
        auth_ctx.permissions = r.permissions.clone();
    }
    let evaluated = service
        .resolve_and_evaluate(tenant, &effective_client, &auth_ctx)
        .await?;
    HookPipeline::merge_custom_claims(access_claims, &evaluated.access_token_claims);
    if let Some(id_target) = id_claims {
        HookPipeline::merge_custom_claims(id_target, &evaluated.id_token_claims);
    }
    Ok(())
}

type HmacSha256 = Hmac<Sha256>;

/// Generates a random 32-byte HMAC secret for `DPoP-Nonce` minting and validation.
#[must_use]
pub fn generate_dpop_nonce_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    if getrandom::fill(&mut secret).is_err() {
        let a = uuid::Uuid::new_v4();
        let b = uuid::Uuid::new_v4();
        secret[..16].copy_from_slice(a.as_bytes());
        secret[16..].copy_from_slice(b.as_bytes());
    }
    secret
}

/// Derives a 32-byte HMAC secret from a configured string via SHA-256.
#[must_use]
pub fn derive_dpop_nonce_secret(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.trim().as_bytes()).into()
}

/// Computes an HMAC-SHA256 `DPoP-Nonce` for `(tenant_id, bucket)`.
#[must_use]
pub fn compute_dpop_nonce(
    secret: &[u8; 32],
    tenant_id: rciam_domain::values::ids::TenantId,
    bucket: i64,
) -> String {
    let mut key_block = [0u8; 64];
    key_block[..secret.len()].copy_from_slice(secret);
    let mut mac = HmacSha256::new(&key_block.into());
    mac.update(b"dpop-nonce:");
    mac.update(tenant_id.as_uuid().as_bytes());
    mac.update(b":");
    mac.update(&bucket.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates a `DPoP-Nonce` against the current and previous 5-minute HMAC buckets.
#[must_use]
pub fn is_valid_dpop_nonce(
    secret: &[u8; 32],
    tenant_id: rciam_domain::values::ids::TenantId,
    nonce: &str,
) -> bool {
    let bucket = Utc::now().timestamp() / 300;
    let cur = compute_dpop_nonce(secret, tenant_id, bucket);
    let prev = compute_dpop_nonce(secret, tenant_id, bucket - 1);
    constant_time_eq(nonce.as_bytes(), cur.as_bytes())
        || constant_time_eq(nonce.as_bytes(), prev.as_bytes())
}

/// Validates RFC 9449 sender-constrained access token binding (`cnf.jkt`, `DPoP` scheme, `ath`,
/// optional `DPoP-Nonce` policy, and `jti` replay protection) on resource endpoints such as
/// `/oauth/userinfo`, `/admin/*`, and `/oauth/register`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_dpop_resource_binding(
    signer: &dyn TokenSigner,
    token_repo: Option<&dyn TokenRepository>,
    dpop_nonce_secret: Option<&[u8; 32]>,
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

    if policy.require_nonce {
        let nonce_ok = dpop_nonce_secret.is_some_and(|secret| {
            verified
                .nonce
                .as_deref()
                .is_some_and(|n| is_valid_dpop_nonce(secret, tenant.id, n))
        });
        if !nonce_ok {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UseDpopNonce,
                description: "DPoP nonce is missing or expired".into(),
            });
        }
    }

    if let Some(repo) = token_repo {
        let ttl = i64::try_from(policy.proof_max_age_secs)
            .unwrap_or(60)
            .saturating_add(60);
        let fresh = repo
            .consume_dpop_jti(
                tenant.id,
                &verified.jti,
                Utc::now() + Duration::seconds(ttl),
            )
            .await?;
        if !fresh {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof jti replay detected".into(),
            });
        }
    }

    Ok(())
}

/// Populates `sid`, `auth_time`, `amr`, and `acr` claims in an ID token JSON object from the session.
pub async fn populate_session_claims_in_id_token(
    sessions: Option<&dyn rciam_domain::ports::repositories::SessionRepository>,
    tenant_id: rciam_domain::values::ids::TenantId,
    session_id: Option<rciam_domain::values::ids::SessionId>,
    id_claims: &mut serde_json::Value,
) -> Result<(), DomainError> {
    let Some(sid) = session_id else {
        return Ok(());
    };
    if let Some(obj) = id_claims.as_object_mut() {
        obj.insert("sid".into(), serde_json::json!(sid.as_uuid().to_string()));
        if let Some(repo) = sessions
            && let Some(session) = repo.find_by_id(tenant_id, sid).await?
        {
            obj.insert(
                "auth_time".into(),
                serde_json::json!(session.created_at.timestamp()),
            );
            if !session.amr.is_empty() {
                obj.insert("amr".into(), serde_json::json!(session.amr));
            }
            if let Some(acr) = session.acr {
                obj.insert("acr".into(), serde_json::Value::String(acr));
            }
        }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;

    use uuid::Uuid;

    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, DpopProofClaims, PushedAuthorizationRequest,
        RefreshTokenRecord,
    };
    use rciam_domain::values::ids::{ClientId, KeyId, SessionId, TenantId, UserId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    struct ReplayTokenRepo {
        seen_jtis: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl TokenRepository for ReplayTokenRepo {
        async fn save_auth_code(&self, _: &AuthorizationCode) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_auth_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<AuthorizationCode>, DomainError> {
            Ok(None)
        }
        async fn save_refresh_token(&self, _: &RefreshTokenRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<RefreshTokenRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_refresh_token(
            &self,
            _: TenantId,
            _: Uuid,
            _: chrono::DateTime<Utc>,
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
            _: SessionId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_device_code(&self, _: &DeviceCodeRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_device_code_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn find_device_code_by_user_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_approved_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            _: Uuid,
            _: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn authorize_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: Option<UserId>,
            _: Option<SessionId>,
            _: bool,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn consume_dpop_jti(
            &self,
            _: TenantId,
            jti: &str,
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.seen_jtis.lock().unwrap();
            if guard.iter().any(|existing| existing == jti) {
                return Ok(false);
            }
            guard.push(jti.to_owned());
            Ok(true)
        }
        async fn save_par(&self, _: &PushedAuthorizationRequest) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
        async fn consume_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
    }

    struct StubDpopSigner {
        jkt: String,
        jti: String,
        nonce: Option<String>,
    }

    #[async_trait]
    impl TokenSigner for StubDpopSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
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
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            unreachable!()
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
            unreachable!()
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
            Ok(DpopProofClaims {
                jkt: self.jkt.clone(),
                jti: self.jti.clone(),
                htm: "GET".into(),
                htu: "http://localhost:8080/t/dev/oauth/userinfo".into(),
                iat: Utc::now().timestamp(),
                ath: Some("ath-1".into()),
                nonce: self.nonce.clone(),
            })
        }
        fn sha256_hex(&self, input: &str) -> String {
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            "ath-1".into()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    #[test]
    fn hmac_dpop_nonce_depends_on_secret_and_validates_current_bucket() {
        let tid = TenantId::new();
        let s1 = derive_dpop_nonce_secret("secret-one");
        let s2 = derive_dpop_nonce_secret("secret-two");
        let bucket = Utc::now().timestamp() / 300;
        let n1 = compute_dpop_nonce(&s1, tid, bucket);
        let n2 = compute_dpop_nonce(&s2, tid, bucket);
        assert_ne!(n1, n2);
        assert!(is_valid_dpop_nonce(&s1, tid, &n1));
        assert!(!is_valid_dpop_nonce(&s2, tid, &n1));
    }

    #[tokio::test]
    async fn verify_dpop_resource_binding_enforces_hmac_nonce_and_jti_replay() {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.dpop.require_nonce = true;
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        };
        let secret = derive_dpop_nonce_secret("resource-dpop-secret");
        let valid_nonce = compute_dpop_nonce(&secret, tenant.id, Utc::now().timestamp() / 300);
        let claims = serde_json::json!({ "cnf": { "jkt": "jkt-1" } });
        let repo = ReplayTokenRepo {
            seen_jtis: Mutex::new(Vec::new()),
        };

        // Missing nonce when require_nonce=true -> UseDpopNonce
        let no_nonce_signer = StubDpopSigner {
            jkt: "jkt-1".into(),
            jti: "jti-r1".into(),
            nonce: None,
        };
        let err = verify_dpop_resource_binding(
            &no_nonce_signer,
            Some(&repo),
            Some(&secret),
            &tenant,
            &claims,
            "DPoP",
            "tok",
            Some("proof"),
            "GET",
            "http://localhost:8080/t/dev/oauth/userinfo",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::UseDpopNonce,
                ..
            }
        ));

        // Valid HMAC nonce succeeds once, then replay with same jti fails
        let ok_signer = StubDpopSigner {
            jkt: "jkt-1".into(),
            jti: "jti-r2".into(),
            nonce: Some(valid_nonce),
        };
        verify_dpop_resource_binding(
            &ok_signer,
            Some(&repo),
            Some(&secret),
            &tenant,
            &claims,
            "DPoP",
            "tok",
            Some("proof"),
            "GET",
            "http://localhost:8080/t/dev/oauth/userinfo",
        )
        .await
        .unwrap();

        let replay_err = verify_dpop_resource_binding(
            &ok_signer,
            Some(&repo),
            Some(&secret),
            &tenant,
            &claims,
            "DPoP",
            "tok",
            Some("proof"),
            "GET",
            "http://localhost:8080/t/dev/oauth/userinfo",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            replay_err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                ..
            }
        ));
    }

    #[test]
    fn downscope_resources_rejects_requested_when_granted_is_empty() {
        let err = downscope_resources(&["https://api.example.com".to_owned()], &[]).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidTarget,
                ..
            }
        ));

        let inherited = downscope_resources(&[], &["https://api.example.com".to_owned()]).unwrap();
        assert_eq!(inherited, vec!["https://api.example.com".to_owned()]);

        let narrowed = downscope_resources(
            &["https://api.example.com".to_owned()],
            &[
                "https://api.example.com".to_owned(),
                "https://billing.example.com".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(narrowed, vec!["https://api.example.com".to_owned()]);
    }

    #[tokio::test]
    async fn introspect_token_accepts_rfc8707_resource_audience_and_rejects_unregistered() {
        use rciam_domain::models::client::{ClientAuthMethod, ClientOboPolicy};
        use rciam_domain::models::key::KeyStatus;
        use rciam_domain::models::resource::{ClientResourcePolicy, Resource};
        use rciam_domain::ports::repositories::KeyRepository;
        use rciam_domain::values::oauth::ResourceIndicator;
        use std::collections::BTreeSet;

        struct StubClients(Client);
        #[async_trait]
        impl ClientRepository for StubClients {
            async fn find(
                &self,
                tid: TenantId,
                cid: &ClientId,
            ) -> Result<Option<Client>, DomainError> {
                Ok((self.0.tenant_id == tid && &self.0.id == cid).then(|| self.0.clone()))
            }
            async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<Client>, DomainError> {
                Ok(vec![self.0.clone()])
            }
            async fn upsert(&self, _: &Client) -> Result<(), DomainError> {
                Ok(())
            }
        }

        struct StubCimd;
        #[async_trait]
        impl CimdResolver for StubCimd {
            async fn resolve(&self, _: &Tenant, _: &ClientId) -> Result<Client, DomainError> {
                Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "none".into(),
                })
            }
        }

        struct StubHasher;
        #[async_trait]
        impl SecretHasher for StubHasher {
            async fn hash_secret(&self, s: &SecretString) -> Result<SecretString, DomainError> {
                Ok(s.clone())
            }
            async fn verify_secret(
                &self,
                _: &SecretString,
                _: &SecretString,
            ) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        struct StubKeys(SigningKey);
        #[async_trait]
        impl KeyRepository for StubKeys {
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
                _: chrono::DateTime<Utc>,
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
                _: chrono::DateTime<Utc>,
            ) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        struct StubResources(Vec<Resource>);
        #[async_trait]
        impl ResourceRepository for StubResources {
            async fn find_by_id(
                &self,
                _: TenantId,
                id: Uuid,
            ) -> Result<Option<Resource>, DomainError> {
                Ok(self.0.iter().find(|r| r.id == id).cloned())
            }
            async fn find_by_identifier(
                &self,
                _: TenantId,
                identifier: &str,
            ) -> Result<Option<Resource>, DomainError> {
                Ok(self
                    .0
                    .iter()
                    .find(|r| r.identifier.as_str() == identifier)
                    .cloned())
            }
            async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<Resource>, DomainError> {
                Ok(self.0.clone())
            }
            async fn upsert(&self, r: &Resource) -> Result<Resource, DomainError> {
                Ok(r.clone())
            }
            async fn delete(&self, _: TenantId, _: Uuid) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        struct AudCheckingSigner;
        #[async_trait]
        impl TokenSigner for AudCheckingSigner {
            async fn generate_signing_key(
                &self,
                _: TenantId,
                _: KeyId,
                _: SigningAlgorithm,
            ) -> Result<SigningKey, DomainError> {
                unreachable!()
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
                _: &serde_json::Value,
            ) -> Result<String, DomainError> {
                unreachable!()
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
                unreachable!()
            }
            async fn verify_bearer_jwt(
                &self,
                _: &[serde_json::Value],
                token: &str,
                expected_issuer: &str,
            ) -> Result<serde_json::Value, DomainError> {
                if token == expected_issuer {
                    Ok(serde_json::json!({
                        "iss": expected_issuer,
                        "sub": "user-1",
                        "aud": token,
                        "client_id": "rs-client",
                        "scope": "orders:read",
                        "exp": Utc::now().timestamp() + 300,
                        "iat": Utc::now().timestamp(),
                    }))
                } else {
                    Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "aud mismatch".into(),
                    })
                }
            }
            async fn verify_exchange_subject_token(
                &self,
                _: &[serde_json::Value],
                token: &str,
                expected_issuer: &str,
            ) -> Result<serde_json::Value, DomainError> {
                // Uses default trait impl of verify_bearer_jwt_with_audiences!
                Ok(serde_json::json!({
                    "iss": expected_issuer,
                    "sub": "user-1",
                    "aud": token,
                    "client_id": "rs-client",
                    "scope": "orders:read",
                    "exp": Utc::now().timestamp() + 300,
                    "iat": Utc::now().timestamp(),
                }))
            }
            async fn verify_jwt_assertion(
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

        let now = Utc::now();
        let tenant_id = TenantId::new();
        let tenant = Tenant {
            id: tenant_id,
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let client = Client {
            id: ClientId::parse("rs-client").unwrap(),
            tenant_id,
            name: "Resource Server".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(SecretString::from("hash")),
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: ScopeSet::default(),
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
        let key = SigningKey {
            id: KeyId::parse("k1").unwrap(),
            tenant_id,
            algorithm: SigningAlgorithm::EdDSA,
            status: KeyStatus::Active,
            public_jwk: serde_json::json!({ "kty": "OKP", "kid": "k1" }),
            private_pkcs8_pem: SecretString::from("pem"),
            created_at: now,
            retires_at: None,
        };
        let enabled_res = Resource {
            id: Uuid::new_v4(),
            tenant_id,
            identifier: ResourceIndicator::parse("https://api.acme.com").unwrap(),
            name: "Acme API".into(),
            description: String::new(),
            enabled: true,
            allowed_scopes: ScopeSet::default(),
            token_ttl_secs: None,
            token_contract: None,
            created_at: now,
            updated_at: now,
        };
        let disabled_res = Resource {
            id: Uuid::new_v4(),
            tenant_id,
            identifier: ResourceIndicator::parse("https://disabled.acme.com").unwrap(),
            name: "Disabled API".into(),
            description: String::new(),
            enabled: false,
            allowed_scopes: ScopeSet::default(),
            token_ttl_secs: None,
            token_contract: None,
            created_at: now,
            updated_at: now,
        };

        let signer: Arc<dyn TokenSigner> = Arc::new(AudCheckingSigner);
        let keys = KeyManagerService::new(Arc::new(StubKeys(key)), signer.clone());
        let svc = TokenService::new(
            Arc::new(StubClients(client.clone())),
            Arc::new(StubCimd),
            Arc::new(ReplayTokenRepo {
                seen_jtis: Mutex::new(Vec::new()),
            }),
            signer,
            Arc::new(StubHasher),
            GrantRegistry::new(),
        )
        .with_keys(keys)
        .with_resources(Arc::new(StubResources(vec![enabled_res, disabled_res])));

        let sec = SecretString::from("secret");

        // 1. Enabled RFC 8707 resource audience -> active: true
        let active_resp = svc
            .introspect_token(
                &tenant,
                &client.id,
                Some(&sec),
                None,
                None,
                "https://api.acme.com",
                Some("access_token"),
            )
            .await
            .unwrap();
        assert!(active_resp.active);
        assert_eq!(active_resp.sub.as_deref(), Some("user-1"));

        // 2. Unregistered audience -> active: false
        let unreg_resp = svc
            .introspect_token(
                &tenant,
                &client.id,
                Some(&sec),
                None,
                None,
                "https://unregistered.acme.com",
                Some("access_token"),
            )
            .await
            .unwrap();
        assert!(!unreg_resp.active);

        // 3. Disabled registered resource audience -> active: false
        let disabled_resp = svc
            .introspect_token(
                &tenant,
                &client.id,
                Some(&sec),
                None,
                None,
                "https://disabled.acme.com",
                Some("access_token"),
            )
            .await
            .unwrap();
        assert!(!disabled_resp.active);
    }

    #[tokio::test]
    async fn apply_token_contract_precedence_resource_over_client_over_tenant() {
        use rciam_domain::models::client::{ClientAuthMethod, ClientOboPolicy};
        use rciam_domain::models::resource::ClientResourcePolicy;
        use rciam_domain::models::token_contract::{
            ClaimSource, ClaimType, ContractClaimRule, TokenContract, TokenTarget,
        };
        use rciam_domain::ports::repositories::TokenContractRepository;
        use std::collections::BTreeSet;

        struct StubContractRepo(Vec<TokenContract>);
        #[async_trait]
        impl TokenContractRepository for StubContractRepo {
            async fn find_by_slug(
                &self,
                tenant_id: Option<TenantId>,
                slug: &str,
            ) -> Result<Option<TokenContract>, DomainError> {
                Ok(self
                    .0
                    .iter()
                    .find(|c| c.tenant_id == tenant_id && c.slug == slug)
                    .cloned())
            }
            async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError> {
                Ok(vec![])
            }
            async fn list_for_tenant(
                &self,
                _: TenantId,
            ) -> Result<Vec<TokenContract>, DomainError> {
                Ok(self.0.clone())
            }
            async fn upsert(&self, c: &TokenContract) -> Result<TokenContract, DomainError> {
                Ok(c.clone())
            }
            async fn delete(&self, _: Option<TenantId>, _: &str) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        let now = Utc::now();
        let tenant_id = TenantId::new();
        let make_contract = |slug: &str, marker: &str| TokenContract {
            id: Uuid::new_v4(),
            tenant_id: Some(tenant_id),
            slug: slug.into(),
            display_name: slug.into(),
            extends: None,
            claims: vec![ContractClaimRule {
                name: "contract_source".into(),
                target: TokenTarget::AccessToken,
                claim_type: ClaimType::String,
                required: true,
                required_scope: None,
                source: ClaimSource::Static(serde_json::Value::String(marker.into())),
            }],
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let svc = TokenContractService::new(Arc::new(StubContractRepo(vec![
            make_contract("tenant-c", "tenant"),
            make_contract("client-c", "client"),
            make_contract("resource-c", "resource"),
        ])));

        let settings = TenantSettings {
            default_token_contract: Some(ContractRef::tenant("tenant-c")),
            ..Default::default()
        };
        let tenant = Tenant {
            id: tenant_id,
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        };
        let mut client = Client {
            id: ClientId::parse("c1").unwrap(),
            tenant_id,
            name: "C1".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: ScopeSet::default(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: Some(ContractRef::tenant("client-c")),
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

        // 1. resource_token_contract wins over client & tenant
        let res_ref = ContractRef::tenant("resource-c");
        let mut claims1 = serde_json::json!({});
        apply_token_contract(
            Some(&svc),
            &tenant,
            &client,
            Some(&res_ref),
            GrantType::ClientCredentials,
            &[],
            None,
            &[],
            &mut claims1,
            None,
        )
        .await
        .unwrap();
        assert_eq!(claims1["contract_source"], "resource");

        // 2. When resource_token_contract is None, client.token_contract wins over tenant
        let mut claims2 = serde_json::json!({});
        apply_token_contract(
            Some(&svc),
            &tenant,
            &client,
            None,
            GrantType::ClientCredentials,
            &[],
            None,
            &[],
            &mut claims2,
            None,
        )
        .await
        .unwrap();
        assert_eq!(claims2["contract_source"], "client");

        // 3. When both resource and client contracts are None, tenant default is used
        client.token_contract = None;
        let mut claims3 = serde_json::json!({});
        apply_token_contract(
            Some(&svc),
            &tenant,
            &client,
            None,
            GrantType::ClientCredentials,
            &[],
            None,
            &[],
            &mut claims3,
            None,
        )
        .await
        .unwrap();
        assert_eq!(claims3["contract_source"], "tenant");
    }
}
