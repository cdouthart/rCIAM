use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::Utc;
use secrecy::SecretString;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, ClientCreationSource, TenantRef,
};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
use rciam_domain::models::resource::{
    ClientResourceAccessMode, ClientResourcePolicy, ClientResourceRule,
    ExternalResourceDefaultAccess,
};
use rciam_domain::models::security::PrincipalClaims;
use rciam_domain::models::tenant::{
    DynamicClientRegistrationPolicy, Tenant, default_global_scopes,
};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CacheInvalidator, CacheTopic, ClientRepository, GlobalScopeRepository, ResourceRepository,
    TenantRepository, TokenRepository,
};
use rciam_domain::values::ids::ClientId;
use rciam_domain::values::oauth::{GrantType, ResourceIndicator, ScopeSet};
use rciam_domain::values::web::{RedirectUri, TenantSlug};

use crate::audit::NoopAuditPublisher;
use crate::keys::KeyManagerService;

const MAX_DCR_REDIRECT_URIS: usize = 64;
const MAX_DCR_RESOURCES: usize = 64;

/// Input metadata for an RFC 7591 Dynamic Client Registration request.
#[derive(Debug, Clone)]
pub struct DcrInput {
    pub tenant_slug: TenantSlug,
    pub initial_access_token: Option<String>,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: Option<bool>,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub token_endpoint_auth_method: Option<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub scope: Option<String>,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: Option<bool>,
    pub software_id: Option<String>,
    pub software_statement: Option<String>,
    pub resource: Vec<String>,
}

/// Output returned after successfully registering a dynamic client (RFC 7591 §3.2.1).
#[derive(Debug, Clone)]
pub struct DcrResult {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_id_issued_at: i64,
    pub client_secret_expires_at: Option<i64>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: bool,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub scope: String,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: bool,
    pub software_id: Option<String>,
}

/// Application service implementing RFC 7591 OAuth 2.0 Dynamic Client Registration.
#[derive(Clone)]
pub struct DynamicClientRegistrationService {
    tenants: Arc<dyn TenantRepository>,
    clients: Arc<dyn ClientRepository>,
    resources: Option<Arc<dyn ResourceRepository>>,
    global_scopes: Option<Arc<dyn GlobalScopeRepository>>,
    tokens: Option<Arc<dyn TokenRepository>>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    invalidator: Arc<dyn CacheInvalidator>,
    audit: Arc<dyn AuditPublisher>,
    dpop_nonce_secret: [u8; 32],
}

impl DynamicClientRegistrationService {
    #[must_use]
    pub fn new(
        tenants: Arc<dyn TenantRepository>,
        clients: Arc<dyn ClientRepository>,
        keys: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
        invalidator: Arc<dyn CacheInvalidator>,
    ) -> Self {
        Self {
            tenants,
            clients,
            resources: None,
            global_scopes: None,
            tokens: None,
            keys,
            signer,
            hasher,
            invalidator,
            audit: Arc::new(NoopAuditPublisher),
            dpop_nonce_secret: crate::grants::generate_dpop_nonce_secret(),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Arc<dyn ResourceRepository>) -> Self {
        self.resources = Some(resources);
        self
    }

    #[must_use]
    pub fn with_global_scopes(mut self, global_scopes: Arc<dyn GlobalScopeRepository>) -> Self {
        self.global_scopes = Some(global_scopes);
        self
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenRepository>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_dpop_nonce_secret(mut self, secret: [u8; 32]) -> Self {
        self.dpop_nonce_secret = secret;
        self
    }

    /// Registers a new OAuth 2.0 / OIDC client dynamically under the given tenant.
    pub async fn register(&self, input: DcrInput) -> Result<DcrResult, DomainError> {
        self.register_with_dpop(input, "Bearer", None, "POST", "")
            .await
    }

    /// Registers a new OAuth 2.0 / OIDC client dynamically, enforcing RFC 9449 DPoP proof
    /// verification when the Initial Access Token contains `cnf.jkt`.
    pub async fn register_with_dpop(
        &self,
        mut input: DcrInput,
        auth_scheme: &str,
        dpop_proof: Option<&str>,
        htm: &str,
        htu: &str,
    ) -> Result<DcrResult, DomainError> {
        let tenant = self
            .tenants
            .find_by_slug(&input.tenant_slug)
            .await?
            .ok_or(DomainError::TenantNotFound)?;

        let policy = &tenant.settings.dcr;
        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "dynamic client registration is disabled for this tenant".into(),
            });
        }

        if policy.require_initial_access_token {
            let effective_htu = if htu.is_empty() {
                tenant.issuer.endpoint("/oauth/register")
            } else {
                htu.to_owned()
            };
            self.verify_initial_access_token(
                &tenant,
                policy,
                input.initial_access_token.as_deref(),
                auth_scheme,
                dpop_proof,
                htm,
                &effective_htu,
            )
            .await?;
        }

        if let Some(statement) = input.software_statement.take() {
            self.apply_software_statement(policy, &statement, &mut input)
                .await?;
        }

        // Auth method (RFC 7591 §2 defaults to "client_secret_basic")
        let auth_method_str = input
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or("client_secret_basic")
            .trim();
        if !policy.allowed_auth_methods.is_empty()
            && !policy
                .allowed_auth_methods
                .iter()
                .any(|m| m == auth_method_str)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClientMetadata,
                description: format!(
                    "token_endpoint_auth_method '{auth_method_str}' is not allowed by tenant DCR policy"
                ),
            });
        }
        let (auth_method, kind) = parse_auth_method(auth_method_str)?;

        // Grant types (RFC 7591 §2 defaults to ["authorization_code"])
        let grant_strs = if input.grant_types.is_empty() {
            vec!["authorization_code".to_owned()]
        } else {
            input.grant_types.clone()
        };
        let mut allowed_grants = BTreeSet::new();
        for g_str in &grant_strs {
            let grant = parse_grant_type(g_str)?;
            if !tenant.settings.allowed_grants.contains(&grant)
                || (!policy.allowed_grants.is_empty() && !policy.allowed_grants.contains(&grant))
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!(
                        "grant_type '{g_str}' is not allowed for dynamic registration"
                    ),
                });
            }
            allowed_grants.insert(grant);
        }

        // Response types validation (RFC 7591 §2)
        let response_types = if input.response_types.is_empty() {
            if allowed_grants.contains(&GrantType::AuthorizationCode) {
                vec!["code".to_owned()]
            } else {
                Vec::new()
            }
        } else {
            for rt in &input.response_types {
                if rt != "code" {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClientMetadata,
                        description: format!("unsupported response_type '{rt}'"),
                    });
                }
            }
            input.response_types.clone()
        };

        if allowed_grants.contains(&GrantType::AuthorizationCode) && input.redirect_uris.is_empty()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRedirectUri,
                description: "redirect_uris is required when authorization_code grant is requested"
                    .into(),
            });
        }

        // Redirect URIs validation
        if input.redirect_uris.len() > MAX_DCR_REDIRECT_URIS {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRedirectUri,
                description: format!(
                    "redirect_uris exceeds maximum of {MAX_DCR_REDIRECT_URIS} entries"
                ),
            });
        }
        let mut redirect_uris = Vec::new();
        for raw_uri in &input.redirect_uris {
            let parsed = RedirectUri::parse(raw_uri.clone()).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRedirectUri,
                description: format!("invalid redirect_uri '{raw_uri}': {e}"),
            })?;
            if policy.require_https_redirect_uris && !parsed.as_str().starts_with("https://") {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRedirectUri,
                    description: format!("redirect_uri '{raw_uri}' must use https"),
                });
            }
            redirect_uris.push(parsed);
        }

        // private_key_jwt requires jwks or jwks_uri
        if auth_method == ClientAuthMethod::PrivateKeyJwt
            && input.jwks.is_none()
            && input.jwks_uri.is_none()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClientMetadata,
                description: "private_key_jwt requires jwks or jwks_uri".into(),
            });
        }
        if let Some(ref uri) = input.jwks_uri
            && !uri.starts_with("https://")
            && !uri.starts_with("http://localhost")
            && !uri.starts_with("http://127.0.0.1")
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClientMetadata,
                description: "jwks_uri must use https".into(),
            });
        }
        if let Some(ref jwks_val) = input.jwks
            && !jwks_val
                .get("keys")
                .and_then(|v| v.as_array())
                .is_some_and(|keys| !keys.is_empty())
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClientMetadata,
                description: "jwks must be a JSON object with a non-empty 'keys' array".into(),
            });
        }

        // Scope validation
        let requested_scopes = match input.scope.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                ScopeSet::parse_space_delimited(s).map_err(|e| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("invalid scope: {e}"),
                })?
            }
            _ => ScopeSet::parse_space_delimited("openid profile email")?,
        };

        let global_scopes = match &self.global_scopes {
            Some(repo) => repo.list_all().await?,
            None => default_global_scopes(),
        };
        let tenant_scopes: BTreeSet<String> = tenant
            .settings
            .effective_scopes(&global_scopes)
            .into_iter()
            .map(|s| s.name)
            .collect();

        for s in requested_scopes.iter() {
            let name = s.as_str();
            if policy.blocked_scopes.iter().any(|b| b == name) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!(
                        "scope '{name}' cannot be requested via dynamic registration"
                    ),
                });
            }
            if !policy.allowed_scopes.is_empty() && !policy.allowed_scopes.iter().any(|a| a == name)
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("scope '{name}' is not allowed by tenant DCR policy"),
                });
            }
            if !tenant_scopes.contains(name) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("unknown scope '{name}'"),
                });
            }
        }

        // Resource identifiers validation against tenant DCR resource_policy & tenant Resource registry
        let res_policy = &policy.resource_policy;
        let requested_resources = if input.resource.is_empty() {
            res_policy.default_resources.clone()
        } else {
            input.resource.clone()
        };

        if requested_resources.len() > MAX_DCR_RESOURCES {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClientMetadata,
                description: format!("resource exceeds maximum of {MAX_DCR_RESOURCES} entries"),
            });
        }
        let mut validated_resources = Vec::new();
        for raw in &requested_resources {
            let parsed =
                ResourceIndicator::parse(raw.as_str()).map_err(|e| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("invalid resource '{raw}': {e}"),
                })?;
            let val = parsed.as_str();
            if res_policy.blocked_resources.iter().any(|b| b == val) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("resource '{val}' is blocked by tenant DCR policy"),
                });
            }
            let permitted_by_dcr = match res_policy.default_access {
                ExternalResourceDefaultAccess::DenyAll => false,
                ExternalResourceDefaultAccess::AllowPolicyList => {
                    res_policy.allowed_resources.iter().any(|ar| ar == val)
                }
                ExternalResourceDefaultAccess::AllowAllTenantResources => true,
            };
            if !permitted_by_dcr {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClientMetadata,
                    description: format!("resource '{val}' is not allowed by tenant DCR policy"),
                });
            }
            if let Some(repo) = &self.resources
                && tenant.settings.resource_policy.require_registered_resources
            {
                let exists_enabled = repo
                    .find_by_identifier(tenant.id, val)
                    .await?
                    .is_some_and(|r| r.enabled);
                if !exists_enabled {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClientMetadata,
                        description: format!(
                            "resource '{val}' is not registered or is disabled for tenant"
                        ),
                    });
                }
            }
            if !validated_resources.iter().any(|existing| existing == val) {
                validated_resources.push(val.to_owned());
            }
        }

        let resource_policy = ClientResourcePolicy {
            mode: ClientResourceAccessMode::AllowList,
            rules: validated_resources
                .into_iter()
                .map(|resource_identifier| ClientResourceRule {
                    resource_identifier,
                    allowed_scopes: None,
                    allowed_grants: None,
                })
                .collect(),
        };

        let client_id_str = format!("dcr_{}", Uuid::new_v4().simple());
        let client_id = ClientId::parse(client_id_str.clone())?;
        let client_name = input
            .client_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| client_id_str.clone());

        let (plain_secret, secret_hash, client_secret_expires_at) = match auth_method {
            ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
                let raw = format!(
                    "dcrsec_{}{}",
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple()
                );
                let secret = SecretString::from(raw.clone());
                let hash = self.hasher.hash_secret(&secret).await?;
                (Some(raw), Some(hash), None)
            }
            ClientAuthMethod::None | ClientAuthMethod::PrivateKeyJwt => (None, None, None),
        };

        let post_logout_redirect_uris = input
            .post_logout_redirect_uris
            .iter()
            .map(|u| RedirectUri::parse(u.trim()))
            .collect::<Result<Vec<_>, _>>()?;
        let backchannel_logout_uri = input
            .backchannel_logout_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| rciam_domain::models::client::validate_logout_uri("backchannel_logout_uri", s))
            .transpose()?;
        let backchannel_logout_session_required =
            input.backchannel_logout_session_required.unwrap_or(false);
        let frontchannel_logout_uri = input
            .frontchannel_logout_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                rciam_domain::models::client::validate_logout_uri("frontchannel_logout_uri", s)
            })
            .transpose()?;
        let frontchannel_logout_session_required =
            input.frontchannel_logout_session_required.unwrap_or(false);

        let dpop_bound = input.dpop_bound_access_tokens.unwrap_or(false);
        let now = Utc::now();

        let client = Client {
            id: client_id,
            tenant_id: tenant.id,
            name: client_name.clone(),
            kind,
            auth_method,
            secret_hash,
            jwks: input.jwks.clone(),
            jwks_uri: input.jwks_uri.clone(),
            redirect_uris: redirect_uris.clone(),
            post_logout_redirect_uris: post_logout_redirect_uris.clone(),
            backchannel_logout_uri: backchannel_logout_uri.clone(),
            backchannel_logout_session_required,
            frontchannel_logout_uri: frontchannel_logout_uri.clone(),
            frontchannel_logout_session_required,
            allowed_grants: allowed_grants.clone(),
            allowed_scopes: requested_scopes.clone(),
            resource_policy,
            consent_required: policy.default_consent_required,
            dpop_bound_access_tokens: dpop_bound,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            token_contract: None,
            software_id: input.software_id.clone(),
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: plain_secret.as_ref().map(|_| now),
            client_secret_expires_at,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };

        self.clients.upsert(&client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant.id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::client(&client.id)),
            AuditDetails::ClientCreated {
                client_id: client.id.clone(),
                kind: match client.kind {
                    ClientKind::Public => "public".into(),
                    ClientKind::Confidential => "confidential".into(),
                },
                source: ClientCreationSource::Dcr,
            },
        ));

        Ok(DcrResult {
            client_id: client_id_str,
            client_secret: plain_secret,
            client_id_issued_at: now.timestamp(),
            client_secret_expires_at: client_secret_expires_at.map(|dt| dt.timestamp()),
            client_name,
            redirect_uris: redirect_uris
                .into_iter()
                .map(|u| u.as_str().to_owned())
                .collect(),
            post_logout_redirect_uris: post_logout_redirect_uris
                .into_iter()
                .map(|u| u.as_str().to_owned())
                .collect(),
            backchannel_logout_uri,
            backchannel_logout_session_required,
            frontchannel_logout_uri,
            frontchannel_logout_session_required,
            token_endpoint_auth_method: auth_method_str.to_owned(),
            grant_types: allowed_grants
                .into_iter()
                .map(|g| g.as_str().to_owned())
                .collect(),
            response_types,
            scope: requested_scopes.to_space_delimited(),
            jwks: input.jwks,
            jwks_uri: input.jwks_uri,
            dpop_bound_access_tokens: dpop_bound,
            software_id: input.software_id,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_initial_access_token(
        &self,
        tenant: &Tenant,
        policy: &DynamicClientRegistrationPolicy,
        token: Option<&str>,
        auth_scheme: &str,
        dpop_proof: Option<&str>,
        htm: &str,
        htu: &str,
    ) -> Result<(), DomainError> {
        let token = token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "initial access token (Bearer) is required".into(),
            })?;

        let jwks = self.keys.jwks_document(tenant.id).await?;
        let raw_claims = self
            .signer
            .verify_bearer_jwt(&jwks.keys, token, tenant.issuer.as_str())
            .await
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired initial access token".into(),
            })?;

        crate::grants::verify_dpop_resource_binding(
            self.signer.as_ref(),
            self.tokens.as_deref(),
            Some(&self.dpop_nonce_secret),
            tenant,
            &raw_claims,
            auth_scheme,
            token,
            dpop_proof,
            htm,
            htu,
        )
        .await?;

        let claims = PrincipalClaims::from_jwt_claims(raw_claims);
        let required = policy.required_initial_access_scope.as_str();
        if !claims.scopes.contains(required) && !claims.scopes.contains("rciam:admin") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("initial access token lacks required scope '{required}'"),
            });
        }

        Ok(())
    }

    async fn apply_software_statement(
        &self,
        policy: &DynamicClientRegistrationPolicy,
        statement: &str,
        input: &mut DcrInput,
    ) -> Result<(), DomainError> {
        let trusted_jwks = policy
            .trusted_software_statement_jwks
            .as_ref()
            .and_then(|v| v.get("keys"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::UnapprovedSoftwareStatement,
                description: "tenant has no trusted_software_statement_jwks configured".into(),
            })?;

        let claims = self
            .signer
            .verify_software_statement(trusted_jwks, statement)
            .await?;

        // Claims inside a verified software_statement override client metadata per RFC 7591 §2.3
        if let Some(name) = claims.get("client_name").and_then(|v| v.as_str()) {
            input.client_name = Some(name.to_owned());
        }
        if let Some(uris) = claims.get("redirect_uris").and_then(|v| v.as_array()) {
            let parsed: Vec<String> = uris
                .iter()
                .filter_map(|u| u.as_str().map(str::to_owned))
                .collect();
            if !parsed.is_empty() {
                input.redirect_uris = parsed;
            }
        }
        if let Some(auth_method) = claims
            .get("token_endpoint_auth_method")
            .and_then(|v| v.as_str())
        {
            input.token_endpoint_auth_method = Some(auth_method.to_owned());
        }
        if let Some(grants) = claims.get("grant_types").and_then(|v| v.as_array()) {
            let parsed: Vec<String> = grants
                .iter()
                .filter_map(|g| g.as_str().map(str::to_owned))
                .collect();
            if !parsed.is_empty() {
                input.grant_types = parsed;
            }
        }
        if let Some(scope) = claims.get("scope").and_then(|v| v.as_str()) {
            input.scope = Some(scope.to_owned());
        }
        if let Some(jwks) = claims.get("jwks")
            && jwks.is_object()
        {
            input.jwks = Some(jwks.clone());
        }
        if let Some(jwks_uri) = claims.get("jwks_uri").and_then(|v| v.as_str()) {
            input.jwks_uri = Some(jwks_uri.to_owned());
        }
        if let Some(sw_id) = claims.get("software_id").and_then(|v| v.as_str()) {
            input.software_id = Some(sw_id.to_owned());
        }
        if let Some(dpop) = claims
            .get("dpop_bound_access_tokens")
            .and_then(serde_json::Value::as_bool)
        {
            input.dpop_bound_access_tokens = Some(dpop);
        }

        Ok(())
    }
}

fn parse_auth_method(raw: &str) -> Result<(ClientAuthMethod, ClientKind), DomainError> {
    match raw {
        "none" => Ok((ClientAuthMethod::None, ClientKind::Public)),
        "client_secret_basic" => Ok((
            ClientAuthMethod::ClientSecretBasic,
            ClientKind::Confidential,
        )),
        "client_secret_post" => Ok((ClientAuthMethod::ClientSecretPost, ClientKind::Confidential)),
        "private_key_jwt" => Ok((ClientAuthMethod::PrivateKeyJwt, ClientKind::Confidential)),
        _ => Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidClientMetadata,
            description: format!("unsupported token_endpoint_auth_method '{raw}'"),
        }),
    }
}

fn parse_grant_type(raw: &str) -> Result<GrantType, DomainError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|_| {
        DomainError::OAuth {
            code: OAuthErrorCode::InvalidClientMetadata,
            description: format!("unsupported grant_type '{raw}'"),
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use chrono::DateTime;
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::tenant::{ScopeDefinition, TenantSettings};
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, DpopProofClaims, PushedAuthorizationRequest,
        RefreshTokenRecord,
    };
    use rciam_domain::ports::repositories::KeyRepository;
    use rciam_domain::values::ids::{KeyId, SessionId, TenantId, UserId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::IssuerUrl;

    use super::*;

    struct MemTenants(Tenant);
    #[async_trait]
    impl TenantRepository for MemTenants {
        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok((&self.0.slug == slug).then(|| self.0.clone()))
        }
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok((self.0.id == id).then(|| self.0.clone()))
        }
        async fn find_by_issuer(&self, iss: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok((&self.0.issuer == iss).then(|| self.0.clone()))
        }
        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn upsert(&self, _: &Tenant) -> Result<(), DomainError> {
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct MemClients(Mutex<HashMap<String, Client>>);
    #[async_trait]
    impl ClientRepository for MemClients {
        async fn find(
            &self,
            _: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self.0.lock().unwrap().get(client_id.as_str()).cloned())
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self.0.lock().unwrap().values().cloned().collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            self.0
                .lock()
                .unwrap()
                .insert(client.id.as_str().to_owned(), client.clone());
            Ok(())
        }
    }

    struct MemKeys;
    #[async_trait]
    impl KeyRepository for MemKeys {
        async fn list_valid(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active(&self, _: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(None)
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

    struct MemGlobalScopes(Vec<ScopeDefinition>);
    #[async_trait]
    impl GlobalScopeRepository for MemGlobalScopes {
        async fn list_all(&self) -> Result<Vec<ScopeDefinition>, DomainError> {
            Ok(self.0.clone())
        }
        async fn upsert(&self, _: &ScopeDefinition) -> Result<(), DomainError> {
            Ok(())
        }
        async fn delete(&self, _: &str) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    struct MemTokens(Mutex<Vec<String>>);
    #[async_trait]
    impl TokenRepository for MemTokens {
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
            _: DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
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
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.0.lock().unwrap();
            if guard.iter().any(|s| s == jti) {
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

    struct StubSigner;
    #[async_trait]
    impl TokenSigner for StubSigner {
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
            Ok(())
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({
                "sub": "admin",
                "scope": "rciam:admin",
                "cnf": { "jkt": "jkt-iat" },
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
            proof_jwt: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            Ok(DpopProofClaims {
                jkt: "jkt-iat".into(),
                jti: proof_jwt.to_owned(),
                htm: "POST".into(),
                htu: "http://localhost:8080/t/dev/oauth/register".into(),
                iat: Utc::now().timestamp(),
                ath: Some("ath".into()),
                nonce: None,
            })
        }
        fn sha256_hex(&self, input: &str) -> String {
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            "ath".into()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(secret.clone())
        }
        async fn verify_secret(
            &self,
            _: &SecretString,
            _: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    struct NoopInvalidator;
    #[async_trait]
    impl CacheInvalidator for NoopInvalidator {
        async fn notify(&self, _: CacheTopic, _: TenantId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn dcr_checks_live_global_scopes_and_verifies_iat_dpop_binding() {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.dcr.enabled = true;
        settings.dcr.require_initial_access_token = true;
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
        let mut scopes = default_global_scopes();
        scopes.push(ScopeDefinition {
            name: "billing:read".into(),
            description: "Custom live global scope".into(),
            standard: false,
        });

        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let keys = KeyManagerService::new(Arc::new(MemKeys), signer.clone());
        let dcr = DynamicClientRegistrationService::new(
            Arc::new(MemTenants(tenant.clone())),
            Arc::new(MemClients(Mutex::new(HashMap::new()))),
            keys,
            signer,
            Arc::new(StubHasher),
            Arc::new(NoopInvalidator),
        )
        .with_global_scopes(Arc::new(MemGlobalScopes(scopes)))
        .with_tokens(Arc::new(MemTokens(Mutex::new(Vec::new()))));

        let input = DcrInput {
            tenant_slug: tenant.slug.clone(),
            initial_access_token: Some("iat-dpop-1".into()),
            client_name: Some("Billing App".into()),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: None,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: None,
            token_endpoint_auth_method: Some("none".into()),
            grant_types: vec!["authorization_code".into()],
            response_types: vec!["code".into()],
            scope: Some("openid billing:read".into()),
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: None,
            software_id: None,
            software_statement: None,
            resource: vec![],
        };

        // 1. IAT with cnf.jkt presented as Bearer without DPoP proof fails
        let err = dcr.register(input.clone()).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                ..
            }
        ));

        // 2. IAT with cnf.jkt + valid DPoP proof succeeds and accepts live global scope 'billing:read'
        let res = dcr
            .register_with_dpop(
                input.clone(),
                "DPoP",
                Some("dpop-jti-1"),
                "POST",
                "http://localhost:8080/t/dev/oauth/register",
            )
            .await
            .unwrap();
        assert!(res.scope.contains("billing:read"));

        // 3. Replaying the same DPoP jti on DCR IAT fails
        let replay = dcr
            .register_with_dpop(
                input,
                "DPoP",
                Some("dpop-jti-1"),
                "POST",
                "http://localhost:8080/t/dev/oauth/register",
            )
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                ..
            }
        ));
    }
}
