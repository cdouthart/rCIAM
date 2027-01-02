use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditChainVerification, AuditDetails, AuditEventDraft, AuditOutcome,
    AuditQueryFilter, ClientCreationSource, SessionRevokedBy, StoredAuditEvent, TenantRef,
    UserCreationSource,
};
use rciam_domain::models::auth_context::{AuthContext, ExternalApiAuth, TenantHookScripts};
use rciam_domain::models::auth_flow::AuthFlow;
use rciam_domain::models::client::{
    Client, ClientAssignments, ClientAuthMethod, ClientKind, ClientOboPolicy,
    ClientOrganizationMode, ClientSecretRotationPolicy,
};
use rciam_domain::models::federation::{
    AttributeMappingRule, FederationProtocol, IdentityProvider, OidcDiscoveryMetadata,
    OidcIdpConfig, SamlIdpConfig,
};
use rciam_domain::models::key::{EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey};
use rciam_domain::models::resource::{ClientResourcePolicy, Resource};
use rciam_domain::models::security::{
    GLOBAL_ADMIN_POLICY, GLOBAL_ADMIN_SCOPE, PrincipalClaims, RequestContext, SecurityPolicy,
    TENANT_ADMIN_POLICY,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::{
    ScopeDefinition, Tenant, TenantSettings, default_global_scopes, validate_cidr,
};
use rciam_domain::models::token_contract::{ContractRef, ContractScope, TokenContract};
use rciam_domain::models::user::{Group, User};
use rciam_domain::ports::audit::{AuditEventRepository, AuditPublisher};
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::federation::OidcFederationClient;
use rciam_domain::ports::repositories::{
    AuthFlowRepository, CacheInvalidator, CacheTopic, ClientRepository, FederationRepository,
    GlobalScopeRepository, GlobalSettingsRepository, KeyRepository, ResourceRepository,
    SessionRepository, TenantRepository, TokenContractRepository, TokenRepository, UserRepository,
};
use rciam_domain::values::ids::{ClientId, GroupId, KeyId, SessionId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};
use rciam_domain::values::web::{EmailAddress, IssuerUrl, RedirectUri, TenantSlug};

use crate::audit::NoopAuditPublisher;
use crate::cache::TtlCache;
use crate::contracts::{EvaluatedContractClaims, TokenContractService};
use crate::discovery::{DiscoveryDocument, build_oidc_discovery_with_acr_values};
use crate::keys::KeyManagerService;
use crate::secret_rotation::ClientSecretRotationService;
use crate::tenant::{BaseUrlTenantRepository, TenantService};

/// Global settings key for the externally advertised server base URL (`scheme://host[:port]`).
pub const SERVER_BASE_URL_SETTING_KEY: &str = "server_base_url";

/// Effective global platform settings returned by the global admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalSettingsView {
    /// Persisted database value (may be overridden by `config_server_base_url`).
    pub server_base_url: Option<String>,
    /// Static override provided via config file or `RCIAM_SERVER__BASE_URL`.
    pub config_server_base_url: Option<String>,
    /// Active base URL applied to tenant issuers, metadata, and callbacks.
    pub effective_server_base_url: Option<String>,
    /// Origin of the active value: `"config"`, `"database"`, or `"unset"`.
    pub source: String,
}

/// Enriched active session information for the tenant admin API / UI.
#[derive(Debug, Clone)]
pub struct AdminSessionInfo {
    pub session: Session,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
    pub idle_expires_at: Option<DateTime<Utc>>,
}

/// Input payload for creating or updating an OAuth/OIDC client while preserving
/// existing credentials, tri-state fields, and secret-rotation metadata.
#[derive(Debug, Clone)]
pub struct UpsertClientInput {
    pub id: String,
    pub name: String,
    pub kind: ClientKind,
    pub auth_method: ClientAuthMethod,
    pub secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: bool,
    pub allowed_grants: BTreeSet<GrantType>,
    pub allowed_scopes: String,
    pub resource_policy: ClientResourcePolicy,
    pub consent_required: bool,
    pub dpop_bound_access_tokens: bool,
    pub enabled: bool,
    pub obo_policy: ClientOboPolicy,
    pub token_contract: Option<String>,
    pub auth_flow_slug: Option<String>,
    pub organization_mode: Option<ClientOrganizationMode>,
    pub jwks: Option<Option<serde_json::Value>>,
    pub jwks_uri: Option<Option<String>>,
    pub admin_email: Option<String>,
    pub secret_rotation_policy: Option<Option<ClientSecretRotationPolicy>>,
    pub secret_rotation_webhook_url: Option<String>,
    pub secret_rotation_webhook_secret: Option<String>,
}

/// Input payload for creating or updating an external IdP while preserving
/// existing secrets when omitted.
#[derive(Debug, Clone)]
pub struct UpsertIdpInput {
    pub slug: String,
    pub display_name: String,
    pub protocol: FederationProtocol,
    pub oidc: Option<OidcIdpConfig>,
    pub saml: Option<SamlIdpConfig>,
    pub attribute_mapping: Vec<AttributeMappingRule>,
    /// `None` preserves the existing mapping on update.
    pub rbac_mapping: Option<rciam_domain::models::federation::IdpRbacMapping>,
    /// `None` preserves the existing provisioning mode on update.
    pub provisioning_mode: Option<rciam_domain::models::federation::FederationProvisioningMode>,
    /// `None` preserves the existing email linking policy on update.
    pub email_linking_policy: Option<rciam_domain::models::federation::EmailLinkingPolicy>,
    pub tags: rciam_domain::models::TagMap,
    pub enabled: bool,
}

/// Resolves the secret for the auto-provisioned `rciam-admin-bff` client.
///
/// When `bff_public_url` points to a non-loopback host and `allow_dev_secret` is `false`,
/// `env_secret` must be explicitly configured to a non-empty value other than `"bff-dev-secret"`.
pub fn resolve_bff_client_secret(
    bff_public_url: &str,
    env_secret: Option<&str>,
    allow_dev_secret: bool,
) -> Result<String, DomainError> {
    let is_loopback = url::Url::parse(bff_public_url)
        .ok()
        .and_then(|u| {
            u.host().map(|host| match host {
                url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
            })
        })
        .unwrap_or(false);
    let trimmed = env_secret.map(str::trim).filter(|s| !s.is_empty());

    if !is_loopback && !allow_dev_secret && matches!(trimmed, None | Some("bff-dev-secret")) {
        return Err(DomainError::Validation(
            "BFF_CLIENT_SECRET must be set to a strong non-default secret when BFF_PUBLIC_URL is non-localhost".into(),
        ));
    }

    Ok(trimmed.unwrap_or("bff-dev-secret").to_owned())
}

/// Management API service for tenant-scoped clients, users, keys, IdPs, and JS hooks.
#[derive(Clone)]
pub struct AdminService {
    pub(crate) tenants: Arc<dyn TenantRepository>,
    pub(crate) clients: Arc<dyn ClientRepository>,
    pub(crate) users: Arc<dyn UserRepository>,
    keys_repo: Arc<dyn KeyRepository>,
    federation: Arc<dyn FederationRepository>,
    pub(crate) key_manager: KeyManagerService,
    tenant_cache: Option<TenantService>,
    global_scopes: Option<Arc<dyn GlobalScopeRepository>>,
    global_settings: Option<Arc<dyn GlobalSettingsRepository>>,
    global_admin_tenant: Option<TenantSlug>,
    base_url_repo: Option<BaseUrlTenantRepository>,
    token_contracts: Option<Arc<dyn TokenContractRepository>>,
    contract_service: Option<TokenContractService>,
    resources: Option<Arc<dyn ResourceRepository>>,
    auth_flows: Option<Arc<dyn AuthFlowRepository>>,
    sessions: Option<Arc<dyn SessionRepository>>,
    tokens: Option<Arc<dyn TokenRepository>>,
    oidc_client: Option<Arc<dyn OidcFederationClient>>,
    secret_rotation: Option<ClientSecretRotationService>,
    pub(crate) rbac: Option<crate::rbac::RbacService>,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    pub(crate) invalidator: Arc<dyn CacheInvalidator>,
    pub(crate) audit: Arc<dyn AuditPublisher>,
    audit_events: Option<Arc<dyn AuditEventRepository>>,
    discovery_cache: TtlCache<(TenantId, DateTime<Utc>), DiscoveryDocument>,
    dpop_nonce_secret: [u8; 32],
}

impl AdminService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        tenants: Arc<dyn TenantRepository>,
        clients: Arc<dyn ClientRepository>,
        users: Arc<dyn UserRepository>,
        keys_repo: Arc<dyn KeyRepository>,
        federation: Arc<dyn FederationRepository>,
        key_manager: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
        invalidator: Arc<dyn CacheInvalidator>,
    ) -> Self {
        Self {
            tenants,
            clients,
            users,
            keys_repo,
            federation,
            key_manager,
            tenant_cache: None,
            global_scopes: None,
            global_settings: None,
            global_admin_tenant: None,
            base_url_repo: None,
            token_contracts: None,
            contract_service: None,
            resources: None,
            auth_flows: None,
            sessions: None,
            tokens: None,
            oidc_client: None,
            secret_rotation: None,
            rbac: None,
            signer,
            hasher,
            invalidator,
            audit: Arc::new(NoopAuditPublisher),
            audit_events: None,
            discovery_cache: TtlCache::with_topic(StdDuration::from_secs(30), 1024, "discovery"),
            dpop_nonce_secret: crate::grants::generate_dpop_nonce_secret(),
        }
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenRepository>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_rbac(mut self, rbac: crate::rbac::RbacService) -> Self {
        self.rbac = Some(rbac);
        self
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
    pub fn with_audit_events(mut self, repo: Arc<dyn AuditEventRepository>) -> Self {
        self.audit_events = Some(repo);
        self
    }

    /// Queries persisted hash-chained audit events scoped strictly to the caller's tenant.
    pub async fn query_audit_events(
        &self,
        ctx: &RequestContext,
        filter: &AuditQueryFilter,
    ) -> Result<Vec<StoredAuditEvent>, DomainError> {
        let Some(repo) = self.audit_events.as_ref() else {
            return Ok(Vec::new());
        };
        repo.query(ctx.tenant.id, filter).await
    }

    /// Verifies the SHA-256 hash chain integrity of persisted audit events for the caller's tenant.
    pub async fn verify_audit_chain(
        &self,
        ctx: &RequestContext,
    ) -> Result<AuditChainVerification, DomainError> {
        let Some(repo) = self.audit_events.as_ref() else {
            return Ok(AuditChainVerification {
                valid: true,
                checked_count: 0,
                first_invalid_seq: None,
                first_invalid_id: None,
                detail: Some("persistent audit event repository is not configured".into()),
            });
        };
        repo.verify_chain(ctx.tenant.id).await
    }

    #[must_use]
    pub fn with_tenant_service(mut self, tenant_service: TenantService) -> Self {
        self.tenant_cache = Some(tenant_service);
        self
    }

    #[must_use]
    pub fn with_global_scope_repo(mut self, repo: Arc<dyn GlobalScopeRepository>) -> Self {
        self.global_scopes = Some(repo);
        self
    }

    /// Pins `rciam:admin:global` token acceptance and client scope provisioning to the
    /// specified control-plane tenant slug (or `None` to disable tenant pinning).
    #[must_use]
    pub fn with_global_admin_tenant(mut self, tenant: impl Into<Option<TenantSlug>>) -> Self {
        self.global_admin_tenant = tenant.into();
        self
    }

    fn is_control_plane_tenant(&self, tenant: &Tenant) -> bool {
        self.global_admin_tenant
            .as_ref()
            .is_none_or(|slug| tenant.slug == *slug)
    }

    #[must_use]
    pub fn with_global_settings(
        mut self,
        repo: Arc<dyn GlobalSettingsRepository>,
        base_url_repo: BaseUrlTenantRepository,
    ) -> Self {
        self.global_settings = Some(repo);
        self.base_url_repo = Some(base_url_repo);
        self
    }

    /// Reads the current global settings, combining the persisted database value
    /// with any static `RCIAM_SERVER__BASE_URL` config override.
    pub async fn get_global_settings(&self) -> Result<GlobalSettingsView, DomainError> {
        let db_value = match &self.global_settings {
            Some(repo) => repo.get(SERVER_BASE_URL_SETTING_KEY).await?.and_then(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            }),
            None => self
                .base_url_repo
                .as_ref()
                .and_then(BaseUrlTenantRepository::db_base_url)
                .map(|u| u.as_str().to_owned()),
        };
        let config_value = self
            .base_url_repo
            .as_ref()
            .and_then(BaseUrlTenantRepository::config_base_url)
            .map(|u| u.as_str().to_owned());

        let (effective, source) = if let Some(ref cfg) = config_value {
            (Some(cfg.clone()), "config".to_owned())
        } else if let Some(ref db) = db_value {
            (Some(db.clone()), "database".to_owned())
        } else {
            (None, "unset".to_owned())
        };

        Ok(GlobalSettingsView {
            server_base_url: db_value,
            config_server_base_url: config_value,
            effective_server_base_url: effective,
            source,
        })
    }

    /// Updates or clears the persisted global `server_base_url` setting and
    /// invalidates tenant/discovery caches across replicas.
    pub async fn update_global_settings(
        &self,
        actor: &str,
        server_base_url: Option<String>,
    ) -> Result<GlobalSettingsView, DomainError> {
        let repo = self.global_settings.as_ref().ok_or_else(|| {
            DomainError::Internal("global settings repository is not configured".into())
        })?;
        let parsed = match server_base_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(IssuerUrl::parse_base_url(raw)?),
        };

        match &parsed {
            Some(url) => {
                repo.set(
                    SERVER_BASE_URL_SETTING_KEY,
                    &serde_json::Value::String(url.as_str().to_owned()),
                )
                .await?;
            }
            None => {
                repo.delete(SERVER_BASE_URL_SETTING_KEY).await?;
            }
        }

        if let Some(base_url_repo) = &self.base_url_repo {
            base_url_repo.set_db_base_url(parsed.clone());
        }
        if let Some(tenant_cache) = &self.tenant_cache {
            tenant_cache.invalidate_all();
        }
        self.invalidate_discovery();
        self.invalidator
            .notify(CacheTopic::Tenant, TenantId::from_uuid(uuid::Uuid::nil()))
            .await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::system(),
            Some(ActorRef::admin(actor)),
            AuditDetails::GlobalSettingsUpdated {
                key: SERVER_BASE_URL_SETTING_KEY.to_owned(),
                value: parsed.as_ref().map(|u| u.as_str().to_owned()),
            },
        ));

        self.get_global_settings().await
    }

    /// Reloads the persisted `server_base_url` from the global settings store into
    /// memory (called at server startup and on cluster cache invalidation).
    pub async fn reload_global_settings(&self) -> Result<(), DomainError> {
        let (Some(repo), Some(base_url_repo)) = (&self.global_settings, &self.base_url_repo) else {
            return Ok(());
        };
        let raw = repo
            .get(SERVER_BASE_URL_SETTING_KEY)
            .await?
            .and_then(|v| v.as_str().map(str::to_owned));
        let parsed = match raw.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => Some(IssuerUrl::parse_base_url(s)?),
        };
        base_url_repo.set_db_base_url(parsed);
        Ok(())
    }

    #[must_use]
    pub fn with_resources(mut self, repo: Arc<dyn ResourceRepository>) -> Self {
        self.resources = Some(repo);
        self
    }

    #[must_use]
    pub fn with_auth_flows(mut self, repo: Arc<dyn AuthFlowRepository>) -> Self {
        self.auth_flows = Some(repo);
        self
    }

    #[must_use]
    pub fn with_session_repos(
        mut self,
        sessions: Arc<dyn SessionRepository>,
        tokens: Arc<dyn TokenRepository>,
    ) -> Self {
        self.sessions = Some(sessions);
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_oidc_client(mut self, client: Arc<dyn OidcFederationClient>) -> Self {
        self.oidc_client = Some(client);
        self
    }

    #[must_use]
    pub fn with_secret_rotation(mut self, service: ClientSecretRotationService) -> Self {
        self.secret_rotation = Some(service);
        self
    }

    /// Returns the configured [`ClientSecretRotationService`], or constructs a minimal
    /// fallback instance (without email/webhook adapters) for tests and standalone usage.
    #[must_use]
    pub fn secret_rotation_service(&self) -> ClientSecretRotationService {
        self.secret_rotation.clone().unwrap_or_else(|| {
            ClientSecretRotationService::new(
                self.tenants.clone(),
                self.clients.clone(),
                self.hasher.clone(),
                self.invalidator.clone(),
            )
            .with_audit_publisher(self.audit.clone())
        })
    }

    #[must_use]
    pub fn with_token_contracts(
        mut self,
        repo: Arc<dyn TokenContractRepository>,
        service: TokenContractService,
    ) -> Self {
        self.token_contracts = Some(repo);
        self.contract_service = Some(service);
        self
    }

    pub async fn list_global_scopes(&self) -> Result<Vec<ScopeDefinition>, DomainError> {
        match &self.global_scopes {
            Some(repo) => repo.list_all().await,
            None => Ok(default_global_scopes()),
        }
    }

    /// Builds and caches complete tenant discovery metadata.
    pub async fn discovery_document(
        &self,
        tenant: &Tenant,
    ) -> Result<DiscoveryDocument, DomainError> {
        let cache_key = (tenant.id, tenant.updated_at);
        if let Some(document) = self.discovery_cache.get(&cache_key) {
            return Ok(document);
        }
        let generation = self.discovery_cache.generation();
        let scopes = self.list_global_scopes().await?;
        let mut acr_values: Vec<String> = crate::auth_flow_engine::list_builtin_flows(tenant.id)
            .into_iter()
            .filter(|flow| flow.enabled)
            .filter_map(|flow| flow.acr_value)
            .collect();
        for flow in self.list_auth_flows(tenant.id).await? {
            if flow.enabled
                && let Some(acr) = flow.acr_value
                && !acr_values.contains(&acr)
            {
                acr_values.push(acr);
            }
        }
        let document = build_oidc_discovery_with_acr_values(tenant, &scopes, acr_values);
        self.discovery_cache
            .insert_if_current(cache_key, document.clone(), generation);
        Ok(document)
    }

    /// Clears cached discovery metadata after a configuration change or listener disconnect.
    pub fn invalidate_discovery(&self) {
        self.discovery_cache.clear();
    }

    pub async fn upsert_global_scope(
        &self,
        ctx: &RequestContext,
        name: String,
        description: String,
    ) -> Result<ScopeDefinition, DomainError> {
        self.upsert_global_scope_with_actor(
            name,
            description,
            ActorRef::admin(&ctx.principal.subject),
        )
        .await
    }

    pub(crate) async fn upsert_global_scope_with_actor(
        &self,
        name: String,
        description: String,
        actor: ActorRef,
    ) -> Result<ScopeDefinition, DomainError> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
            return Err(DomainError::Validation(
                "scope name must be non-empty and contain no whitespace".into(),
            ));
        }
        let existing = self.list_global_scopes().await?;
        let standard = existing
            .iter()
            .find(|s| s.name == trimmed)
            .is_some_and(|s| s.standard);
        let scope = ScopeDefinition {
            name: trimmed.to_owned(),
            description: description.trim().to_owned(),
            standard,
        };
        if let Some(repo) = &self.global_scopes {
            repo.upsert(&scope).await?;
            self.invalidate_discovery();
            self.invalidator
                .notify(
                    CacheTopic::GlobalScopes,
                    TenantId::from_uuid(uuid::Uuid::nil()),
                )
                .await?;
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::system(),
            Some(actor),
            AuditDetails::GlobalScopeUpserted {
                scope_name: scope.name.clone(),
            },
        ));
        Ok(scope)
    }

    pub async fn delete_global_scope(
        &self,
        ctx: &RequestContext,
        name: &str,
    ) -> Result<bool, DomainError> {
        let existing = self.list_global_scopes().await?;
        if existing.iter().any(|s| s.name == name && s.standard) {
            return Err(DomainError::Validation(format!(
                "standard OpenID scope '{name}' cannot be deleted"
            )));
        }
        let deleted = match &self.global_scopes {
            Some(repo) => repo.delete(name).await?,
            None => false,
        };
        if deleted {
            self.invalidate_discovery();
            self.invalidator
                .notify(
                    CacheTopic::GlobalScopes,
                    TenantId::from_uuid(uuid::Uuid::nil()),
                )
                .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::system(),
                Some(ActorRef::admin(&ctx.principal.subject)),
                AuditDetails::GlobalScopeDeleted {
                    scope_name: name.to_owned(),
                },
            ));
        }
        Ok(deleted)
    }

    pub async fn verify_bearer(
        &self,
        tenant: &Tenant,
        bearer_token: &str,
    ) -> Result<(), DomainError> {
        self.authorize(tenant, bearer_token, &TENANT_ADMIN_POLICY)
            .await
            .map(|_| ())
    }

    pub async fn verify_global_bearer(
        &self,
        tenant: &Tenant,
        bearer_token: &str,
    ) -> Result<(), DomainError> {
        self.authorize(tenant, bearer_token, &GLOBAL_ADMIN_POLICY)
            .await
            .map(|_| ())
    }

    /// Cryptographically verifies `bearer_token` against its issuing tenant's JWKS
    /// and evaluates the declarative `policy` (scopes, roles, permissions, tenant isolation).
    pub async fn authorize(
        &self,
        tenant: &Tenant,
        bearer_token: &str,
        policy: &SecurityPolicy,
    ) -> Result<PrincipalClaims, DomainError> {
        self.authorize_with_dpop(tenant, "Bearer", bearer_token, None, "GET", "", policy)
            .await
    }

    /// Cryptographically verifies `token`, enforces RFC 9449 DPoP binding when `cnf.jkt`
    /// is present, and evaluates the declarative `policy`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_with_dpop(
        &self,
        tenant: &Tenant,
        auth_scheme: &str,
        token: &str,
        dpop_proof: Option<&str>,
        htm: &str,
        htu: &str,
        policy: &SecurityPolicy,
    ) -> Result<PrincipalClaims, DomainError> {
        let decrypted_token: Option<String> = if token.split('.').count() == 5 {
            let enc_keys = self
                .key_manager
                .list_valid_encryption_keys(tenant.id)
                .await?;
            let bytes = self
                .signer
                .decrypt_jwe(&enc_keys, token)
                .await
                .map_err(|e| match e {
                    DomainError::Internal(_) => e,
                    DomainError::OAuth { description, .. } => {
                        invalid_token_unauthorized(auth_scheme, "invalid_token", description)
                    }
                    other => {
                        invalid_token_unauthorized(auth_scheme, "invalid_token", other.to_string())
                    }
                })?;
            let inner = String::from_utf8(bytes).map_err(|_| {
                invalid_token_unauthorized(
                    auth_scheme,
                    "invalid_token",
                    "decrypted bearer token is not valid UTF-8",
                )
            })?;
            Some(inner)
        } else {
            None
        };
        let effective_token = decrypted_token.as_deref().unwrap_or(token);

        let issuing_tenant = match extract_unverified_issuer(effective_token) {
            Some(iss) if iss != tenant.issuer => {
                self.tenants.find_by_issuer(&iss).await?.ok_or_else(|| {
                    invalid_token_unauthorized(auth_scheme, "invalid_token", "unknown token issuer")
                })?
            }
            _ => tenant.clone(),
        };
        if !issuing_tenant.enabled {
            return Err(DomainError::TenantDisabled);
        }

        let jwks = self.key_manager.jwks_document(issuing_tenant.id).await?;
        let claims = self
            .signer
            .verify_bearer_jwt(&jwks.keys, effective_token, issuing_tenant.issuer.as_str())
            .await
            .map_err(|e| match e {
                DomainError::Internal(_) => e,
                DomainError::OAuth { description, .. } => {
                    invalid_token_unauthorized(auth_scheme, "invalid_token", description)
                }
                other => {
                    invalid_token_unauthorized(auth_scheme, "invalid_token", other.to_string())
                }
            })?;

        crate::grants::verify_dpop_resource_binding(
            self.signer.as_ref(),
            self.tokens.as_deref(),
            Some(&self.dpop_nonce_secret),
            tenant,
            &claims,
            auth_scheme,
            token,
            dpop_proof,
            htm,
            htu,
        )
        .await
        .map_err(|e| match e {
            DomainError::Internal(_) => e,
            DomainError::OAuth { code, description } => {
                invalid_token_unauthorized(auth_scheme, code.as_str(), description)
            }
            other => invalid_token_unauthorized("DPoP", "invalid_dpop_proof", other.to_string()),
        })?;

        let principal = PrincipalClaims::from_jwt_claims(claims);
        if let Ok(sub_uuid) = uuid::Uuid::parse_str(&principal.subject)
            && let Some(user) = self
                .users
                .find_by_id(issuing_tenant.id, UserId::from_uuid(sub_uuid))
                .await?
            && !user.enabled
        {
            return Err(invalid_token_unauthorized(
                auth_scheme,
                "invalid_token",
                "user account is disabled",
            ));
        }
        if principal.scopes.contains(GLOBAL_ADMIN_SCOPE)
            && let Some(ref control_plane_slug) = self.global_admin_tenant
            && issuing_tenant.slug != *control_plane_slug
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "scope '{GLOBAL_ADMIN_SCOPE}' is only accepted from the control-plane tenant '{}'",
                    control_plane_slug.as_str()
                ),
            });
        }
        let endpoint_tenant_id = tenant.id.as_uuid().to_string();
        policy.evaluate(&principal, &endpoint_tenant_id, tenant.slug.as_str())?;
        Ok(principal)
    }

    pub async fn list_tenants(&self) -> Result<Vec<Tenant>, DomainError> {
        self.tenants.list_all().await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_tenant(
        &self,
        ctx: &RequestContext,
        slug: TenantSlug,
        display_name: String,
        issuer: IssuerUrl,
        enabled: bool,
        settings: Option<TenantSettings>,
        attributes: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<Tenant, DomainError> {
        self.upsert_tenant_inner(
            slug,
            display_name,
            issuer,
            enabled,
            settings,
            attributes,
            true,
            ActorRef::admin(&ctx.principal.subject),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upsert_tenant_inner(
        &self,
        slug: TenantSlug,
        display_name: String,
        issuer: IssuerUrl,
        enabled: bool,
        settings: Option<TenantSettings>,
        attributes: Option<serde_json::Map<String, serde_json::Value>>,
        auto_provision_bff: bool,
        actor: ActorRef,
    ) -> Result<Tenant, DomainError> {
        let now = Utc::now();
        let existing = self.tenants.find_by_slug(&slug).await?;
        let mut resolved_settings = settings.unwrap_or_else(|| {
            existing
                .as_ref()
                .map_or_else(TenantSettings::default, |t| t.settings.clone())
        });
        if let Some(attrs) = attributes {
            resolved_settings.attributes = attrs;
        }
        resolved_settings
            .branding
            .validate()
            .map_err(DomainError::Validation)?;
        resolved_settings
            .client_secret_rotation
            .validate()
            .map_err(DomainError::Validation)?;
        ClientSecretRotationService::validate_settings(
            resolved_settings
                .client_secret_rotation
                .default_admin_email
                .as_deref(),
            resolved_settings
                .client_secret_rotation
                .default_webhook_url
                .as_deref(),
        )?;
        normalize_and_preserve_tenant_secrets(
            existing.as_ref().map(|t| &t.settings),
            &mut resolved_settings,
        );
        let tenant = Tenant {
            id: existing.as_ref().map_or_else(TenantId::new, |t| t.id),
            slug,
            display_name,
            issuer,
            enabled,
            settings: resolved_settings,
            created_at: existing.as_ref().map_or(now, |t| t.created_at),
            updated_at: now,
        };
        self.tenants.upsert(&tenant).await?;
        self.invalidate_discovery();
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.key_manager.ensure_active_key(tenant.id).await?;
        if auto_provision_bff {
            self.ensure_default_bff_client(tenant.id, now).await?;
        }
        self.invalidator
            .notify(CacheTopic::Tenant, tenant.id)
            .await?;
        let details = if existing.is_some() {
            AuditDetails::TenantUpdated {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug.as_str().to_owned(),
            }
        } else {
            AuditDetails::TenantCreated {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug.as_str().to_owned(),
            }
        };
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(actor),
            details,
        ));
        let tenant = match &self.base_url_repo {
            Some(repo) => repo.rewrite_tenant(tenant)?,
            None => tenant,
        };
        if let Some(ref rbac) = self.rbac {
            rbac.ensure_system_permissions(&tenant).await?;
        }
        Ok(tenant)
    }

    pub async fn update_tenant_settings(
        &self,
        ctx: &RequestContext,
        mut settings: TenantSettings,
    ) -> Result<TenantSettings, DomainError> {
        let mut tenant = ctx.tenant.clone();
        if !ctx.principal.scopes.contains(GLOBAL_ADMIN_SCOPE) {
            let blocked_lists = [
                ("dcr.blocked_scopes", &settings.dcr.blocked_scopes),
                (
                    "token_exchange.blocked_scopes",
                    &settings.token_exchange.blocked_scopes,
                ),
                ("cimd.blocked_scopes", &settings.cimd.blocked_scopes),
            ];
            for (field, scopes) in blocked_lists {
                if !scopes.iter().any(|s| s == GLOBAL_ADMIN_SCOPE) {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: format!(
                            "removing '{GLOBAL_ADMIN_SCOPE}' from {field} requires '{GLOBAL_ADMIN_SCOPE}'"
                        ),
                    });
                }
            }
        }
        if let Some(base_url_repo) = &self.base_url_repo
            && let Some(raw) = base_url_repo.find_raw_by_slug(&tenant.slug).await?
        {
            tenant.issuer = raw.issuer;
        }
        if settings.allowed_grants.is_empty() {
            return Err(DomainError::Validation(
                "at least one OAuth 2.0 grant type must be enabled for the tenant".into(),
            ));
        }
        settings
            .branding
            .validate()
            .map_err(DomainError::Validation)?;
        settings
            .password_policy
            .validate_policy()
            .map_err(DomainError::Validation)?;
        settings
            .lockout_policy
            .validate_policy()
            .map_err(DomainError::Validation)?;
        settings
            .breached_password_policy
            .validate_policy()
            .map_err(DomainError::Validation)?;
        settings
            .session_policy
            .validate_policy()
            .map_err(DomainError::Validation)?;
        settings.validate_authenticator_policies()?;
        let existing_webauthn = &ctx.tenant.settings.authenticators.webauthn;
        if existing_webauthn.rp_id_locked
            && settings.authenticators.webauthn.rp_id != existing_webauthn.rp_id
        {
            return Err(DomainError::Validation(
                "authenticators.webauthn.rp_id is locked because passkeys are enrolled; changing it would strand existing passkeys"
                    .into(),
            ));
        }
        if existing_webauthn.rp_id_locked {
            settings.authenticators.webauthn.rp_id_locked = true;
        }
        settings
            .client_secret_rotation
            .validate()
            .map_err(DomainError::Validation)?;
        ClientSecretRotationService::validate_settings(
            settings
                .client_secret_rotation
                .default_admin_email
                .as_deref(),
            settings
                .client_secret_rotation
                .default_webhook_url
                .as_deref(),
        )?;
        for cidr in settings
            .self_registration
            .allowed_ip_cidrs
            .iter()
            .chain(settings.self_registration.blocked_ip_cidrs.iter())
        {
            validate_cidr(cidr).map_err(DomainError::Validation)?;
        }
        let old_rotation_policy = tenant.settings.client_secret_rotation.policy;
        normalize_and_preserve_tenant_secrets(Some(&tenant.settings), &mut settings);
        let new_rotation_policy = settings.client_secret_rotation.policy;
        let now = Utc::now();
        tenant.settings = settings.clone();
        tenant.updated_at = now;
        self.tenants.upsert(&tenant).await?;
        if old_rotation_policy != new_rotation_policy {
            let clients = self.clients.list_for_tenant(tenant.id).await?;
            let mut refreshed = false;
            for mut client in clients {
                if client.secret_rotation_policy.is_none()
                    && crate::secret_rotation::supports_secret_rotation(&client)
                {
                    let base = client.client_secret_rotated_at.unwrap_or(client.created_at);
                    client.client_secret_expires_at = new_rotation_policy.next_rotation_from(base);
                    client.client_secret_rotation_notified_at = None;
                    client.updated_at = now;
                    self.clients.upsert(&client).await?;
                    refreshed = true;
                }
            }
            if refreshed {
                self.invalidator
                    .notify(CacheTopic::Clients, tenant.id)
                    .await?;
            }
        }
        self.invalidate_discovery();
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.invalidator
            .notify(CacheTopic::Tenant, tenant.id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::TenantUpdated {
                tenant_id: tenant.id,
                tenant_slug: tenant.slug.as_str().to_owned(),
            },
        ));
        Ok(settings)
    }

    pub async fn list_clients(&self, ctx: &RequestContext) -> Result<Vec<Client>, DomainError> {
        self.clients.list_for_tenant(ctx.tenant.id).await
    }

    pub async fn find_client(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<Option<Client>, DomainError> {
        self.clients.find(tenant_id, client_id).await
    }

    /// Creates or updates an OAuth/OIDC client from an admin input payload,
    /// merging existing secrets, tri-state fields, and secret-rotation schedules.
    pub async fn upsert_client_from_input(
        &self,
        ctx: &RequestContext,
        input: UpsertClientInput,
    ) -> Result<(), DomainError> {
        let tenant = &ctx.tenant;
        let now = Utc::now();
        let client_id = ClientId::parse(input.id)?;
        let existing = self.find_client(tenant.id, &client_id).await?;

        let secret_changed = input.secret.as_ref().is_some_and(|s| !s.is_empty());
        let secret_hash = match input.secret.filter(|s| !s.is_empty()) {
            Some(s) => Some(self.hash_secret(&SecretString::from(s)).await?),
            None => existing.as_ref().and_then(|c| c.secret_hash.clone()),
        };
        let redirect_uris = input
            .redirect_uris
            .into_iter()
            .map(RedirectUri::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let token_contract = match input.token_contract {
            Some(raw) if !raw.trim().is_empty() => {
                Some(ContractRef::parse(&raw).map_err(DomainError::Validation)?)
            }
            Some(_) => None,
            None => existing.as_ref().and_then(|c| c.token_contract.clone()),
        };
        let auth_flow_slug = match input.auth_flow_slug {
            Some(raw) if !raw.trim().is_empty() => Some(raw.trim().to_owned()),
            Some(_) => None,
            None => existing.as_ref().and_then(|c| c.auth_flow_slug.clone()),
        };
        let organization_mode = input.organization_mode.unwrap_or_else(|| {
            existing
                .as_ref()
                .map_or(ClientOrganizationMode::Disabled, |c| c.organization_mode)
        });
        let admin_email = match input.admin_email {
            Some(raw) if !raw.trim().is_empty() => Some(raw.trim().to_owned()),
            Some(_) => None,
            None => existing.as_ref().and_then(|c| c.admin_email.clone()),
        };
        let policy_changed = match input.secret_rotation_policy {
            Some(new_policy) => {
                new_policy != existing.as_ref().and_then(|c| c.secret_rotation_policy)
            }
            None => false,
        };
        let secret_rotation_policy = match input.secret_rotation_policy {
            Some(new_policy) => new_policy,
            None => existing.as_ref().and_then(|c| c.secret_rotation_policy),
        };
        let mut webhook_cleared = false;
        let secret_rotation_webhook_url = match input.secret_rotation_webhook_url {
            Some(raw) if !raw.trim().is_empty() => Some(raw.trim().to_owned()),
            Some(_) => {
                webhook_cleared = true;
                None
            }
            None => existing
                .as_ref()
                .and_then(|c| c.secret_rotation_webhook_url.clone()),
        };
        let secret_rotation_webhook_secret = match input.secret_rotation_webhook_secret {
            Some(raw) if !raw.is_empty() => Some(SecretString::from(raw)),
            Some(_) => None,
            None if webhook_cleared => None,
            None => existing
                .as_ref()
                .and_then(|c| c.secret_rotation_webhook_secret.clone()),
        };
        let (previous_secret_hash, previous_secret_expires_at) = if secret_changed {
            (None, None)
        } else {
            (
                existing
                    .as_ref()
                    .and_then(|c| c.previous_secret_hash.clone()),
                existing.as_ref().and_then(|c| c.previous_secret_expires_at),
            )
        };
        let effective_policy =
            secret_rotation_policy.unwrap_or(tenant.settings.client_secret_rotation.policy);
        let created_at = existing.as_ref().map_or(now, |c| c.created_at);
        let is_secret_client = input.kind == ClientKind::Confidential
            && matches!(
                input.auth_method,
                ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost
            );
        let client_secret_rotated_at = if secret_changed {
            Some(now)
        } else {
            existing
                .as_ref()
                .and_then(|c| c.client_secret_rotated_at)
                .or_else(|| is_secret_client.then_some(created_at))
        };
        let client_secret_expires_at = if is_secret_client {
            if secret_changed || policy_changed || existing.is_none() {
                effective_policy.next_rotation_from(client_secret_rotated_at.unwrap_or(now))
            } else {
                existing.as_ref().and_then(|c| c.client_secret_expires_at)
            }
        } else {
            None
        };
        let client_secret_rotation_notified_at = if secret_changed || policy_changed {
            None
        } else {
            existing
                .as_ref()
                .and_then(|c| c.client_secret_rotation_notified_at)
        };
        let client = Client {
            id: client_id,
            tenant_id: tenant.id,
            name: input.name,
            kind: input.kind,
            auth_method: input.auth_method,
            secret_hash,
            jwks: match input.jwks {
                Some(Some(v)) if !v.is_null() => Some(v),
                Some(_) => None,
                None => existing.as_ref().and_then(|c| c.jwks.clone()),
            },
            jwks_uri: match input.jwks_uri {
                Some(Some(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                Some(_) => None,
                None => existing.as_ref().and_then(|c| c.jwks_uri.clone()),
            },
            redirect_uris,
            post_logout_redirect_uris: input
                .post_logout_redirect_uris
                .into_iter()
                .map(|u| RedirectUri::parse(u.trim()))
                .collect::<Result<Vec<_>, _>>()?,
            backchannel_logout_uri: input
                .backchannel_logout_uri
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    rciam_domain::models::client::validate_logout_uri("backchannel_logout_uri", s)
                })
                .transpose()?,
            backchannel_logout_session_required: input.backchannel_logout_session_required,
            frontchannel_logout_uri: input
                .frontchannel_logout_uri
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    rciam_domain::models::client::validate_logout_uri("frontchannel_logout_uri", s)
                })
                .transpose()?,
            frontchannel_logout_session_required: input.frontchannel_logout_session_required,
            allowed_grants: input.allowed_grants,
            allowed_scopes: ScopeSet::parse_space_delimited(&input.allowed_scopes)?,
            resource_policy: input.resource_policy,
            consent_required: input.consent_required,
            dpop_bound_access_tokens: input.dpop_bound_access_tokens,
            enabled: input.enabled,
            obo_policy: input.obo_policy,
            token_contract,
            auth_flow_slug,
            organization_mode,
            software_id: existing.as_ref().and_then(|c| c.software_id.clone()),
            admin_email,
            secret_rotation_policy,
            secret_rotation_webhook_url,
            secret_rotation_webhook_secret,
            previous_secret_hash,
            previous_secret_expires_at,
            client_secret_rotated_at,
            client_secret_expires_at,
            client_secret_rotation_notified_at,
            created_at,
            updated_at: now,
        };
        self.upsert_client(ctx, &client).await
    }

    pub async fn upsert_client(
        &self,
        ctx: &RequestContext,
        client: &Client,
    ) -> Result<(), DomainError> {
        if client
            .allowed_scopes
            .iter()
            .any(|s| s.as_str() == GLOBAL_ADMIN_SCOPE)
        {
            if !ctx.principal.scopes.contains(GLOBAL_ADMIN_SCOPE) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "assigning '{GLOBAL_ADMIN_SCOPE}' to a client requires '{GLOBAL_ADMIN_SCOPE}'"
                    ),
                });
            }
            if !self.is_control_plane_tenant(&ctx.tenant) {
                let control_plane = self
                    .global_admin_tenant
                    .as_ref()
                    .map_or("", TenantSlug::as_str);
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "scope '{GLOBAL_ADMIN_SCOPE}' may only be assigned to clients in the control-plane tenant '{control_plane}'"
                    ),
                });
            }
        }
        ClientSecretRotationService::validate_settings(
            client.admin_email.as_deref(),
            client.secret_rotation_webhook_url.as_deref(),
        )?;
        let existed = self
            .clients
            .find(ctx.tenant.id, &client.id)
            .await?
            .is_some();
        if existed && !client.supports_user_assignments() {
            let assignments = self
                .clients
                .get_assignments(ctx.tenant.id, &client.id)
                .await?;
            if assignments.is_restricted() {
                return Err(DomainError::Validation(format!(
                    "client '{}' has user or group assignments; clear them before removing all user-based grants",
                    client.id.as_str()
                )));
            }
        }
        self.clients.upsert(client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, ctx.tenant.id)
            .await?;
        let details = if existed {
            AuditDetails::ClientUpdated {
                client_id: client.id.clone(),
            }
        } else {
            AuditDetails::ClientCreated {
                client_id: client.id.clone(),
                kind: match client.kind {
                    ClientKind::Public => "public".into(),
                    ClientKind::Confidential => "confidential".into(),
                },
                source: ClientCreationSource::Admin,
            }
        };
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(ctx.tenant.id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            details,
        ));
        Ok(())
    }

    /// Returns the optional local user and group assignments restricting login to `client_id`.
    pub async fn get_client_assignments(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<ClientAssignments, DomainError> {
        let Some(_client) = self.clients.find(tenant_id, client_id).await? else {
            return Err(DomainError::ClientNotFound);
        };
        self.clients.get_assignments(tenant_id, client_id).await
    }

    /// Replaces the optional local user and group assignments restricting login to `client_id`.
    ///
    /// Empty assignments clear all restrictions so all eligible tenant users may log in.
    /// Non-empty assignments require the client to allow at least one user-based grant
    /// (`authorization_code` or `device_code`), and all referenced users and groups must
    /// belong to `tenant_id`.
    pub async fn set_client_assignments(
        &self,
        ctx: &RequestContext,
        client_id: &ClientId,
        assignments: &ClientAssignments,
    ) -> Result<ClientAssignments, DomainError> {
        let tenant_id = ctx.tenant.id;
        let Some(client) = self.clients.find(tenant_id, client_id).await? else {
            return Err(DomainError::ClientNotFound);
        };

        let mut user_ids_seen = BTreeSet::new();
        let mut dedup_users = Vec::new();
        for &uid in &assignments.user_ids {
            if user_ids_seen.insert(uid.as_uuid()) {
                dedup_users.push(uid);
            }
        }

        let mut group_ids_seen = BTreeSet::new();
        let mut dedup_groups = Vec::new();
        for &gid in &assignments.group_ids {
            if group_ids_seen.insert(gid.as_uuid()) {
                dedup_groups.push(gid);
            }
        }

        let normalized = ClientAssignments {
            user_ids: dedup_users,
            group_ids: dedup_groups,
        };

        if normalized.is_restricted() && !client.supports_user_assignments() {
            return Err(DomainError::Validation(format!(
                "client '{}' does not support user-based grants (authorization_code or device_code)",
                client_id.as_str()
            )));
        }

        for &uid in &normalized.user_ids {
            if self.users.find_by_id(tenant_id, uid).await?.is_none() {
                return Err(DomainError::Validation(format!(
                    "user '{}' not found in tenant",
                    uid.as_uuid()
                )));
            }
        }

        if !normalized.group_ids.is_empty() {
            let tenant_groups: BTreeSet<uuid::Uuid> = self
                .users
                .list_groups(tenant_id)
                .await?
                .into_iter()
                .map(|g| g.id.as_uuid())
                .collect();
            for &gid in &normalized.group_ids {
                if !tenant_groups.contains(&gid.as_uuid()) {
                    return Err(DomainError::Validation(format!(
                        "group '{}' not found in tenant",
                        gid.as_uuid()
                    )));
                }
            }
        }

        self.clients
            .set_assignments(tenant_id, client_id, &normalized)
            .await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::ClientUpdated {
                client_id: client_id.clone(),
            },
        ));
        Ok(normalized)
    }

    pub async fn list_users(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
        self.users.list_for_tenant(tenant_id).await
    }

    pub async fn list_users_paginated(
        &self,
        tenant_id: TenantId,
        limit: usize,
        offset: usize,
        search: Option<&str>,
    ) -> Result<(Vec<User>, u64), DomainError> {
        self.users
            .list_for_tenant_paginated(tenant_id, limit, offset, search)
            .await
    }

    pub async fn get_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<User, DomainError> {
        self.users
            .find_by_id(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_user(
        &self,
        ctx: &RequestContext,
        email: EmailAddress,
        display_name: Option<String>,
        password: Option<SecretString>,
        tags: rciam_domain::models::TagMap,
        attributes: serde_json::Map<String, serde_json::Value>,
        email_verified: Option<bool>,
        enabled: Option<bool>,
    ) -> Result<User, DomainError> {
        let tenant_id = ctx.tenant.id;
        let password_hash = match password {
            Some(p) => Some(self.hasher.hash_secret(&p).await?),
            None => None,
        };
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id,
            email,
            email_verified: email_verified.unwrap_or(true),
            username: None,
            user_store_id: None,
            external_id: None,
            display_name,
            password_hash,
            attributes,
            tags,
            enabled: enabled.unwrap_or(true),
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.users.upsert(&user).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::UserCreated {
                user_id: user.id,
                source: UserCreationSource::Admin,
                email_verified: user.email_verified,
            },
        ));
        Ok(user)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_user(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        email: Option<EmailAddress>,
        display_name: Option<Option<String>>,
        password: Option<SecretString>,
        email_verified: Option<bool>,
        enabled: Option<bool>,
        tags: Option<rciam_domain::models::TagMap>,
        attributes: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<User, DomainError> {
        let tenant_id = ctx.tenant.id;
        let mut user = self
            .users
            .find_by_id(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::Validation("user not found".into()))?;
        let mut changed_fields: Vec<String> = Vec::new();

        if let Some(new_email) = email
            && new_email != user.email
        {
            if let Some(existing) = self.users.find_by_email(tenant_id, &new_email).await?
                && existing.id != user.id
            {
                return Err(DomainError::Validation(
                    "a user with that email already exists".into(),
                ));
            }
            user.email = new_email;
            changed_fields.push("email".into());
        }
        if let Some(new_display_name) = display_name {
            user.display_name = new_display_name;
            changed_fields.push("display_name".into());
        }
        if let Some(new_password) = password {
            user.password_hash = Some(self.hasher.hash_secret(&new_password).await?);
            changed_fields.push("password".into());
        }
        if let Some(new_verified) = email_verified {
            user.email_verified = new_verified;
            changed_fields.push("email_verified".into());
        }
        let was_enabled = user.enabled;
        let mut disabled_now = false;
        if let Some(new_enabled) = enabled {
            disabled_now = was_enabled && !new_enabled;
            user.enabled = new_enabled;
            changed_fields.push("enabled".into());
        }
        if let Some(new_tags) = tags {
            user.tags = new_tags;
            changed_fields.push("tags".into());
        }
        if let Some(new_attributes) = attributes {
            user.attributes = new_attributes;
            changed_fields.push("attributes".into());
        }

        user.updated_at = Utc::now();
        self.users.update_user(&user).await?;
        if disabled_now {
            // A disabled user must lose all existing authenticated state immediately.
            if let Some(sessions) = &self.sessions {
                sessions.revoke_all_for_user(tenant_id, user.id).await?;
            }
            if let Some(tokens) = &self.tokens {
                tokens
                    .revoke_refresh_token_families_by_user(tenant_id, user.id)
                    .await?;
            }
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::UserUpdated {
                user_id: user.id,
                changed_fields,
            },
        ));
        Ok(user)
    }

    /// Unlocks a user account and clears persisted failed login counters.
    pub async fn unlock_user(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
    ) -> Result<User, DomainError> {
        let tenant_id = ctx.tenant.id;
        let user = self
            .users
            .unlock_user(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant_id), Some(ctx.tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AccountUnlocked {
                user_id: user.id,
                reason: "admin_unlock".into(),
            },
        ));
        Ok(user)
    }

    pub async fn set_user_tags(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        tags: rciam_domain::models::TagMap,
    ) -> Result<User, DomainError> {
        let tenant_id = ctx.tenant.id;
        let mut user = self
            .users
            .find_by_id(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::Validation("user not found".into()))?;
        user.tags = tags;
        user.updated_at = Utc::now();
        self.users.upsert(&user).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::UserUpdated {
                user_id: user.id,
                changed_fields: vec!["tags".into()],
            },
        ));
        Ok(user)
    }

    pub async fn list_groups(&self, tenant_id: TenantId) -> Result<Vec<Group>, DomainError> {
        self.users.list_groups(tenant_id).await
    }

    pub async fn count_group_members(
        &self,
        tenant_id: TenantId,
    ) -> Result<HashMap<GroupId, usize>, DomainError> {
        self.users.count_group_members(tenant_id).await
    }

    pub async fn upsert_group(
        &self,
        ctx: &RequestContext,
        name: String,
        description: Option<String>,
    ) -> Result<Group, DomainError> {
        self.upsert_group_with_actor(
            ctx.tenant.id,
            name,
            description,
            ActorRef::admin(&ctx.principal.subject),
        )
        .await
    }

    pub(crate) async fn upsert_group_with_actor(
        &self,
        tenant_id: TenantId,
        name: String,
        description: Option<String>,
        actor: ActorRef,
    ) -> Result<Group, DomainError> {
        if name.trim().is_empty() {
            return Err(DomainError::Validation("group name is required".into()));
        }
        let group = Group {
            id: GroupId::new(),
            tenant_id,
            name: name.trim().to_owned(),
            description,
            created_at: Utc::now(),
        };
        self.users.upsert_group(&group).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(actor),
            AuditDetails::GroupCreated {
                group_id: group.id,
                group_name: group.name.clone(),
            },
        ));
        Ok(group)
    }

    pub async fn list_groups_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<Group>, DomainError> {
        self.users.list_groups_for_user(tenant_id, user_id).await
    }

    pub async fn list_groups_for_users(
        &self,
        tenant_id: TenantId,
        user_ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
        self.users.list_groups_for_users(tenant_id, user_ids).await
    }

    pub async fn set_user_groups(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        group_ids: &[GroupId],
    ) -> Result<(), DomainError> {
        self.set_user_groups_with_actor(
            ctx.tenant.id,
            user_id,
            group_ids,
            ActorRef::admin(&ctx.principal.subject),
        )
        .await
    }

    pub(crate) async fn set_user_groups_with_actor(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        group_ids: &[GroupId],
        actor: ActorRef,
    ) -> Result<(), DomainError> {
        if self.users.find_by_id(tenant_id, user_id).await?.is_none() {
            return Err(DomainError::Validation("user not found".into()));
        }
        if !group_ids.is_empty() {
            let tenant_groups: BTreeSet<uuid::Uuid> = self
                .users
                .list_groups(tenant_id)
                .await?
                .into_iter()
                .map(|g| g.id.as_uuid())
                .collect();
            for gid in group_ids {
                if !tenant_groups.contains(&gid.as_uuid()) {
                    return Err(DomainError::Validation(format!(
                        "group '{}' not found in tenant",
                        gid.as_uuid()
                    )));
                }
            }
        }
        self.users
            .set_user_groups(tenant_id, user_id, group_ids)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(actor),
            AuditDetails::UserGroupsUpdated {
                user_id,
                group_ids: group_ids.to_vec(),
            },
        ));
        Ok(())
    }

    pub async fn set_group_members(
        &self,
        ctx: &RequestContext,
        group_id: GroupId,
        user_ids: &[UserId],
    ) -> Result<(), DomainError> {
        let tenant_id = ctx.tenant.id;
        let groups = self.users.list_groups(tenant_id).await?;
        let group = groups
            .into_iter()
            .find(|g| g.id == group_id)
            .ok_or_else(|| DomainError::Validation("group not found".into()))?;
        for uid in user_ids {
            if self.users.find_by_id(tenant_id, *uid).await?.is_none() {
                return Err(DomainError::Validation(format!(
                    "user '{}' not found in tenant",
                    uid.as_uuid()
                )));
            }
        }
        self.users
            .set_group_members(tenant_id, group_id, user_ids)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::GroupUpdated {
                group_id,
                group_name: group.name,
            },
        ));
        Ok(())
    }

    pub async fn update_group(
        &self,
        ctx: &RequestContext,
        group_id: GroupId,
        name: String,
        description: Option<String>,
    ) -> Result<Group, DomainError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation("group name is required".into()));
        }
        let tenant_id = ctx.tenant.id;
        let groups = self.users.list_groups(tenant_id).await?;
        let Some(existing) = groups.iter().find(|g| g.id == group_id).cloned() else {
            return Err(DomainError::NotFound(format!(
                "group '{}' not found",
                group_id.as_uuid()
            )));
        };
        if groups.iter().any(|g| g.id != group_id && g.name == trimmed) {
            return Err(DomainError::Conflict(format!(
                "group '{trimmed}' already exists"
            )));
        }
        let updated = Group {
            id: existing.id,
            tenant_id,
            name: trimmed.to_owned(),
            description,
            created_at: existing.created_at,
        };
        if !self.users.update_group(&updated).await? {
            return Err(DomainError::NotFound(format!(
                "group '{}' not found",
                group_id.as_uuid()
            )));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::GroupUpdated {
                group_id: updated.id,
                group_name: updated.name.clone(),
            },
        ));
        Ok(updated)
    }

    pub async fn list_group_members(
        &self,
        ctx: &RequestContext,
        group_id: GroupId,
    ) -> Result<Vec<User>, DomainError> {
        let tenant_id = ctx.tenant.id;
        let groups = self.users.list_groups(tenant_id).await?;
        if !groups.iter().any(|g| g.id == group_id) {
            return Err(DomainError::NotFound(format!(
                "group '{}' not found",
                group_id.as_uuid()
            )));
        }
        self.users.list_group_members(tenant_id, group_id).await
    }

    pub async fn patch_group_members(
        &self,
        ctx: &RequestContext,
        group_id: GroupId,
        add_user_ids: &[UserId],
        remove_user_ids: &[UserId],
    ) -> Result<(), DomainError> {
        let tenant_id = ctx.tenant.id;
        let groups = self.users.list_groups(tenant_id).await?;
        let group = groups
            .into_iter()
            .find(|g| g.id == group_id)
            .ok_or_else(|| {
                DomainError::NotFound(format!("group '{}' not found", group_id.as_uuid()))
            })?;
        for uid in add_user_ids {
            if self.users.find_by_id(tenant_id, *uid).await?.is_none() {
                return Err(DomainError::Validation(format!(
                    "user '{}' not found in tenant",
                    uid.as_uuid()
                )));
            }
        }
        self.users
            .patch_group_members(tenant_id, group_id, add_user_ids, remove_user_ids)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::GroupUpdated {
                group_id,
                group_name: group.name,
            },
        ));
        Ok(())
    }

    pub async fn list_keys(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
        self.keys_repo.list_valid(tenant_id).await
    }

    pub async fn list_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError> {
        self.keys_repo.list_valid_encryption_keys(tenant_id).await
    }

    pub async fn generate_key(&self, ctx: &RequestContext) -> Result<SigningKey, DomainError> {
        let tenant_id = ctx.tenant.id;
        let key = self.key_manager.generate_active_key(tenant_id).await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant_id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyGenerated {
                key_id: key.id.clone(),
                key_use: "sig".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn generate_key_with_algorithm(
        &self,
        ctx: &RequestContext,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        let tenant_id = ctx.tenant.id;
        let key = self
            .key_manager
            .generate_active_key_with_algorithm(tenant_id, algorithm)
            .await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant_id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyGenerated {
                key_id: key.id.clone(),
                key_use: "sig".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn generate_encryption_key(
        &self,
        ctx: &RequestContext,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        let tenant_id = ctx.tenant.id;
        let key = self
            .key_manager
            .generate_encryption_key(tenant_id, algorithm)
            .await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant_id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyGenerated {
                key_id: key.id.clone(),
                key_use: "enc".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn deactivate_key(
        &self,
        ctx: &RequestContext,
        key_id: &KeyId,
    ) -> Result<(), DomainError> {
        let tenant = &ctx.tenant;
        self.key_manager.deactivate_key(tenant, key_id).await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant.id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyDeactivated {
                key_id: key_id.clone(),
                key_use: "sig".into(),
                algorithm: "unknown".into(),
            },
        ));
        Ok(())
    }

    pub async fn rotate_key(&self, ctx: &RequestContext) -> Result<SigningKey, DomainError> {
        let tenant = &ctx.tenant;
        let key = self.key_manager.rotate_key(tenant).await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant.id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyRotated {
                key_id: key.id.clone(),
                key_use: "sig".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn rotate_key_with_algorithm(
        &self,
        ctx: &RequestContext,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        let tenant = &ctx.tenant;
        let key = self
            .key_manager
            .rotate_key_with_algorithm(tenant, algorithm)
            .await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant.id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyRotated {
                key_id: key.id.clone(),
                key_use: "sig".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn rotate_encryption_key(
        &self,
        ctx: &RequestContext,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        let tenant = &ctx.tenant;
        let key = self
            .key_manager
            .rotate_encryption_key(tenant, algorithm)
            .await?;
        self.invalidator.notify(CacheTopic::Jwks, tenant.id).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::KeyRotated {
                key_id: key.id.clone(),
                key_use: "enc".into(),
                algorithm: format!("{:?}", key.algorithm),
            },
        ));
        Ok(key)
    }

    pub async fn list_idps(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<IdentityProvider>, DomainError> {
        self.federation.list_idps(tenant_id).await
    }

    pub async fn find_idp(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        self.federation.find_idp_by_slug(tenant_id, slug).await
    }

    pub async fn discover_oidc_idp(
        &self,
        issuer_url: &str,
    ) -> Result<OidcDiscoveryMetadata, DomainError> {
        let client = self.oidc_client.as_ref().ok_or_else(|| {
            DomainError::Internal("OIDC federation client not configured on AdminService".into())
        })?;
        client.discover_metadata(issuer_url).await
    }

    pub async fn upsert_idp(
        &self,
        ctx: &RequestContext,
        idp: &IdentityProvider,
    ) -> Result<(), DomainError> {
        self.upsert_idp_with_actor(idp, ActorRef::admin(&ctx.principal.subject))
            .await
    }

    /// Creates or updates an external IdP from an admin input payload,
    /// preserving existing OIDC secrets and identity metadata when omitted.
    pub async fn upsert_idp_from_input(
        &self,
        ctx: &RequestContext,
        input: UpsertIdpInput,
    ) -> Result<(), DomainError> {
        let existing = self.find_idp(ctx.tenant.id, &input.slug).await?;
        let prev_oidc = existing.as_ref().and_then(|e| e.oidc.as_ref());

        let oidc = input.oidc.map(|mut o| {
            if o.client_secret.is_none() {
                o.client_secret = prev_oidc.and_then(|p| p.client_secret.clone());
            }
            if o.private_key_pem.is_none() {
                o.private_key_pem = prev_oidc.and_then(|p| p.private_key_pem.clone());
            }
            o
        });

        let idp = IdentityProvider {
            id: existing.as_ref().map_or_else(uuid::Uuid::new_v4, |e| e.id),
            tenant_id: ctx.tenant.id,
            slug: input.slug,
            display_name: input.display_name,
            protocol: input.protocol,
            oidc,
            saml: input.saml,
            attribute_mapping: input.attribute_mapping,
            rbac_mapping: input.rbac_mapping.unwrap_or_else(|| {
                existing
                    .as_ref()
                    .map(|e| e.rbac_mapping.clone())
                    .unwrap_or_default()
            }),
            provisioning_mode: input.provisioning_mode.unwrap_or_else(|| {
                existing
                    .as_ref()
                    .map(|e| e.provisioning_mode)
                    .unwrap_or_default()
            }),
            email_linking_policy: input.email_linking_policy.unwrap_or_else(|| {
                existing
                    .as_ref()
                    .map(|e| e.email_linking_policy)
                    .unwrap_or_default()
            }),
            tags: input.tags,
            enabled: input.enabled,
            created_at: existing.map_or_else(Utc::now, |e| e.created_at),
        };
        self.upsert_idp(ctx, &idp).await
    }

    pub(crate) async fn upsert_idp_with_actor(
        &self,
        idp: &IdentityProvider,
        actor: ActorRef,
    ) -> Result<(), DomainError> {
        let mut idp = idp.clone();
        if let Some(ref mut oidc) = idp.oidc {
            let needs_discovery = oidc.authorization_endpoint.trim().is_empty()
                || oidc.token_endpoint.trim().is_empty()
                || oidc.jwks_uri.trim().is_empty();
            if needs_discovery && let Some(client) = &self.oidc_client {
                let meta = client.discover_metadata(&oidc.issuer_url).await?;
                if oidc.authorization_endpoint.trim().is_empty()
                    && let Some(v) = meta.authorization_endpoint
                {
                    oidc.authorization_endpoint = v;
                }
                if oidc.token_endpoint.trim().is_empty()
                    && let Some(v) = meta.token_endpoint
                {
                    oidc.token_endpoint = v;
                }
                if oidc.jwks_uri.trim().is_empty()
                    && let Some(v) = meta.jwks_uri
                {
                    oidc.jwks_uri = v;
                }
                if oidc.end_session_endpoint.is_none() {
                    oidc.end_session_endpoint = meta.end_session_endpoint;
                }
                if !oidc.frontchannel_logout_supported {
                    oidc.frontchannel_logout_supported = meta.frontchannel_logout_supported;
                }
                if !oidc.backchannel_logout_supported {
                    oidc.backchannel_logout_supported = meta.backchannel_logout_supported;
                }
            }
            if oidc.authorization_endpoint.trim().is_empty()
                || oidc.token_endpoint.trim().is_empty()
                || oidc.jwks_uri.trim().is_empty()
            {
                return Err(DomainError::Validation(
                    "OIDC identity provider requires authorization_endpoint, token_endpoint, and jwks_uri"
                        .into(),
                ));
            }
        }
        let existed = self
            .federation
            .find_idp_by_slug(idp.tenant_id, &idp.slug)
            .await?
            .is_some();
        self.federation.upsert_idp(&idp).await?;
        self.invalidator
            .notify(CacheTopic::Idps, idp.tenant_id)
            .await?;
        let protocol = match idp.protocol {
            FederationProtocol::Oidc => "oidc".to_owned(),
            FederationProtocol::Saml2 => "saml2".to_owned(),
        };
        let details = if existed {
            AuditDetails::IdpUpdated {
                idp_id: idp.id,
                protocol,
            }
        } else {
            AuditDetails::IdpCreated {
                idp_id: idp.id,
                protocol,
            }
        };
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(idp.tenant_id),
            Some(actor),
            details,
        ));
        Ok(())
    }

    pub async fn update_hooks(
        &self,
        ctx: &RequestContext,
        hooks: TenantHookScripts,
    ) -> Result<TenantHookScripts, DomainError> {
        let mut tenant = ctx.tenant.clone();
        if let Some(base_url_repo) = &self.base_url_repo
            && let Some(raw) = base_url_repo.find_raw_by_slug(&tenant.slug).await?
        {
            tenant.issuer = raw.issuer;
        }
        tenant.settings.hooks = hooks.clone();
        tenant.updated_at = Utc::now();
        self.tenants.upsert(&tenant).await?;
        self.invalidate_discovery();
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.invalidator
            .notify(CacheTopic::Tenant, tenant.id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::HooksUpdated {
                tenant_id: tenant.id,
            },
        ));
        Ok(hooks)
    }

    pub async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
        self.hasher.hash_secret(secret).await
    }

    pub(crate) fn has_token_contracts(&self) -> bool {
        self.token_contracts.is_some()
    }

    fn require_contract_repo(&self) -> Result<&Arc<dyn TokenContractRepository>, DomainError> {
        self.token_contracts.as_ref().ok_or_else(|| {
            DomainError::Internal("token contract repository is not configured".into())
        })
    }

    pub async fn list_contracts(
        &self,
        tenant_id: Option<TenantId>,
    ) -> Result<Vec<TokenContract>, DomainError> {
        let repo = self.require_contract_repo()?;
        match tenant_id {
            Some(tid) => repo.list_for_tenant(tid).await,
            None => repo.list_global().await,
        }
    }

    pub async fn get_contract(
        &self,
        tenant_id: Option<TenantId>,
        slug: &str,
    ) -> Result<Option<TokenContract>, DomainError> {
        self.require_contract_repo()?
            .find_by_slug(tenant_id, slug)
            .await
    }

    pub async fn upsert_contract(
        &self,
        ctx: &RequestContext,
        contract: TokenContract,
    ) -> Result<TokenContract, DomainError> {
        self.upsert_contract_with_actor(contract, ActorRef::admin(&ctx.principal.subject))
            .await
    }

    pub(crate) async fn upsert_contract_with_actor(
        &self,
        contract: TokenContract,
        actor: ActorRef,
    ) -> Result<TokenContract, DomainError> {
        let repo = self.require_contract_repo()?;
        let parent = match &contract.extends {
            Some(parent_ref) => {
                let parent_tenant = match parent_ref.scope {
                    ContractScope::Global => None,
                    ContractScope::Tenant => contract.tenant_id,
                };
                Some(
                    repo.find_by_slug(parent_tenant, &parent_ref.slug)
                        .await?
                        .ok_or_else(|| {
                            DomainError::Validation(format!(
                                "parent token contract '{parent_ref}' not found"
                            ))
                        })?,
                )
            }
            None => None,
        };
        let _ = TokenContractService::validate_and_compile(&contract, parent.as_ref())?;
        let saved = repo.upsert(&contract).await?;
        if let Some(svc) = &self.contract_service {
            svc.invalidate_all();
        }
        self.invalidator
            .notify(
                CacheTopic::TokenContracts,
                saved
                    .tenant_id
                    .unwrap_or_else(|| TenantId::from_uuid(uuid::Uuid::nil())),
            )
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            saved
                .tenant_id
                .map_or_else(TenantRef::system, TenantRef::by_id),
            Some(actor),
            AuditDetails::TokenContractUpserted {
                contract_id: saved.slug.clone(),
            },
        ));
        Ok(saved)
    }

    pub async fn delete_contract(
        &self,
        ctx: &RequestContext,
        tenant_id: Option<TenantId>,
        slug: &str,
    ) -> Result<(), DomainError> {
        let deleted = self
            .require_contract_repo()?
            .delete(tenant_id, slug)
            .await?;
        if !deleted {
            return Err(DomainError::NotFound(format!(
                "token contract '{slug}' not found"
            )));
        }
        if let Some(svc) = &self.contract_service {
            svc.invalidate_all();
        }
        self.invalidator
            .notify(
                CacheTopic::TokenContracts,
                tenant_id.unwrap_or_else(|| TenantId::from_uuid(uuid::Uuid::nil())),
            )
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_id.map_or_else(TenantRef::system, TenantRef::by_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::TokenContractDeleted {
                contract_id: slug.to_owned(),
            },
        ));
        Ok(())
    }

    pub async fn delete_global_contract(
        &self,
        ctx: &RequestContext,
        slug: &str,
    ) -> Result<(), DomainError> {
        if !ctx.principal.scopes.contains(GLOBAL_ADMIN_SCOPE) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("missing required scope '{GLOBAL_ADMIN_SCOPE}'"),
            });
        }
        if !self.is_control_plane_tenant(&ctx.tenant) {
            let control_plane = self
                .global_admin_tenant
                .as_ref()
                .map_or("", TenantSlug::as_str);
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "scope '{GLOBAL_ADMIN_SCOPE}' is only accepted from the control-plane tenant '{control_plane}'"
                ),
            });
        }
        self.delete_contract(ctx, None, slug).await
    }

    pub async fn test_contract(
        &self,
        tenant_id: Option<TenantId>,
        slug: &str,
        ctx: &AuthContext,
    ) -> Result<EvaluatedContractClaims, DomainError> {
        let repo = self.require_contract_repo()?;
        let contract = repo
            .find_by_slug(tenant_id, slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("token contract '{slug}' not found")))?;
        let parent = match &contract.extends {
            Some(parent_ref) => {
                let parent_tenant = match parent_ref.scope {
                    ContractScope::Global => None,
                    ContractScope::Tenant => tenant_id,
                };
                Some(
                    repo.find_by_slug(parent_tenant, &parent_ref.slug)
                        .await?
                        .ok_or_else(|| {
                            DomainError::Validation(format!(
                                "parent token contract '{parent_ref}' not found"
                            ))
                        })?,
                )
            }
            None => None,
        };
        let compiled = TokenContractService::validate_and_compile(&contract, parent.as_ref())?;
        TokenContractService::evaluate(&compiled, ctx)
    }

    fn require_resource_repo(&self) -> Result<&Arc<dyn ResourceRepository>, DomainError> {
        self.resources
            .as_ref()
            .ok_or_else(|| DomainError::Internal("resource repository is not configured".into()))
    }

    pub async fn list_resources(&self, ctx: &RequestContext) -> Result<Vec<Resource>, DomainError> {
        let repo = self.require_resource_repo()?;
        repo.list_for_tenant(ctx.tenant.id).await
    }

    pub async fn upsert_resource(
        &self,
        ctx: &RequestContext,
        resource: &Resource,
    ) -> Result<Resource, DomainError> {
        if resource.tenant_id != ctx.tenant.id {
            return Err(DomainError::Validation(
                "cannot modify resource in another tenant".into(),
            ));
        }
        let repo = self.require_resource_repo()?;
        let saved = repo.upsert(resource).await?;
        self.invalidator
            .notify(CacheTopic::Resources, ctx.tenant.id)
            .await?;
        Ok(saved)
    }

    pub async fn delete_resource(
        &self,
        ctx: &RequestContext,
        id: uuid::Uuid,
    ) -> Result<(), DomainError> {
        let repo = self.require_resource_repo()?;
        let deleted = repo.delete(ctx.tenant.id, id).await?;
        if !deleted {
            return Err(DomainError::NotFound("resource not found".into()));
        }
        self.invalidator
            .notify(CacheTopic::Resources, ctx.tenant.id)
            .await?;
        Ok(())
    }

    fn require_session_repo(&self) -> Result<&Arc<dyn SessionRepository>, DomainError> {
        self.sessions.as_ref().ok_or_else(|| {
            DomainError::Internal("session repository not configured on AdminService".into())
        })
    }

    /// Lists active sessions for the tenant, lazily revoking any that have exceeded the
    /// inactivity timeout and enriching remaining sessions with user email/display_name.
    pub async fn list_active_sessions(
        &self,
        tenant: &Tenant,
    ) -> Result<Vec<AdminSessionInfo>, DomainError> {
        let sessions_repo = self.require_session_repo()?;
        let raw_sessions = sessions_repo.list_active_for_tenant(tenant.id).await?;
        let users = self.users.list_for_tenant(tenant.id).await?;
        let user_map: HashMap<UserId, User> = users.into_iter().map(|u| (u.id, u)).collect();
        let now = Utc::now();
        let mut active = Vec::with_capacity(raw_sessions.len());

        for session in raw_sessions {
            if !session.is_active_at(now, &tenant.settings.session_policy) {
                crate::session::revoke_session_and_tokens(
                    sessions_repo.as_ref(),
                    self.tokens.as_deref(),
                    tenant.id,
                    session.id,
                )
                .await?;
                continue;
            }
            let user = session.user_id.and_then(|uid| user_map.get(&uid));
            let fed = session.federated_identity.as_ref();
            let idle_expires_at = session.idle_expires_at(&tenant.settings.session_policy);
            active.push(AdminSessionInfo {
                user_email: user
                    .map(|u| u.email.as_str().to_owned())
                    .or_else(|| fed.and_then(|f| f.email.clone())),
                user_display_name: user
                    .and_then(|u| u.display_name.clone())
                    .or_else(|| fed.and_then(|f| f.display_name.clone())),
                idle_expires_at,
                session,
            });
        }

        Ok(active)
    }

    /// Revokes an active user session and all linked refresh token families.
    pub async fn revoke_session(
        &self,
        ctx: &RequestContext,
        session_id: SessionId,
    ) -> Result<(), DomainError> {
        let sessions_repo = self.require_session_repo()?;
        crate::session::revoke_session_and_tokens_with_actor(
            sessions_repo.as_ref(),
            self.tokens.as_deref(),
            ctx.tenant.id,
            session_id,
            SessionRevokedBy::Admin,
            Some(ActorRef::admin(&ctx.principal.subject)),
            self.audit.as_ref(),
        )
        .await
    }

    /// Extends an active user session's absolute expiration by `extend_by_secs`
    /// (from `max(session.expires_at, now)`) and refreshes `last_activity_at`.
    pub async fn extend_session(
        &self,
        ctx: &RequestContext,
        session_id: SessionId,
        extend_by_secs: u64,
    ) -> Result<AdminSessionInfo, DomainError> {
        let tenant = &ctx.tenant;
        if extend_by_secs == 0 {
            return Err(DomainError::Validation(
                "extend_by_secs must be greater than 0".into(),
            ));
        }
        let sessions_repo = self.require_session_repo()?;
        let existing = sessions_repo
            .find_by_id(tenant.id, session_id)
            .await?
            .ok_or_else(|| DomainError::Validation(format!("session {session_id} not found")))?;
        if existing.revoked_at.is_some() {
            return Err(DomainError::Validation(
                "cannot extend a revoked session".into(),
            ));
        }
        let now = Utc::now();
        let base = existing.expires_at.max(now);
        let delta = Duration::seconds(i64::try_from(extend_by_secs).unwrap_or(3_600));
        let updated = sessions_repo
            .extend(tenant.id, session_id, base + delta, now)
            .await?
            .ok_or_else(|| DomainError::Validation(format!("session {session_id} not found")))?;

        let user = match updated.user_id {
            Some(uid) => self.users.find_by_id(tenant.id, uid).await?,
            None => None,
        };
        let principal_id = updated.principal_id().unwrap_or_else(UserId::new);
        let fed = updated.federated_identity.as_ref();
        let idle_expires_at = updated.idle_expires_at(&tenant.settings.session_policy);
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::SessionExtended {
                session_id,
                user_id: principal_id,
                new_expires_at: updated.expires_at,
            },
        ));
        Ok(AdminSessionInfo {
            user_email: user
                .as_ref()
                .map(|u| u.email.as_str().to_owned())
                .or_else(|| fed.and_then(|f| f.email.clone())),
            user_display_name: user
                .and_then(|u| u.display_name)
                .or_else(|| fed.and_then(|f| f.display_name.clone())),
            idle_expires_at,
            session: updated,
        })
    }

    fn require_auth_flow_repo(&self) -> Result<&Arc<dyn AuthFlowRepository>, DomainError> {
        self.auth_flows.as_ref().ok_or_else(|| {
            DomainError::Internal("auth flow repository is not configured on AdminService".into())
        })
    }

    /// Lists all custom authentication flows configured for a tenant.
    pub async fn list_auth_flows(&self, tenant_id: TenantId) -> Result<Vec<AuthFlow>, DomainError> {
        self.require_auth_flow_repo()?
            .list_for_tenant(tenant_id)
            .await
    }

    /// Fetches a single authentication flow by ID.
    pub async fn get_auth_flow(
        &self,
        tenant_id: TenantId,
        id: uuid::Uuid,
    ) -> Result<AuthFlow, DomainError> {
        self.require_auth_flow_repo()?
            .find_by_id(tenant_id, id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("auth flow '{id}' not found")))
    }

    /// Fetches a single authentication flow by slug.
    pub async fn get_auth_flow_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<AuthFlow>, DomainError> {
        self.require_auth_flow_repo()?
            .find_by_slug(tenant_id, slug)
            .await
    }

    /// Creates a new authentication flow for a tenant.
    pub async fn create_auth_flow(
        &self,
        ctx: &RequestContext,
        flow: &AuthFlow,
    ) -> Result<(), DomainError> {
        if flow.slug.trim().is_empty() {
            return Err(DomainError::Validation(
                "auth flow slug cannot be empty".into(),
            ));
        }
        if flow.display_name.trim().is_empty() {
            return Err(DomainError::Validation(
                "auth flow display_name cannot be empty".into(),
            ));
        }
        self.require_auth_flow_repo()?.create(flow).await?;
        self.invalidate_discovery();
        self.invalidator
            .notify(CacheTopic::AuthFlows, flow.tenant_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(flow.tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthFlowConfigCreated {
                flow_slug: flow.slug.clone(),
            },
        ));
        Ok(())
    }

    /// Updates an existing authentication flow.
    pub async fn update_auth_flow(
        &self,
        ctx: &RequestContext,
        flow: &AuthFlow,
    ) -> Result<(), DomainError> {
        if flow.slug.trim().is_empty() {
            return Err(DomainError::Validation(
                "auth flow slug cannot be empty".into(),
            ));
        }
        if flow.display_name.trim().is_empty() {
            return Err(DomainError::Validation(
                "auth flow display_name cannot be empty".into(),
            ));
        }
        let repo = self.require_auth_flow_repo()?;
        if repo.find_by_id(flow.tenant_id, flow.id).await?.is_none() {
            return Err(DomainError::NotFound(format!(
                "auth flow '{}' not found",
                flow.slug
            )));
        }
        repo.update(flow).await?;
        self.invalidate_discovery();
        self.invalidator
            .notify(CacheTopic::AuthFlows, flow.tenant_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(flow.tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthFlowConfigUpdated {
                flow_slug: flow.slug.clone(),
            },
        ));
        Ok(())
    }

    /// Deletes a custom authentication flow by ID (built-in flows cannot be deleted).
    pub async fn delete_auth_flow(
        &self,
        ctx: &RequestContext,
        id: uuid::Uuid,
    ) -> Result<(), DomainError> {
        let tenant_id = ctx.tenant.id;
        let repo = self.require_auth_flow_repo()?;
        let existing = repo
            .find_by_id(tenant_id, id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("auth flow '{id}' not found")))?;
        if existing.is_builtin {
            return Err(DomainError::Validation(
                "cannot delete built-in authentication flow".into(),
            ));
        }
        let deleted = repo.delete(tenant_id, id).await?;
        if !deleted {
            return Err(DomainError::NotFound(format!("auth flow '{id}' not found")));
        }
        self.invalidate_discovery();
        self.invalidator
            .notify(CacheTopic::AuthFlows, tenant_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthFlowConfigDeleted {
                flow_slug: existing.slug,
            },
        ));
        Ok(())
    }

    pub(crate) async fn ensure_default_bff_client(
        &self,
        tenant_id: TenantId,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let bff_client_id = ClientId::parse("rciam-admin-bff")?;
        if self
            .clients
            .find(tenant_id, &bff_client_id)
            .await?
            .is_some()
        {
            return Ok(());
        }

        let bff_public_url =
            std::env::var("BFF_PUBLIC_URL").unwrap_or_else(|_| "http://localhost:3000".into());
        let env_secret = std::env::var("BFF_CLIENT_SECRET").ok();
        let allow_dev_secret =
            std::env::var("BFF_ALLOW_DEV_SECRET").ok().as_deref() == Some("true");
        let raw_secret =
            resolve_bff_client_secret(&bff_public_url, env_secret.as_deref(), allow_dev_secret)?;
        let secret_hash = self
            .hasher
            .hash_secret(&SecretString::from(raw_secret))
            .await?;

        let callback_uri = format!("{}/bff/callback", bff_public_url.trim_end_matches('/'));
        let redirect_uri = RedirectUri::parse(callback_uri)?;

        let bff_client = Client {
            id: bff_client_id,
            tenant_id,
            name: "rCIAM Admin BFF".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(secret_hash),
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![redirect_uri],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::from([GrantType::AuthorizationCode, GrantType::RefreshToken]),
            allowed_scopes: ScopeSet::parse_space_delimited(
                "openid profile email offline_access rciam:admin",
            )?,
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            auth_flow_slug: None,
            organization_mode: ClientOrganizationMode::Disabled,
            token_contract: None,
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
        self.clients.upsert(&bff_client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant_id)
            .await
    }
}

fn normalize_and_preserve_tenant_secrets(
    existing: Option<&TenantSettings>,
    settings: &mut TenantSettings,
) {
    // 1. Client secret rotation webhook signing secret: preserve existing if omitted while URL remains set;
    // clear if URL is cleared or an explicit empty string is sent.
    let prev_webhook_secret =
        existing.and_then(|s| s.client_secret_rotation.default_webhook_secret.clone());
    let has_url = settings
        .client_secret_rotation
        .default_webhook_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    settings.client_secret_rotation.default_webhook_secret = if !has_url {
        None
    } else {
        match settings
            .client_secret_rotation
            .default_webhook_secret
            .take()
        {
            Some(s) if s.is_empty() => None,
            Some(s) => Some(s),
            None => prev_webhook_secret,
        }
    };
    settings.client_secret_rotation.default_webhook_has_secret = false;

    // 2. External API credentials: preserve existing password / API key (matching by API name)
    // when omitted or empty in incoming payloads, and clear persisted `*_configured` flags.
    for api in &mut settings.external_apis {
        let prev_api = existing.and_then(|s| s.external_apis.iter().find(|e| e.name == api.name));
        match &mut api.auth {
            ExternalApiAuth::Basic {
                password,
                password_configured,
                ..
            } => {
                if password.is_empty()
                    && let Some(ExternalApiAuth::Basic {
                        password: prev_password,
                        ..
                    }) = prev_api.map(|e| &e.auth)
                {
                    *password = prev_password.clone();
                }
                *password_configured = false;
            }
            ExternalApiAuth::ApiKey {
                api_key,
                api_key_configured,
                ..
            } => {
                if api_key.is_empty()
                    && let Some(ExternalApiAuth::ApiKey {
                        api_key: prev_key, ..
                    }) = prev_api.map(|e| &e.auth)
                {
                    *api_key = prev_key.clone();
                }
                *api_key_configured = false;
            }
            ExternalApiAuth::None | ExternalApiAuth::ClientCredentials { .. } => {}
        }
    }

    // 3. Self-registration CAPTCHA secret key: preserve existing secret when omitted or empty,
    // and clear persisted `secret_key_configured` flag.
    let prev_captcha_secret = existing.and_then(|s| s.self_registration.captcha.secret_key.clone());
    settings.self_registration.captcha.secret_key =
        match settings.self_registration.captcha.secret_key.take() {
            Some(s) if !s.is_empty() => Some(s),
            _ => prev_captcha_secret,
        };
    settings.self_registration.captcha.secret_key_configured = false;
}

fn sanitize_www_auth_desc(desc: &str) -> String {
    desc.chars()
        .map(|c| match c {
            '"' | '\\' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn invalid_token_unauthorized(
    auth_scheme: &str,
    code: &str,
    description: impl Into<String>,
) -> DomainError {
    let description = description.into();
    let scheme = if auth_scheme.eq_ignore_ascii_case("DPoP")
        || code == OAuthErrorCode::InvalidDpopProof.as_str()
        || code == OAuthErrorCode::UseDpopNonce.as_str()
    {
        "DPoP"
    } else {
        "Bearer"
    };
    let clean_desc = sanitize_www_auth_desc(&description);
    DomainError::Unauthorized {
        code: code.to_owned(),
        description,
        www_authenticate: format!(r#"{scheme} error="{code}", error_description="{clean_desc}""#),
    }
}

fn extract_unverified_issuer(bearer_token: &str) -> Option<IssuerUrl> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let payload_b64 = bearer_token.split('.').nth(1)?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    let iss_str = payload.get("iss").and_then(|v| v.as_str())?;
    IssuerUrl::parse(iss_str).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use rciam_domain::models::key::{EncryptionKey, KeyStatus, SigningKey};
    use rciam_domain::models::user::Group;
    use rciam_domain::ports::crypto::SecretHasher;

    use super::*;

    #[test]
    fn resolve_bff_client_secret_guards_non_localhost_urls() {
        // Non-localhost with unset / empty / default secret must fail when dev override is off.
        for bad in [None, Some(""), Some("   "), Some("bff-dev-secret")] {
            assert!(
                resolve_bff_client_secret("https://admin.example.com", bad, false).is_err(),
                "expected error for {bad:?}"
            );
        }

        // Non-localhost succeeds with explicit non-default secret.
        assert_eq!(
            resolve_bff_client_secret("https://admin.example.com", Some("strong-secret"), false)
                .unwrap(),
            "strong-secret"
        );

        // Non-localhost succeeds when allow_dev_secret is explicitly enabled.
        assert_eq!(
            resolve_bff_client_secret("https://admin.example.com", None, true).unwrap(),
            "bff-dev-secret"
        );

        // Loopback URLs allow default dev secret.
        for url in [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://[::1]:3000",
        ] {
            assert_eq!(
                resolve_bff_client_secret(url, None, false).unwrap(),
                "bff-dev-secret"
            );
        }
    }

    #[derive(Default)]
    struct RecordingInvalidator(Mutex<Vec<(CacheTopic, TenantId)>>);

    #[async_trait]
    impl CacheInvalidator for RecordingInvalidator {
        async fn notify(&self, topic: CacheTopic, tenant_id: TenantId) -> Result<(), DomainError> {
            self.0.lock().unwrap().push((topic, tenant_id));
            Ok(())
        }
    }

    struct StubTenants;
    #[async_trait]
    impl TenantRepository for StubTenants {
        async fn find_by_id(&self, _: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(None)
        }
        async fn find_by_slug(&self, _: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(None)
        }
        async fn find_by_issuer(&self, _: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(None)
        }
        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(&self, _: &Tenant) -> Result<(), DomainError> {
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubClients;
    #[async_trait]
    impl ClientRepository for StubClients {
        async fn find(&self, _: TenantId, _: &ClientId) -> Result<Option<Client>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(&self, _: &Client) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubUsers;
    #[async_trait]
    impl UserRepository for StubUsers {
        async fn find_by_id(&self, _: TenantId, _: UserId) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn find_by_email(
            &self,
            _: TenantId,
            _: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_user(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_password(
            &self,
            _: TenantId,
            _: UserId,
            _: SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<Group>, DomainError> {
            Ok(vec![])
        }
        async fn list_groups_for_users(
            &self,
            _: TenantId,
            _: &[UserId],
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
        }
        async fn list_groups(&self, _: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(vec![])
        }
        async fn count_group_members(
            &self,
            _: TenantId,
        ) -> Result<HashMap<GroupId, usize>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_user_groups(
            &self,
            _: TenantId,
            _: UserId,
            _: &[GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_group_members(
            &self,
            _: TenantId,
            _: GroupId,
            _: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubKeys;
    #[async_trait]
    impl KeyRepository for StubKeys {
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
            Ok(false)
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
            Ok(false)
        }
    }

    struct StubFederation;
    #[async_trait]
    impl FederationRepository for StubFederation {
        async fn find_idp_by_slug(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<IdentityProvider>, DomainError> {
            Ok(None)
        }
        async fn list_idps(&self, _: TenantId) -> Result<Vec<IdentityProvider>, DomainError> {
            Ok(vec![])
        }
        async fn upsert_idp(&self, _: &IdentityProvider) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_state(
            &self,
            _: &rciam_domain::models::federation::FederationAuthState,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_state(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<rciam_domain::models::federation::FederationAuthState>, DomainError>
        {
            Ok(None)
        }
    }

    struct StubCrypto;
    #[async_trait]
    impl TokenSigner for StubCrypto {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_private_key_jwt(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<(), DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<rciam_domain::models::token::DpopProofClaims, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        fn sha256_hex(&self, _: &str) -> String {
            String::new()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(
            &self,
            _: &rciam_domain::values::oauth::CodeVerifier,
            _: &rciam_domain::values::oauth::PkceChallenge,
        ) -> bool {
            false
        }
    }

    #[async_trait]
    impl SecretHasher for StubCrypto {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(secret.clone())
        }
        async fn verify_secret(
            &self,
            _: &SecretString,
            _: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    #[derive(Default)]
    struct StubContracts(Mutex<Vec<TokenContract>>);
    #[async_trait]
    impl TokenContractRepository for StubContracts {
        async fn find_by_slug(
            &self,
            tenant_id: Option<TenantId>,
            slug: &str,
        ) -> Result<Option<TokenContract>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.tenant_id == tenant_id && c.slug == slug)
                .cloned())
        }
        async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tenant_id.is_none())
                .cloned()
                .collect())
        }
        async fn list_for_tenant(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<TokenContract>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tenant_id == Some(tenant_id))
                .cloned()
                .collect())
        }
        async fn upsert(&self, contract: &TokenContract) -> Result<TokenContract, DomainError> {
            let mut guard = self.0.lock().unwrap();
            guard.retain(|c| !(c.tenant_id == contract.tenant_id && c.slug == contract.slug));
            guard.push(contract.clone());
            Ok(contract.clone())
        }
        async fn delete(
            &self,
            tenant_id: Option<TenantId>,
            slug: &str,
        ) -> Result<bool, DomainError> {
            let mut guard = self.0.lock().unwrap();
            let before = guard.len();
            guard.retain(|c| !(c.tenant_id == tenant_id && c.slug == slug));
            Ok(guard.len() < before)
        }
    }

    #[tokio::test]
    async fn global_contract_upsert_and_delete_notify_cluster_with_nil_tenant() {
        let invalidator = Arc::new(RecordingInvalidator::default());
        let contracts = Arc::new(StubContracts::default());
        let crypto = Arc::new(StubCrypto);
        let keys_repo = Arc::new(StubKeys);
        let key_manager = KeyManagerService::new(keys_repo.clone(), crypto.clone());
        let contract_service = TokenContractService::new(contracts.clone());
        let admin = AdminService::new(
            Arc::new(StubTenants),
            Arc::new(StubClients),
            Arc::new(StubUsers),
            keys_repo,
            Arc::new(StubFederation),
            key_manager,
            crypto.clone(),
            crypto,
            invalidator.clone(),
        )
        .with_token_contracts(contracts, contract_service);

        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("admin").unwrap(),
            display_name: "Admin".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/admin").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let ctx = RequestContext::new(
            tenant,
            PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "global-admin",
                "scope": "rciam:admin:global"
            })),
        );
        let contract = TokenContract {
            id: uuid::Uuid::new_v4(),
            tenant_id: None,
            slug: "global-base".into(),
            display_name: "Global Base".into(),
            extends: None,
            claims: vec![],
            version: 1,
            created_at: now,
            updated_at: now,
        };

        admin.upsert_contract(&ctx, contract).await.unwrap();
        admin
            .delete_contract(&ctx, None, "global-base")
            .await
            .unwrap();

        let events = invalidator.0.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                (
                    CacheTopic::TokenContracts,
                    TenantId::from_uuid(uuid::Uuid::nil())
                ),
                (
                    CacheTopic::TokenContracts,
                    TenantId::from_uuid(uuid::Uuid::nil())
                ),
            ]
        );
    }
}
