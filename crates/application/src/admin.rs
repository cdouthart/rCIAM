use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use secrecy::SecretString;

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::TenantHookScripts;
use rciam_domain::models::client::Client;
use rciam_domain::models::federation::IdentityProvider;
use rciam_domain::models::key::SigningKey;
use rciam_domain::models::security::{
    GLOBAL_ADMIN_POLICY, PrincipalClaims, RequestContext, SecurityPolicy, TENANT_ADMIN_POLICY,
};
use rciam_domain::models::tenant::{ScopeDefinition, Tenant, TenantSettings, default_global_scopes};
use rciam_domain::models::user::{Group, User};
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CacheInvalidator, ClientRepository, FederationRepository, GlobalScopeRepository, KeyRepository,
    TenantRepository, UserRepository,
};
use rciam_domain::values::ids::{ClientId, GroupId, KeyId, TenantId, UserId};
use rciam_domain::values::web::{EmailAddress, IssuerUrl, TenantSlug};

use crate::keys::KeyManagerService;
use crate::tenant::TenantService;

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
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    pub(crate) invalidator: Arc<dyn CacheInvalidator>,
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
            signer,
            hasher,
            invalidator,
        }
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

    pub async fn list_global_scopes(&self) -> Result<Vec<ScopeDefinition>, DomainError> {
        match &self.global_scopes {
            Some(repo) => repo.list_all().await,
            None => Ok(default_global_scopes()),
        }
    }

    pub async fn upsert_global_scope(
        &self,
        name: String,
        description: String,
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
        }
        Ok(scope)
    }

    pub async fn delete_global_scope(&self, name: &str) -> Result<bool, DomainError> {
        let existing = self.list_global_scopes().await?;
        if existing.iter().any(|s| s.name == name && s.standard) {
            return Err(DomainError::Validation(format!(
                "standard OpenID scope '{name}' cannot be deleted"
            )));
        }
        match &self.global_scopes {
            Some(repo) => repo.delete(name).await,
            None => Ok(false),
        }
    }

    pub async fn verify_bearer(&self, tenant: &Tenant, bearer_token: &str) -> Result<(), DomainError> {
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
        let issuing_tenant = match extract_unverified_issuer(token) {
            Some(iss) if iss != tenant.issuer => {
                self.tenants.find_by_issuer(&iss).await?.ok_or_else(|| {
                    DomainError::OAuth {
                        code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                        description: "unknown token issuer".into(),
                    }
                })?
            }
            _ => tenant.clone(),
        };

        let jwks = self.key_manager.jwks_document(issuing_tenant.id).await?;
        let claims = self
            .signer
            .verify_bearer_jwt(&jwks.keys, token, issuing_tenant.issuer.as_str())
            .await?;

        crate::grants::verify_dpop_resource_binding(
            self.signer.as_ref(),
            tenant,
            &claims,
            auth_scheme,
            token,
            dpop_proof,
            htm,
            htu,
        )
        .await?;

        let principal = PrincipalClaims::from_jwt_claims(claims);
        let endpoint_tenant_id = tenant.id.as_uuid().to_string();
        policy.evaluate(&principal, &endpoint_tenant_id, tenant.slug.as_str())?;
        Ok(principal)
    }

    pub async fn list_tenants(&self) -> Result<Vec<Tenant>, DomainError> {
        self.tenants.list_all().await
    }

    pub async fn upsert_tenant(
        &self,
        slug: TenantSlug,
        display_name: String,
        issuer: IssuerUrl,
        enabled: bool,
        settings: Option<TenantSettings>,
        attributes: Option<serde_json::Map<String, serde_json::Value>>,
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
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.key_manager.ensure_active_key(tenant.id).await?;
        self.invalidator.notify("tenant", tenant.id).await?;
        Ok(tenant)
    }

    pub async fn update_tenant_settings(
        &self,
        mut tenant: Tenant,
        settings: TenantSettings,
    ) -> Result<TenantSettings, DomainError> {
        tenant.settings = settings.clone();
        tenant.updated_at = Utc::now();
        self.tenants.upsert(&tenant).await?;
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.invalidator.notify("tenant", tenant.id).await?;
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

    pub async fn upsert_client(
        &self,
        ctx: &RequestContext,
        client: &Client,
    ) -> Result<(), DomainError> {
        self.clients.upsert(client).await?;
        self.invalidator.notify("clients", ctx.tenant.id).await
    }

    pub async fn list_users(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
        self.users.list_for_tenant(tenant_id).await
    }

    pub async fn create_user(
        &self,
        tenant_id: TenantId,
        email: EmailAddress,
        display_name: Option<String>,
        password: Option<SecretString>,
        tags: rciam_domain::models::TagMap,
    ) -> Result<User, DomainError> {
        let password_hash = match password {
            Some(p) => Some(self.hasher.hash_secret(&p).await?),
            None => None,
        };
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id,
            email,
            email_verified: true,
            display_name,
            password_hash,
            attributes: serde_json::Map::new(),
            tags,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        self.users.upsert(&user).await?;
        Ok(user)
    }

    pub async fn set_user_tags(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        tags: rciam_domain::models::TagMap,
    ) -> Result<User, DomainError> {
        let mut user = self
            .users
            .find_by_id(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::Validation("user not found".into()))?;
        user.tags = tags;
        user.updated_at = Utc::now();
        self.users.upsert(&user).await?;
        Ok(user)
    }

    pub async fn list_groups(&self, tenant_id: TenantId) -> Result<Vec<Group>, DomainError> {
        self.users.list_groups(tenant_id).await
    }

    pub async fn upsert_group(
        &self,
        tenant_id: TenantId,
        name: String,
        description: Option<String>,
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
        tenant_id: TenantId,
        user_id: UserId,
        group_ids: &[GroupId],
    ) -> Result<(), DomainError> {
        self.users
            .set_user_groups(tenant_id, user_id, group_ids)
            .await
    }

    pub async fn list_keys(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
        self.keys_repo.list_valid(tenant_id).await
    }

    pub async fn generate_key(&self, tenant_id: TenantId) -> Result<SigningKey, DomainError> {
        let key = self.key_manager.generate_active_key(tenant_id).await?;
        self.invalidator.notify("jwks", tenant_id).await?;
        Ok(key)
    }

    pub async fn deactivate_key(&self, tenant: &Tenant, key_id: &KeyId) -> Result<(), DomainError> {
        self.key_manager.deactivate_key(tenant, key_id).await?;
        self.invalidator.notify("jwks", tenant.id).await
    }

    pub async fn rotate_key(&self, tenant: &Tenant) -> Result<SigningKey, DomainError> {
        let key = self.key_manager.rotate_key(tenant).await?;
        self.invalidator.notify("jwks", tenant.id).await?;
        Ok(key)
    }

    pub async fn list_idps(&self, tenant_id: TenantId) -> Result<Vec<IdentityProvider>, DomainError> {
        self.federation.list_idps(tenant_id).await
    }

    pub async fn find_idp(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        self.federation.find_idp_by_slug(tenant_id, slug).await
    }

    pub async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
        self.federation.upsert_idp(idp).await?;
        self.invalidator.notify("idps", idp.tenant_id).await
    }

    pub async fn update_hooks(
        &self,
        mut tenant: Tenant,
        hooks: TenantHookScripts,
    ) -> Result<TenantHookScripts, DomainError> {
        tenant.settings.hooks = hooks.clone();
        tenant.updated_at = Utc::now();
        self.tenants.upsert(&tenant).await?;
        if let Some(ts) = &self.tenant_cache {
            ts.invalidate_all();
        }
        self.invalidator.notify("tenant", tenant.id).await?;
        Ok(hooks)
    }

    pub async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
        self.hasher.hash_secret(secret).await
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

