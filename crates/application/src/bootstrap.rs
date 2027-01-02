use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::Utc;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use rciam_domain::error::DomainError;
use rciam_domain::models::TagMap;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::auth_context::{ExternalApiConfig, TenantHookScripts};
use rciam_domain::models::client::{
    Client, ClientAssignments, ClientAuthMethod, ClientKind, ClientOboPolicy,
};
use rciam_domain::models::federation::{
    AttributeMappingRule, FederationProtocol, IdentityProvider, OidcClientAuthMethod,
    OidcIdpConfig, SamlIdpConfig,
};
use rciam_domain::models::resource::{ClientResourcePolicy, TenantResourcePolicy};
use rciam_domain::models::security::RequestContext;
use rciam_domain::models::tenant::{
    AuthenticatorPolicy, CimdPolicy, DpopPolicy, DynamicClientRegistrationPolicy, PasswordPolicy,
    ScopeDefinition, SelfRegistrationPolicy, Tenant, TenantSettings, TokenExchangePolicy,
};
use rciam_domain::models::token_contract::{ContractClaimRule, ContractRef, TokenContract};
use rciam_domain::models::user::User;
use rciam_domain::ports::repositories::CacheTopic;
use rciam_domain::values::ids::{ClientId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};
use rciam_domain::values::web::{EmailAddress, IssuerUrl, RedirectUri, TenantSlug};
use uuid::Uuid;

use crate::admin::AdminService;

/// Declarative YAML/JSON manifest for seeding or bulk importing/exporting
/// global scopes, tenants, settings, groups, clients/applications, users, and identity providers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootstrapManifest {
    /// When `false` (default), existing entities are preserved and only missing ones are created.
    /// When `true`, matching entities in the manifest overwrite existing records.
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_scopes: Vec<ScopeDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_token_contracts: Vec<BootstrapTokenContract>,
    #[serde(default)]
    pub tenants: Vec<BootstrapTenant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapTokenContract {
    pub slug: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<ContractRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<ContractClaimRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapTenant {
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<BootstrapTenantSettings>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_contracts: Vec<BootstrapTokenContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<BootstrapGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<BootstrapClient>,
    /// Alias for `clients` so manifests can define either `clients:` or `applications:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applications: Vec<BootstrapClient>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<BootstrapUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_providers: Vec<BootstrapIdp>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootstrapTenantSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_grace_period_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_pkce_for_public_clients: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_groups_in_access_token: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_groups_in_id_token: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbac: Option<rciam_domain::models::rbac::RbacSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_grants: Option<Vec<GrantType>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_scopes: Option<Vec<ScopeDefinition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_policy: Option<TenantResourcePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<TenantHookScripts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_apis: Option<Vec<ExternalApiConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cimd: Option<CimdPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_exchange: Option<TokenExchangePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop: Option<DpopPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dcr: Option<DynamicClientRegistrationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_registration: Option<SelfRegistrationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockout_policy: Option<rciam_domain::models::tenant::LockoutPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breached_password_policy: Option<rciam_domain::models::tenant::BreachedPasswordPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_policy: Option<rciam_domain::models::tenant::SessionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticators: Option<AuthenticatorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_rotation:
        Option<rciam_domain::models::tenant::ClientSecretRotationTenantPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_signing_algorithm: Option<rciam_domain::models::key::SigningAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_encryption_algorithm: Option<rciam_domain::models::key::EncryptionAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_token_contract: Option<rciam_domain::models::token_contract::ContractRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
}

impl BootstrapTenantSettings {
    #[must_use]
    pub fn into_tenant_settings(self, base: TenantSettings) -> TenantSettings {
        TenantSettings {
            access_token_ttl_secs: self
                .access_token_ttl_secs
                .unwrap_or(base.access_token_ttl_secs),
            id_token_ttl_secs: self.id_token_ttl_secs.unwrap_or(base.id_token_ttl_secs),
            refresh_token_ttl_secs: self
                .refresh_token_ttl_secs
                .unwrap_or(base.refresh_token_ttl_secs),
            key_grace_period_secs: self
                .key_grace_period_secs
                .unwrap_or(base.key_grace_period_secs),
            default_signing_algorithm: self
                .default_signing_algorithm
                .unwrap_or(base.default_signing_algorithm),
            default_encryption_algorithm: self
                .default_encryption_algorithm
                .or(base.default_encryption_algorithm),
            require_pkce_for_public_clients: self
                .require_pkce_for_public_clients
                .unwrap_or(base.require_pkce_for_public_clients),
            include_groups_in_access_token: self
                .include_groups_in_access_token
                .unwrap_or(base.include_groups_in_access_token),
            include_groups_in_id_token: self
                .include_groups_in_id_token
                .unwrap_or(base.include_groups_in_id_token),
            rbac: self.rbac.unwrap_or(base.rbac),
            allowed_grants: self.allowed_grants.unwrap_or(base.allowed_grants),
            supported_scopes: self.supported_scopes.unwrap_or(base.supported_scopes),
            resource_policy: self.resource_policy.unwrap_or(base.resource_policy),
            hooks: self.hooks.unwrap_or(base.hooks),
            external_apis: self.external_apis.unwrap_or(base.external_apis),
            cimd: self.cimd.unwrap_or(base.cimd),
            token_exchange: self.token_exchange.unwrap_or(base.token_exchange),
            dpop: self.dpop.unwrap_or(base.dpop),
            dcr: self.dcr.unwrap_or(base.dcr),
            par: base.par,
            self_registration: self.self_registration.unwrap_or(base.self_registration),
            password_policy: self.password_policy.unwrap_or(base.password_policy),
            lockout_policy: self.lockout_policy.unwrap_or(base.lockout_policy),
            breached_password_policy: self
                .breached_password_policy
                .unwrap_or(base.breached_password_policy),
            session_policy: self.session_policy.unwrap_or(base.session_policy),
            authenticators: self.authenticators.unwrap_or(base.authenticators),
            client_secret_rotation: self
                .client_secret_rotation
                .unwrap_or(base.client_secret_rotation),
            default_token_contract: self.default_token_contract.or(base.default_token_contract),
            default_auth_flow_slug: base.default_auth_flow_slug,
            branding: base.branding,
            attributes: self.attributes.unwrap_or(base.attributes),
        }
    }
}

impl From<TenantSettings> for BootstrapTenantSettings {
    fn from(s: TenantSettings) -> Self {
        let s = s.redacted_for_api();
        Self {
            access_token_ttl_secs: Some(s.access_token_ttl_secs),
            id_token_ttl_secs: Some(s.id_token_ttl_secs),
            refresh_token_ttl_secs: Some(s.refresh_token_ttl_secs),
            key_grace_period_secs: Some(s.key_grace_period_secs),
            default_signing_algorithm: Some(s.default_signing_algorithm),
            default_encryption_algorithm: s.default_encryption_algorithm,
            require_pkce_for_public_clients: Some(s.require_pkce_for_public_clients),
            include_groups_in_access_token: Some(s.include_groups_in_access_token),
            include_groups_in_id_token: Some(s.include_groups_in_id_token),
            rbac: Some(s.rbac),
            allowed_grants: Some(s.allowed_grants),
            supported_scopes: Some(s.supported_scopes),
            resource_policy: Some(s.resource_policy),
            hooks: Some(s.hooks),
            external_apis: Some(s.external_apis),
            cimd: Some(s.cimd),
            token_exchange: Some(s.token_exchange),
            dpop: Some(s.dpop),
            dcr: Some(s.dcr),
            self_registration: Some(s.self_registration),
            password_policy: Some(s.password_policy),
            lockout_policy: Some(s.lockout_policy),
            breached_password_policy: Some(s.breached_password_policy),
            session_policy: Some(s.session_policy),
            authenticators: Some(s.authenticators),
            client_secret_rotation: Some(s.client_secret_rotation),
            default_token_contract: s.default_token_contract,
            attributes: Some(s.attributes),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapGroup {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapClientAssignments {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapClient {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ClientKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<ClientAuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_session_required: bool,
    #[serde(default)]
    pub organization_mode: rciam_domain::models::client::ClientOrganizationMode,
    #[serde(default)]
    pub allowed_grants: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: String,
    #[serde(default)]
    pub resource_policy: ClientResourcePolicy,
    #[serde(default = "default_true")]
    pub consent_required: bool,
    #[serde(default)]
    pub dpop_bound_access_tokens: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub obo_policy: ClientOboPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_contract: Option<ContractRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignments: Option<BootstrapClientAssignments>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapUser {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub attributes: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "TagMap::is_empty")]
    pub tags: TagMap,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapOidcIdpConfig {
    pub issuer_url: String,
    pub client_id: String,
    #[serde(default)]
    pub auth_method: OidcClientAuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_kid: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_supported: bool,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: String,
}

fn default_oidc_scopes() -> String {
    "openid profile email".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapIdp {
    pub slug: String,
    pub display_name: String,
    pub protocol: FederationProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<BootstrapOidcIdpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlIdpConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attribute_mapping: Vec<AttributeMappingRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbac_mapping: Option<rciam_domain::models::federation::IdpRbacMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioning_mode: Option<rciam_domain::models::federation::FederationProvisioningMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_linking_policy: Option<rciam_domain::models::federation::EmailLinkingPolicy>,
    #[serde(default, skip_serializing_if = "TagMap::is_empty")]
    pub tags: TagMap,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

/// Summary of entities applied during a bootstrap / bulk configuration import.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootstrapImportSummary {
    pub global_scopes: usize,
    pub global_token_contracts: usize,
    pub tenants: usize,
    pub token_contracts: usize,
    pub groups: usize,
    pub clients: usize,
    pub users: usize,
    pub identity_providers: usize,
}

impl AdminService {
    /// Imports a declarative [`BootstrapManifest`] into the platform as the system bootstrap actor.
    pub async fn import_manifest(
        &self,
        manifest: BootstrapManifest,
        overwrite_override: Option<bool>,
    ) -> Result<BootstrapImportSummary, DomainError> {
        self.import_manifest_with_actor(manifest, overwrite_override, ActorRef::system("bootstrap"))
            .await
    }

    /// Imports a declarative [`BootstrapManifest`] into the platform, recording the calling admin
    /// principal from `ctx` on all emitted audit events.
    pub async fn import_manifest_as(
        &self,
        ctx: &RequestContext,
        manifest: BootstrapManifest,
        overwrite_override: Option<bool>,
    ) -> Result<BootstrapImportSummary, DomainError> {
        self.import_manifest_with_actor(
            manifest,
            overwrite_override,
            ActorRef::admin(&ctx.principal.subject),
        )
        .await
    }

    async fn import_manifest_with_actor(
        &self,
        manifest: BootstrapManifest,
        overwrite_override: Option<bool>,
        actor: ActorRef,
    ) -> Result<BootstrapImportSummary, DomainError> {
        let overwrite = overwrite_override.unwrap_or(manifest.overwrite);
        let now = Utc::now();
        let mut summary = BootstrapImportSummary::default();

        if !manifest.global_scopes.is_empty() {
            let existing_global: HashSet<String> = self
                .list_global_scopes()
                .await?
                .into_iter()
                .map(|s| s.name)
                .collect();
            for gs in manifest.global_scopes {
                if overwrite || !existing_global.contains(&gs.name) {
                    self.upsert_global_scope_with_actor(gs.name, gs.description, actor.clone())
                        .await?;
                    summary.global_scopes += 1;
                }
            }
        }

        if !manifest.global_token_contracts.is_empty() {
            let mut contracts = manifest.global_token_contracts;
            contracts.sort_by_key(|c| c.extends.is_some());
            for tc in contracts {
                let existing = self.get_contract(None, &tc.slug).await?;
                if existing.is_some() && !overwrite {
                    continue;
                }
                let model = TokenContract {
                    id: existing.as_ref().map_or_else(Uuid::new_v4, |ex| ex.id),
                    tenant_id: None,
                    slug: tc.slug,
                    display_name: tc.display_name,
                    extends: tc.extends,
                    claims: tc.claims,
                    version: existing.as_ref().map_or(1, |ex| ex.version + 1),
                    created_at: existing.map_or(now, |ex| ex.created_at),
                    updated_at: now,
                };
                self.upsert_contract_with_actor(model, actor.clone())
                    .await?;
                summary.global_token_contracts += 1;
            }
        }

        for entry in manifest.tenants {
            let slug = TenantSlug::parse(entry.slug)?;
            let issuer = IssuerUrl::parse(entry.issuer)?;
            let existing_tenant = self.tenants.find_by_slug(&slug).await?;
            let tenant = match existing_tenant {
                Some(existing) => {
                    if overwrite {
                        let settings = match entry.settings {
                            Some(patch) => patch.into_tenant_settings(existing.settings.clone()),
                            None => existing.settings.clone(),
                        };
                        let updated = self
                            .upsert_tenant_inner(
                                slug.clone(),
                                entry.display_name,
                                issuer,
                                entry.enabled,
                                Some(settings),
                                None,
                                false,
                                actor.clone(),
                            )
                            .await?;
                        summary.tenants += 1;
                        updated
                    } else {
                        existing
                    }
                }
                None => {
                    let settings = match entry.settings {
                        Some(patch) => patch.into_tenant_settings(TenantSettings::default()),
                        None => TenantSettings::default(),
                    };
                    let t = self
                        .upsert_tenant_inner(
                            slug.clone(),
                            entry.display_name,
                            issuer,
                            entry.enabled,
                            Some(settings),
                            None,
                            false,
                            actor.clone(),
                        )
                        .await?;
                    summary.tenants += 1;
                    t
                }
            };

            self.key_manager
                .ensure_active_key_for_tenant(&tenant)
                .await?;
            if let Some(ref rbac) = self.rbac {
                rbac.ensure_system_permissions(&tenant).await?;
            }
            if let Some(enc_alg) = tenant.settings.default_encryption_algorithm {
                self.key_manager
                    .ensure_active_encryption_key(tenant.id, enc_alg)
                    .await?;
            }

            if !entry.token_contracts.is_empty() {
                let mut contracts = entry.token_contracts;
                contracts.sort_by_key(|c| c.extends.is_some());
                for tc in contracts {
                    let existing = self.get_contract(Some(tenant.id), &tc.slug).await?;
                    if existing.is_some() && !overwrite {
                        continue;
                    }
                    let model = TokenContract {
                        id: existing.as_ref().map_or_else(Uuid::new_v4, |ex| ex.id),
                        tenant_id: Some(tenant.id),
                        slug: tc.slug,
                        display_name: tc.display_name,
                        extends: tc.extends,
                        claims: tc.claims,
                        version: existing.as_ref().map_or(1, |ex| ex.version + 1),
                        created_at: existing.map_or(now, |ex| ex.created_at),
                        updated_at: now,
                    };
                    self.upsert_contract_with_actor(model, actor.clone())
                        .await?;
                    summary.token_contracts += 1;
                }
            }

            let mut group_ids_by_name: HashMap<String, _> = self
                .list_groups(tenant.id)
                .await?
                .into_iter()
                .map(|g| (g.name, g.id))
                .collect();

            for g in entry.groups {
                if overwrite || !group_ids_by_name.contains_key(&g.name) {
                    let created = self
                        .upsert_group_with_actor(tenant.id, g.name, g.description, actor.clone())
                        .await?;
                    group_ids_by_name.insert(created.name, created.id);
                    summary.groups += 1;
                }
            }

            let mut pending_assignments: Vec<(ClientId, BootstrapClientAssignments)> = Vec::new();
            for c in entry.clients.into_iter().chain(entry.applications) {
                let client_id = ClientId::parse(c.id)?;
                let existing = self.clients.find(tenant.id, &client_id).await?;
                if existing.is_some() && !overwrite {
                    continue;
                }
                let client_assignments = c.assignments;

                let mut grants = BTreeSet::new();
                for g in c.allowed_grants {
                    let parsed: GrantType = serde_json::from_value(serde_json::Value::String(g))
                        .map_err(|e| DomainError::Validation(format!("invalid grant type: {e}")))?;
                    grants.insert(parsed);
                }
                let secret_hash = match c.secret.filter(|s| !s.is_empty()) {
                    Some(s) => Some(self.hash_secret(&SecretString::from(s)).await?),
                    None => existing.as_ref().and_then(|ex| ex.secret_hash.clone()),
                };
                let auth_method = c.auth_method.unwrap_or_else(|| {
                    if secret_hash.is_some() {
                        ClientAuthMethod::ClientSecretBasic
                    } else if c.jwks.is_some() || c.jwks_uri.is_some() {
                        ClientAuthMethod::PrivateKeyJwt
                    } else {
                        ClientAuthMethod::None
                    }
                });
                let kind = c.kind.unwrap_or_else(|| {
                    if auth_method == ClientAuthMethod::None {
                        ClientKind::Public
                    } else {
                        ClientKind::Confidential
                    }
                });
                let redirect_uris = c
                    .redirect_uris
                    .into_iter()
                    .map(RedirectUri::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                let client = Client {
                    id: client_id,
                    tenant_id: tenant.id,
                    name: c.name,
                    kind,
                    auth_method,
                    secret_hash,
                    jwks: c.jwks,
                    jwks_uri: c.jwks_uri,
                    redirect_uris,
                    post_logout_redirect_uris: c
                        .post_logout_redirect_uris
                        .into_iter()
                        .map(RedirectUri::parse)
                        .collect::<Result<Vec<_>, _>>()?,
                    backchannel_logout_uri: c
                        .backchannel_logout_uri
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            rciam_domain::models::client::validate_logout_uri(
                                "backchannel_logout_uri",
                                s,
                            )
                        })
                        .transpose()?,
                    backchannel_logout_session_required: c.backchannel_logout_session_required,
                    frontchannel_logout_uri: c
                        .frontchannel_logout_uri
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            rciam_domain::models::client::validate_logout_uri(
                                "frontchannel_logout_uri",
                                s,
                            )
                        })
                        .transpose()?,
                    frontchannel_logout_session_required: c.frontchannel_logout_session_required,
                    allowed_grants: grants,
                    allowed_scopes: ScopeSet::parse_space_delimited(&c.allowed_scopes)?,
                    resource_policy: c.resource_policy,
                    consent_required: c.consent_required,
                    dpop_bound_access_tokens: c.dpop_bound_access_tokens,
                    enabled: c.enabled,
                    obo_policy: c.obo_policy,
                    auth_flow_slug: existing.as_ref().and_then(|ex| ex.auth_flow_slug.clone()),
                    organization_mode: c.organization_mode,
                    token_contract: c
                        .token_contract
                        .or_else(|| existing.as_ref().and_then(|ex| ex.token_contract.clone())),
                    software_id: existing.as_ref().and_then(|ex| ex.software_id.clone()),
                    admin_email: existing.as_ref().and_then(|ex| ex.admin_email.clone()),
                    secret_rotation_policy: existing
                        .as_ref()
                        .and_then(|ex| ex.secret_rotation_policy),
                    secret_rotation_webhook_url: existing
                        .as_ref()
                        .and_then(|ex| ex.secret_rotation_webhook_url.clone()),
                    secret_rotation_webhook_secret: existing
                        .as_ref()
                        .and_then(|ex| ex.secret_rotation_webhook_secret.clone()),
                    previous_secret_hash: existing
                        .as_ref()
                        .and_then(|ex| ex.previous_secret_hash.clone()),
                    previous_secret_expires_at: existing
                        .as_ref()
                        .and_then(|ex| ex.previous_secret_expires_at),
                    client_secret_rotated_at: existing
                        .as_ref()
                        .and_then(|ex| ex.client_secret_rotated_at),
                    client_secret_expires_at: existing
                        .as_ref()
                        .and_then(|ex| ex.client_secret_expires_at),
                    client_secret_rotation_notified_at: existing
                        .as_ref()
                        .and_then(|ex| ex.client_secret_rotation_notified_at),
                    created_at: existing.map_or(now, |ex| ex.created_at),
                    updated_at: now,
                };
                self.clients.upsert(&client).await?;
                if let Some(assignments) = client_assignments {
                    pending_assignments.push((client.id.clone(), assignments));
                }
                self.invalidator
                    .notify(CacheTopic::Clients, tenant.id)
                    .await?;
                summary.clients += 1;
            }

            self.ensure_default_bff_client(tenant.id, now).await?;

            for u in entry.users {
                let email = EmailAddress::parse(u.email)?;
                let existing = self.users.find_by_email(tenant.id, &email).await?;
                if existing.is_some() && !overwrite {
                    continue;
                }
                let pw_hash = match u.password.filter(|p| !p.is_empty()) {
                    Some(p) => Some(self.hash_secret(&SecretString::from(p)).await?),
                    None => existing.as_ref().and_then(|ex| ex.password_hash.clone()),
                };
                let user_id = existing.as_ref().map_or_else(UserId::new, |ex| ex.id);
                let user = User {
                    id: user_id,
                    tenant_id: tenant.id,
                    email,
                    email_verified: u.email_verified,
                    username: existing.as_ref().and_then(|ex| ex.username.clone()),
                    user_store_id: existing.as_ref().and_then(|ex| ex.user_store_id),
                    external_id: existing.as_ref().and_then(|ex| ex.external_id.clone()),
                    display_name: u.display_name,
                    password_hash: pw_hash,
                    attributes: u.attributes,
                    tags: u.tags,
                    enabled: u.enabled,
                    failed_login_attempts: existing
                        .as_ref()
                        .map_or(0, |ex| ex.failed_login_attempts),
                    last_failed_login_at: existing.as_ref().and_then(|ex| ex.last_failed_login_at),
                    locked_until: existing.as_ref().and_then(|ex| ex.locked_until),
                    created_at: existing.map_or(now, |ex| ex.created_at),
                    updated_at: now,
                };
                self.users.upsert(&user).await?;

                if !u.groups.is_empty() {
                    let mut target_group_ids = Vec::with_capacity(u.groups.len());
                    for g_name in &u.groups {
                        if let Some(gid) = group_ids_by_name.get(g_name) {
                            target_group_ids.push(*gid);
                        } else {
                            let created = self
                                .upsert_group_with_actor(
                                    tenant.id,
                                    g_name.clone(),
                                    None,
                                    actor.clone(),
                                )
                                .await?;
                            group_ids_by_name.insert(created.name, created.id);
                            target_group_ids.push(created.id);
                        }
                    }
                    self.set_user_groups_with_actor(
                        tenant.id,
                        user.id,
                        &target_group_ids,
                        actor.clone(),
                    )
                    .await?;
                }
                summary.users += 1;
            }

            if !pending_assignments.is_empty() {
                for (cid, raw_assignments) in pending_assignments {
                    let mut user_ids = Vec::with_capacity(raw_assignments.users.len());
                    for raw_email in &raw_assignments.users {
                        let email = EmailAddress::parse(raw_email.clone())?;
                        let user = self
                            .users
                            .find_by_email(tenant.id, &email)
                            .await?
                            .ok_or_else(|| {
                                DomainError::Validation(format!(
                                    "client '{}' assignment references unknown user '{}'",
                                    cid.as_str(),
                                    raw_email
                                ))
                            })?;
                        user_ids.push(user.id);
                    }
                    let mut group_ids = Vec::with_capacity(raw_assignments.groups.len());
                    for g_name in &raw_assignments.groups {
                        let gid = group_ids_by_name.get(g_name).copied().ok_or_else(|| {
                            DomainError::Validation(format!(
                                "client '{}' assignment references unknown group '{}'",
                                cid.as_str(),
                                g_name
                            ))
                        })?;
                        group_ids.push(gid);
                    }
                    let normalized = ClientAssignments {
                        user_ids,
                        group_ids,
                    };
                    if normalized.is_restricted()
                        && let Some(client) = self.clients.find(tenant.id, &cid).await?
                        && !client.supports_user_assignments()
                    {
                        return Err(DomainError::Validation(format!(
                            "client '{}' does not support user-based grants (authorization_code or device_code)",
                            cid.as_str()
                        )));
                    }
                    self.clients
                        .set_assignments(tenant.id, &cid, &normalized)
                        .await?;
                }
                self.invalidator
                    .notify(CacheTopic::Clients, tenant.id)
                    .await?;
            }

            for idp in entry.identity_providers {
                let existing = self.find_idp(tenant.id, &idp.slug).await?;
                if existing.is_some() && !overwrite {
                    continue;
                }
                let oidc = idp.oidc.map(|o| OidcIdpConfig {
                    issuer_url: o.issuer_url,
                    client_id: o.client_id,
                    auth_method: o.auth_method,
                    client_secret: o.client_secret.map(SecretString::from),
                    private_key_pem: o.private_key_pem.map(SecretString::from),
                    private_key_kid: o.private_key_kid,
                    authorization_endpoint: o.authorization_endpoint,
                    token_endpoint: o.token_endpoint,
                    jwks_uri: o.jwks_uri,
                    end_session_endpoint: o.end_session_endpoint,
                    frontchannel_logout_supported: o.frontchannel_logout_supported,
                    backchannel_logout_supported: o.backchannel_logout_supported,
                    scopes: o.scopes,
                });
                let model = IdentityProvider {
                    id: existing.map_or_else(|| TenantId::new().as_uuid(), |ex| ex.id),
                    tenant_id: tenant.id,
                    slug: idp.slug,
                    display_name: idp.display_name,
                    protocol: idp.protocol,
                    oidc,
                    saml: idp.saml,
                    attribute_mapping: idp.attribute_mapping,
                    rbac_mapping: idp.rbac_mapping.unwrap_or_default(),
                    provisioning_mode: idp.provisioning_mode.unwrap_or_default(),
                    email_linking_policy: idp.email_linking_policy.unwrap_or_default(),
                    tags: idp.tags,
                    enabled: idp.enabled,
                    created_at: now,
                };
                self.upsert_idp_with_actor(&model, actor.clone()).await?;
                summary.identity_providers += 1;
            }
        }

        Ok(summary)
    }

    /// Exports the current platform (or a single tenant when `tenant_slug` is provided)
    /// as a declarative [`BootstrapManifest`]. Secrets and password hashes are omitted.
    pub async fn export_manifest(
        &self,
        tenant_slug: Option<&TenantSlug>,
    ) -> Result<BootstrapManifest, DomainError> {
        let global_scopes = self.list_global_scopes().await?;
        let global_token_contracts = if self.has_token_contracts() {
            self.list_contracts(None)
                .await?
                .into_iter()
                .map(|c| BootstrapTokenContract {
                    slug: c.slug,
                    display_name: c.display_name,
                    extends: c.extends,
                    claims: c.claims,
                })
                .collect()
        } else {
            Vec::new()
        };
        let all_tenants = self.list_tenants().await?;
        let selected_tenants: Vec<Tenant> = match tenant_slug {
            Some(slug) => {
                let found = all_tenants
                    .into_iter()
                    .find(|t| &t.slug == slug)
                    .ok_or(DomainError::TenantNotFound)?;
                vec![found]
            }
            None => all_tenants,
        };

        let mut exported_tenants = Vec::with_capacity(selected_tenants.len());
        for tenant in selected_tenants {
            let token_contracts = if self.has_token_contracts() {
                self.list_contracts(Some(tenant.id))
                    .await?
                    .into_iter()
                    .map(|c| BootstrapTokenContract {
                        slug: c.slug,
                        display_name: c.display_name,
                        extends: c.extends,
                        claims: c.claims,
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let groups_raw = self.list_groups(tenant.id).await?;
            let group_name_by_id: HashMap<_, _> =
                groups_raw.iter().map(|g| (g.id, g.name.clone())).collect();
            let groups = groups_raw
                .into_iter()
                .map(|g| BootstrapGroup {
                    name: g.name,
                    description: g.description,
                })
                .collect();

            let users_raw = self.list_users(tenant.id).await?;
            let user_email_by_id: HashMap<_, _> = users_raw
                .iter()
                .map(|u| (u.id, u.email.as_str().to_owned()))
                .collect();

            let clients_raw = self.clients.list_for_tenant(tenant.id).await?;
            let mut clients = Vec::with_capacity(clients_raw.len());
            for c in clients_raw {
                let raw_assignments = self.clients.get_assignments(tenant.id, &c.id).await?;
                let assignments = if raw_assignments.is_restricted() {
                    let mut users: Vec<String> = raw_assignments
                        .user_ids
                        .iter()
                        .filter_map(|uid| user_email_by_id.get(uid).cloned())
                        .collect();
                    users.sort();
                    let mut groups: Vec<String> = raw_assignments
                        .group_ids
                        .iter()
                        .filter_map(|gid| group_name_by_id.get(gid).cloned())
                        .collect();
                    groups.sort();
                    Some(BootstrapClientAssignments { users, groups })
                } else {
                    None
                };
                clients.push(BootstrapClient {
                    id: c.id.as_str().to_owned(),
                    name: c.name,
                    kind: Some(c.kind),
                    auth_method: Some(c.auth_method),
                    secret: None,
                    jwks: c.jwks,
                    jwks_uri: c.jwks_uri,
                    redirect_uris: c
                        .redirect_uris
                        .into_iter()
                        .map(|u| u.as_str().to_owned())
                        .collect(),
                    post_logout_redirect_uris: c
                        .post_logout_redirect_uris
                        .into_iter()
                        .map(|u| u.as_str().to_owned())
                        .collect(),
                    backchannel_logout_uri: c.backchannel_logout_uri,
                    backchannel_logout_session_required: c.backchannel_logout_session_required,
                    frontchannel_logout_uri: c.frontchannel_logout_uri,
                    frontchannel_logout_session_required: c.frontchannel_logout_session_required,
                    organization_mode: c.organization_mode,
                    allowed_grants: c
                        .allowed_grants
                        .into_iter()
                        .map(|g| g.as_str().to_owned())
                        .collect(),
                    allowed_scopes: c.allowed_scopes.to_space_delimited(),
                    resource_policy: c.resource_policy,
                    consent_required: c.consent_required,
                    dpop_bound_access_tokens: c.dpop_bound_access_tokens,
                    enabled: c.enabled,
                    obo_policy: c.obo_policy,
                    token_contract: c.token_contract,
                    assignments,
                });
            }

            let user_ids: Vec<UserId> = users_raw.iter().map(|u| u.id).collect();
            let user_groups_map = self.list_groups_for_users(tenant.id, &user_ids).await?;
            let users = users_raw
                .into_iter()
                .map(|u| {
                    let group_names = user_groups_map
                        .get(&u.id)
                        .map(|gs| gs.iter().map(|g| g.name.clone()).collect())
                        .unwrap_or_default();
                    BootstrapUser {
                        email: u.email.as_str().to_owned(),
                        display_name: u.display_name,
                        password: None,
                        email_verified: u.email_verified,
                        enabled: u.enabled,
                        attributes: u.attributes,
                        tags: u.tags,
                        groups: group_names,
                    }
                })
                .collect();

            let identity_providers = self
                .list_idps(tenant.id)
                .await?
                .into_iter()
                .map(|idp| BootstrapIdp {
                    slug: idp.slug,
                    display_name: idp.display_name,
                    protocol: idp.protocol,
                    oidc: idp.oidc.map(|o| BootstrapOidcIdpConfig {
                        issuer_url: o.issuer_url,
                        client_id: o.client_id,
                        auth_method: o.auth_method,
                        client_secret: None,
                        private_key_pem: None,
                        private_key_kid: o.private_key_kid,
                        authorization_endpoint: o.authorization_endpoint,
                        token_endpoint: o.token_endpoint,
                        jwks_uri: o.jwks_uri,
                        end_session_endpoint: o.end_session_endpoint,
                        frontchannel_logout_supported: o.frontchannel_logout_supported,
                        backchannel_logout_supported: o.backchannel_logout_supported,
                        scopes: o.scopes,
                    }),
                    saml: idp.saml,
                    attribute_mapping: idp.attribute_mapping,
                    rbac_mapping: (idp.rbac_mapping.group_claim.is_some()
                        || !idp.rbac_mapping.group_value_mapping.is_empty()
                        || !idp.rbac_mapping.role_mapping_rules.is_empty())
                    .then_some(idp.rbac_mapping),
                    provisioning_mode: Some(idp.provisioning_mode),
                    email_linking_policy: Some(idp.email_linking_policy),
                    tags: idp.tags,
                    enabled: idp.enabled,
                })
                .collect();

            exported_tenants.push(BootstrapTenant {
                slug: tenant.slug.as_str().to_owned(),
                display_name: tenant.display_name,
                issuer: tenant.issuer.as_str().to_owned(),
                enabled: tenant.enabled,
                settings: Some(BootstrapTenantSettings::from(tenant.settings)),
                token_contracts,
                groups,
                clients,
                applications: Vec::new(),
                users,
                identity_providers,
            });
        }

        Ok(BootstrapManifest {
            overwrite: false,
            global_scopes,
            global_token_contracts,
            tenants: exported_tenants,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use async_trait::async_trait;
    use rciam_domain::models::client::Client;
    use rciam_domain::models::federation::{FederationAuthState, IdentityProvider};
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::tenant::{ScopeDefinition, Tenant};
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
    use rciam_domain::ports::repositories::{
        CacheInvalidator, ClientRepository, FederationRepository, KeyRepository, TenantRepository,
        UserRepository,
    };
    use rciam_domain::values::ids::{ClientId, GroupId, KeyId, TenantId, UserId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge, Scope};
    use rciam_domain::values::web::{EmailAddress, IssuerUrl, TenantSlug};
    use secrecy::{ExposeSecret, SecretString};

    use super::*;
    use crate::keys::KeyManagerService;

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = Box::pin(fut);
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    #[derive(Default)]
    struct MemTenants(Mutex<Vec<Tenant>>);
    #[async_trait]
    impl TenantRepository for MemTenants {
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(self.0.lock().unwrap().iter().find(|t| t.id == id).cloned())
        }
        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|t| &t.slug == slug)
                .cloned())
        }
        async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|t| &t.issuer == issuer)
                .cloned())
        }
        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(self.0.lock().unwrap().clone())
        }
        async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard.iter().position(|t| t.id == tenant.id) {
                guard[pos] = tenant.clone();
            } else {
                guard.push(tenant.clone());
            }
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemClients(Mutex<Vec<Client>>);
    #[async_trait]
    impl ClientRepository for MemClients {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.tenant_id == tenant_id && &c.id == client_id)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard
                .iter()
                .position(|c| c.tenant_id == client.tenant_id && c.id == client.id)
            {
                guard[pos] = client.clone();
            } else {
                guard.push(client.clone());
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemUsers;
    #[async_trait]
    impl UserRepository for MemUsers {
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
        async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
            Ok(())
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

    #[derive(Default)]
    struct MemKeys(Mutex<Vec<SigningKey>>);
    #[async_trait]
    impl KeyRepository for MemKeys {
        async fn list_valid(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|k| k.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn list_active(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned()
                .collect())
        }
        async fn get_active(&self, tenant_id: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned())
        }
        async fn save(&self, key: &SigningKey) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(key.clone());
            Ok(())
        }
        async fn deactivate(
            &self,
            _: TenantId,
            _: &KeyId,
            _: chrono::DateTime<Utc>,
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
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    struct StubFed;
    #[async_trait]
    impl FederationRepository for StubFed {
        async fn upsert_idp(&self, _: &IdentityProvider) -> Result<(), DomainError> {
            Ok(())
        }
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
        async fn save_state(&self, _: &FederationAuthState) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_state(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<FederationAuthState>, DomainError> {
            Ok(None)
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
                private_pkcs8_pem: SecretString::from("priv".to_owned()),
                public_jwk: serde_json::json!({"kty": "OKP"}),
                status: KeyStatus::Active,
                created_at: Utc::now(),
                retires_at: None,
            })
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unimplemented!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            Ok("jwt".into())
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            Ok("jwe".into())
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            Ok(vec![])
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
            Ok(serde_json::json!({}))
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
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
            unimplemented!()
        }
        fn sha256_base64url(&self, v: &str) -> String {
            v.into()
        }
        fn sha256_hex(&self, v: &str) -> String {
            v.into()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            true
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(SecretString::from(secret.expose_secret().to_owned()))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    struct NoopInvalidator;
    #[async_trait]
    impl CacheInvalidator for NoopInvalidator {
        async fn notify(&self, _: CacheTopic, _: TenantId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    fn make_admin(clients: Arc<MemClients>) -> AdminService {
        let keys_repo = Arc::new(MemKeys::default());
        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let km = KeyManagerService::new(keys_repo.clone(), signer.clone());
        AdminService::new(
            Arc::new(MemTenants::default()),
            clients,
            Arc::new(MemUsers),
            keys_repo,
            Arc::new(StubFed),
            km,
            signer,
            Arc::new(StubHasher),
            Arc::new(NoopInvalidator),
        )
    }

    #[test]
    fn import_manifest_preserves_bff_global_scope_when_overwrite_false() {
        let clients = Arc::new(MemClients::default());
        let admin = make_admin(clients.clone());

        let manifest = BootstrapManifest {
            overwrite: false,
            global_scopes: Vec::<ScopeDefinition>::new(),
            global_token_contracts: Vec::new(),
            tenants: vec![
                BootstrapTenant {
                    slug: "dev".into(),
                    display_name: "Dev".into(),
                    issuer: "http://localhost:8080/t/dev".into(),
                    enabled: true,
                    settings: None,
                    token_contracts: vec![],
                    groups: vec![],
                    clients: vec![BootstrapClient {
                        id: "rciam-admin-bff".into(),
                        name: "rCIAM Global Admin BFF".into(),
                        kind: Some(ClientKind::Confidential),
                        auth_method: Some(ClientAuthMethod::ClientSecretBasic),
                        secret: Some("custom-secret".into()),
                        redirect_uris: vec!["http://localhost:3000/bff/callback".into()],
                        post_logout_redirect_uris: Vec::new(),
                        backchannel_logout_uri: None,
                        backchannel_logout_session_required: false,
                        frontchannel_logout_uri: None,
                        frontchannel_logout_session_required: false,
                        organization_mode:
                            rciam_domain::models::client::ClientOrganizationMode::Disabled,
                        allowed_grants: vec!["authorization_code".into(), "refresh_token".into()],
                        allowed_scopes:
                            "openid profile email offline_access rciam:admin rciam:admin:global"
                                .into(),
                        consent_required: false,
                        dpop_bound_access_tokens: false,
                        enabled: true,
                        obo_policy: ClientOboPolicy::default(),
                        token_contract: None,
                        assignments: None,
                        resource_policy: ClientResourcePolicy::default(),
                        jwks: None,
                        jwks_uri: None,
                    }],
                    applications: vec![],
                    users: vec![],
                    identity_providers: vec![],
                },
                BootstrapTenant {
                    slug: "acme".into(),
                    display_name: "Acme".into(),
                    issuer: "http://localhost:8080/t/acme".into(),
                    enabled: true,
                    settings: None,
                    token_contracts: vec![],
                    groups: vec![],
                    clients: vec![],
                    applications: vec![],
                    users: vec![],
                    identity_providers: vec![],
                },
            ],
        };

        let summary = block_on(admin.import_manifest(manifest, Some(false))).unwrap();
        assert_eq!(summary.tenants, 2);
        assert_eq!(summary.clients, 1);

        let dev = block_on(
            admin
                .tenants
                .find_by_slug(&TenantSlug::parse("dev").unwrap()),
        )
        .unwrap()
        .unwrap();
        let dev_bff = block_on(clients.find(dev.id, &ClientId::parse("rciam-admin-bff").unwrap()))
            .unwrap()
            .unwrap();
        assert!(
            dev_bff
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin:global").unwrap())
        );

        // Tenant without rciam-admin-bff in manifest gets default BFF client auto-provisioned.
        let acme = block_on(
            admin
                .tenants
                .find_by_slug(&TenantSlug::parse("acme").unwrap()),
        )
        .unwrap()
        .unwrap();
        let acme_bff =
            block_on(clients.find(acme.id, &ClientId::parse("rciam-admin-bff").unwrap()))
                .unwrap()
                .unwrap();
        assert!(
            acme_bff
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin").unwrap())
        );
        assert!(
            !acme_bff
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin:global").unwrap())
        );
    }

    #[derive(Default)]
    struct MemContracts(Mutex<Vec<TokenContract>>);

    #[async_trait]
    impl rciam_domain::ports::repositories::TokenContractRepository for MemContracts {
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
            if let Some(pos) = guard
                .iter()
                .position(|c| c.tenant_id == contract.tenant_id && c.slug == contract.slug)
            {
                guard[pos] = contract.clone();
            } else {
                guard.push(contract.clone());
            }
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

    #[test]
    fn import_and_export_manifest_round_trip_token_contracts() {
        use rciam_domain::models::token_contract::{ClaimSource, ClaimType, TokenTarget};

        let contracts_repo = Arc::new(MemContracts::default());
        let contract_svc = crate::contracts::TokenContractService::new(contracts_repo.clone());
        let admin = make_admin(Arc::new(MemClients::default()))
            .with_token_contracts(contracts_repo, contract_svc);

        let manifest = BootstrapManifest {
            overwrite: true,
            global_scopes: Vec::new(),
            global_token_contracts: vec![
                // Put child before parent to verify base contracts are imported first.
                BootstrapTokenContract {
                    slug: "global-child".into(),
                    display_name: "Global Child".into(),
                    extends: Some(ContractRef::global("global-base")),
                    claims: vec![ContractClaimRule {
                        name: "tier".into(),
                        target: TokenTarget::AccessToken,
                        claim_type: ClaimType::String,
                        required: false,
                        required_scope: None,
                        source: ClaimSource::Static(serde_json::json!("pro")),
                    }],
                },
                BootstrapTokenContract {
                    slug: "global-base".into(),
                    display_name: "Global Base".into(),
                    extends: None,
                    claims: vec![ContractClaimRule {
                        name: "org_slug".into(),
                        target: TokenTarget::AccessToken,
                        claim_type: ClaimType::String,
                        required: false,
                        required_scope: None,
                        source: ClaimSource::Path("tenant.slug".into()),
                    }],
                },
            ],
            tenants: vec![BootstrapTenant {
                slug: "acme".into(),
                display_name: "Acme".into(),
                issuer: "http://localhost:8080/t/acme".into(),
                enabled: true,
                settings: None,
                token_contracts: vec![BootstrapTokenContract {
                    slug: "acme-custom".into(),
                    display_name: "Acme Custom".into(),
                    extends: Some(ContractRef::global("global-base")),
                    claims: vec![ContractClaimRule {
                        name: "dept".into(),
                        target: TokenTarget::AccessToken,
                        claim_type: ClaimType::String,
                        required: false,
                        required_scope: None,
                        source: ClaimSource::Path("user.attributes.dept".into()),
                    }],
                }],
                groups: vec![],
                clients: vec![BootstrapClient {
                    id: "acme-app".into(),
                    name: "Acme App".into(),
                    kind: Some(ClientKind::Public),
                    auth_method: Some(ClientAuthMethod::None),
                    secret: None,
                    jwks: None,
                    jwks_uri: None,
                    redirect_uris: vec!["http://localhost:3000/callback".into()],
                    post_logout_redirect_uris: Vec::new(),
                    backchannel_logout_uri: None,
                    backchannel_logout_session_required: false,
                    frontchannel_logout_uri: None,
                    frontchannel_logout_session_required: false,
                    organization_mode:
                        rciam_domain::models::client::ClientOrganizationMode::Disabled,
                    allowed_grants: vec!["authorization_code".into()],
                    allowed_scopes: "openid profile".into(),
                    resource_policy: ClientResourcePolicy::default(),
                    consent_required: false,
                    dpop_bound_access_tokens: false,
                    enabled: true,
                    obo_policy: ClientOboPolicy::default(),
                    token_contract: Some(ContractRef::tenant("acme-custom")),
                    assignments: None,
                }],
                applications: vec![],
                users: vec![],
                identity_providers: vec![],
            }],
        };

        let summary = block_on(admin.import_manifest(manifest, None)).unwrap();
        assert_eq!(summary.global_token_contracts, 2);
        assert_eq!(summary.token_contracts, 1);

        let tenant_slug = TenantSlug::parse("acme").unwrap();
        let exported = block_on(admin.export_manifest(Some(&tenant_slug))).unwrap();
        let json = serde_json::to_string(&exported).unwrap();
        let round_tripped: BootstrapManifest = serde_json::from_str(&json).unwrap();

        assert_eq!(round_tripped.global_token_contracts.len(), 2);
        assert_eq!(round_tripped.tenants.len(), 1);
        assert_eq!(round_tripped.tenants[0].token_contracts.len(), 1);
        assert_eq!(
            round_tripped.tenants[0].token_contracts[0].slug,
            "acme-custom"
        );
        let acme_app = round_tripped.tenants[0]
            .clients
            .iter()
            .find(|c| c.id == "acme-app")
            .unwrap();
        assert_eq!(
            acme_app.token_contract,
            Some(ContractRef::tenant("acme-custom"))
        );
    }

    #[derive(Default)]
    struct MemGlobalSettings(Mutex<HashMap<String, serde_json::Value>>);
    #[async_trait]
    impl rciam_domain::ports::repositories::GlobalSettingsRepository for MemGlobalSettings {
        async fn get(&self, key: &str) -> Result<Option<serde_json::Value>, DomainError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        async fn set(&self, key: &str, value: &serde_json::Value) -> Result<(), DomainError> {
            self.0.lock().unwrap().insert(key.to_owned(), value.clone());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<bool, DomainError> {
            Ok(self.0.lock().unwrap().remove(key).is_some())
        }
    }

    #[derive(Default)]
    struct CapturingAudit(Mutex<Vec<rciam_domain::models::audit::AuditEventDraft>>);
    impl rciam_domain::ports::audit::AuditPublisher for CapturingAudit {
        fn publish(&self, event: rciam_domain::models::audit::AuditEventDraft) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn global_settings_service_enforces_validation_audit_precedence_and_preserves_raw_issuer() {
        use rciam_domain::models::audit::{AuditDetails, AuditEventType};
        use rciam_domain::ports::repositories::GlobalSettingsRepository;

        // 1. Unconfigured global_settings repo fails closed.
        let unconfigured = make_admin(Arc::new(MemClients::default()));
        let err = block_on(
            unconfigured.update_global_settings("admin", Some("https://a.example".into())),
        )
        .unwrap_err();
        assert!(matches!(err, DomainError::Internal(_)));

        // 2. Configured repo + audit + config override precedence.
        let raw_tenants = Arc::new(MemTenants::default());
        let base_url_repo = crate::tenant::BaseUrlTenantRepository::new(
            raw_tenants.clone(),
            Some(IssuerUrl::parse_base_url("https://cfg.example.com").unwrap()),
        );
        let settings_repo = Arc::new(MemGlobalSettings::default());
        let audit = Arc::new(CapturingAudit::default());
        let keys_repo = Arc::new(MemKeys::default());
        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let km = KeyManagerService::new(keys_repo.clone(), signer.clone());
        let admin = AdminService::new(
            Arc::new(base_url_repo.clone()),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers),
            keys_repo,
            Arc::new(StubFed),
            km,
            signer,
            Arc::new(StubHasher),
            Arc::new(NoopInvalidator),
        )
        .with_global_settings(settings_repo.clone(), base_url_repo.clone())
        .with_audit_publisher(audit.clone());

        // Blank DB value is normalized to None in get_global_settings.
        block_on(settings_repo.set(
            crate::admin::SERVER_BASE_URL_SETTING_KEY,
            &serde_json::json!("   "),
        ))
        .unwrap();
        let view = block_on(admin.get_global_settings()).unwrap();
        assert_eq!(view.server_base_url, None);
        assert_eq!(
            view.config_server_base_url.as_deref(),
            Some("https://cfg.example.com")
        );
        assert_eq!(
            view.effective_server_base_url.as_deref(),
            Some("https://cfg.example.com")
        );
        assert_eq!(view.source, "config");

        // update_global_settings persists DB value, keeps config precedence, and emits audit event.
        let updated = block_on(
            admin.update_global_settings("ops-admin", Some("https://db.example.com".into())),
        )
        .unwrap();
        assert_eq!(
            updated.server_base_url.as_deref(),
            Some("https://db.example.com")
        );
        assert_eq!(
            updated.effective_server_base_url.as_deref(),
            Some("https://cfg.example.com")
        );
        assert_eq!(updated.source, "config");
        assert!(audit.0.lock().unwrap().iter().any(|e| {
            e.event_type == AuditEventType::GlobalSettingsUpdated
                && matches!(
                    &e.details,
                    AuditDetails::GlobalSettingsUpdated { key, value }
                        if key == "server_base_url" && value.as_deref() == Some("https://db.example.com")
                )
        }));

        // upsert_tenant returns rewritten issuer while preserving raw issuer in storage.
        let slug = TenantSlug::parse("acme").unwrap();
        let raw_issuer = IssuerUrl::parse("http://localhost:8080/t/acme").unwrap();
        let seed_ctx = rciam_domain::models::security::RequestContext::new(
            Tenant {
                id: TenantId::new(),
                slug: TenantSlug::parse("admin").unwrap(),
                display_name: "Admin".into(),
                issuer: IssuerUrl::parse("https://cfg.example.com/t/admin").unwrap(),
                enabled: true,
                settings: TenantSettings::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "ops-admin",
                "iss": "https://cfg.example.com/t/admin",
                "scope": "rciam:admin:global"
            })),
        );
        let created = block_on(admin.upsert_tenant(
            &seed_ctx,
            slug.clone(),
            "Acme".into(),
            raw_issuer.clone(),
            true,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(created.issuer.as_str(), "https://cfg.example.com/t/acme");
        let stored = block_on(raw_tenants.find_by_slug(&slug)).unwrap().unwrap();
        assert_eq!(stored.issuer.as_str(), "http://localhost:8080/t/acme");

        // update_tenant_settings and update_hooks preserve raw stored issuer.
        let mut s = created.settings.clone();
        s.access_token_ttl_secs = 600;
        let ctx = rciam_domain::models::security::RequestContext::new(
            created.clone(),
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "ops-admin",
                "iss": created.issuer.as_str(),
                "tenant_id": created.id.as_uuid().to_string(),
                "tenant_slug": created.slug.as_str(),
                "scope": "rciam:admin"
            })),
        );
        block_on(admin.update_tenant_settings(&ctx, s)).unwrap();
        assert_eq!(
            block_on(raw_tenants.find_by_slug(&slug))
                .unwrap()
                .unwrap()
                .issuer
                .as_str(),
            "http://localhost:8080/t/acme"
        );
        block_on(admin.update_hooks(&ctx, TenantHookScripts::default())).unwrap();
        assert_eq!(
            block_on(raw_tenants.find_by_slug(&slug))
                .unwrap()
                .unwrap()
                .issuer
                .as_str(),
            "http://localhost:8080/t/acme"
        );

        // reload_global_settings reflects external DB change.
        block_on(settings_repo.set(
            crate::admin::SERVER_BASE_URL_SETTING_KEY,
            &serde_json::json!("https://reloaded.example.com"),
        ))
        .unwrap();
        block_on(admin.reload_global_settings()).unwrap();
        assert_eq!(
            base_url_repo.db_base_url().unwrap().as_str(),
            "https://reloaded.example.com"
        );
    }

    #[test]
    fn export_manifest_redacts_external_apis_and_captcha_secrets_and_update_preserves_them() {
        use rciam_domain::models::auth_context::{ExternalApiAuth, ExternalApiConfig};
        use rciam_domain::models::tenant::{CaptchaPolicy, CaptchaProvider};

        let tenants = Arc::new(MemTenants::default());
        let keys_repo = Arc::new(MemKeys::default());
        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let km = KeyManagerService::new(keys_repo.clone(), signer.clone());
        let admin = AdminService::new(
            tenants.clone(),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers),
            keys_repo,
            Arc::new(StubFed),
            km,
            signer,
            Arc::new(StubHasher),
            Arc::new(NoopInvalidator),
        );

        let initial_settings = TenantSettings {
            external_apis: vec![
                ExternalApiConfig {
                    name: "crm-basic".into(),
                    base_url: "https://crm.example.com".into(),
                    timeout_ms: Some(2_000),
                    auth: ExternalApiAuth::Basic {
                        username: "svc".into(),
                        password: "stored-basic-password".into(),
                        password_configured: false,
                    },
                },
                ExternalApiConfig {
                    name: "risk-apikey".into(),
                    base_url: "https://risk.example.com".into(),
                    timeout_ms: Some(2_000),
                    auth: ExternalApiAuth::ApiKey {
                        header_name: "X-Risk-Key".into(),
                        prefix: Some("Bearer".into()),
                        api_key: "stored-api-key-secret".into(),
                        api_key_configured: false,
                    },
                },
            ],
            self_registration: SelfRegistrationPolicy {
                captcha: CaptchaPolicy {
                    enabled: true,
                    provider: CaptchaProvider::Turnstile,
                    site_key: Some("site-123".into()),
                    secret_key: Some("stored-captcha-secret".into()),
                    secret_key_configured: false,
                },
                ..SelfRegistrationPolicy::default()
            },
            ..TenantSettings::default()
        };

        let slug = TenantSlug::parse("sec").unwrap();
        let issuer = IssuerUrl::parse("https://auth.example.com/t/sec").unwrap();
        let seed_ctx = RequestContext::new(
            Tenant {
                id: TenantId::new(),
                slug: slug.clone(),
                display_name: "Sec".into(),
                issuer: issuer.clone(),
                enabled: true,
                settings: TenantSettings::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "global-ops",
                "iss": issuer.as_str(),
                "scope": "rciam:admin:global"
            })),
        );
        let tenant = block_on(admin.upsert_tenant(
            &seed_ctx,
            slug.clone(),
            "Sec Tenant".into(),
            issuer,
            true,
            Some(initial_settings),
            None,
        ))
        .unwrap();

        // 1. Export manifest strips all plaintext secrets and reports `*_configured: true`.
        let exported = block_on(admin.export_manifest(Some(&slug))).unwrap();
        let exported_json = serde_json::to_string(&exported).unwrap();
        assert!(!exported_json.contains("stored-basic-password"));
        assert!(!exported_json.contains("stored-api-key-secret"));
        assert!(!exported_json.contains("stored-captcha-secret"));
        let exported_settings = exported.tenants[0].settings.as_ref().unwrap();
        let exported_apis = exported_settings.external_apis.as_ref().unwrap();
        assert_eq!(
            exported_apis[0].auth,
            ExternalApiAuth::Basic {
                username: "svc".into(),
                password: String::new(),
                password_configured: true,
            }
        );
        assert_eq!(
            exported_apis[1].auth,
            ExternalApiAuth::ApiKey {
                header_name: "X-Risk-Key".into(),
                prefix: Some("Bearer".into()),
                api_key: String::new(),
                api_key_configured: true,
            }
        );
        let exported_captcha = &exported_settings
            .self_registration
            .as_ref()
            .unwrap()
            .captcha;
        assert_eq!(exported_captcha.secret_key, None);
        assert!(exported_captcha.secret_key_configured);

        // 2. Updating settings with redacted (empty/omitted) secrets preserves stored values.
        let mut incoming = tenant.settings.redacted_for_api();
        incoming.access_token_ttl_secs = 1_200;
        let tenant_ctx = RequestContext::new(
            tenant,
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "tenant-ops",
                "iss": "https://auth.example.com/t/sec",
                "scope": "rciam:admin:global"
            })),
        );
        let updated = block_on(admin.update_tenant_settings(&tenant_ctx, incoming)).unwrap();
        assert_eq!(updated.access_token_ttl_secs, 1_200);
        let stored = block_on(tenants.find_by_slug(&slug)).unwrap().unwrap();
        assert_eq!(
            stored.settings.external_apis[0].auth,
            ExternalApiAuth::Basic {
                username: "svc".into(),
                password: "stored-basic-password".into(),
                password_configured: false,
            }
        );
        assert_eq!(
            stored.settings.external_apis[1].auth,
            ExternalApiAuth::ApiKey {
                header_name: "X-Risk-Key".into(),
                prefix: Some("Bearer".into()),
                api_key: "stored-api-key-secret".into(),
                api_key_configured: false,
            }
        );
        assert_eq!(
            stored
                .settings
                .self_registration
                .captcha
                .secret_key
                .as_deref(),
            Some("stored-captcha-secret")
        );
        assert!(
            !stored
                .settings
                .self_registration
                .captcha
                .secret_key_configured
        );
    }

    #[test]
    fn bootstrap_tenant_settings_parses_merges_and_preserves_authenticators() {
        let json = r#"{
            "authenticators": {
                "email_otp": {
                    "enabled": true
                }
            }
        }"#;
        let parsed: BootstrapTenantSettings = serde_json::from_str(json).unwrap();
        let merged = parsed.into_tenant_settings(TenantSettings::default());
        assert!(merged.authenticators.email_otp.enabled);

        let exported = BootstrapTenantSettings::from(merged);
        assert!(
            exported
                .authenticators
                .as_ref()
                .is_some_and(|a| a.email_otp.enabled)
        );
    }
}
