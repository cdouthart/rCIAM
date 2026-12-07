use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::Utc;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use rciam_domain::error::DomainError;
use rciam_domain::models::TagMap;
use rciam_domain::models::auth_context::{ExternalApiConfig, TenantHookScripts};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
use rciam_domain::models::federation::{
    AttributeMappingRule, FederationProtocol, IdentityProvider, OidcClientAuthMethod,
    OidcIdpConfig, SamlIdpConfig,
};
use rciam_domain::models::resource::{ClientResourcePolicy, TenantResourcePolicy};
use rciam_domain::models::tenant::{
    CimdPolicy, DpopPolicy, DynamicClientRegistrationPolicy, PasswordPolicy, ScopeDefinition,
    SelfRegistrationPolicy, Tenant, TenantSettings, TokenExchangePolicy,
};
use rciam_domain::models::user::User;
use rciam_domain::values::ids::{ClientId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};
use rciam_domain::values::web::{EmailAddress, IssuerUrl, RedirectUri, TenantSlug};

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
    #[serde(default)]
    pub tenants: Vec<BootstrapTenant>,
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
    pub default_signing_algorithm: Option<rciam_domain::models::key::SigningAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_encryption_algorithm: Option<rciam_domain::models::key::EncryptionAlgorithm>,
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
            allowed_grants: self.allowed_grants.unwrap_or(base.allowed_grants),
            supported_scopes: self.supported_scopes.unwrap_or(base.supported_scopes),
            resource_policy: self.resource_policy.unwrap_or(base.resource_policy),
            hooks: self.hooks.unwrap_or(base.hooks),
            external_apis: self.external_apis.unwrap_or(base.external_apis),
            cimd: self.cimd.unwrap_or(base.cimd),
            token_exchange: self.token_exchange.unwrap_or(base.token_exchange),
            dpop: self.dpop.unwrap_or(base.dpop),
            dcr: self.dcr.unwrap_or(base.dcr),
            self_registration: self.self_registration.unwrap_or(base.self_registration),
            password_policy: self.password_policy.unwrap_or(base.password_policy),
            default_token_contract: base.default_token_contract,
            attributes: self.attributes.unwrap_or(base.attributes),
        }
    }
}

impl From<TenantSettings> for BootstrapTenantSettings {
    fn from(s: TenantSettings) -> Self {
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
    pub tenants: usize,
    pub groups: usize,
    pub clients: usize,
    pub users: usize,
    pub identity_providers: usize,
}

impl AdminService {
    /// Imports a declarative [`BootstrapManifest`] into the platform, creating or updating
    /// global scopes, tenants, groups, clients/applications, users, and identity providers.
    pub async fn import_manifest(
        &self,
        manifest: BootstrapManifest,
        overwrite_override: Option<bool>,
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
                    self.upsert_global_scope(gs.name, gs.description).await?;
                    summary.global_scopes += 1;
                }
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
                            .upsert_tenant(
                                slug.clone(),
                                entry.display_name,
                                issuer,
                                entry.enabled,
                                Some(settings),
                                None,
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
                        .upsert_tenant(
                            slug.clone(),
                            entry.display_name,
                            issuer,
                            entry.enabled,
                            Some(settings),
                            None,
                        )
                        .await?;
                    summary.tenants += 1;
                    t
                }
            };

            self.key_manager
                .ensure_active_key_for_tenant(&tenant)
                .await?;
            if let Some(enc_alg) = tenant.settings.default_encryption_algorithm {
                self.key_manager
                    .ensure_active_encryption_key(tenant.id, enc_alg)
                    .await?;
            }

            let mut group_ids_by_name: HashMap<String, _> = self
                .list_groups(tenant.id)
                .await?
                .into_iter()
                .map(|g| (g.name, g.id))
                .collect();

            for g in entry.groups {
                if overwrite || !group_ids_by_name.contains_key(&g.name) {
                    let created = self.upsert_group(tenant.id, g.name, g.description).await?;
                    group_ids_by_name.insert(created.name, created.id);
                    summary.groups += 1;
                }
            }

            for c in entry.clients.into_iter().chain(entry.applications) {
                let client_id = ClientId::parse(c.id)?;
                let existing = self.clients.find(tenant.id, &client_id).await?;
                if existing.is_some() && !overwrite {
                    continue;
                }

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
                    allowed_grants: grants,
                    allowed_scopes: ScopeSet::parse_space_delimited(&c.allowed_scopes)?,
                    resource_policy: c.resource_policy,
                    consent_required: c.consent_required,
                    dpop_bound_access_tokens: c.dpop_bound_access_tokens,
                    enabled: c.enabled,
                    obo_policy: c.obo_policy,
                    token_contract: existing.as_ref().and_then(|ex| ex.token_contract.clone()),
                    software_id: existing.as_ref().and_then(|ex| ex.software_id.clone()),
                    client_secret_expires_at: existing
                        .as_ref()
                        .and_then(|ex| ex.client_secret_expires_at),
                    created_at: existing.map_or(now, |ex| ex.created_at),
                    updated_at: now,
                };
                self.clients.upsert(&client).await?;
                self.invalidator.notify("clients", tenant.id).await?;
                summary.clients += 1;
            }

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
                    display_name: u.display_name,
                    password_hash: pw_hash,
                    attributes: u.attributes,
                    tags: u.tags,
                    enabled: u.enabled,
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
                            let created =
                                self.upsert_group(tenant.id, g_name.clone(), None).await?;
                            group_ids_by_name.insert(created.name, created.id);
                            target_group_ids.push(created.id);
                        }
                    }
                    self.set_user_groups(tenant.id, user.id, &target_group_ids)
                        .await?;
                }
                summary.users += 1;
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
                    tags: idp.tags,
                    enabled: idp.enabled,
                    created_at: now,
                };
                self.upsert_idp(&model).await?;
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
            let groups = self
                .list_groups(tenant.id)
                .await?
                .into_iter()
                .map(|g| BootstrapGroup {
                    name: g.name,
                    description: g.description,
                })
                .collect();

            let clients = self
                .clients
                .list_for_tenant(tenant.id)
                .await?
                .into_iter()
                .map(|c| BootstrapClient {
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
                })
                .collect();

            let users_raw = self.list_users(tenant.id).await?;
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
                        scopes: o.scopes,
                    }),
                    saml: idp.saml,
                    attribute_mapping: idp.attribute_mapping,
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
            tenants: exported_tenants,
        })
    }
}
