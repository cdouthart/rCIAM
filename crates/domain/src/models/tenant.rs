use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::auth_context::{ExternalApiConfig, TenantHookScripts};
use crate::models::resource::{CimdResourcePolicy, DcrResourcePolicy, TenantResourcePolicy};
use crate::models::token_contract::ContractRef;
use crate::values::ids::TenantId;
use crate::values::oauth::GrantType;
use crate::values::web::{IssuerUrl, TenantSlug};

/// Standard or custom OAuth 2.0 / OIDC scope definition for a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDefinition {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub standard: bool,
}

/// Standard OpenID Connect / OAuth 2.0 scopes available globally to every tenant.
#[must_use]
pub fn default_global_scopes() -> Vec<ScopeDefinition> {
    vec![
        ScopeDefinition {
            name: "openid".into(),
            description: "OIDC subject identifier".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "profile".into(),
            description: "Basic user profile claims".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "email".into(),
            description: "Email address and verification status".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "address".into(),
            description: "Postal address claims".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "phone".into(),
            description: "Phone number and verification status".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "offline_access".into(),
            description: "Issue rotating refresh tokens".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "rciam:admin".into(),
            description: "Tenant-scoped administrative API and console access".into(),
            standard: false,
        },
        ScopeDefinition {
            name: "rciam:admin:global".into(),
            description: "Global administrative API access across all tenants".into(),
            standard: false,
        },
        ScopeDefinition {
            name: "rciam:dcr".into(),
            description: "RFC 7591 dynamic client registration access".into(),
            standard: false,
        },
    ]
}

fn default_key_grace_period_secs() -> u64 {
    86_400
}

const fn default_true() -> bool {
    true
}

/// Per-tenant policy governing OAuth Client ID Metadata Documents (CIMD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CimdPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_grants: Vec<GrantType>,
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    #[serde(default = "default_true")]
    pub require_private_key_jwt_for_obo: bool,
    #[serde(default)]
    pub resource_policy: CimdResourcePolicy,
}

impl Default for CimdPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            allowed_scopes: Vec::new(),
            allowed_grants: Vec::new(),
            block_private_networks: true,
            require_private_key_jwt_for_obo: true,
            resource_policy: CimdResourcePolicy::default(),
        }
    }
}

const fn default_max_delegation_depth() -> u8 {
    3
}

const fn default_token_exchange_max_ttl_secs() -> u64 {
    300
}

fn default_blocked_obo_scopes() -> Vec<String> {
    vec![
        "rciam:admin".into(),
        "rciam:admin:global".into(),
        "offline_access".into(),
    ]
}

/// Per-tenant policy governing RFC 8693 Token Exchange and agentic On-Behalf-Of (OBO) delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangePolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_impersonation: bool,
    #[serde(default)]
    pub require_actor_token: bool,
    #[serde(default = "default_true")]
    pub require_scope_downscoping: bool,
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: u8,
    #[serde(default = "default_token_exchange_max_ttl_secs")]
    pub max_ttl_secs: u64,
    #[serde(default = "default_blocked_obo_scopes")]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

impl Default for TokenExchangePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_impersonation: false,
            require_actor_token: false,
            require_scope_downscoping: true,
            max_delegation_depth: default_max_delegation_depth(),
            max_ttl_secs: default_token_exchange_max_ttl_secs(),
            blocked_scopes: default_blocked_obo_scopes(),
            allowed_audiences: Vec::new(),
        }
    }
}

const fn default_dpop_proof_max_age_secs() -> u64 {
    60
}

fn default_dpop_allowed_algs() -> Vec<String> {
    vec![
        "ES256".into(),
        "ES384".into(),
        "EdDSA".into(),
        "RS256".into(),
    ]
}

/// Per-tenant policy governing RFC 9449 Demonstrating Proof of Possession (DPoP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub require_dpop_for_public_clients: bool,
    #[serde(default)]
    pub require_nonce: bool,
    #[serde(default = "default_dpop_proof_max_age_secs")]
    pub proof_max_age_secs: u64,
    #[serde(default = "default_dpop_allowed_algs")]
    pub allowed_algs: Vec<String>,
}

impl Default for DpopPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            require_dpop_for_public_clients: false,
            require_nonce: false,
            proof_max_age_secs: default_dpop_proof_max_age_secs(),
            allowed_algs: default_dpop_allowed_algs(),
        }
    }
}

fn default_dcr_initial_scope() -> String {
    "rciam:dcr".into()
}

fn default_dcr_allowed_grants() -> Vec<GrantType> {
    vec![GrantType::AuthorizationCode, GrantType::RefreshToken]
}

fn default_dcr_allowed_auth_methods() -> Vec<String> {
    vec![
        "none".into(),
        "client_secret_basic".into(),
        "client_secret_post".into(),
        "private_key_jwt".into(),
    ]
}

fn default_dcr_blocked_scopes() -> Vec<String> {
    vec!["rciam:admin".into(), "rciam:admin:global".into()]
}

/// Per-tenant policy governing RFC 7591 Dynamic Client Registration (DCR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicClientRegistrationPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub require_initial_access_token: bool,
    #[serde(default = "default_dcr_initial_scope")]
    pub required_initial_access_scope: String,
    #[serde(default = "default_dcr_allowed_grants")]
    pub allowed_grants: Vec<GrantType>,
    #[serde(default = "default_dcr_allowed_auth_methods")]
    pub allowed_auth_methods: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_dcr_blocked_scopes")]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub resource_policy: DcrResourcePolicy,
    #[serde(default = "default_true")]
    pub default_consent_required: bool,
    #[serde(default)]
    pub require_https_redirect_uris: bool,
    #[serde(default)]
    pub trusted_software_statement_jwks: Option<serde_json::Value>,
}

impl Default for DynamicClientRegistrationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            require_initial_access_token: true,
            required_initial_access_scope: default_dcr_initial_scope(),
            allowed_grants: default_dcr_allowed_grants(),
            allowed_auth_methods: default_dcr_allowed_auth_methods(),
            allowed_scopes: Vec::new(),
            blocked_scopes: default_dcr_blocked_scopes(),
            resource_policy: DcrResourcePolicy::default(),
            default_consent_required: true,
            require_https_redirect_uris: false,
            trusted_software_statement_jwks: None,
        }
    }
}

/// Per-tenant policy and token configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSettings {
    pub access_token_ttl_secs: u64,
    pub id_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_key_grace_period_secs")]
    pub key_grace_period_secs: u64,
    pub require_pkce_for_public_clients: bool,
    #[serde(default = "default_true")]
    pub include_groups_in_access_token: bool,
    #[serde(default = "default_true")]
    pub include_groups_in_id_token: bool,
    pub allowed_grants: Vec<GrantType>,
    #[serde(default)]
    pub supported_scopes: Vec<ScopeDefinition>,
    #[serde(default)]
    pub resource_policy: TenantResourcePolicy,
    #[serde(default)]
    pub hooks: TenantHookScripts,
    #[serde(default)]
    pub external_apis: Vec<ExternalApiConfig>,
    #[serde(default)]
    pub cimd: CimdPolicy,
    #[serde(default)]
    pub token_exchange: TokenExchangePolicy,
    #[serde(default)]
    pub dpop: DpopPolicy,
    #[serde(default)]
    pub dcr: DynamicClientRegistrationPolicy,
    #[serde(default)]
    pub default_token_contract: Option<ContractRef>,
    #[serde(default)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            access_token_ttl_secs: 900,
            id_token_ttl_secs: 900,
            refresh_token_ttl_secs: 86_400 * 30,
            key_grace_period_secs: default_key_grace_period_secs(),
            require_pkce_for_public_clients: true,
            include_groups_in_access_token: true,
            include_groups_in_id_token: true,
            allowed_grants: vec![
                GrantType::AuthorizationCode,
                GrantType::ClientCredentials,
                GrantType::RefreshToken,
                GrantType::DeviceCode,
                GrantType::TokenExchange,
                GrantType::JwtBearer,
                GrantType::Saml2Bearer,
            ],
            supported_scopes: Vec::new(),
            resource_policy: TenantResourcePolicy::default(),
            hooks: TenantHookScripts::default(),
            external_apis: Vec::new(),
            cimd: CimdPolicy::default(),
            token_exchange: TokenExchangePolicy::default(),
            dpop: DpopPolicy::default(),
            dcr: DynamicClientRegistrationPolicy::default(),
            default_token_contract: None,
            attributes: serde_json::Map::new(),
        }
    }
}

impl TenantSettings {
    /// Returns all effective scopes for this tenant: all `global_scopes` plus
    /// tenant-specific custom scopes (deduplicated by name, global scopes first).
    #[must_use]
    pub fn effective_scopes(&self, global_scopes: &[ScopeDefinition]) -> Vec<ScopeDefinition> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(global_scopes.len() + self.supported_scopes.len());
        for s in global_scopes {
            if seen.insert(s.name.clone()) {
                out.push(s.clone());
            }
        }
        for s in &self.supported_scopes {
            if seen.insert(s.name.clone()) {
                out.push(s.clone());
            }
        }
        out
    }
}

/// Core multi-tenant aggregate root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    pub slug: TenantSlug,
    pub display_name: String,
    pub issuer: IssuerUrl,
    pub enabled: bool,
    pub settings: TenantSettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
