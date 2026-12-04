use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::token_contract::ContractRef;
use crate::values::ids::TenantId;
use crate::values::oauth::{GrantType, ResourceIndicator, ScopeSet};

const fn default_true() -> bool {
    true
}

/// Tenant-level RFC 8707 Resource Server / API definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub identifier: ResourceIndicator,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_scopes: ScopeSet,
    #[serde(default)]
    pub token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub token_contract: Option<ContractRef>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Default access policy for registered clients with `InheritTenantDefault`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDefaultAccess {
    #[default]
    DenyByDefault,
    AllowByDefault,
}

/// Tenant-level policy governing RFC 8707 resource resolution and default client access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantResourcePolicy {
    #[serde(default = "default_true")]
    pub require_registered_resources: bool,
    #[serde(default)]
    pub default_client_access: ResourceDefaultAccess,
}

impl Default for TenantResourcePolicy {
    fn default() -> Self {
        Self {
            require_registered_resources: true,
            default_client_access: ResourceDefaultAccess::DenyByDefault,
        }
    }
}

/// Default access policy for CIMD and DCR clients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalResourceDefaultAccess {
    #[default]
    DenyAll,
    AllowPolicyList,
    AllowAllTenantResources,
}

/// Per-tenant resource access policy for ephemeral CIMD clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CimdResourcePolicy {
    #[serde(default)]
    pub default_access: ExternalResourceDefaultAccess,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub blocked_resources: Vec<String>,
    #[serde(default = "default_true")]
    pub honor_document_resources: bool,
}

impl Default for CimdResourcePolicy {
    fn default() -> Self {
        Self {
            default_access: ExternalResourceDefaultAccess::DenyAll,
            allowed_resources: Vec::new(),
            blocked_resources: Vec::new(),
            honor_document_resources: true,
        }
    }
}

/// Per-tenant resource access policy for RFC 7591 Dynamic Client Registration (DCR).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcrResourcePolicy {
    #[serde(default)]
    pub default_access: ExternalResourceDefaultAccess,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub default_resources: Vec<String>,
    #[serde(default)]
    pub blocked_resources: Vec<String>,
}

/// How a client's resource access policy is evaluated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientResourceAccessMode {
    #[default]
    InheritTenantDefault,
    AllowList,
    DenyList,
    AllowAllRegistered,
}

/// Per-client rule governing access to a specific tenant resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientResourceRule {
    pub resource_identifier: String,
    #[serde(default)]
    pub allowed_scopes: Option<ScopeSet>,
    #[serde(default)]
    pub allowed_grants: Option<BTreeSet<GrantType>>,
}

/// Per-client RFC 8707 resource access policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientResourcePolicy {
    #[serde(default)]
    pub mode: ClientResourceAccessMode,
    #[serde(default)]
    pub rules: Vec<ClientResourceRule>,
}
