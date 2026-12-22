use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::models::resource::ClientResourcePolicy;
use crate::models::token_contract::ContractRef;
use crate::values::ids::{ClientId, GroupId, TenantId, UserId};
use crate::values::oauth::{GrantType, ScopeSet};
use crate::values::web::RedirectUri;

/// OAuth 2.0 client classification (RFC 6749 Section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Public,
    Confidential,
}

/// Supported client authentication methods at `/oauth/token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// Per-client guardrails for RFC 8693 Token Exchange / agentic On-Behalf-Of (OBO).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientOboPolicy {
    #[serde(default)]
    pub allow_impersonation: Option<bool>,
    #[serde(default)]
    pub require_actor_token: Option<bool>,
    #[serde(default)]
    pub allowed_subject_clients: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

/// Tenant-scoped OAuth 2.0 / OIDC client registration.
#[derive(Debug, Clone)]
pub struct Client {
    pub id: ClientId,
    pub tenant_id: TenantId,
    pub name: String,
    pub kind: ClientKind,
    pub auth_method: ClientAuthMethod,
    pub secret_hash: Option<SecretString>,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    pub redirect_uris: Vec<RedirectUri>,
    pub allowed_grants: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub resource_policy: ClientResourcePolicy,
    pub consent_required: bool,
    pub dpop_bound_access_tokens: bool,
    pub enabled: bool,
    pub obo_policy: ClientOboPolicy,
    pub token_contract: Option<ContractRef>,
    pub auth_flow_slug: Option<String>,
    pub software_id: Option<String>,
    pub client_secret_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Client {
    /// Returns `true` if this client allows any interactive user-based grant type
    /// (`authorization_code` or `device_code`).
    #[must_use]
    pub fn supports_user_assignments(&self) -> bool {
        self.allowed_grants
            .iter()
            .any(GrantType::supports_user_assignments)
    }
}

/// Local user and group assignments restricting login access to a client.
///
/// When both `user_ids` and `group_ids` are empty, access is unrestricted.
/// When either is non-empty, only the listed local users (or local users belonging
/// to any listed group) may complete a login flow for the client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAssignments {
    pub user_ids: Vec<UserId>,
    pub group_ids: Vec<GroupId>,
}

impl ClientAssignments {
    /// Returns `true` if at least one local user or group is assigned.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        !self.user_ids.is_empty() || !self.group_ids.is_empty()
    }
}
