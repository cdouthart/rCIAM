use serde::{Deserialize, Serialize};

/// Lifecycle stages where tenant JavaScript and REST hooks execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    PreAuth,
    PostAuth,
    PreTokenIssue,
}

fn default_api_key_header() -> String {
    "X-API-Key".to_owned()
}

fn default_cc_client_id() -> String {
    "rciam-hook-client".to_owned()
}

const fn default_cc_ttl_secs() -> u64 {
    300
}

/// Authentication mechanism for outbound REST calls from hooks or webhooks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExternalApiAuth {
    #[default]
    None,
    Basic {
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        password_configured: bool,
    },
    ApiKey {
        #[serde(default = "default_api_key_header")]
        header_name: String,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        api_key: String,
        #[serde(default)]
        api_key_configured: bool,
    },
    ClientCredentials {
        #[serde(default = "default_cc_client_id")]
        client_id: String,
        #[serde(default)]
        audience: Option<String>,
        #[serde(default)]
        scopes: Vec<String>,
        #[serde(default = "default_cc_ttl_secs")]
        ttl_secs: u64,
    },
}

impl ExternalApiAuth {
    /// Returns a redacted copy safe for HTTP API responses and configuration exports.
    #[must_use]
    pub fn redacted(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Basic {
                username,
                password,
                password_configured,
            } => Self::Basic {
                username: username.clone(),
                password: String::new(),
                password_configured: *password_configured || !password.is_empty(),
            },
            Self::ApiKey {
                header_name,
                prefix,
                api_key,
                api_key_configured,
            } => Self::ApiKey {
                header_name: header_name.clone(),
                prefix: prefix.clone(),
                api_key: String::new(),
                api_key_configured: *api_key_configured || !api_key.is_empty(),
            },
            Self::ClientCredentials {
                client_id,
                audience,
                scopes,
                ttl_secs,
            } => Self::ClientCredentials {
                client_id: client_id.clone(),
                audience: audience.clone(),
                scopes: scopes.clone(),
                ttl_secs: *ttl_secs,
            },
        }
    }
}

/// Named external REST API configuration stored per tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalApiConfig {
    pub name: String,
    pub base_url: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub auth: ExternalApiAuth,
}

impl ExternalApiConfig {
    /// Returns a redacted copy safe for HTTP API responses and configuration exports.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            name: self.name.clone(),
            base_url: self.base_url.clone(),
            timeout_ms: self.timeout_ms,
            auth: self.auth.redacted(),
        }
    }
}

/// Runtime-resolved external API entry with any internally-minted `client_credentials` JWT attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedExternalApi {
    pub config: ExternalApiConfig,
    #[serde(default)]
    pub minted_bearer_token: Option<String>,
}

/// Declarative external REST endpoint invoked at a lifecycle hook stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestHookEndpoint {
    pub url: String,
    #[serde(default)]
    pub api_name: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub fail_open: bool,
}

/// Per-tenant JavaScript and REST hook configurations in `TenantSettings`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantHookScripts {
    #[serde(default)]
    pub pre_auth: Option<String>,
    #[serde(default)]
    pub post_auth: Option<String>,
    #[serde(default)]
    pub pre_token_issue: Option<String>,
    #[serde(default)]
    pub pre_auth_rest: Option<RestHookEndpoint>,
    #[serde(default)]
    pub post_auth_rest: Option<RestHookEndpoint>,
    #[serde(default)]
    pub pre_token_issue_rest: Option<RestHookEndpoint>,
}

impl TenantHookScripts {
    #[must_use]
    pub fn script_for(&self, stage: HookStage) -> Option<&str> {
        match stage {
            HookStage::PreAuth => self.pre_auth.as_deref(),
            HookStage::PostAuth => self.post_auth.as_deref(),
            HookStage::PreTokenIssue => self.pre_token_issue.as_deref(),
        }
    }

    #[must_use]
    pub const fn rest_for(&self, stage: HookStage) -> Option<&RestHookEndpoint> {
        match stage {
            HookStage::PreAuth => self.pre_auth_rest.as_ref(),
            HookStage::PostAuth => self.post_auth_rest.as_ref(),
            HookStage::PreTokenIssue => self.pre_token_issue_rest.as_ref(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestMetadata {
    pub client_id: String,
    pub grant_type: Option<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub display_name: Option<String>,
    #[serde(default)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantHookContext {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    #[serde(default)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientContext {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub software_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgContext {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

/// Coherent, serializable authorization context exposed to embedded JS hooks and token contracts.
/// Mutations to `access_token_claims`, `id_token_claims`, `groups`, and `denied_reason`
/// are persisted back to downstream token/session components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    pub stage: HookStage,
    pub tenant_id: String,
    pub tenant_slug: String,
    #[serde(default)]
    pub tenant: TenantHookContext,
    #[serde(default)]
    pub client: Option<ClientContext>,
    #[serde(default)]
    pub org: Option<OrgContext>,
    pub request: RequestMetadata,
    #[serde(default)]
    pub user: Option<UserContext>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Effective tenant-scoped (and active-org) RBAC role names.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Effective RBAC roles scoped to the requesting client.
    #[serde(default)]
    pub client_roles: Vec<String>,
    /// Effective audience-filtered RBAC permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub upstream_claims: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub access_token_claims: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub id_token_claims: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub rest_response: Option<serde_json::Value>,
    #[serde(default)]
    pub denied_reason: Option<String>,
}
