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
        password: String,
    },
    ApiKey {
        #[serde(default = "default_api_key_header")]
        header_name: String,
        #[serde(default)]
        prefix: Option<String>,
        api_key: String,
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
    pub request: RequestMetadata,
    #[serde(default)]
    pub user: Option<UserContext>,
    #[serde(default)]
    pub groups: Vec<String>,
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
