use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::auth_context::{HookStage, RestHookEndpoint};
use crate::models::mfa::MfaMethod;
use crate::values::ids::{ClientId, OrganizationId, TenantId, UserId};

/// Execution requirement for a stage or authenticator node within an `AuthFlow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepRequirement {
    #[default]
    Required,
    Alternative,
    Conditional,
    Disabled,
}

/// Built-in and extensible authenticator types supported by the flow engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticatorKind {
    Identifier,
    Password,
    Passkey,
    IdentityProvider,
    Totp,
    EmailOtp,
    MfaEnrollment,
    CustomScript,
}

/// Enforcement behavior for MFA steps when a user has not yet enrolled a factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaEnforcement {
    Optional,
    #[default]
    IfEnrolled,
    RequiredWithInlineEnrollment,
}

/// Input field rendered for an interactive `CustomScript` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptField {
    pub name: String,
    pub label: String,
    #[serde(default = "default_field_type")]
    pub field_type: String,
    #[serde(default = "default_true")]
    pub required: bool,
}

fn default_field_type() -> String {
    "text".to_owned()
}

const fn default_true() -> bool {
    true
}

fn default_hook_stage() -> HookStage {
    HookStage::PostAuth
}

/// Configuration for a `CustomScript` step leveraging `HookPipeline` / `ExternalApiConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptStepConfig {
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub rest_endpoint: Option<RestHookEndpoint>,
    #[serde(default = "default_hook_stage")]
    pub hook_stage: HookStage,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub prompt_fields: Vec<PromptField>,
    #[serde(default)]
    pub fail_open: bool,
}

impl Default for ScriptStepConfig {
    fn default() -> Self {
        Self {
            script: None,
            rest_endpoint: None,
            hook_stage: HookStage::PostAuth,
            interactive: false,
            prompt_fields: Vec::new(),
            fail_open: false,
        }
    }
}

/// Step-specific configuration attached to an `Authenticator` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorConfig {
    /// Optional list of IDP slugs to offer; empty means all enabled tag-matching IDPs.
    #[serde(default)]
    pub idp_slugs: Vec<String>,
    /// MFA enforcement policy for `Totp`, `EmailOtp`, and `MfaEnrollment` steps.
    #[serde(default)]
    pub mfa_enforcement: MfaEnforcement,
    /// Allowed MFA methods for challenge or inline enrollment; empty means all available.
    #[serde(default)]
    pub allowed_mfa_methods: Vec<MfaMethod>,
    /// Script and/or REST endpoint configuration for `CustomScript` steps.
    #[serde(default)]
    pub script_config: Option<ScriptStepConfig>,
    /// Optional list of user store slugs allowed for `Identifier` or `Password` steps.
    /// Empty means all enabled stores in priority order (including the built-in `local` store).
    #[serde(default)]
    pub user_store_slugs: Vec<String>,
    /// Enables email-domain Home-Realm Discovery (HRD) on `Identifier` steps.
    #[serde(default = "default_true")]
    pub enable_email_domain_hrd: bool,
}

impl Default for AuthenticatorConfig {
    fn default() -> Self {
        Self {
            idp_slugs: Vec::new(),
            mfa_enforcement: MfaEnforcement::default(),
            allowed_mfa_methods: Vec::new(),
            script_config: None,
            user_store_slugs: Vec::new(),
            enable_email_domain_hrd: true,
        }
    }
}

/// Typed and CEL-extensible predicates governing `Conditional` flow nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FlowCondition {
    HasRegisteredIdps,
    UserHasMfaEnrolled,
    AuthMethodIs {
        method: String,
    },
    UserStoreIs {
        slug: String,
    },
    OrganizationIs {
        slug: String,
    },
    HasOrganization,
    HasRole {
        role: String,
    },
    HasPermission {
        permission: String,
    },
    TagMatches {
        key: String,
        #[serde(default)]
        value: Option<String>,
    },
    Cel {
        expression: String,
    },
    And {
        conditions: Vec<FlowCondition>,
    },
    Or {
        conditions: Vec<FlowCondition>,
    },
    Not {
        condition: Box<FlowCondition>,
    },
}

/// Hierarchical execution tree node within an `AuthFlow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FlowNode {
    SubFlow {
        id: String,
        name: String,
        #[serde(default)]
        requirement: StepRequirement,
        #[serde(default)]
        condition: Option<FlowCondition>,
        #[serde(default)]
        steps: Vec<FlowNode>,
    },
    Authenticator {
        id: String,
        kind: AuthenticatorKind,
        #[serde(default)]
        requirement: StepRequirement,
        #[serde(default)]
        condition: Option<FlowCondition>,
        #[serde(default)]
        config: AuthenticatorConfig,
    },
}

impl FlowNode {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::SubFlow { id, .. } | Self::Authenticator { id, .. } => id,
        }
    }

    #[must_use]
    pub const fn requirement(&self) -> StepRequirement {
        match self {
            Self::SubFlow { requirement, .. } | Self::Authenticator { requirement, .. } => {
                *requirement
            }
        }
    }

    #[must_use]
    pub const fn condition(&self) -> Option<&FlowCondition> {
        match self {
            Self::SubFlow { condition, .. } | Self::Authenticator { condition, .. } => {
                condition.as_ref()
            }
        }
    }
}

/// Named, tenant-scoped authentication flow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFlow {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub acr_value: Option<String>,
    pub root: FlowNode,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted runtime execution state for an in-progress authentication flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFlowSession {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub flow_id: Uuid,
    pub flow_slug: String,
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_identity: Option<crate::models::session::TransientFederatedUser>,
    #[serde(default)]
    pub current_node_id: Option<String>,
    #[serde(default)]
    pub completed_nodes: Vec<String>,
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub required_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub client_id: Option<ClientId>,
    #[serde(default)]
    pub organization_id: Option<OrganizationId>,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub federation_idp_slug: Option<String>,
    #[serde(default)]
    pub federation_session_index: Option<String>,
    #[serde(default)]
    pub federation_raw_id_token: Option<String>,
    #[serde(default)]
    pub user_store_slug: Option<String>,
    #[serde(default)]
    pub custom_data: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub access_token_claims: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub id_token_claims: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub failed_attempts: u32,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl AuthFlowSession {
    /// Records an authentication method reference (`amr`) if not already present.
    pub fn record_amr(&mut self, method: &str) {
        if !self.amr.iter().any(|m| m == method) {
            self.amr.push(method.to_owned());
        }
    }

    /// Marks a node ID as completed if not already recorded.
    pub fn mark_completed(&mut self, node_id: &str) {
        if !self.completed_nodes.iter().any(|n| n == node_id) {
            self.completed_nodes.push(node_id.to_owned());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn flow_node_roundtrip_serde() {
        let root = FlowNode::SubFlow {
            id: "root".into(),
            name: "Browser Default".into(),
            requirement: StepRequirement::Required,
            condition: None,
            steps: vec![
                FlowNode::SubFlow {
                    id: "primary".into(),
                    name: "Primary Auth".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "pwd".into(),
                            kind: AuthenticatorKind::Password,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "idp".into(),
                            kind: AuthenticatorKind::IdentityProvider,
                            requirement: StepRequirement::Conditional,
                            condition: Some(FlowCondition::HasRegisteredIdps),
                            config: AuthenticatorConfig::default(),
                        },
                    ],
                },
                FlowNode::Authenticator {
                    id: "mfa".into(),
                    kind: AuthenticatorKind::Totp,
                    requirement: StepRequirement::Required,
                    condition: None,
                    config: AuthenticatorConfig {
                        mfa_enforcement: MfaEnforcement::IfEnrolled,
                        ..AuthenticatorConfig::default()
                    },
                },
            ],
        };

        let json = serde_json::to_string(&root).unwrap();
        let parsed: FlowNode = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, root);
    }
}
