use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::TagMap;
use crate::values::ids::{TenantId, UserId};
use crate::values::web::EmailAddress;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationProtocol {
    Oidc,
    Saml2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcClientAuthMethod {
    #[default]
    ClientSecretPost,
    ClientSecretBasic,
    PrivateKeyJwt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcIdpConfig {
    pub issuer_url: String,
    pub client_id: String,
    #[serde(default)]
    pub auth_method: OidcClientAuthMethod,
    #[serde(default, skip_serializing)]
    pub client_secret: Option<SecretString>,
    #[serde(default, skip_serializing)]
    pub private_key_pem: Option<SecretString>,
    #[serde(default)]
    pub private_key_kid: Option<String>,
    #[serde(default)]
    pub authorization_endpoint: String,
    #[serde(default)]
    pub token_endpoint: String,
    #[serde(default)]
    pub jwks_uri: String,
    #[serde(default)]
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
pub struct SamlIdpConfig {
    pub entity_id: String,
    pub sso_url: String,
    #[serde(default)]
    pub slo_url: Option<String>,
    pub idp_certificate_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeMappingRule {
    pub source_claim: String,
    pub target_attribute: String,
}

/// Maps one upstream claim value to a tenant-scoped RBAC role name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpRoleMappingRule {
    /// Upstream claim (dot-separated path) to inspect, e.g. `roles` or `realm_access.roles`.
    pub source_claim: String,
    /// Exact upstream value that triggers the mapping.
    pub match_value: String,
    /// Tenant-scoped role name granted when matched.
    pub target_role_name: String,
}

/// Per-IdP mapping of upstream claims to tenant groups and RBAC roles.
///
/// Applied to transient federated sessions at login. When `group_value_mapping` is non-empty
/// it acts as an allow-list (only listed upstream values become groups); when empty,
/// upstream group values pass through unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpRbacMapping {
    #[serde(default)]
    pub group_claim: Option<String>,
    #[serde(default)]
    pub group_value_mapping: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub role_mapping_rules: Vec<IdpRoleMappingRule>,
}

fn claim_values(claims: &serde_json::Map<String, serde_json::Value>, path: &str) -> Vec<String> {
    let mut parts = path.split('.');
    let Some(first) = parts.next() else {
        return Vec::new();
    };
    let mut current = match claims.get(first) {
        Some(v) => v,
        None => return Vec::new(),
    };
    for seg in parts {
        match current.get(seg) {
            Some(v) => current = v,
            None => return Vec::new(),
        }
    }
    match current {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

impl IdpRbacMapping {
    /// Derives `(group_names, role_names)` from raw upstream claims.
    #[must_use]
    pub fn derive(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> (Vec<String>, Vec<String>) {
        let mut groups: Vec<String> = Vec::new();
        if let Some(claim) = self.group_claim.as_deref().filter(|c| !c.trim().is_empty()) {
            for value in claim_values(claims, claim.trim()) {
                let mapped = if self.group_value_mapping.is_empty() {
                    Some(value)
                } else {
                    self.group_value_mapping.get(&value).cloned()
                };
                if let Some(name) = mapped {
                    let name = name.trim().to_owned();
                    if !name.is_empty() && !groups.contains(&name) {
                        groups.push(name);
                    }
                }
            }
        }
        let mut roles: Vec<String> = Vec::new();
        for rule in &self.role_mapping_rules {
            if claim_values(claims, rule.source_claim.trim())
                .iter()
                .any(|v| v == &rule.match_value)
            {
                let name = rule.target_role_name.trim().to_ascii_lowercase();
                if !name.is_empty() && !roles.contains(&name) {
                    roles.push(name);
                }
            }
        }
        (groups, roles)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationProvisioningMode {
    #[default]
    Transient,
    JitLinked,
}

impl FederationProvisioningMode {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::JitLinked => "jit_linked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailLinkingPolicy {
    #[default]
    RequireConfirmation,
    AutoLinkVerifiedEmail,
    RejectConflict,
}

impl EmailLinkingPolicy {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RequireConfirmation => "require_confirmation",
            Self::AutoLinkVerifiedEmail => "auto_link_verified_email",
            Self::RejectConflict => "reject_conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFederatedIdentity {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub idp_id: Uuid,
    #[serde(default)]
    pub idp_slug: Option<String>,
    #[serde(default)]
    pub idp_display_name: Option<String>,
    pub external_subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub linked_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
}

/// Outcome of atomically creating a JIT-provisioned user and linking a federated identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisionUserAndLinkResult {
    Created,
    EmailConflict,
    IdentityConflict,
}

/// Outcome of atomically checking last-auth-method protection and unlinking a federated identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlinkIdentityOutcome {
    Deleted(UserFederatedIdentity),
    NotFound,
    LastAuthMethod,
}

/// Server-side single-use record for a pending federated account link confirmation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFederatedLinkRecord {
    pub token_hash: String,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub idp_id: Uuid,
    pub payload: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IdentityProvider {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub slug: String,
    pub display_name: String,
    pub protocol: FederationProtocol,
    pub oidc: Option<OidcIdpConfig>,
    pub saml: Option<SamlIdpConfig>,
    pub attribute_mapping: Vec<AttributeMappingRule>,
    pub rbac_mapping: IdpRbacMapping,
    pub provisioning_mode: FederationProvisioningMode,
    pub email_linking_policy: EmailLinkingPolicy,
    pub tags: TagMap,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationAuthState {
    pub state: String,
    pub tenant_id: TenantId,
    pub idp_slug: String,
    pub nonce: Option<String>,
    pub code_verifier: Option<String>,
    pub return_to: Option<String>,
    pub flow_session_id: Option<Uuid>,
    #[serde(default)]
    pub dry_run_id: Option<Uuid>,
    #[serde(default)]
    pub link_user_id: Option<UserId>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationDryRunStatus {
    Pending,
    Completed,
    Failed,
}

impl FederationDryRunStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationDryRunSession {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub idp_slug: String,
    pub protocol: FederationProtocol,
    pub status: FederationDryRunStatus,
    pub authorization_url: String,
    pub callback_or_acs_url: String,
    pub request_details: serde_json::Value,
    pub result: Option<FederationDryRunResult>,
    pub expires_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunErrorDetail {
    pub code: String,
    pub description: String,
    pub error_uri: Option<String>,
    pub http_status: Option<u16>,
    pub raw_response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResolvedIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub synthesized_fallback_email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub session_index: Option<String>,
    pub mapped_user_attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenMetadata {
    pub token_type: Option<String>,
    pub expires_in: Option<i64>,
    pub scope: Option<String>,
    pub id_token_present: bool,
    pub access_token_present: bool,
    pub refresh_token_present: bool,
    pub additional_fields: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedJwtInspection {
    pub was_encrypted: bool,
    pub header: Option<serde_json::Value>,
    pub payload: Option<serde_json::Map<String, serde_json::Value>>,
    pub signature_verified: bool,
    pub issuer_matched: bool,
    pub audience_matched: bool,
    pub nonce_matched: bool,
    pub not_expired: bool,
    pub verification_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedAccessTokenInspection {
    pub format: String,
    pub header: Option<serde_json::Value>,
    pub payload: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OidcDryRunResponseDetails {
    pub code_received: bool,
    pub callback_params: std::collections::BTreeMap<String, String>,
    pub token_endpoint_http_status: Option<u16>,
    pub oauth_token_response: Option<OAuthTokenMetadata>,
    pub id_token: Option<DecodedJwtInspection>,
    pub access_token: Option<DecodedAccessTokenInspection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedSamlAssertion {
    pub assertion_id: Option<String>,
    pub issuer: Option<String>,
    pub subject_name_id: Option<String>,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    pub authn_instant: Option<String>,
    pub authn_context_class_ref: Option<String>,
    pub not_before: Option<String>,
    pub not_on_or_after: Option<String>,
    pub audiences: Vec<String>,
    pub signature_present: bool,
    #[serde(default)]
    pub signature_verified: bool,
    pub certificate_matches_config: Option<bool>,
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SamlDryRunResponseDetails {
    pub decoded_xml: Option<String>,
    pub response_id: Option<String>,
    pub in_response_to: Option<String>,
    pub issue_instant: Option<String>,
    pub destination: Option<String>,
    pub issuer: Option<String>,
    pub status_code: Option<String>,
    pub status_message: Option<String>,
    pub assertion: Option<DecodedSamlAssertion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMappingEvaluation {
    pub source_claim: String,
    pub target_attribute: String,
    pub present: bool,
    pub value: Option<serde_json::Value>,
    pub suggested_source_claims: Vec<String>,
    pub advice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationDryRunResult {
    pub protocol: FederationProtocol,
    pub success: bool,
    pub error_stage: Option<String>,
    pub error: Option<DryRunErrorDetail>,
    pub resolved_identity: Option<DryRunResolvedIdentity>,
    pub oidc: Option<OidcDryRunResponseDetails>,
    pub saml: Option<SamlDryRunResponseDetails>,
    pub claim_mappings: Vec<ClaimMappingEvaluation>,
    pub warnings: Vec<String>,
    pub advice: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FederatedIdentity {
    pub subject: String,
    pub email: Option<EmailAddress>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub session_index: Option<String>,
    pub raw_id_token: Option<String>,
    pub raw_claims: serde_json::Map<String, serde_json::Value>,
}

/// Parsed OIDC Discovery 1.0 / RFC 8414 OAuth Authorization Server Metadata document
/// for prefilling upstream OIDC Identity Provider settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OidcDiscoveryMetadata {
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub frontchannel_logout_supported: bool,
    pub backchannel_logout_supported: bool,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub recommended_auth_method: Option<OidcClientAuthMethod>,
}

/// Verified claims from an OIDC Back-Channel Logout 1.0 `logout_token`.
#[derive(Debug, Clone)]
pub struct OidcLogoutClaims {
    pub sub: Option<String>,
    pub sid: Option<String>,
    pub jti: Option<String>,
}

/// Parsed fields from an incoming SAML 2.0 `<samlp:LogoutRequest>`.
#[derive(Debug, Clone)]
pub struct SamlLogoutData {
    pub name_id: String,
    pub session_index: Option<String>,
    pub request_id: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod rbac_mapping_tests {
    use super::*;
    use serde_json::json;

    fn claims(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn group_value_mapping_acts_as_allow_list_when_present() {
        let mapping = IdpRbacMapping {
            group_claim: Some("groups".into()),
            group_value_mapping: [("guid-1".to_owned(), "sre".to_owned())].into(),
            role_mapping_rules: vec![],
        };
        let (groups, roles) = mapping.derive(&claims(json!({"groups": ["guid-1", "guid-2"]})));
        assert_eq!(groups, vec!["sre".to_owned()]);
        assert!(roles.is_empty());
    }

    #[test]
    fn groups_pass_through_without_mapping_and_roles_match_nested_claims() {
        let mapping = IdpRbacMapping {
            group_claim: Some("groups".into()),
            group_value_mapping: Default::default(),
            role_mapping_rules: vec![IdpRoleMappingRule {
                source_claim: "realm_access.roles".into(),
                match_value: "admin".into(),
                target_role_name: "Tenant_Admin".into(),
            }],
        };
        let (groups, roles) = mapping.derive(&claims(json!({
            "groups": "ops",
            "realm_access": {"roles": ["admin", "viewer"]}
        })));
        assert_eq!(groups, vec!["ops".to_owned()]);
        assert_eq!(roles, vec!["tenant_admin".to_owned()]);
        assert_eq!(
            IdpRbacMapping::default().derive(&claims(json!({"groups": ["x"]}))),
            (vec![], vec![])
        );
    }
}
