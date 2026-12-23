use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::TagMap;
use crate::values::ids::TenantId;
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
