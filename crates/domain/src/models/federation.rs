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
pub struct SamlIdpConfig {
    pub entity_id: String,
    pub sso_url: String,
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

#[derive(Debug, Clone)]
pub struct FederationAuthState {
    pub state: String,
    pub tenant_id: TenantId,
    pub idp_slug: String,
    pub nonce: Option<String>,
    pub code_verifier: Option<String>,
    pub return_to: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FederatedIdentity {
    pub subject: String,
    pub email: Option<EmailAddress>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub raw_claims: serde_json::Map<String, serde_json::Value>,
}

