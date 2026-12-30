use serde::Serialize;
use utoipa::ToSchema;

use rciam_application::{
    DeviceAuthorizationResponse, DiscoveryDocument, JwksDocument, TokenResponse,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: &'static str,
    pub database: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct JwksResponse {
    pub keys: Vec<serde_json::Value>,
}

impl From<JwksDocument> for JwksResponse {
    fn from(doc: JwksDocument) -> Self {
        Self { keys: doc.keys }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TokenResponseDto {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<&'static str>,
}

impl From<TokenResponse> for TokenResponseDto {
    fn from(res: TokenResponse) -> Self {
        Self {
            access_token: res.access_token,
            token_type: res.token_type,
            expires_in: res.expires_in,
            scope: res.scope,
            refresh_token: res.refresh_token,
            id_token: res.id_token,
            issued_token_type: res.issued_token_type,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceAuthorizationResponseDto {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

impl From<DeviceAuthorizationResponse> for DeviceAuthorizationResponseDto {
    fn from(res: DeviceAuthorizationResponse) -> Self {
        Self {
            device_code: res.device_code,
            user_code: res.user_code,
            verification_uri: res.verification_uri,
            verification_uri_complete: res.verification_uri_complete,
            expires_in: res.expires_in,
            interval: res.interval,
        }
    }
}

/// RFC 9126 Pushed Authorization Request response DTO.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParResponseDto {
    pub request_uri: String,
    pub expires_in: u64,
}

/// OpenAPI schema mirror for OIDC / OAuth 2.0 Discovery metadata.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoveryResponse {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub device_authorization_endpoint: String,
    pub end_session_endpoint: String,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
    pub frontchannel_logout_supported: bool,
    pub frontchannel_logout_session_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pushed_authorization_request_endpoint: Option<String>,
    pub require_pushed_authorization_requests: bool,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub id_token_encryption_alg_values_supported: Vec<String>,
    pub id_token_encryption_enc_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub client_id_metadata_document_supported: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<String>,
    pub prompt_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acr_values_supported: Vec<String>,
}

impl From<DiscoveryDocument> for DiscoveryResponse {
    fn from(doc: DiscoveryDocument) -> Self {
        Self {
            issuer: doc.issuer,
            authorization_endpoint: doc.authorization_endpoint,
            token_endpoint: doc.token_endpoint,
            userinfo_endpoint: doc.userinfo_endpoint,
            jwks_uri: doc.jwks_uri,
            revocation_endpoint: doc.revocation_endpoint,
            introspection_endpoint: doc.introspection_endpoint,
            device_authorization_endpoint: doc.device_authorization_endpoint,
            end_session_endpoint: doc.end_session_endpoint,
            backchannel_logout_supported: doc.backchannel_logout_supported,
            backchannel_logout_session_supported: doc.backchannel_logout_session_supported,
            frontchannel_logout_supported: doc.frontchannel_logout_supported,
            frontchannel_logout_session_supported: doc.frontchannel_logout_session_supported,
            registration_endpoint: doc.registration_endpoint,
            pushed_authorization_request_endpoint: doc.pushed_authorization_request_endpoint,
            require_pushed_authorization_requests: doc.require_pushed_authorization_requests,
            response_types_supported: doc.response_types_supported,
            grant_types_supported: doc.grant_types_supported,
            subject_types_supported: doc.subject_types_supported,
            id_token_signing_alg_values_supported: doc.id_token_signing_alg_values_supported,
            id_token_encryption_alg_values_supported: doc.id_token_encryption_alg_values_supported,
            id_token_encryption_enc_values_supported: doc.id_token_encryption_enc_values_supported,
            scopes_supported: doc.scopes_supported,
            claims_supported: doc.claims_supported,
            token_endpoint_auth_methods_supported: doc.token_endpoint_auth_methods_supported,
            code_challenge_methods_supported: doc.code_challenge_methods_supported,
            client_id_metadata_document_supported: doc.client_id_metadata_document_supported,
            dpop_signing_alg_values_supported: doc.dpop_signing_alg_values_supported,
            prompt_values_supported: doc.prompt_values_supported,
            acr_values_supported: doc.acr_values_supported,
        }
    }
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata document.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProtectedResourceMetadataResponse {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dpop_bound_access_tokens_required: bool,
}
