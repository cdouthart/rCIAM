use async_trait::async_trait;

use crate::error::DomainError;
use crate::models::federation::{
    FederatedIdentity, OidcDiscoveryMetadata, OidcIdpConfig, OidcLogoutClaims, SamlIdpConfig,
    SamlLogoutData,
};
use crate::models::key::EncryptionKey;

/// Outbound port for upstream OIDC Relying Party code exchange and ID token verification.
#[async_trait]
pub trait OidcFederationClient: Send + Sync {
    async fn exchange_code(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> Result<FederatedIdentity, DomainError>;

    async fn exchange_code_with_keys(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        _decrypt_keys: &[EncryptionKey],
    ) -> Result<FederatedIdentity, DomainError> {
        self.exchange_code(cfg, code, redirect_uri, code_verifier)
            .await
    }

    async fn verify_logout_token(
        &self,
        _cfg: &OidcIdpConfig,
        _logout_token: &str,
    ) -> Result<OidcLogoutClaims, DomainError> {
        Err(DomainError::Internal(
            "OIDC logout_token verification not implemented".into(),
        ))
    }

    async fn discover_metadata(
        &self,
        _issuer_url: &str,
    ) -> Result<OidcDiscoveryMetadata, DomainError> {
        Err(DomainError::Internal(
            "OIDC metadata discovery not implemented".into(),
        ))
    }
}

/// Outbound port for upstream SAML 2.0 Service Provider AuthnRequest and Response parsing.
#[async_trait]
pub trait SamlFederationClient: Send + Sync {
    fn build_authn_request_url(
        &self,
        sp_entity_id: &str,
        acs_url: &str,
        idp: &SamlIdpConfig,
        relay_state: &str,
    ) -> Result<String, DomainError>;

    async fn parse_saml_response(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
    ) -> Result<FederatedIdentity, DomainError>;

    fn build_logout_request_url(
        &self,
        _sp_entity_id: &str,
        _slo_url: &str,
        _name_id: &str,
        _session_index: Option<&str>,
        _relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Internal(
            "SAML LogoutRequest builder not implemented".into(),
        ))
    }

    fn build_logout_response_url(
        &self,
        _sp_entity_id: &str,
        _slo_url: &str,
        _in_response_to: Option<&str>,
        _relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        Err(DomainError::Internal(
            "SAML LogoutResponse builder not implemented".into(),
        ))
    }

    fn parse_saml_logout_request(
        &self,
        _saml_request_b64: &str,
    ) -> Result<SamlLogoutData, DomainError> {
        Err(DomainError::Internal(
            "SAML LogoutRequest parser not implemented".into(),
        ))
    }
}
