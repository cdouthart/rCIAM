use async_trait::async_trait;

use crate::error::DomainError;
use crate::models::federation::{FederatedIdentity, OidcIdpConfig, SamlIdpConfig};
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
}
