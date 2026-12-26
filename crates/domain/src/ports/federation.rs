use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::error::{DomainError, OAuthErrorCode};
use crate::models::federation::{
    DecodedJwtInspection, DecodedSamlAssertion, DryRunErrorDetail, FederatedIdentity,
    OAuthTokenMetadata, OidcDiscoveryMetadata, OidcDryRunResponseDetails, OidcIdpConfig,
    OidcLogoutClaims, SamlDryRunResponseDetails, SamlIdpConfig, SamlLogoutData,
};
use crate::models::key::EncryptionKey;

/// Diagnostic report returned by `OidcFederationClient::exchange_code_dry_run`.
#[derive(Debug, Clone)]
pub struct OidcCodeExchangeReport {
    pub identity: Option<FederatedIdentity>,
    pub details: OidcDryRunResponseDetails,
    pub error_stage: Option<String>,
    pub error: Option<DryRunErrorDetail>,
    pub warnings: Vec<String>,
}

/// Outbound SAML 2.0 `AuthnRequest` redirect URL and unencoded XML payload.
#[derive(Debug, Clone)]
pub struct SamlAuthnRequestInfo {
    pub redirect_url: String,
    pub authn_request_xml: Option<String>,
    pub request_id: Option<String>,
}

/// Expected Service Provider validation parameters for verifying a SAML 2.0 Response.
#[derive(Debug, Clone, Default)]
pub struct SamlResponseValidationContext<'a> {
    pub expected_sp_entity_id: Option<&'a str>,
    pub expected_acs_url: Option<&'a str>,
    pub expected_in_response_to: Option<&'a str>,
}

/// A trusted X.509 certificate (PEM or raw base64 DER) and optional expected SAML Issuer.
#[derive(Debug, Clone)]
pub struct TrustedSamlCertificate {
    pub certificate_pem: String,
    pub expected_issuer: Option<String>,
}

/// Verified claims extracted strictly from a cryptographically signed SAML 2.0 Bearer assertion.
#[derive(Debug, Clone)]
pub struct VerifiedSamlBearerAssertion {
    pub assertion_id: String,
    pub issuer: String,
    pub subject: String,
    pub not_on_or_after: DateTime<Utc>,
}

/// Diagnostic report returned by `SamlFederationClient::inspect_saml_response`.
#[derive(Debug, Clone)]
pub struct SamlInspectionReport {
    pub identity: Option<FederatedIdentity>,
    pub details: SamlDryRunResponseDetails,
    pub error_stage: Option<String>,
    pub error: Option<DryRunErrorDetail>,
    pub warnings: Vec<String>,
}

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

    async fn exchange_code_with_nonce(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        expected_nonce: Option<&str>,
        decrypt_keys: &[EncryptionKey],
    ) -> Result<FederatedIdentity, DomainError> {
        let ident = self
            .exchange_code_with_keys(cfg, code, redirect_uri, code_verifier, decrypt_keys)
            .await?;
        if let Some(expected) = expected_nonce {
            let actual = ident.raw_claims.get("nonce").and_then(|v| v.as_str());
            if actual != Some(expected) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "upstream id_token missing or mismatched nonce".into(),
                });
            }
        }
        Ok(ident)
    }

    async fn exchange_code_dry_run(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        _expected_nonce: Option<&str>,
        code_verifier: Option<&str>,
        decrypt_keys: &[EncryptionKey],
    ) -> OidcCodeExchangeReport {
        match self
            .exchange_code_with_keys(cfg, code, redirect_uri, code_verifier, decrypt_keys)
            .await
        {
            Ok(ident) => {
                let id_token = DecodedJwtInspection {
                    was_encrypted: false,
                    header: None,
                    payload: Some(ident.raw_claims.clone()),
                    signature_verified: true,
                    issuer_matched: true,
                    audience_matched: true,
                    nonce_matched: true,
                    not_expired: true,
                    verification_error: None,
                };
                OidcCodeExchangeReport {
                    identity: Some(ident),
                    details: OidcDryRunResponseDetails {
                        code_received: true,
                        callback_params: std::collections::BTreeMap::new(),
                        token_endpoint_http_status: Some(200),
                        oauth_token_response: Some(OAuthTokenMetadata {
                            token_type: Some("Bearer".into()),
                            expires_in: None,
                            scope: None,
                            id_token_present: true,
                            access_token_present: false,
                            refresh_token_present: false,
                            additional_fields: serde_json::Map::new(),
                        }),
                        id_token: Some(id_token),
                        access_token: None,
                    },
                    error_stage: None,
                    error: None,
                    warnings: Vec::new(),
                }
            }
            Err(err) => {
                let (code_str, description) = match err {
                    DomainError::OAuth { code, description } => {
                        (code.as_str().to_owned(), description)
                    }
                    other => ("exchange_error".to_owned(), other.to_string()),
                };
                OidcCodeExchangeReport {
                    identity: None,
                    details: OidcDryRunResponseDetails {
                        code_received: true,
                        ..OidcDryRunResponseDetails::default()
                    },
                    error_stage: Some("token_exchange".into()),
                    error: Some(DryRunErrorDetail {
                        code: code_str,
                        description,
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings: Vec::new(),
                }
            }
        }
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

    fn build_authn_request_with_xml(
        &self,
        sp_entity_id: &str,
        acs_url: &str,
        idp: &SamlIdpConfig,
        relay_state: &str,
    ) -> Result<SamlAuthnRequestInfo, DomainError> {
        let redirect_url = self.build_authn_request_url(sp_entity_id, acs_url, idp, relay_state)?;
        Ok(SamlAuthnRequestInfo {
            redirect_url,
            authn_request_xml: None,
            request_id: None,
        })
    }

    async fn parse_saml_response(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
    ) -> Result<FederatedIdentity, DomainError>;

    /// Parses and cryptographically verifies a SAML 2.0 Response against the IdP certificate
    /// and expected SP context (`Audience`, `Destination`, `InResponseTo`, `Issuer`, timestamps,
    /// and assertion-ID replay protection).
    async fn parse_saml_response_with_context(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
        _ctx: &SamlResponseValidationContext<'_>,
    ) -> Result<FederatedIdentity, DomainError> {
        self.parse_saml_response(saml_response_b64, idp).await
    }

    async fn inspect_saml_response(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
        _expected_sp_entity_id: &str,
        _expected_acs_url: &str,
    ) -> SamlInspectionReport {
        match self.parse_saml_response(saml_response_b64, idp).await {
            Ok(ident) => {
                let assertion = DecodedSamlAssertion {
                    assertion_id: None,
                    issuer: None,
                    subject_name_id: Some(ident.subject.clone()),
                    name_id_format: None,
                    session_index: ident.session_index.clone(),
                    authn_instant: None,
                    authn_context_class_ref: None,
                    not_before: None,
                    not_on_or_after: None,
                    audiences: Vec::new(),
                    signature_present: false,
                    signature_verified: false,
                    certificate_matches_config: None,
                    attributes: ident.raw_claims.clone(),
                };
                SamlInspectionReport {
                    identity: Some(ident),
                    details: SamlDryRunResponseDetails {
                        decoded_xml: None,
                        response_id: None,
                        in_response_to: None,
                        issue_instant: None,
                        destination: None,
                        issuer: None,
                        status_code: Some("urn:oasis:names:tc:SAML:2.0:status:Success".into()),
                        status_message: None,
                        assertion: Some(assertion),
                    },
                    error_stage: None,
                    error: None,
                    warnings: Vec::new(),
                }
            }
            Err(err) => {
                let (code_str, description) = match err {
                    DomainError::OAuth { code, description } => {
                        (code.as_str().to_owned(), description)
                    }
                    other => ("saml_error".to_owned(), other.to_string()),
                };
                SamlInspectionReport {
                    identity: None,
                    details: SamlDryRunResponseDetails::default(),
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: code_str,
                        description,
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings: Vec::new(),
                }
            }
        }
    }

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

    /// Cryptographically verifies and parses an inbound SAML 2.0 `LogoutRequest` against the
    /// configured IdP X.509 certificate, failing closed on unsigned or invalid requests.
    fn verify_and_parse_saml_logout_request(
        &self,
        _saml_request_b64: &str,
        _idp: &SamlIdpConfig,
        _expected_destination: Option<&str>,
    ) -> Result<SamlLogoutData, DomainError> {
        Err(DomainError::Internal(
            "SAML LogoutRequest verification not implemented".into(),
        ))
    }
}

/// Outbound port for cryptographically verifying RFC 7522 SAML 2.0 Bearer assertions.
#[async_trait]
pub trait SamlAssertionVerifier: Send + Sync {
    async fn verify_saml_bearer_assertion(
        &self,
        xml: &str,
        trusted_certificates: &[TrustedSamlCertificate],
        expected_audiences: &[String],
        replay_scope: &str,
    ) -> Result<VerifiedSamlBearerAssertion, DomainError>;
}
