use std::sync::Arc;

use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef, UserCreationSource,
};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::federation::{
    AttributeMappingRule, FederatedIdentity, FederationAuthState, FederationProtocol,
    IdentityProvider,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::federation::{OidcFederationClient, SamlFederationClient};
use rciam_domain::ports::repositories::{
    FederationRepository, SessionRepository, TokenRepository, UserRepository,
};
use rciam_domain::values::ids::{SessionId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;
use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;

/// Outcome returned by `finish_oidc_login_with_flow` and `finish_saml_login_with_flow`.
#[derive(Debug, Clone)]
pub struct FederationCallbackResult {
    pub session: Session,
    pub return_to: Option<String>,
    pub flow_session_id: Option<Uuid>,
    pub idp_slug: String,
    pub protocol: FederationProtocol,
}

/// Orchestrates upstream OIDC Relying Party and SAML 2.0 Service Provider login flows.
#[derive(Clone)]
pub struct FederationService {
    repo: Arc<dyn FederationRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    oidc_client: Arc<dyn OidcFederationClient>,
    saml_client: Arc<dyn SamlFederationClient>,
    hooks: HookPipeline,
    key_manager: Option<KeyManagerService>,
    tokens: Option<Arc<dyn TokenRepository>>,
    audit: Arc<dyn AuditPublisher>,
}

impl FederationService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn FederationRepository>,
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        oidc_client: Arc<dyn OidcFederationClient>,
        saml_client: Arc<dyn SamlFederationClient>,
        hooks: HookPipeline,
    ) -> Self {
        Self {
            repo,
            users,
            sessions,
            oidc_client,
            saml_client,
            hooks,
            key_manager: None,
            tokens: None,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_key_manager(mut self, key_manager: KeyManagerService) -> Self {
        self.key_manager = Some(key_manager);
        self
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenRepository>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    pub async fn list_enabled_idps_for_tags(
        &self,
        tenant_id: rciam_domain::values::ids::TenantId,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<IdentityProvider>, DomainError> {
        let idps = self.repo.list_idps(tenant_id).await?;
        Ok(idps
            .into_iter()
            .filter(|i| {
                i.enabled && rciam_domain::models::tags_match_required(&i.tags, required_tags)
            })
            .collect())
    }

    pub async fn start_oidc_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
    ) -> Result<String, DomainError> {
        self.start_oidc_login_with_tags(
            tenant,
            idp_slug,
            return_to,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    pub async fn start_oidc_login_with_tags(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        self.start_oidc_login_for_flow(tenant, idp_slug, return_to, required_tags, None)
            .await
    }

    pub async fn start_oidc_login_for_flow(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
        flow_session_id: Option<Uuid>,
    ) -> Result<String, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, required_tags) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "identity provider '{}' does not match required tags",
                    idp.slug
                ),
            });
        }
        let cfg = idp
            .oidc
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;

        let state = Uuid::new_v4().simple().to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let now = Utc::now();
        self.repo
            .save_state(&FederationAuthState {
                state: state.clone(),
                tenant_id: tenant.id,
                idp_slug: idp.slug.clone(),
                nonce: Some(nonce.clone()),
                code_verifier: None,
                return_to,
                flow_session_id,
                expires_at: now + Duration::minutes(10),
                created_at: now,
            })
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::FederationInitiated {
                idp_id: idp.id,
                protocol: "oidc".into(),
            },
        ));

        let callback = tenant
            .issuer
            .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));
        let mut url = Url::parse(&cfg.authorization_endpoint)
            .map_err(|e| DomainError::Validation(format!("invalid authorization_endpoint: {e}")))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("scope", &cfg.scopes)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce);

        Ok(url.into())
    }

    pub async fn finish_oidc_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        state: &str,
        code: &str,
    ) -> Result<(Session, Option<String>), DomainError> {
        let res = self
            .finish_oidc_login_with_flow(tenant, idp_slug, state, code)
            .await?;
        Ok((res.session, res.return_to))
    }

    pub async fn finish_oidc_login_with_flow(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        state: &str,
        code: &str,
    ) -> Result<FederationCallbackResult, DomainError> {
        let auth_state = self
            .repo
            .consume_state(tenant.id, state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired federation state".into(),
            })?;

        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        let cfg = idp
            .oidc
            .clone()
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;
        let callback = tenant
            .issuer
            .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));

        let decrypt_keys = if let Some(km) = &self.key_manager {
            km.list_valid_encryption_keys(tenant.id).await?
        } else {
            Vec::new()
        };

        let ident = match self
            .oidc_client
            .exchange_code_with_keys(
                &cfg,
                code,
                &callback,
                auth_state.code_verifier.as_deref(),
                &decrypt_keys,
            )
            .await
        {
            Ok(ident) => ident,
            Err(err) => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    None,
                    AuditDetails::FederationFailure {
                        idp_id: idp.id,
                        protocol: "oidc".into(),
                        reason_code: "code_exchange_failed".into(),
                    },
                ));
                return Err(err);
            }
        };

        let persist_session = auth_state.flow_session_id.is_none();
        let session = self
            .jit_provision_and_login(tenant, &idp, ident, "oidc", persist_session)
            .await?;
        Ok(FederationCallbackResult {
            session,
            return_to: auth_state.return_to,
            flow_session_id: auth_state.flow_session_id,
            idp_slug: idp.slug,
            protocol: FederationProtocol::Oidc,
        })
    }

    pub async fn start_saml_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
    ) -> Result<String, DomainError> {
        self.start_saml_login_with_tags(
            tenant,
            idp_slug,
            return_to,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    pub async fn start_saml_login_with_tags(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        self.start_saml_login_for_flow(tenant, idp_slug, return_to, required_tags, None)
            .await
    }

    pub async fn start_saml_login_for_flow(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
        flow_session_id: Option<Uuid>,
    ) -> Result<String, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, required_tags) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "identity provider '{}' does not match required tags",
                    idp.slug
                ),
            });
        }
        let cfg = idp
            .saml
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let relay_state = Uuid::new_v4().simple().to_string();
        let now = Utc::now();
        self.repo
            .save_state(&FederationAuthState {
                state: relay_state.clone(),
                tenant_id: tenant.id,
                idp_slug: idp.slug.clone(),
                nonce: None,
                code_verifier: None,
                return_to,
                flow_session_id,
                expires_at: now + Duration::minutes(10),
                created_at: now,
            })
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::FederationInitiated {
                idp_id: idp.id,
                protocol: "saml2".into(),
            },
        ));

        let acs_url = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
        self.saml_client.build_authn_request_url(
            tenant.issuer.as_str(),
            &acs_url,
            &cfg,
            &relay_state,
        )
    }

    pub async fn finish_saml_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        relay_state: &str,
        saml_response_b64: &str,
    ) -> Result<(Session, Option<String>), DomainError> {
        let res = self
            .finish_saml_login_with_flow(tenant, idp_slug, relay_state, saml_response_b64)
            .await?;
        Ok((res.session, res.return_to))
    }

    pub async fn finish_saml_login_with_flow(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        relay_state: &str,
        saml_response_b64: &str,
    ) -> Result<FederationCallbackResult, DomainError> {
        let auth_state = self
            .repo
            .consume_state(tenant.id, relay_state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired SAML RelayState".into(),
            })?;

        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        let cfg = idp
            .saml
            .clone()
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let ident = match self
            .saml_client
            .parse_saml_response(saml_response_b64, &cfg)
            .await
        {
            Ok(ident) => ident,
            Err(err) => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    None,
                    AuditDetails::FederationFailure {
                        idp_id: idp.id,
                        protocol: "saml2".into(),
                        reason_code: "saml_parse_failed".into(),
                    },
                ));
                return Err(err);
            }
        };

        let persist_session = auth_state.flow_session_id.is_none();
        let session = self
            .jit_provision_and_login(tenant, &idp, ident, "saml", persist_session)
            .await?;
        Ok(FederationCallbackResult {
            session,
            return_to: auth_state.return_to,
            flow_session_id: auth_state.flow_session_id,
            idp_slug: idp.slug,
            protocol: FederationProtocol::Saml2,
        })
    }

    /// Starts an upstream OIDC or SAML login for an in-progress `AuthFlowSession`.
    pub async fn start_idp_login_for_flow(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
        flow_session_id: Option<Uuid>,
    ) -> Result<String, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or(DomainError::TenantNotFound)?;
        if !idp.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "identity provider is disabled".into(),
            });
        }
        match idp.protocol {
            FederationProtocol::Oidc => {
                self.start_oidc_login_for_flow(
                    tenant,
                    idp_slug,
                    return_to,
                    required_tags,
                    flow_session_id,
                )
                .await
            }
            FederationProtocol::Saml2 => {
                self.start_saml_login_for_flow(
                    tenant,
                    idp_slug,
                    return_to,
                    required_tags,
                    flow_session_id,
                )
                .await
            }
        }
    }

    #[must_use]
    pub fn sp_metadata_xml(&self, tenant: &Tenant, idp_slug: &str) -> String {
        let entity_id = tenant.issuer.as_str();
        let acs = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{idp_slug}/acs"));
        let slo = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{idp_slug}/slo"));
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{slo}"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo}"/>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        )
    }

    async fn revoke_upstream_sessions(
        &self,
        tenant_id: TenantId,
        idp_slug: &str,
        upstream_sid: Option<&str>,
        upstream_subject: Option<&str>,
    ) -> Result<usize, DomainError> {
        let matched = self
            .sessions
            .find_active_by_upstream(tenant_id, idp_slug, upstream_sid, upstream_subject)
            .await?;
        let count = matched.len();
        for s in matched {
            crate::session::revoke_session_and_tokens(
                self.sessions.as_ref(),
                self.tokens.as_deref(),
                tenant_id,
                s.id,
            )
            .await?;
        }
        Ok(count)
    }

    /// Handles OIDC Back-Channel Logout 1.0 (`POST /federation/oidc/{idp_slug}/backchannel-logout`).
    pub async fn handle_oidc_backchannel_logout(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        logout_token: &str,
    ) -> Result<usize, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        let cfg = idp
            .oidc
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;
        if !cfg.backchannel_logout_supported {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "back-channel logout is not enabled for this identity provider".into(),
            });
        }
        let claims = self
            .oidc_client
            .verify_logout_token(&cfg, logout_token)
            .await?;
        let revoked = self
            .revoke_upstream_sessions(
                tenant.id,
                idp_slug,
                claims.sid.as_deref(),
                claims.sub.as_deref(),
            )
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::FederationLogoutReceived {
                idp_id: idp.id,
                session_id: None,
            },
        ));
        Ok(revoked)
    }

    /// Handles OIDC Front-Channel Logout 1.0 (`GET /federation/oidc/{idp_slug}/frontchannel-logout`).
    pub async fn handle_oidc_frontchannel_logout(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        iss: Option<&str>,
        sid: Option<&str>,
        cookie_session_id: Option<SessionId>,
    ) -> Result<usize, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        let cfg = idp
            .oidc
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;
        if !cfg.frontchannel_logout_supported {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "front-channel logout is not enabled for this identity provider"
                    .into(),
            });
        }
        if let Some(iss_val) = iss
            && iss_val != cfg.issuer_url
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "front-channel logout iss mismatch".into(),
            });
        }
        let mut count = 0;
        if sid.is_some() {
            count += self
                .revoke_upstream_sessions(tenant.id, idp_slug, sid, None)
                .await?;
        }
        if let Some(cookie_sid) = cookie_session_id {
            crate::session::revoke_session_and_tokens(
                self.sessions.as_ref(),
                self.tokens.as_deref(),
                tenant.id,
                cookie_sid,
            )
            .await?;
            count += 1;
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::FederationLogoutReceived {
                idp_id: idp.id,
                session_id: cookie_session_id,
            },
        ));
        Ok(count)
    }

    /// Handles SAML 2.0 Single Logout (`GET`/`POST /federation/saml/{idp_slug}/slo`).
    pub async fn handle_saml_slo(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        saml_request: Option<&str>,
        saml_response: Option<&str>,
        relay_state: Option<&str>,
        cookie_session_id: Option<SessionId>,
    ) -> Result<Option<String>, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        let cfg = idp
            .saml
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        if let Some(cookie_sid) = cookie_session_id {
            crate::session::revoke_session_and_tokens(
                self.sessions.as_ref(),
                self.tokens.as_deref(),
                tenant.id,
                cookie_sid,
            )
            .await?;
        }

        if let Some(req_b64) = saml_request {
            let data = self.saml_client.parse_saml_logout_request(req_b64)?;
            self.revoke_upstream_sessions(
                tenant.id,
                idp_slug,
                data.session_index.as_deref(),
                Some(&data.name_id),
            )
            .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                None,
                AuditDetails::FederationLogoutReceived {
                    idp_id: idp.id,
                    session_id: cookie_session_id,
                },
            ));
            if let Some(slo_url) = cfg.slo_url.as_deref().filter(|s| !s.is_empty()) {
                let redirect = self.saml_client.build_logout_response_url(
                    tenant.issuer.as_str(),
                    slo_url,
                    data.request_id.as_deref(),
                    relay_state,
                )?;
                return Ok(Some(redirect));
            }
            return Ok(None);
        }

        if saml_response.is_some() {
            return Ok(None);
        }

        Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "missing SAMLRequest or SAMLResponse".into(),
        })
    }

    /// Builds an upstream IDP logout redirect URL for an RP-initiated logout, if supported by the
    /// session's originating IDP.
    pub async fn build_rp_initiated_logout_url(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, DomainError> {
        let Some(session) = self.sessions.find_by_id(tenant.id, session_id).await? else {
            return Ok(None);
        };
        let Some(idp_slug) = session.upstream_idp_slug.as_deref() else {
            return Ok(None);
        };
        let Some(idp) = self.repo.find_idp_by_slug(tenant.id, idp_slug).await? else {
            return Ok(None);
        };
        if !idp.enabled {
            return Ok(None);
        }

        match idp.protocol {
            FederationProtocol::Oidc => {
                if let Some(cfg) = idp.oidc
                    && let Some(endpoint) = cfg.end_session_endpoint.filter(|s| !s.is_empty())
                {
                    let mut url = Url::parse(&endpoint).map_err(|e| {
                        DomainError::Validation(format!("invalid end_session_endpoint: {e}"))
                    })?;
                    {
                        let mut pairs = url.query_pairs_mut();
                        pairs.append_pair("client_id", &cfg.client_id);
                        if let Some(id_tok) = session.upstream_id_token.as_deref() {
                            pairs.append_pair("id_token_hint", id_tok);
                        }
                        if let Some(post_uri) = post_logout_redirect_uri {
                            pairs.append_pair("post_logout_redirect_uri", post_uri);
                        }
                    }
                    return Ok(Some(url.into()));
                }
            }
            FederationProtocol::Saml2 => {
                if let Some(cfg) = idp.saml
                    && let Some(slo_url) = cfg.slo_url.filter(|s| !s.is_empty())
                    && let Some(name_id) = session.upstream_subject.as_deref()
                {
                    let url = self.saml_client.build_logout_request_url(
                        tenant.issuer.as_str(),
                        &slo_url,
                        name_id,
                        session.upstream_sid.as_deref(),
                        post_logout_redirect_uri,
                    )?;
                    return Ok(Some(url));
                }
            }
        }

        Ok(None)
    }

    async fn load_enabled_idp(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        expected: FederationProtocol,
    ) -> Result<IdentityProvider, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or(DomainError::TenantNotFound)?;
        if !idp.enabled || idp.protocol != expected {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "identity provider is disabled or protocol mismatch".into(),
            });
        }
        Ok(idp)
    }

    async fn jit_provision_and_login(
        &self,
        tenant: &Tenant,
        idp: &IdentityProvider,
        ident: FederatedIdentity,
        amr_protocol: &str,
        persist_session: bool,
    ) -> Result<Session, DomainError> {
        let email = match ident.email {
            Some(e) => e,
            None => EmailAddress::parse(format!(
                "{}@{}.federated.local",
                ident
                    .subject
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
                idp.slug
            ))?,
        };

        let existing = self.users.find_by_email(tenant.id, &email).await?;
        let jit_provisioned = existing.is_none();
        let now = Utc::now();
        let mut attributes = existing
            .as_ref()
            .map(|u| u.attributes.clone())
            .unwrap_or_default();

        apply_attribute_mapping(&idp.attribute_mapping, &ident.raw_claims, &mut attributes);

        let user = User {
            id: existing.as_ref().map_or_else(UserId::new, |u| u.id),
            tenant_id: tenant.id,
            email,
            email_verified: ident.email_verified,
            display_name: ident
                .display_name
                .or_else(|| existing.as_ref().and_then(|u| u.display_name.clone())),
            password_hash: existing.as_ref().and_then(|u| u.password_hash.clone()),
            attributes,
            tags: existing.map_or_else(|| idp.tags.clone(), |u| u.tags),
            enabled: true,
            created_at: now,
            updated_at: now,
        };

        let mut ctx = HookPipeline::build_context(
            tenant,
            HookStage::PostAuth,
            "",
            None,
            vec![],
            Some(&user),
            vec![],
        );
        ctx.upstream_claims = Some(ident.raw_claims);
        self.hooks
            .run_if_configured(tenant, HookStage::PostAuth, ctx)
            .await?;

        self.users.upsert(&user).await?;
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        if jit_provisioned {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref.clone(),
                Some(ActorRef::user(user.id)),
                AuditDetails::UserCreated {
                    user_id: user.id,
                    source: UserCreationSource::Jit,
                    email_verified: user.email_verified,
                },
            ));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::FederationSuccess {
                idp_id: idp.id,
                protocol: amr_protocol.to_owned(),
                user_id: user.id,
                jit_provisioned,
            },
        ));

        let mut session =
            crate::session::new_session(tenant, user.id, vec!["fed".into(), amr_protocol.into()]);
        session.upstream_idp_slug = Some(idp.slug.clone());
        session.upstream_subject = Some(ident.subject);
        session.upstream_sid = ident.session_index;
        session.upstream_id_token = ident.raw_id_token;
        if persist_session {
            self.sessions.create(&session).await?;
        }
        Ok(session)
    }
}

fn apply_attribute_mapping(
    rules: &[AttributeMappingRule],
    upstream: &serde_json::Map<String, serde_json::Value>,
    target: &mut serde_json::Map<String, serde_json::Value>,
) {
    for rule in rules {
        if let Some(val) = upstream.get(&rule.source_claim) {
            target.insert(rule.target_attribute.clone(), val.clone());
        }
    }
}
