use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::federation::{
    AttributeMappingRule, ClaimMappingEvaluation, DryRunErrorDetail, DryRunResolvedIdentity,
    FederatedIdentity, FederationAuthState, FederationDryRunResult, FederationDryRunSession,
    FederationDryRunStatus, FederationProtocol, IdentityProvider, OidcDryRunResponseDetails,
    SamlDryRunResponseDetails,
};
use rciam_domain::models::session::{Session, TransientFederatedUser};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::federation::{
    OidcFederationClient, SamlFederationClient, SamlResponseValidationContext,
};
use rciam_domain::ports::repositories::{
    FederationRepository, FederationStateRepository, SessionRepository, TokenRepository,
    UserRepository,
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

/// Outcome returned by `handle_oidc_callback` and `handle_saml_acs`, distinguishing
/// production user logins from zero-side-effect admin IDP dry runs.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum FederationCallbackOutcome {
    Login(FederationCallbackResult),
    DryRunCompleted {
        dry_run_id: Uuid,
        idp_slug: String,
        protocol: FederationProtocol,
        success: bool,
    },
}

/// Query parameters received on `/federation/oidc/{idp_slug}/callback`.
#[derive(Debug, Clone, Default)]
pub struct OidcCallbackInput {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub error_uri: Option<String>,
    pub extra_params: BTreeMap<String, String>,
}

fn record_federation_metric(
    protocol: &'static str,
    operation: &'static str,
    started: Instant,
    ok: bool,
) {
    let outcome = if ok { "success" } else { "error" };
    metrics::counter!(
        "rciam_federation_requests_total",
        "protocol" => protocol,
        "operation" => operation,
        "outcome" => outcome,
    )
    .increment(1);
    metrics::histogram!(
        "rciam_federation_duration_seconds",
        "protocol" => protocol,
        "operation" => operation,
        "outcome" => outcome,
    )
    .record(started.elapsed().as_secs_f64());
}

/// Orchestrates upstream OIDC Relying Party and SAML 2.0 Service Provider login flows.
#[derive(Clone)]
pub struct FederationService {
    repo: Arc<dyn FederationRepository>,
    state_repo: Option<Arc<dyn FederationStateRepository>>,
    write_valkey_state: bool,
    #[allow(dead_code)]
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
            state_repo: None,
            write_valkey_state: false,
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

    /// Enables reading versioned state and optionally writing new state to the external store.
    #[must_use]
    pub fn with_state_store(
        mut self,
        store: Arc<dyn FederationStateRepository>,
        write_new_state: bool,
    ) -> Self {
        self.state_repo = Some(store);
        self.write_valkey_state = write_new_state;
        self
    }

    fn new_state_value(&self) -> String {
        let value = Uuid::new_v4().simple().to_string();
        if self.write_valkey_state {
            format!("v1_{value}")
        } else {
            value
        }
    }

    async fn save_state(&self, state: &FederationAuthState) -> Result<(), DomainError> {
        if self.write_valkey_state {
            self.state_repo
                .as_ref()
                .ok_or_else(|| DomainError::Internal("federation state store unavailable".into()))?
                .save(state)
                .await
        } else {
            self.repo.save_state(state).await
        }
    }

    async fn consume_state(
        &self,
        tenant_id: TenantId,
        state: &str,
    ) -> Result<Option<FederationAuthState>, DomainError> {
        if state.starts_with("v1_") {
            self.state_repo
                .as_ref()
                .ok_or_else(|| DomainError::Internal("federation state store unavailable".into()))?
                .consume(tenant_id, state)
                .await
        } else {
            self.repo.consume_state(tenant_id, state).await
        }
    }

    pub(crate) fn federation_repo(&self) -> &dyn FederationRepository {
        self.repo.as_ref()
    }

    pub async fn list_enabled_idps_for_tags(
        &self,
        tenant_id: rciam_domain::values::ids::TenantId,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<IdentityProvider>, DomainError> {
        let idps = self.repo.list_idps(tenant_id).await?;
        let filtered = crate::filter_to_defined_tags_with_idps(
            tenant_id,
            self.users.as_ref(),
            &idps,
            required_tags,
        )
        .await?;
        Ok(idps
            .into_iter()
            .filter(|i| i.enabled && rciam_domain::models::tags_match_required(&i.tags, &filtered))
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
        let idps = self.repo.list_idps(tenant.id).await?;
        let filtered = crate::filter_to_defined_tags_with_idps(
            tenant.id,
            self.users.as_ref(),
            &idps,
            required_tags,
        )
        .await?;
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, &filtered) {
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

        let state = self.new_state_value();
        let nonce = Uuid::new_v4().simple().to_string();
        let now = Utc::now();
        self.save_state(&FederationAuthState {
            state: state.clone(),
            tenant_id: tenant.id,
            idp_slug: idp.slug.clone(),
            nonce: Some(nonce.clone()),
            code_verifier: None,
            return_to,
            flow_session_id,
            dry_run_id: None,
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
            .consume_state(tenant.id, state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired federation state".into(),
            })?;
        self.finish_oidc_login_from_state(tenant, idp_slug, auth_state, code)
            .await
    }

    async fn finish_oidc_login_from_state(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        auth_state: FederationAuthState,
        code: &str,
    ) -> Result<FederationCallbackResult, DomainError> {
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

        let fed_started = Instant::now();
        let ident = match self
            .oidc_client
            .exchange_code_with_nonce(
                &cfg,
                code,
                &callback,
                auth_state.code_verifier.as_deref(),
                auth_state.nonce.as_deref(),
                &decrypt_keys,
            )
            .await
        {
            Ok(ident) => {
                record_federation_metric("oidc", "code_exchange", fed_started, true);
                ident
            }
            Err(err) => {
                record_federation_metric("oidc", "code_exchange", fed_started, false);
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
        let idps = self.repo.list_idps(tenant.id).await?;
        let filtered = crate::filter_to_defined_tags_with_idps(
            tenant.id,
            self.users.as_ref(),
            &idps,
            required_tags,
        )
        .await?;
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, &filtered) {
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

        let relay_state = self.new_state_value();
        let acs_url = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
        let authn_info = self.saml_client.build_authn_request_with_xml(
            tenant.issuer.as_str(),
            &acs_url,
            &cfg,
            &relay_state,
        )?;

        let now = Utc::now();
        self.save_state(&FederationAuthState {
            state: relay_state,
            tenant_id: tenant.id,
            idp_slug: idp.slug.clone(),
            nonce: authn_info.request_id,
            code_verifier: None,
            return_to,
            flow_session_id,
            dry_run_id: None,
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

        Ok(authn_info.redirect_url)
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
            .consume_state(tenant.id, relay_state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired SAML RelayState".into(),
            })?;
        self.finish_saml_login_from_state(tenant, idp_slug, auth_state, saml_response_b64)
            .await
    }

    async fn finish_saml_login_from_state(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        auth_state: FederationAuthState,
        saml_response_b64: &str,
    ) -> Result<FederationCallbackResult, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        let cfg = idp
            .saml
            .clone()
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let acs_url = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
        let validation_ctx = SamlResponseValidationContext {
            expected_sp_entity_id: Some(tenant.issuer.as_str()),
            expected_acs_url: Some(&acs_url),
            expected_in_response_to: auth_state.nonce.as_deref(),
        };
        let fed_started = Instant::now();
        let ident = match self
            .saml_client
            .parse_saml_response_with_context(saml_response_b64, &cfg, &validation_ctx)
            .await
        {
            Ok(ident) => {
                record_federation_metric("saml2", "acs_verify", fed_started, true);
                ident
            }
            Err(err) => {
                record_federation_metric("saml2", "acs_verify", fed_started, false);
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

    /// Initiates an interactive IDP dry-run diagnostic flow (allowing disabled IDPs)
    /// reusing the standard OIDC callback or SAML ACS endpoint.
    pub async fn start_idp_dry_run(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
    ) -> Result<FederationDryRunSession, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or_else(|| {
                DomainError::Validation(format!("identity provider '{idp_slug}' not found"))
            })?;

        let dry_run_id = Uuid::new_v4();
        let now = Utc::now();
        let expires_at = now + Duration::minutes(10);

        match idp.protocol {
            FederationProtocol::Oidc => {
                let cfg = idp.oidc.as_ref().ok_or_else(|| {
                    DomainError::Validation("OIDC identity provider missing oidc config".into())
                })?;
                let state = self.new_state_value();
                let nonce = Uuid::new_v4().simple().to_string();
                let callback = tenant
                    .issuer
                    .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));
                let mut url = Url::parse(&cfg.authorization_endpoint).map_err(|e| {
                    DomainError::Validation(format!("invalid authorization_endpoint: {e}"))
                })?;
                url.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", &cfg.client_id)
                    .append_pair("redirect_uri", &callback)
                    .append_pair("scope", &cfg.scopes)
                    .append_pair("state", &state)
                    .append_pair("nonce", &nonce);
                let authorization_url: String = url.into();

                let request_details = serde_json::json!({
                    "authorization_endpoint": cfg.authorization_endpoint,
                    "token_endpoint": cfg.token_endpoint,
                    "jwks_uri": cfg.jwks_uri,
                    "issuer_url": cfg.issuer_url,
                    "client_id": cfg.client_id,
                    "redirect_uri": callback,
                    "scopes": cfg.scopes,
                    "auth_method": cfg.auth_method,
                    "response_type": "code",
                    "state": state,
                    "nonce": nonce,
                });

                let session = FederationDryRunSession {
                    id: dry_run_id,
                    tenant_id: tenant.id,
                    idp_slug: idp.slug.clone(),
                    protocol: FederationProtocol::Oidc,
                    status: FederationDryRunStatus::Pending,
                    authorization_url,
                    callback_or_acs_url: callback,
                    request_details,
                    result: None,
                    expires_at,
                    completed_at: None,
                    created_at: now,
                };
                self.repo.save_dry_run(&session).await?;
                self.save_state(&FederationAuthState {
                    state,
                    tenant_id: tenant.id,
                    idp_slug: idp.slug,
                    nonce: Some(nonce),
                    code_verifier: None,
                    return_to: None,
                    flow_session_id: None,
                    dry_run_id: Some(dry_run_id),
                    expires_at,
                    created_at: now,
                })
                .await?;
                Ok(session)
            }
            FederationProtocol::Saml2 => {
                let cfg = idp.saml.as_ref().ok_or_else(|| {
                    DomainError::Validation("SAML identity provider missing saml config".into())
                })?;
                let relay_state = self.new_state_value();
                let acs_url = tenant
                    .issuer
                    .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
                let sp_entity_id = tenant.issuer.as_str();
                let authn_info = self.saml_client.build_authn_request_with_xml(
                    sp_entity_id,
                    &acs_url,
                    cfg,
                    &relay_state,
                )?;

                let request_details = serde_json::json!({
                    "sso_url": cfg.sso_url,
                    "sp_entity_id": sp_entity_id,
                    "acs_url": acs_url,
                    "idp_entity_id": cfg.entity_id,
                    "relay_state": relay_state,
                    "authn_request_xml": authn_info.authn_request_xml,
                });

                let session = FederationDryRunSession {
                    id: dry_run_id,
                    tenant_id: tenant.id,
                    idp_slug: idp.slug.clone(),
                    protocol: FederationProtocol::Saml2,
                    status: FederationDryRunStatus::Pending,
                    authorization_url: authn_info.redirect_url,
                    callback_or_acs_url: acs_url,
                    request_details,
                    result: None,
                    expires_at,
                    completed_at: None,
                    created_at: now,
                };
                self.repo.save_dry_run(&session).await?;
                self.save_state(&FederationAuthState {
                    state: relay_state,
                    tenant_id: tenant.id,
                    idp_slug: idp.slug,
                    nonce: None,
                    code_verifier: None,
                    return_to: None,
                    flow_session_id: None,
                    dry_run_id: Some(dry_run_id),
                    expires_at,
                    created_at: now,
                })
                .await?;
                Ok(session)
            }
        }
    }

    /// Loads an existing IDP dry-run session and captured diagnostic report.
    pub async fn get_idp_dry_run(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        dry_run_id: Uuid,
    ) -> Result<FederationDryRunSession, DomainError> {
        self.repo
            .find_dry_run(tenant.id, dry_run_id)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| {
                DomainError::Validation(format!(
                    "dry-run session '{dry_run_id}' not found for identity provider '{idp_slug}'"
                ))
            })
    }

    /// Handles `/federation/oidc/{idp_slug}/callback` for both production logins and admin dry runs.
    pub async fn handle_oidc_callback(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        input: OidcCallbackInput,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        let state_val = input.state.as_deref().map(str::trim).unwrap_or("");
        if state_val.is_empty() {
            if let Some(err_code) = input.error.as_deref().filter(|s| !s.is_empty()) {
                return Err(DomainError::OAuth {
                    code: map_oauth_error_code(err_code),
                    description: input
                        .error_description
                        .unwrap_or_else(|| format!("upstream OIDC error: {err_code}")),
                });
            }
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "missing state parameter in OIDC callback".into(),
            });
        }

        let auth_state = self
            .consume_state(tenant.id, state_val)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired federation state".into(),
            })?;

        if let Some(dry_run_id) = auth_state.dry_run_id {
            return self
                .complete_oidc_dry_run(tenant, idp_slug, dry_run_id, auth_state, input)
                .await;
        }

        if let Some(err_code) = input.error.as_deref().filter(|s| !s.is_empty()) {
            return Err(DomainError::OAuth {
                code: map_oauth_error_code(err_code),
                description: input
                    .error_description
                    .unwrap_or_else(|| format!("upstream OIDC error: {err_code}")),
            });
        }

        let code = input
            .code
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "missing authorization code in OIDC callback".into(),
            })?;

        let login = self
            .finish_oidc_login_from_state(tenant, idp_slug, auth_state, code)
            .await?;
        Ok(FederationCallbackOutcome::Login(login))
    }

    async fn complete_oidc_dry_run(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        dry_run_id: Uuid,
        auth_state: FederationAuthState,
        input: OidcCallbackInput,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or_else(|| {
                DomainError::Validation(format!("identity provider '{idp_slug}' not found"))
            })?;
        if idp.protocol != FederationProtocol::Oidc {
            return Err(DomainError::Validation(format!(
                "identity provider '{idp_slug}' is not an OIDC provider"
            )));
        }
        let cfg = idp
            .oidc
            .clone()
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;

        let code_opt = input.code.as_deref().filter(|s| !s.is_empty());
        let code_received = code_opt.is_some();
        let mut callback_params = BTreeMap::new();
        for (k, v) in &input.extra_params {
            let safe_val = if matches!(
                k.as_str(),
                "code" | "access_token" | "id_token" | "refresh_token"
            ) {
                "<redacted>".to_owned()
            } else {
                v.clone()
            };
            callback_params.insert(k.clone(), safe_val);
        }
        if let Some(st) = input.state.as_ref() {
            callback_params.insert("state".into(), st.clone());
        }
        if code_received {
            callback_params.insert("code".into(), "<redacted>".into());
        }
        if let Some(err) = input.error.as_ref() {
            callback_params.insert("error".into(), err.clone());
        }
        if let Some(desc) = input.error_description.as_ref() {
            callback_params.insert("error_description".into(), desc.clone());
        }
        if let Some(uri) = input.error_uri.as_ref() {
            callback_params.insert("error_uri".into(), uri.clone());
        }

        let callback_url = tenant
            .issuer
            .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));

        let result = if let Some(err_code) = input.error.as_deref().filter(|s| !s.is_empty()) {
            let description = input.error_description.clone().unwrap_or_else(|| {
                format!("Upstream OIDC provider returned error '{err_code}' on callback.")
            });
            let err_detail = DryRunErrorDetail {
                code: err_code.to_owned(),
                description,
                error_uri: input.error_uri.clone(),
                http_status: None,
                raw_response: None,
            };
            let details = OidcDryRunResponseDetails {
                code_received,
                callback_params,
                ..OidcDryRunResponseDetails::default()
            };
            evaluate_claim_mappings_and_advice(
                &idp,
                &callback_url,
                false,
                None,
                None,
                Some(details),
                None,
                Some("authorization_callback".into()),
                Some(err_detail),
                Vec::new(),
            )
        } else if let Some(code) = code_opt {
            let decrypt_keys = if let Some(km) = &self.key_manager {
                km.list_valid_encryption_keys(tenant.id).await?
            } else {
                Vec::new()
            };
            let mut report = self
                .oidc_client
                .exchange_code_dry_run(
                    &cfg,
                    code,
                    &callback_url,
                    auth_state.nonce.as_deref(),
                    auth_state.code_verifier.as_deref(),
                    &decrypt_keys,
                )
                .await;
            report.details.code_received = true;
            report.details.callback_params = callback_params;
            let success = report.error.is_none() && report.identity.is_some();
            let raw_claims_owned = report
                .identity
                .as_ref()
                .map(|i| i.raw_claims.clone())
                .or_else(|| {
                    report
                        .details
                        .id_token
                        .as_ref()
                        .and_then(|t| t.payload.clone())
                });
            evaluate_claim_mappings_and_advice(
                &idp,
                &callback_url,
                success,
                report.identity.as_ref(),
                raw_claims_owned.as_ref(),
                Some(report.details),
                None,
                report.error_stage,
                report.error,
                report.warnings,
            )
        } else {
            let err_detail = DryRunErrorDetail {
                code: "missing_code".into(),
                description:
                    "Upstream OIDC callback did not include an authorization 'code' or 'error' query parameter."
                        .into(),
                error_uri: None,
                http_status: None,
                raw_response: None,
            };
            let details = OidcDryRunResponseDetails {
                code_received: false,
                callback_params,
                ..OidcDryRunResponseDetails::default()
            };
            evaluate_claim_mappings_and_advice(
                &idp,
                &callback_url,
                false,
                None,
                None,
                Some(details),
                None,
                Some("authorization_callback".into()),
                Some(err_detail),
                Vec::new(),
            )
        };

        let status = if result.success {
            FederationDryRunStatus::Completed
        } else {
            FederationDryRunStatus::Failed
        };
        let success = result.success;
        self.repo
            .complete_dry_run(tenant.id, dry_run_id, status, &result, Utc::now())
            .await?;

        Ok(FederationCallbackOutcome::DryRunCompleted {
            dry_run_id,
            idp_slug: idp.slug,
            protocol: FederationProtocol::Oidc,
            success,
        })
    }

    /// Handles `/federation/saml/{idp_slug}/acs` for both production logins and admin dry runs.
    pub async fn handle_saml_acs(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        relay_state: &str,
        saml_response_b64: &str,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        let auth_state = self
            .consume_state(tenant.id, relay_state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired SAML RelayState".into(),
            })?;

        if let Some(dry_run_id) = auth_state.dry_run_id {
            return self
                .complete_saml_dry_run(tenant, idp_slug, dry_run_id, saml_response_b64)
                .await;
        }

        let login = self
            .finish_saml_login_from_state(tenant, idp_slug, auth_state, saml_response_b64)
            .await?;
        Ok(FederationCallbackOutcome::Login(login))
    }

    async fn complete_saml_dry_run(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        dry_run_id: Uuid,
        saml_response_b64: &str,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or_else(|| {
                DomainError::Validation(format!("identity provider '{idp_slug}' not found"))
            })?;
        if idp.protocol != FederationProtocol::Saml2 {
            return Err(DomainError::Validation(format!(
                "identity provider '{idp_slug}' is not a SAML 2.0 provider"
            )));
        }
        let cfg = idp
            .saml
            .clone()
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let acs_url = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
        let report = self
            .saml_client
            .inspect_saml_response(saml_response_b64, &cfg, tenant.issuer.as_str(), &acs_url)
            .await;

        let success = report.error.is_none() && report.identity.is_some();
        let raw_claims_owned = report
            .identity
            .as_ref()
            .map(|i| i.raw_claims.clone())
            .or_else(|| {
                report
                    .details
                    .assertion
                    .as_ref()
                    .map(|a| a.attributes.clone())
            });

        let result = evaluate_claim_mappings_and_advice(
            &idp,
            &acs_url,
            success,
            report.identity.as_ref(),
            raw_claims_owned.as_ref(),
            None,
            Some(report.details),
            report.error_stage,
            report.error,
            report.warnings,
        );

        let status = if result.success {
            FederationDryRunStatus::Completed
        } else {
            FederationDryRunStatus::Failed
        };
        let ok = result.success;
        self.repo
            .complete_dry_run(tenant.id, dry_run_id, status, &result, Utc::now())
            .await?;

        Ok(FederationCallbackOutcome::DryRunCompleted {
            dry_run_id,
            idp_slug: idp.slug,
            protocol: FederationProtocol::Saml2,
            success: ok,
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
        let fed_started = Instant::now();
        let claims_res = self
            .oidc_client
            .verify_logout_token(&cfg, logout_token)
            .await;
        record_federation_metric(
            "oidc",
            "backchannel_logout",
            fed_started,
            claims_res.is_ok(),
        );
        let claims = claims_res?;
        let jti = claims
            .jti
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token missing non-empty jti claim".into(),
            })?;
        if let Some(tokens) = &self.tokens {
            let fresh = tokens
                .consume_assertion_jti(
                    tenant.id,
                    &format!("oidc_bclogout:{}", idp.slug),
                    jti,
                    Utc::now() + Duration::minutes(10),
                )
                .await?;
            if !fresh {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "logout_token jti replay detected".into(),
                });
            }
        }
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

        if let Some(req_b64) = saml_request {
            let expected_slo_url = tenant
                .issuer
                .endpoint(&format!("/federation/saml/{}/slo", idp.slug));
            let fed_started = Instant::now();
            let data_res = self.saml_client.verify_and_parse_saml_logout_request(
                req_b64,
                &cfg,
                Some(&expected_slo_url),
            );
            record_federation_metric("saml2", "slo_verify", fed_started, data_res.is_ok());
            let data = data_res?;
            if let Some(cookie_sid) = cookie_session_id {
                crate::session::revoke_session_and_tokens(
                    self.sessions.as_ref(),
                    self.tokens.as_deref(),
                    tenant.id,
                    cookie_sid,
                )
                .await?;
            }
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
            if let Some(cookie_sid) = cookie_session_id {
                crate::session::revoke_session_and_tokens(
                    self.sessions.as_ref(),
                    self.tokens.as_deref(),
                    tenant.id,
                    cookie_sid,
                )
                .await?;
            }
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
        let now = Utc::now();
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

        let mut attributes = serde_json::Map::new();
        apply_attribute_mapping(&idp.attribute_mapping, &ident.raw_claims, &mut attributes);
        let (mapped_groups, mapped_roles) = idp.rbac_mapping.derive(&ident.raw_claims);

        let principal_id = derive_federated_principal_id(tenant.id, idp.id, &ident.subject);
        let transient = TransientFederatedUser {
            idp_id: idp.id,
            idp_slug: idp.slug.clone(),
            subject: ident.subject.clone(),
            principal_id,
            email: Some(email.as_str().to_owned()),
            email_verified: ident.email_verified,
            display_name: ident.display_name.clone(),
            attributes: attributes.clone(),
            tags: idp.tags.clone(),
            upstream_claims: ident.raw_claims.clone(),
            groups: mapped_groups.clone(),
            mapped_roles: mapped_roles.clone(),
        };

        let user = User {
            id: principal_id,
            tenant_id: tenant.id,
            email,
            email_verified: ident.email_verified,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: ident.display_name,
            password_hash: None,
            attributes,
            tags: idp.tags.clone(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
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
            mapped_groups,
        );
        ctx.roles = mapped_roles;
        ctx.upstream_claims = Some(ident.raw_claims);
        let hook_out = self
            .hooks
            .run_if_configured(tenant, HookStage::PostAuth, ctx)
            .await?;

        let mut transient = transient;
        transient.groups = hook_out.groups;
        transient.mapped_roles = hook_out.roles;
        if let Some(u) = hook_out.user {
            transient.attributes = u.attributes;
            transient.display_name = u.display_name;
        }

        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(principal_id)),
            AuditDetails::FederationSuccess {
                idp_id: idp.id,
                protocol: amr_protocol.to_owned(),
                user_id: principal_id,
                jit_provisioned: false,
            },
        ));

        let mut session = crate::session::new_federated_session(
            tenant,
            transient,
            vec!["fed".into(), amr_protocol.into()],
        );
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

/// Derives a deterministic UUID for a federated principal from `(tenant_id, idp_id, subject)`
/// without creating a row in the local `users` table.
fn derive_federated_principal_id(tenant_id: TenantId, idp_id: Uuid, subject: &str) -> UserId {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(b"rciam:federated:sha256:v1\0");
    hash.update(tenant_id.as_uuid().as_bytes());
    hash.update(idp_id.as_bytes());
    hash.update(subject.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // UUIDv8 denotes an application-defined, SHA-256-based UUID.
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    UserId::from_uuid(Uuid::from_bytes(bytes))
}

fn apply_attribute_mapping(
    rules: &[AttributeMappingRule],
    upstream: &serde_json::Map<String, serde_json::Value>,
    target: &mut serde_json::Map<String, serde_json::Value>,
) {
    for rule in rules {
        if let Some(val) = upstream.get(&rule.source_claim)
            && !val.is_null()
        {
            target.insert(rule.target_attribute.clone(), val.clone());
        }
    }
}

fn map_oauth_error_code(code: &str) -> OAuthErrorCode {
    match code {
        "invalid_request" => OAuthErrorCode::InvalidRequest,
        "invalid_client" => OAuthErrorCode::InvalidClient,
        "invalid_grant" => OAuthErrorCode::InvalidGrant,
        "unauthorized_client" => OAuthErrorCode::UnauthorizedClient,
        "unsupported_grant_type" => OAuthErrorCode::UnsupportedGrantType,
        "invalid_scope" => OAuthErrorCode::InvalidScope,
        "invalid_redirect_uri" | "redirect_uri_mismatch" => OAuthErrorCode::InvalidRedirectUri,
        "server_error" => OAuthErrorCode::ServerError,
        _ => OAuthErrorCode::AccessDenied,
    }
}

fn synthesize_fallback_email(subject: &str, idp_slug: &str) -> String {
    format!(
        "{}@{}.federated.local",
        subject.replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
        idp_slug
    )
}

fn normalize_claim_token(raw: &str) -> String {
    let tail = raw.rsplit(['/', ':']).next().unwrap_or(raw).trim();
    tail.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn claim_alias_group(norm: &str) -> Option<&'static str> {
    match norm {
        "email" | "emailaddress" | "mail" | "upn" | "userprincipalname" | "preferredusername" => {
            Some("email")
        }
        "groups" | "group" | "memberof" | "roles" | "role" => Some("groups"),
        "givenname" | "firstname" | "gn" => Some("given_name"),
        "familyname" | "lastname" | "surname" | "sn" => Some("family_name"),
        "name" | "displayname" | "cn" | "commonname" | "fullname" => Some("display_name"),
        "department" | "dept" | "ou" | "organizationalunit" => Some("department"),
        "phonenumber" | "phone" | "mobile" | "telephonenumber" => Some("phone"),
        _ => None,
    }
}

fn find_suggested_source_claims(
    wanted: &str,
    raw_claims: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let wanted_norm = normalize_claim_token(wanted);
    if wanted_norm.is_empty() {
        return Vec::new();
    }
    let wanted_group = claim_alias_group(&wanted_norm);
    let mut suggestions = Vec::new();

    for (key, val) in raw_claims {
        if val.is_null() || key == wanted {
            continue;
        }
        let key_norm = normalize_claim_token(key);
        if key_norm.is_empty() {
            continue;
        }
        let matches = key.eq_ignore_ascii_case(wanted)
            || key_norm == wanted_norm
            || (wanted_norm.len() >= 4
                && (key_norm.contains(&wanted_norm) || wanted_norm.contains(&key_norm)))
            || (wanted_group.is_some() && claim_alias_group(&key_norm) == wanted_group);
        if matches && !suggestions.contains(key) {
            suggestions.push(key.clone());
        }
    }
    suggestions.sort();
    suggestions
}

fn required_oidc_scope_for_standard_claim(claim: &str) -> Option<&'static str> {
    match claim {
        "email" | "email_verified" => Some("email"),
        "name" | "family_name" | "given_name" | "middle_name" | "nickname"
        | "preferred_username" | "profile" | "picture" | "website" | "gender" | "birthdate"
        | "zoneinfo" | "locale" | "updated_at" => Some("profile"),
        "phone_number" | "phone_number_verified" => Some("phone"),
        "address" => Some("address"),
        _ => None,
    }
}

fn oidc_scopes_contain(configured_scopes: &str, target_scope: &str) -> bool {
    configured_scopes
        .split_whitespace()
        .any(|s| s == target_scope)
}

fn push_unique(vec: &mut Vec<String>, msg: String) {
    if !vec.contains(&msg) {
        vec.push(msg);
    }
}

fn extract_string_claim_for_preview(
    claims: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for k in keys {
        if let Some(val) = claims.get(*k) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_owned());
            }
            if let Some(arr) = val.as_array()
                && let Some(first) = arr
                    .iter()
                    .find_map(|item| item.as_str().map(str::trim).filter(|s| !s.is_empty()))
            {
                return Some(first.to_owned());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_claim_mappings_and_advice(
    idp: &IdentityProvider,
    callback_or_acs_url: &str,
    success: bool,
    ident: Option<&FederatedIdentity>,
    raw_claims: Option<&serde_json::Map<String, serde_json::Value>>,
    oidc_details: Option<OidcDryRunResponseDetails>,
    saml_details: Option<SamlDryRunResponseDetails>,
    error_stage: Option<String>,
    error: Option<DryRunErrorDetail>,
    initial_warnings: Vec<String>,
) -> FederationDryRunResult {
    let mut warnings = Vec::new();
    for w in initial_warnings {
        push_unique(&mut warnings, w);
    }
    let mut advice = Vec::new();

    // 1. Actionable advice for upstream OAuth / OIDC / SAML errors
    if let Some(ref err) = error {
        let code_lower = err.code.to_ascii_lowercase();
        let desc_lower = err.description.to_ascii_lowercase();
        match idp.protocol {
            FederationProtocol::Oidc => {
                if code_lower == "invalid_client" || code_lower == "unauthorized_client" {
                    push_unique(
                        &mut advice,
                        format!(
                            "Verify client_id, client_secret (or private_key_jwt key/kid), and client authentication method ('{:?}') match the upstream OIDC client registration.",
                            idp.oidc.as_ref().map(|o| o.auth_method)
                        ),
                    );
                } else if code_lower == "invalid_scope" {
                    let scopes = idp
                        .oidc
                        .as_ref()
                        .map(|o| o.scopes.as_str())
                        .unwrap_or("openid");
                    push_unique(
                        &mut advice,
                        format!(
                            "One or more configured scopes ('{scopes}') were rejected by the upstream OIDC provider. Check the provider's scopes_supported discovery metadata."
                        ),
                    );
                } else if code_lower == "redirect_uri_mismatch"
                    || code_lower == "invalid_redirect_uri"
                    || desc_lower.contains("redirect_uri")
                {
                    push_unique(
                        &mut advice,
                        format!(
                            "Register the exact Callback URI '{callback_or_acs_url}' in the upstream OIDC provider's Allowed Redirect URIs."
                        ),
                    );
                } else if code_lower == "invalid_grant" {
                    push_unique(
                        &mut advice,
                        format!(
                            "Authorization code exchange returned 'invalid_grant'. Confirm Callback URI '{callback_or_acs_url}' matches the upstream client configuration and server clocks are synchronized."
                        ),
                    );
                } else if code_lower == "access_denied" {
                    push_unique(
                        &mut advice,
                        "Upstream authentication was denied by user cancellation or upstream IDP access policy.".into(),
                    );
                } else if code_lower == "missing_code" {
                    push_unique(
                        &mut advice,
                        "Verify the upstream OIDC provider is configured for Authorization Code flow (response_type=code) and redirects query parameters to the callback URI.".into(),
                    );
                }
            }
            FederationProtocol::Saml2 => {
                if desc_lower.contains("destination") || desc_lower.contains("acs") {
                    push_unique(
                        &mut advice,
                        format!(
                            "Ensure the upstream SAML IDP Assertion Consumer Service (ACS) URL is set to '{callback_or_acs_url}'."
                        ),
                    );
                }
                if desc_lower.contains("audience") {
                    push_unique(
                        &mut advice,
                        "Ensure the upstream SAML IDP Audience URI / SP Entity ID matches this tenant's issuer URL (check SP Metadata XML).".into(),
                    );
                }
                if desc_lower.contains("certificate") || desc_lower.contains("signature") {
                    push_unique(
                        &mut advice,
                        "Compare the X.509 signing certificate in the SAML response against the configured idp_certificate_pem on this Identity Provider.".into(),
                    );
                }
                if code_lower.contains("responder")
                    || code_lower.contains("requester")
                    || code_lower.contains("authnfailed")
                    || error_stage.as_deref() == Some("saml_response_validation")
                {
                    push_unique(
                        &mut advice,
                        format!(
                            "Inspect <samlp:StatusCode> and <samlp:StatusMessage> in the SAML response details; verify SP Entity ID and ACS URL ('{callback_or_acs_url}') on the upstream SAML IDP."
                        ),
                    );
                }
            }
        }
    }

    // 2. Granular JWT / SAML inspection checks even if error advice didn't catch them
    if let Some(ref oidc) = oidc_details
        && let Some(ref id_tok) = oidc.id_token
    {
        if !id_tok.issuer_matched {
            let expected_iss = idp
                .oidc
                .as_ref()
                .map(|o| o.issuer_url.as_str())
                .unwrap_or("");
            let actual_iss = id_tok
                .payload
                .as_ref()
                .and_then(|p| p.get("iss"))
                .and_then(|v| v.as_str())
                .unwrap_or("<missing>");
            push_unique(
                &mut advice,
                format!(
                    "ID token 'iss' claim ('{actual_iss}') does not match configured issuer_url ('{expected_iss}'). Update issuer_url (watch for trailing slashes)."
                ),
            );
        }
        if !id_tok.audience_matched {
            let expected_aud = idp
                .oidc
                .as_ref()
                .map(|o| o.client_id.as_str())
                .unwrap_or("");
            push_unique(
                &mut advice,
                format!(
                    "ID token 'aud' claim does not include configured client_id ('{expected_aud}')."
                ),
            );
        }
        if !id_tok.signature_verified {
            push_unique(
                &mut advice,
                "ID token JWS signature verification failed. Verify jwks_uri points to the upstream IDP's active signing keys.".into(),
            );
        }
        if !id_tok.nonce_matched {
            push_unique(
                &mut advice,
                "ID token 'nonce' claim did not match the outbound authorization request nonce."
                    .into(),
            );
        }
        if !id_tok.not_expired {
            push_unique(
                &mut advice,
                "ID token is expired ('exp' is in the past). Verify NTP clock synchronization between rCIAM and the upstream IDP.".into(),
            );
        }
    }

    if let Some(ref saml) = saml_details
        && let Some(ref assertion) = saml.assertion
        && assertion.certificate_matches_config == Some(false)
    {
        push_unique(
            &mut advice,
            "The X.509 certificate embedded in <ds:Signature> does not match idp_certificate_pem configured on this SAML IDP.".into(),
        );
    }

    // 3. Evaluate configured AttributeMappingRules against raw_claims
    let access_token_payload = oidc_details
        .as_ref()
        .and_then(|d| d.access_token.as_ref())
        .and_then(|at| at.payload.as_ref());

    let mut claim_mappings = Vec::new();
    if let Some(claims_map) = raw_claims {
        for rule in &idp.attribute_mapping {
            if let Some(val) = claims_map.get(&rule.source_claim)
                && !val.is_null()
            {
                claim_mappings.push(ClaimMappingEvaluation {
                    source_claim: rule.source_claim.clone(),
                    target_attribute: rule.target_attribute.clone(),
                    present: true,
                    value: Some(val.clone()),
                    suggested_source_claims: Vec::new(),
                    advice: None,
                });
            } else {
                let suggested = find_suggested_source_claims(&rule.source_claim, claims_map);
                let mut rule_msg = match idp.protocol {
                    FederationProtocol::Oidc => {
                        let configured_scopes = idp
                            .oidc
                            .as_ref()
                            .map(|o| o.scopes.as_str())
                            .unwrap_or("openid");
                        if let Some(req_scope) =
                            required_oidc_scope_for_standard_claim(&rule.source_claim)
                            && !oidc_scopes_contain(configured_scopes, req_scope)
                        {
                            format!(
                                "Claim '{}' (mapped to '{}') is missing from the ID token. Add '{}' to the OIDC scopes configuration (currently '{}').",
                                rule.source_claim,
                                rule.target_attribute,
                                req_scope,
                                configured_scopes
                            )
                        } else if access_token_payload
                            .and_then(|p| p.get(&rule.source_claim))
                            .is_some_and(|v| !v.is_null())
                        {
                            format!(
                                "Claim '{}' (mapped to '{}') was found in the JWT access_token but is missing from the id_token. Configure the upstream OIDC IDP claim mapper to include '{}' in ID tokens.",
                                rule.source_claim, rule.target_attribute, rule.source_claim
                            )
                        } else {
                            format!(
                                "Claim '{}' (mapped to '{}') was not returned in the OIDC ID token. Configure an upstream IDP claim mapper to release '{}' in the ID token.",
                                rule.source_claim, rule.target_attribute, rule.source_claim
                            )
                        }
                    }
                    FederationProtocol::Saml2 => format!(
                        "SAML attribute '{}' (mapped to '{}') was not found in <saml:AttributeStatement>. Configure the upstream SAML IDP attribute release policy to emit <Attribute Name=\"{}\">.",
                        rule.source_claim, rule.target_attribute, rule.source_claim
                    ),
                };

                if !suggested.is_empty() {
                    rule_msg.push_str(&format!(
                        " Candidate claim(s) found in response: {}.",
                        suggested.join(", ")
                    ));
                }

                push_unique(
                    &mut warnings,
                    format!(
                        "Mapped source claim '{}' -> '{}' is missing from the IDP response.",
                        rule.source_claim, rule.target_attribute
                    ),
                );
                push_unique(&mut advice, rule_msg.clone());

                claim_mappings.push(ClaimMappingEvaluation {
                    source_claim: rule.source_claim.clone(),
                    target_attribute: rule.target_attribute.clone(),
                    present: false,
                    value: None,
                    suggested_source_claims: suggested,
                    advice: Some(rule_msg),
                });
            }
        }
    }

    // 4. Build DryRunResolvedIdentity (from verified FederatedIdentity or unverified payload preview)
    let resolved_identity = if let Some(ident) = ident {
        let mut mapped_user_attributes = serde_json::Map::new();
        apply_attribute_mapping(
            &idp.attribute_mapping,
            &ident.raw_claims,
            &mut mapped_user_attributes,
        );
        let email_str = ident.email.as_ref().map(|e| e.as_str().to_owned());
        let synthesized_fallback_email = if email_str.is_none() {
            Some(synthesize_fallback_email(&ident.subject, &idp.slug))
        } else {
            None
        };
        Some(DryRunResolvedIdentity {
            subject: ident.subject.clone(),
            email: email_str,
            synthesized_fallback_email,
            email_verified: ident.email_verified,
            display_name: ident.display_name.clone(),
            session_index: ident.session_index.clone(),
            mapped_user_attributes,
        })
    } else if let Some(claims_map) = raw_claims {
        let preview_subject =
            extract_string_claim_for_preview(claims_map, &["sub"]).or_else(|| {
                saml_details
                    .as_ref()
                    .and_then(|s| s.assertion.as_ref())
                    .and_then(|a| a.subject_name_id.clone())
            });
        preview_subject.map(|subject| {
            let mut mapped_user_attributes = serde_json::Map::new();
            apply_attribute_mapping(
                &idp.attribute_mapping,
                claims_map,
                &mut mapped_user_attributes,
            );
            let email_candidate = extract_string_claim_for_preview(
                claims_map,
                &[
                    "email",
                    "mail",
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                ],
            )
            .or_else(|| {
                if subject.contains('@') {
                    Some(subject.clone())
                } else {
                    None
                }
            })
            .and_then(|raw| EmailAddress::parse(raw).ok())
            .map(|e| e.as_str().to_owned());
            let synthesized_fallback_email = if email_candidate.is_none() {
                Some(synthesize_fallback_email(&subject, &idp.slug))
            } else {
                None
            };
            let email_verified = claims_map
                .get("email_verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let display_name = extract_string_claim_for_preview(
                claims_map,
                &[
                    "name",
                    "displayName",
                    "cn",
                    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                ],
            );
            let session_index =
                extract_string_claim_for_preview(claims_map, &["sid"]).or_else(|| {
                    saml_details
                        .as_ref()
                        .and_then(|s| s.assertion.as_ref())
                        .and_then(|a| a.session_index.clone())
                });
            DryRunResolvedIdentity {
                subject,
                email: email_candidate,
                synthesized_fallback_email,
                email_verified,
                display_name,
                session_index,
                mapped_user_attributes,
            }
        })
    } else {
        None
    };

    // 5. Core identity & federated logout hints when an identity/claims payload was inspected
    if let Some(ref resolved) = resolved_identity {
        if let Some(ref fallback) = resolved.synthesized_fallback_email {
            push_unique(
                &mut warnings,
                format!(
                    "No valid 'email' claim/attribute was found; JIT provisioning would synthesize fallback email '{fallback}'."
                ),
            );
            match idp.protocol {
                FederationProtocol::Oidc => {
                    let configured_scopes = idp
                        .oidc
                        .as_ref()
                        .map(|o| o.scopes.as_str())
                        .unwrap_or("openid");
                    if !oidc_scopes_contain(configured_scopes, "email") {
                        push_unique(
                            &mut advice,
                            format!(
                                "Add 'email' to the OIDC scopes configuration (currently '{configured_scopes}') so the upstream provider returns the user's email address."
                            ),
                        );
                    } else {
                        let email_suggestions = raw_claims
                            .map(|m| find_suggested_source_claims("email", m))
                            .unwrap_or_default();
                        if email_suggestions.is_empty() {
                            push_unique(
                                &mut advice,
                                "The 'email' scope is requested, but the ID token omitted 'email'. Configure the upstream OIDC IDP to release the 'email' claim in ID tokens.".into(),
                            );
                        } else {
                            push_unique(
                                &mut advice,
                                format!(
                                    "The 'email' claim is missing from the ID token; candidate email-like claims in payload: {}.",
                                    email_suggestions.join(", ")
                                ),
                            );
                        }
                    }
                }
                FederationProtocol::Saml2 => {
                    push_unique(
                        &mut advice,
                        "Configure the upstream SAML IDP to emit an 'email' (or 'mail' / WS-Federation 'emailaddress') attribute in <saml:AttributeStatement>, or use an email-formatted <saml:NameID>.".into(),
                    );
                }
            }
        }

        if resolved.display_name.is_none() {
            match idp.protocol {
                FederationProtocol::Oidc => {
                    let configured_scopes = idp
                        .oidc
                        .as_ref()
                        .map(|o| o.scopes.as_str())
                        .unwrap_or("openid");
                    if !oidc_scopes_contain(configured_scopes, "profile") {
                        push_unique(
                            &mut advice,
                            "Optional: add the 'profile' scope to receive the 'name' claim for user display_name.".into(),
                        );
                    } else {
                        push_unique(
                            &mut advice,
                            "Optional: no 'name' claim was returned in the OIDC ID token for user display_name.".into(),
                        );
                    }
                }
                FederationProtocol::Saml2 => {
                    push_unique(
                        &mut advice,
                        "Optional: no 'displayName' or 'cn' attribute was returned in <saml:AttributeStatement> for user display_name.".into(),
                    );
                }
            }
        }

        match idp.protocol {
            FederationProtocol::Oidc => {
                if let Some(ref cfg) = idp.oidc
                    && (cfg.frontchannel_logout_supported || cfg.backchannel_logout_supported)
                    && resolved.session_index.is_none()
                {
                    push_unique(
                        &mut warnings,
                        "OIDC front-channel/back-channel logout is enabled, but the ID token did not include a 'sid' (Session ID) claim.".into(),
                    );
                    push_unique(
                        &mut advice,
                        "Configure the upstream OIDC IDP to include 'sid' in ID tokens so federated logout can target specific upstream sessions.".into(),
                    );
                }
            }
            FederationProtocol::Saml2 => {
                if let Some(ref cfg) = idp.saml
                    && cfg.slo_url.as_deref().is_some_and(|s| !s.trim().is_empty())
                    && resolved.session_index.is_none()
                {
                    push_unique(
                        &mut warnings,
                        "SAML Single Logout (slo_url) is configured, but <saml:AuthnStatement> did not include a SessionIndex attribute.".into(),
                    );
                    push_unique(
                        &mut advice,
                        "Configure the upstream SAML IDP to include SessionIndex in <saml:AuthnStatement> for reliable Single Logout correlation.".into(),
                    );
                }
            }
        }
    }

    if !idp.enabled {
        push_unique(
            &mut advice,
            "Note: This Identity Provider is currently disabled (enabled = false) and hidden from end-user login pages. Enable it once dry-run diagnostics look good.".into(),
        );
    }

    FederationDryRunResult {
        protocol: idp.protocol,
        success,
        error_stage,
        error,
        resolved_identity,
        oidc: oidc_details,
        saml: saml_details,
        claim_mappings,
        warnings,
        advice,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::federation::{
        DecodedAccessTokenInspection, DecodedJwtInspection, OidcClientAuthMethod, OidcIdpConfig,
        SamlIdpConfig,
    };

    #[test]
    fn federated_principal_id_has_stable_domain_separated_test_vector() {
        let tenant = TenantId::from_uuid(Uuid::from_u128(1));
        let idp = Uuid::from_u128(2);
        let principal = derive_federated_principal_id(tenant, idp, "subject");
        assert_eq!(
            principal.as_uuid().to_string(),
            "33346aa9-94d8-8e0d-bc59-50119f3fd47c"
        );
        assert_ne!(
            principal,
            derive_federated_principal_id(TenantId::from_uuid(Uuid::from_u128(3)), idp, "subject")
        );
        assert_ne!(
            principal,
            derive_federated_principal_id(tenant, Uuid::from_u128(3), "subject")
        );
        assert_ne!(
            principal,
            derive_federated_principal_id(tenant, idp, "Subject")
        );
    }

    fn sample_oidc_idp(scopes: &str, logout_enabled: bool, enabled: bool) -> IdentityProvider {
        IdentityProvider {
            id: Uuid::new_v4(),
            tenant_id: TenantId::new(),
            slug: "okta-corp".into(),
            display_name: "Okta Corp".into(),
            protocol: FederationProtocol::Oidc,
            oidc: Some(OidcIdpConfig {
                issuer_url: "https://okta.example.com".into(),
                client_id: "rciam-client".into(),
                auth_method: OidcClientAuthMethod::ClientSecretBasic,
                client_secret: None,
                private_key_pem: None,
                private_key_kid: None,
                authorization_endpoint: "https://okta.example.com/authorize".into(),
                token_endpoint: "https://okta.example.com/token".into(),
                jwks_uri: "https://okta.example.com/jwks".into(),
                end_session_endpoint: Some("https://okta.example.com/logout".into()),
                frontchannel_logout_supported: logout_enabled,
                backchannel_logout_supported: logout_enabled,
                scopes: scopes.into(),
            }),
            saml: None,
            attribute_mapping: vec![
                AttributeMappingRule {
                    source_claim: "department".into(),
                    target_attribute: "dept".into(),
                },
                AttributeMappingRule {
                    source_claim: "groups".into(),
                    target_attribute: "idp_groups".into(),
                },
            ],
            rbac_mapping: Default::default(),
            tags: BTreeMap::new(),
            enabled,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn evaluate_claim_mappings_all_present_has_no_missing_claim_warnings() {
        let idp = sample_oidc_idp("openid profile email", false, true);
        let mut raw_claims = serde_json::Map::new();
        raw_claims.insert("sub".into(), serde_json::json!("user-123"));
        raw_claims.insert("email".into(), serde_json::json!("alice@example.com"));
        raw_claims.insert("name".into(), serde_json::json!("Alice Smith"));
        raw_claims.insert("department".into(), serde_json::json!("Engineering"));
        raw_claims.insert("groups".into(), serde_json::json!(["admins", "devs"]));

        let ident = FederatedIdentity {
            subject: "user-123".into(),
            email: Some(EmailAddress::parse("alice@example.com").unwrap()),
            email_verified: true,
            display_name: Some("Alice Smith".into()),
            session_index: None,
            raw_id_token: None,
            raw_claims: raw_claims.clone(),
        };

        let res = evaluate_claim_mappings_and_advice(
            &idp,
            "http://localhost:8080/t/dev/federation/oidc/okta-corp/callback",
            true,
            Some(&ident),
            Some(&raw_claims),
            Some(OidcDryRunResponseDetails::default()),
            None,
            None,
            None,
            Vec::new(),
        );

        assert!(res.success);
        assert!(
            res.warnings.is_empty(),
            "unexpected warnings: {:?}",
            res.warnings
        );
        assert!(res.advice.is_empty(), "unexpected advice: {:?}", res.advice);
        assert_eq!(res.claim_mappings.len(), 2);
        assert!(res.claim_mappings.iter().all(|m| m.present));
        let resolved = res.resolved_identity.unwrap();
        assert_eq!(resolved.email.as_deref(), Some("alice@example.com"));
        assert!(resolved.synthesized_fallback_email.is_none());
        assert_eq!(
            resolved.mapped_user_attributes.get("dept"),
            Some(&serde_json::json!("Engineering"))
        );
    }

    #[test]
    fn evaluate_claim_mappings_suggests_fuzzy_uri_and_access_token_claims() {
        let mut idp = sample_oidc_idp("openid profile email", true, false);
        idp.attribute_mapping = vec![
            AttributeMappingRule {
                source_claim: "department".into(),
                target_attribute: "dept".into(),
            },
            AttributeMappingRule {
                source_claim: "roles".into(),
                target_attribute: "user_roles".into(),
            },
        ];

        let mut raw_claims = serde_json::Map::new();
        raw_claims.insert("sub".into(), serde_json::json!("u-42"));
        raw_claims.insert(
            "http://schemas.example.org/claims/Department".into(),
            serde_json::json!("Security"),
        );

        let mut at_payload = serde_json::Map::new();
        at_payload.insert("roles".into(), serde_json::json!(["secops"]));

        let ident = FederatedIdentity {
            subject: "u-42".into(),
            email: Some(EmailAddress::parse("u42@example.com").unwrap()),
            email_verified: true,
            display_name: Some("User 42".into()),
            session_index: None,
            raw_id_token: None,
            raw_claims: raw_claims.clone(),
        };

        let oidc_details = OidcDryRunResponseDetails {
            code_received: true,
            access_token: Some(DecodedAccessTokenInspection {
                format: "jwt".into(),
                header: None,
                payload: Some(at_payload),
            }),
            ..OidcDryRunResponseDetails::default()
        };

        let res = evaluate_claim_mappings_and_advice(
            &idp,
            "http://localhost:8080/t/dev/federation/oidc/okta-corp/callback",
            true,
            Some(&ident),
            Some(&raw_claims),
            Some(oidc_details),
            None,
            None,
            None,
            Vec::new(),
        );

        let dept_eval = &res.claim_mappings[0];
        assert!(!dept_eval.present);
        assert_eq!(
            dept_eval.suggested_source_claims,
            vec!["http://schemas.example.org/claims/Department".to_string()]
        );
        assert!(
            dept_eval
                .advice
                .as_deref()
                .unwrap()
                .contains("http://schemas.example.org/claims/Department")
        );

        let roles_eval = &res.claim_mappings[1];
        assert!(!roles_eval.present);
        assert!(
            roles_eval
                .advice
                .as_deref()
                .unwrap()
                .contains("found in the JWT access_token")
        );

        // Logout sid warning & disabled IDP note
        assert!(res.warnings.iter().any(|w| w.contains("'sid'")));
        assert!(res.advice.iter().any(|a| a.contains("enabled = false")));
    }

    #[test]
    fn evaluate_claim_mappings_emits_oidc_scope_and_fallback_email_hints() {
        let mut idp = sample_oidc_idp("openid", false, true);
        idp.attribute_mapping = vec![AttributeMappingRule {
            source_claim: "given_name".into(),
            target_attribute: "first_name".into(),
        }];

        let mut raw_claims = serde_json::Map::new();
        raw_claims.insert("sub".into(), serde_json::json!("abc-99"));

        let ident = FederatedIdentity {
            subject: "abc-99".into(),
            email: None,
            email_verified: false,
            display_name: None,
            session_index: None,
            raw_id_token: None,
            raw_claims: raw_claims.clone(),
        };

        let res = evaluate_claim_mappings_and_advice(
            &idp,
            "http://localhost:8080/t/dev/federation/oidc/okta-corp/callback",
            true,
            Some(&ident),
            Some(&raw_claims),
            Some(OidcDryRunResponseDetails {
                id_token: Some(DecodedJwtInspection {
                    was_encrypted: false,
                    header: None,
                    payload: Some(raw_claims.clone()),
                    signature_verified: true,
                    issuer_matched: true,
                    audience_matched: true,
                    nonce_matched: true,
                    not_expired: true,
                    verification_error: None,
                }),
                ..OidcDryRunResponseDetails::default()
            }),
            None,
            None,
            None,
            Vec::new(),
        );

        let resolved = res.resolved_identity.unwrap();
        assert!(resolved.email.is_none());
        assert_eq!(
            resolved.synthesized_fallback_email.as_deref(),
            Some("abc_99@okta-corp.federated.local")
        );
        assert!(res.warnings.iter().any(|w| w.contains("fallback email")));
        assert!(
            res.advice
                .iter()
                .any(|a| a.contains("Add 'email' to the OIDC scopes"))
        );
        assert!(
            res.claim_mappings[0]
                .advice
                .as_deref()
                .unwrap()
                .contains("Add 'profile'")
        );
    }

    #[test]
    fn evaluate_claim_mappings_emits_saml_slo_and_attribute_statement_hints() {
        let idp = IdentityProvider {
            id: Uuid::new_v4(),
            tenant_id: TenantId::new(),
            slug: "entra-saml".into(),
            display_name: "Entra SAML".into(),
            protocol: FederationProtocol::Saml2,
            oidc: None,
            saml: Some(SamlIdpConfig {
                entity_id: "https://sts.windows.net/tenant/".into(),
                sso_url: "https://login.microsoftonline.com/tenant/saml2".into(),
                slo_url: Some("https://login.microsoftonline.com/tenant/saml2/logout".into()),
                idp_certificate_pem: String::new(),
            }),
            attribute_mapping: vec![AttributeMappingRule {
                source_claim: "email".into(),
                target_attribute: "contact_email".into(),
            }],
            rbac_mapping: Default::default(),
            tags: BTreeMap::new(),
            enabled: true,
            created_at: Utc::now(),
        };

        let mut raw_claims = serde_json::Map::new();
        raw_claims.insert(
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".into(),
            serde_json::json!("bob@corp.example.com"),
        );

        let ident = FederatedIdentity {
            subject: "bob-oid-123".into(),
            email: None,
            email_verified: false,
            display_name: None,
            session_index: None,
            raw_id_token: None,
            raw_claims: raw_claims.clone(),
        };

        let res = evaluate_claim_mappings_and_advice(
            &idp,
            "http://localhost:8080/t/dev/federation/saml/entra-saml/acs",
            true,
            Some(&ident),
            Some(&raw_claims),
            None,
            Some(SamlDryRunResponseDetails::default()),
            None,
            None,
            Vec::new(),
        );

        assert!(!res.claim_mappings[0].present);
        assert_eq!(
            res.claim_mappings[0].suggested_source_claims,
            vec!["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".to_string()]
        );
        assert!(res.warnings.iter().any(|w| w.contains("SessionIndex")));
        assert!(
            res.advice
                .iter()
                .any(|a| a.contains("<saml:AttributeStatement>"))
        );
    }

    #[tokio::test]
    async fn oidc_callback_passes_nonce_and_backchannel_logout_rejects_jti_replay() {
        use async_trait::async_trait;
        use chrono::DateTime;
        use rciam_domain::models::auth_context::{AuthContext, ResolvedExternalApi};
        use rciam_domain::models::federation::{OidcLogoutClaims, SamlIdpConfig};
        use rciam_domain::models::key::EncryptionKey;
        use rciam_domain::models::tenant::{SessionPolicy, TenantSettings};
        use rciam_domain::models::token::{
            AuthorizationCode, DeviceCodeRecord, PushedAuthorizationRequest, RefreshTokenRecord,
        };
        use rciam_domain::models::user::Group;
        use rciam_domain::ports::scripting::ScriptEngine;
        use rciam_domain::values::ids::GroupId;
        use rciam_domain::values::web::{IssuerUrl, TenantSlug};
        use secrecy::SecretString;
        use std::sync::Mutex;

        struct MemFedRepo {
            idp: IdentityProvider,
            states: Mutex<Vec<FederationAuthState>>,
        }
        #[async_trait]
        impl FederationRepository for MemFedRepo {
            async fn find_idp_by_slug(
                &self,
                _: TenantId,
                slug: &str,
            ) -> Result<Option<IdentityProvider>, DomainError> {
                Ok((self.idp.slug == slug).then(|| self.idp.clone()))
            }
            async fn list_idps(&self, _: TenantId) -> Result<Vec<IdentityProvider>, DomainError> {
                Ok(vec![self.idp.clone()])
            }
            async fn upsert_idp(&self, _: &IdentityProvider) -> Result<(), DomainError> {
                Ok(())
            }
            async fn save_state(&self, state: &FederationAuthState) -> Result<(), DomainError> {
                self.states.lock().unwrap().push(state.clone());
                Ok(())
            }
            async fn consume_state(
                &self,
                _: TenantId,
                state: &str,
            ) -> Result<Option<FederationAuthState>, DomainError> {
                let mut guard = self.states.lock().unwrap();
                if let Some(pos) = guard.iter().position(|s| s.state == state) {
                    return Ok(Some(guard.remove(pos)));
                }
                Ok(None)
            }
            async fn save_dry_run(&self, _: &FederationDryRunSession) -> Result<(), DomainError> {
                Ok(())
            }
            async fn find_dry_run(
                &self,
                _: TenantId,
                _: Uuid,
            ) -> Result<Option<FederationDryRunSession>, DomainError> {
                Ok(None)
            }
            async fn complete_dry_run(
                &self,
                _: TenantId,
                _: Uuid,
                _: FederationDryRunStatus,
                _: &FederationDryRunResult,
                _: DateTime<Utc>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
        }

        struct StubUsers;
        #[async_trait]
        impl UserRepository for StubUsers {
            async fn find_by_id(
                &self,
                _: TenantId,
                _: UserId,
            ) -> Result<Option<User>, DomainError> {
                Ok(None)
            }
            async fn find_by_email(
                &self,
                _: TenantId,
                _: &EmailAddress,
            ) -> Result<Option<User>, DomainError> {
                Ok(None)
            }
            async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
                Ok(vec![])
            }
            async fn upsert(&self, _: &User) -> Result<(), DomainError> {
                Ok(())
            }
            async fn update_user(&self, _: &User) -> Result<(), DomainError> {
                Ok(())
            }
            async fn update_password(
                &self,
                _: TenantId,
                _: UserId,
                _: SecretString,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn mark_email_verified(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
                Ok(())
            }
            async fn list_groups_for_user(
                &self,
                _: TenantId,
                _: UserId,
            ) -> Result<Vec<Group>, DomainError> {
                Ok(vec![])
            }
            async fn list_groups_for_users(
                &self,
                _: TenantId,
                _: &[UserId],
            ) -> Result<std::collections::HashMap<UserId, Vec<Group>>, DomainError> {
                Ok(Default::default())
            }
            async fn list_groups(&self, _: TenantId) -> Result<Vec<Group>, DomainError> {
                Ok(vec![])
            }
            async fn count_group_members(
                &self,
                _: TenantId,
            ) -> Result<std::collections::HashMap<GroupId, usize>, DomainError> {
                Ok(Default::default())
            }
            async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
                Ok(())
            }
            async fn set_user_groups(
                &self,
                _: TenantId,
                _: UserId,
                _: &[GroupId],
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn set_group_members(
                &self,
                _: TenantId,
                _: GroupId,
                _: &[UserId],
            ) -> Result<(), DomainError> {
                Ok(())
            }
        }

        struct StubSessions;
        #[async_trait]
        impl SessionRepository for StubSessions {
            async fn create(&self, _: &Session) -> Result<(), DomainError> {
                Ok(())
            }
            async fn find_active(
                &self,
                _: TenantId,
                _: SessionId,
            ) -> Result<Option<Session>, DomainError> {
                Ok(None)
            }
            async fn find_by_id(
                &self,
                _: TenantId,
                _: SessionId,
            ) -> Result<Option<Session>, DomainError> {
                Ok(None)
            }
            async fn list_active_for_tenant(
                &self,
                _: TenantId,
            ) -> Result<Vec<Session>, DomainError> {
                Ok(vec![])
            }
            async fn find_active_by_upstream(
                &self,
                _: TenantId,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
            ) -> Result<Vec<Session>, DomainError> {
                Ok(vec![])
            }
            async fn touch_activity(
                &self,
                _: TenantId,
                _: SessionId,
                _: DateTime<Utc>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn extend(
                &self,
                _: TenantId,
                _: SessionId,
                _: DateTime<Utc>,
                _: DateTime<Utc>,
            ) -> Result<Option<Session>, DomainError> {
                Ok(None)
            }
            async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
                Ok(())
            }
        }

        struct StubOidc {
            seen_nonce: Mutex<Option<String>>,
            return_nonce: String,
        }
        #[async_trait]
        impl OidcFederationClient for StubOidc {
            async fn exchange_code(
                &self,
                _: &OidcIdpConfig,
                _: &str,
                _: &str,
                _: Option<&str>,
            ) -> Result<FederatedIdentity, DomainError> {
                unreachable!()
            }
            async fn exchange_code_with_nonce(
                &self,
                _: &OidcIdpConfig,
                _: &str,
                _: &str,
                _: Option<&str>,
                expected_nonce: Option<&str>,
                _: &[EncryptionKey],
            ) -> Result<FederatedIdentity, DomainError> {
                *self.seen_nonce.lock().unwrap() = expected_nonce.map(str::to_owned);
                if expected_nonce != Some(self.return_nonce.as_str()) {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "nonce mismatch".into(),
                    });
                }
                Ok(FederatedIdentity {
                    subject: "fed-u1".into(),
                    email: Some(EmailAddress::parse("fed@example.com").unwrap()),
                    email_verified: true,
                    display_name: Some("Fed".into()),
                    session_index: Some("up-sid".into()),
                    raw_id_token: None,
                    raw_claims: serde_json::Map::new(),
                })
            }
            async fn verify_logout_token(
                &self,
                _: &OidcIdpConfig,
                logout_token: &str,
            ) -> Result<OidcLogoutClaims, DomainError> {
                Ok(OidcLogoutClaims {
                    sub: Some("fed-u1".into()),
                    sid: Some("up-sid".into()),
                    jti: (!logout_token.is_empty()).then(|| logout_token.to_owned()),
                })
            }
        }

        struct StubSaml;
        #[async_trait]
        impl SamlFederationClient for StubSaml {
            fn build_authn_request_url(
                &self,
                _: &str,
                _: &str,
                _: &SamlIdpConfig,
                _: &str,
            ) -> Result<String, DomainError> {
                unreachable!()
            }
            async fn parse_saml_response(
                &self,
                _: &str,
                _: &SamlIdpConfig,
            ) -> Result<FederatedIdentity, DomainError> {
                unreachable!()
            }
        }

        struct StubScript;
        #[async_trait]
        impl ScriptEngine for StubScript {
            async fn run_hook(
                &self,
                _: HookStage,
                _: &str,
                ctx: AuthContext,
                _: &[ResolvedExternalApi],
            ) -> Result<AuthContext, DomainError> {
                Ok(ctx)
            }
        }

        struct MemTokens(Mutex<Vec<String>>);
        #[async_trait]
        impl TokenRepository for MemTokens {
            async fn save_auth_code(&self, _: &AuthorizationCode) -> Result<(), DomainError> {
                Ok(())
            }
            async fn consume_auth_code(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<AuthorizationCode>, DomainError> {
                Ok(None)
            }
            async fn save_refresh_token(&self, _: &RefreshTokenRecord) -> Result<(), DomainError> {
                Ok(())
            }
            async fn find_refresh_token_by_hash(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<RefreshTokenRecord>, DomainError> {
                Ok(None)
            }
            async fn consume_refresh_token(
                &self,
                _: TenantId,
                _: Uuid,
                _: DateTime<Utc>,
            ) -> Result<bool, DomainError> {
                Ok(false)
            }
            async fn revoke_refresh_token_family(
                &self,
                _: TenantId,
                _: Uuid,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn revoke_refresh_token_by_hash(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn revoke_refresh_token_families_by_session(
                &self,
                _: TenantId,
                _: SessionId,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn revoke_refresh_token_families_by_user(
                &self,
                _: TenantId,
                _: UserId,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn save_device_code(&self, _: &DeviceCodeRecord) -> Result<(), DomainError> {
                Ok(())
            }
            async fn find_device_code_by_hash(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<DeviceCodeRecord>, DomainError> {
                Ok(None)
            }
            async fn find_device_code_by_user_code(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<DeviceCodeRecord>, DomainError> {
                Ok(None)
            }
            async fn consume_approved_device_code(
                &self,
                _: TenantId,
                _: &str,
                _: DateTime<Utc>,
            ) -> Result<Option<DeviceCodeRecord>, DomainError> {
                Ok(None)
            }
            async fn update_device_code_poll(
                &self,
                _: Uuid,
                _: DateTime<Utc>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn authorize_device_code(
                &self,
                _: TenantId,
                _: &str,
                _: Option<UserId>,
                _: Option<SessionId>,
                _: bool,
            ) -> Result<bool, DomainError> {
                Ok(false)
            }
            async fn consume_dpop_jti(
                &self,
                _: TenantId,
                _: &str,
                _: DateTime<Utc>,
            ) -> Result<bool, DomainError> {
                Ok(true)
            }
            async fn consume_assertion_jti(
                &self,
                _: TenantId,
                scope_key: &str,
                jti: &str,
                _: DateTime<Utc>,
            ) -> Result<bool, DomainError> {
                let mut guard = self.0.lock().unwrap();
                let entry = format!("{scope_key}:{jti}");
                if guard.contains(&entry) {
                    return Ok(false);
                }
                guard.push(entry);
                Ok(true)
            }
            async fn save_par(&self, _: &PushedAuthorizationRequest) -> Result<(), DomainError> {
                Ok(())
            }
            async fn find_active_par(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
                Ok(None)
            }
            async fn consume_par(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
                Ok(None)
            }
        }

        let now = Utc::now();
        let idp = sample_oidc_idp("openid profile email", true, true);
        let tenant = Tenant {
            id: idp.tenant_id,
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings {
                session_policy: SessionPolicy::default(),
                ..TenantSettings::default()
            },
            created_at: now,
            updated_at: now,
        };
        let repo = Arc::new(MemFedRepo {
            idp: idp.clone(),
            states: Mutex::new(vec![FederationAuthState {
                state: "st-nonce".into(),
                tenant_id: tenant.id,
                idp_slug: idp.slug.clone(),
                nonce: Some("expected-nonce-1".into()),
                code_verifier: None,
                return_to: None,
                flow_session_id: None,
                dry_run_id: None,
                expires_at: now + Duration::minutes(10),
                created_at: now,
            }]),
        });
        let oidc = Arc::new(StubOidc {
            seen_nonce: Mutex::new(None),
            return_nonce: "other-nonce".into(),
        });
        let service = FederationService::new(
            repo,
            Arc::new(StubUsers),
            Arc::new(StubSessions),
            oidc.clone(),
            Arc::new(StubSaml),
            HookPipeline::new(Arc::new(StubScript)),
        )
        .with_tokens(Arc::new(MemTokens(Mutex::new(Vec::new()))));

        // 1. handle_oidc_callback forwards auth_state.nonce and rejects mismatch
        let err = service
            .handle_oidc_callback(
                &tenant,
                &idp.slug,
                OidcCallbackInput {
                    code: Some("code-1".into()),
                    state: Some("st-nonce".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));
        assert_eq!(
            oidc.seen_nonce.lock().unwrap().as_deref(),
            Some("expected-nonce-1")
        );

        // 2. handle_oidc_backchannel_logout accepts jti once and rejects replay
        service
            .handle_oidc_backchannel_logout(&tenant, &idp.slug, "bcl-jti-1")
            .await
            .unwrap();
        let replay = service
            .handle_oidc_backchannel_logout(&tenant, &idp.slug, "bcl-jti-1")
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            }
        ));
    }
}
