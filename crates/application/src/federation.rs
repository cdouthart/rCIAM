use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::federation::{
    AttributeMappingRule, ClaimMappingEvaluation, DryRunErrorDetail, DryRunResolvedIdentity,
    EmailLinkingPolicy, FederatedIdentity, FederationAuthState, FederationDryRunResult,
    FederationDryRunSession, FederationDryRunStatus, FederationProtocol,
    FederationProvisioningMode, IdentityProvider, OidcDryRunResponseDetails,
    PendingFederatedLinkRecord, ProvisionUserAndLinkResult, SamlDryRunResponseDetails,
    UnlinkIdentityOutcome, UserFederatedIdentity,
};
use rciam_domain::models::mfa::AuthenticatorKind;
use rciam_domain::models::session::{Session, TransientFederatedUser};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::SecretHasher;
use rciam_domain::ports::federation::{
    OidcFederationClient, SamlFederationClient, SamlResponseValidationContext,
};
use rciam_domain::ports::repositories::{
    AuthenticatorRepository, FederatedIdentityRepository, FederationRepository,
    FederationStateRepository, RbacRepository, SessionRepository, TokenRepository, UserRepository,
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

/// Summary of an enabled `jit_linked` IdP available for self-service account linking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkableIdpSummary {
    pub slug: String,
    pub display_name: String,
    pub protocol: FederationProtocol,
    pub already_linked: bool,
}

/// Self-service view of a user's linked federated identities and linkable IdPs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceIdentitiesSummary {
    pub linked: Vec<UserFederatedIdentity>,
    pub available_idps: Vec<LinkableIdpSummary>,
    pub can_unlink_last: bool,
}

/// Public display metadata extracted from a verified pending-link confirmation token.
#[derive(Debug, Clone)]
pub struct PendingLinkView {
    pub idp_slug: String,
    pub idp_display_name: String,
    pub email: String,
    pub email_verified: bool,
    pub has_password: bool,
    pub has_active_session_for_user: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingFederatedLink {
    tenant_id: Uuid,
    user_id: Uuid,
    idp_id: Uuid,
    idp_slug: String,
    idp_display_name: String,
    protocol: String,
    external_subject: String,
    email: String,
    email_verified: bool,
    display_name: Option<String>,
    attributes: serde_json::Map<String, serde_json::Value>,
    mapped_groups: Vec<String>,
    mapped_roles: Vec<String>,
    return_to: Option<String>,
    flow_session_id: Option<Uuid>,
    upstream_sid: Option<String>,
    upstream_id_token: Option<String>,
    #[serde(default)]
    raw_claims: serde_json::Map<String, serde_json::Value>,
    exp: i64,
}

const PENDING_LINK_TTL_SECS: i64 = 600;

fn generate_pending_link_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_err() {
        bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    }
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let token_hash = hash_pending_link_token(&token);
    (token, token_hash)
}

fn hash_pending_link_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Outcome returned by `handle_oidc_callback` and `handle_saml_acs`, distinguishing
/// production user logins, self-service links, confirmation prompts, and admin IDP dry runs.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum FederationCallbackOutcome {
    Login(FederationCallbackResult),
    LinkCompleted {
        idp_slug: String,
        return_to: Option<String>,
    },
    PendingLinkConfirmation {
        token: String,
        idp_slug: String,
        idp_display_name: String,
        email: String,
        email_verified: bool,
        has_password: bool,
        has_active_session_for_user: bool,
    },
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
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    federated_identities: Option<Arc<dyn FederatedIdentityRepository>>,
    rbac: Option<Arc<dyn RbacRepository>>,
    authenticators: Option<Arc<dyn AuthenticatorRepository>>,
    secret_hasher: Option<Arc<dyn SecretHasher>>,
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
            federated_identities: None,
            rbac: None,
            authenticators: None,
            secret_hasher: None,
            oidc_client,
            saml_client,
            hooks,
            key_manager: None,
            tokens: None,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_federated_identities(mut self, repo: Arc<dyn FederatedIdentityRepository>) -> Self {
        self.federated_identities = Some(repo);
        self
    }

    #[must_use]
    pub fn with_rbac_repo(mut self, rbac: Arc<dyn RbacRepository>) -> Self {
        self.rbac = Some(rbac);
        self
    }

    #[must_use]
    pub fn with_authenticators(mut self, authenticators: Arc<dyn AuthenticatorRepository>) -> Self {
        self.authenticators = Some(authenticators);
        self
    }

    #[must_use]
    pub fn with_secret_hasher(mut self, hasher: Arc<dyn SecretHasher>) -> Self {
        self.secret_hasher = Some(hasher);
        self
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
            link_user_id: None,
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
        match self
            .finish_oidc_login_from_state(tenant, idp_slug, auth_state, code, None)
            .await?
        {
            FederationCallbackOutcome::Login(res) => Ok(res),
            _ => Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "federated login requires account link confirmation".into(),
            }),
        }
    }

    async fn finish_oidc_login_from_state(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        auth_state: FederationAuthState,
        code: &str,
        active_session_user_id: Option<UserId>,
    ) -> Result<FederationCallbackOutcome, DomainError> {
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
        self.jit_provision_and_login_outcome(
            tenant,
            &idp,
            ident,
            "oidc",
            persist_session,
            &auth_state,
            active_session_user_id,
        )
        .await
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
            link_user_id: None,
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
        match self
            .finish_saml_login_from_state(tenant, idp_slug, auth_state, saml_response_b64, None)
            .await?
        {
            FederationCallbackOutcome::Login(res) => Ok(res),
            _ => Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "federated login requires account link confirmation".into(),
            }),
        }
    }

    async fn finish_saml_login_from_state(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        auth_state: FederationAuthState,
        saml_response_b64: &str,
        active_session_user_id: Option<UserId>,
    ) -> Result<FederationCallbackOutcome, DomainError> {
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
        self.jit_provision_and_login_outcome(
            tenant,
            &idp,
            ident,
            "saml",
            persist_session,
            &auth_state,
            active_session_user_id,
        )
        .await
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
                    link_user_id: None,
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
                    link_user_id: None,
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
        self.handle_oidc_callback_with_session(tenant, idp_slug, input, None)
            .await
    }

    /// Session-aware variant of [`Self::handle_oidc_callback`] supporting self-service account
    /// linking and active-session confirmation prompts.
    pub async fn handle_oidc_callback_with_session(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        input: OidcCallbackInput,
        active_session_user_id: Option<UserId>,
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

        self.finish_oidc_login_from_state(
            tenant,
            idp_slug,
            auth_state,
            code,
            active_session_user_id,
        )
        .await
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
        self.handle_saml_acs_with_session(tenant, idp_slug, relay_state, saml_response_b64, None)
            .await
    }

    /// Session-aware variant of [`Self::handle_saml_acs`] supporting self-service account
    /// linking and active-session confirmation prompts.
    pub async fn handle_saml_acs_with_session(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        relay_state: &str,
        saml_response_b64: &str,
        active_session_user_id: Option<UserId>,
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

        self.finish_saml_login_from_state(
            tenant,
            idp_slug,
            auth_state,
            saml_response_b64,
            active_session_user_id,
        )
        .await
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

    /// Resolves the local `UserId` for an active, non-expired, non-revoked session cookie.
    pub async fn resolve_active_session_user_id(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<Option<UserId>, DomainError> {
        let Some(session) = self.sessions.find_by_id(tenant.id, session_id).await? else {
            return Ok(None);
        };
        if session.revoked_at.is_some() || session.expires_at <= Utc::now() {
            return Ok(None);
        }
        Ok(session.user_id)
    }

    async fn require_active_local_user(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<User, DomainError> {
        let uid = self
            .resolve_active_session_user_id(tenant, session_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active local user session required".into(),
            })?;
        let user = self
            .users
            .find_by_id(tenant.id, uid)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "account is disabled".into(),
            });
        }
        Ok(user)
    }

    async fn store_pending_link(
        &self,
        tenant: &Tenant,
        payload: &PendingFederatedLink,
    ) -> Result<String, DomainError> {
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let (token, token_hash) = generate_pending_link_token();
        let now = Utc::now();
        let payload_json = serde_json::to_value(payload)
            .map_err(|e| DomainError::Internal(format!("serialize pending link: {e}")))?;
        fed_identities
            .save_pending_link(&PendingFederatedLinkRecord {
                token_hash,
                tenant_id: tenant.id,
                user_id: UserId::from_uuid(payload.user_id),
                idp_id: payload.idp_id,
                payload: payload_json,
                expires_at: now + Duration::seconds(PENDING_LINK_TTL_SECS),
                created_at: now,
            })
            .await?;
        Ok(token)
    }

    async fn load_pending_link(
        &self,
        tenant: &Tenant,
        token: &str,
    ) -> Result<PendingFederatedLink, DomainError> {
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let token = token.trim();
        if token.is_empty() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or malformed link confirmation token".into(),
            });
        }
        let token_hash = hash_pending_link_token(token);
        let record = fed_identities
            .get_pending_link(tenant.id, &token_hash)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "link confirmation token is invalid, expired, or already used; please restart sign-in".into(),
            })?;
        let payload: PendingFederatedLink =
            serde_json::from_value(record.payload).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or malformed link confirmation token".into(),
            })?;
        if payload.tenant_id != tenant.id.as_uuid() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "link confirmation token does not belong to this tenant".into(),
            });
        }
        if payload.exp <= Utc::now().timestamp() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "link confirmation token has expired; please restart sign-in".into(),
            });
        }
        Ok(payload)
    }

    /// Returns safe display metadata for a valid pending-link token (used to re-render
    /// the confirmation screen on validation or password errors).
    pub async fn inspect_pending_link(
        &self,
        tenant: &Tenant,
        pending_token: &str,
        active_session_user_id: Option<UserId>,
    ) -> Result<PendingLinkView, DomainError> {
        let pending = self.load_pending_link(tenant, pending_token).await?;
        let user_id = UserId::from_uuid(pending.user_id);
        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "target account no longer exists".into(),
            })?;
        Ok(PendingLinkView {
            idp_slug: pending.idp_slug,
            idp_display_name: pending.idp_display_name,
            email: pending.email,
            email_verified: pending.email_verified,
            has_password: user.password_hash.is_some(),
            has_active_session_for_user: active_session_user_id == Some(user.id),
        })
    }

    /// Confirms a pending federated account link after verifying either the user's active
    /// local session or their local password (with tenant lockout tracking), consumes the
    /// single-use pending-link token, persists the link, syncs IdP groups/roles, and
    /// completes login.
    pub async fn confirm_pending_link(
        &self,
        tenant: &Tenant,
        pending_token: &str,
        password: Option<&SecretString>,
        active_session_user_id: Option<UserId>,
    ) -> Result<FederationCallbackResult, DomainError> {
        let pending = self.load_pending_link(tenant, pending_token).await?;
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let user_id = UserId::from_uuid(pending.user_id);
        let mut user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "target account no longer exists".into(),
            })?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "account is disabled".into(),
            });
        }

        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, &pending.idp_slug)
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!(
                    "identity provider '{}' not found",
                    pending.idp_slug
                ))
            })?;
        if !idp.enabled
            || idp.id != pending.idp_id
            || idp.provisioning_mode != FederationProvisioningMode::JitLinked
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "identity provider is disabled or no longer supports account linking"
                    .into(),
            });
        }

        let used_password = active_session_user_id != Some(user.id);
        if used_password {
            if tenant.settings.lockout_policy.enabled && user.is_locked_at(Utc::now()) {
                if let (Some(pwd), Some(hash), Some(hasher)) = (
                    password,
                    user.password_hash.as_ref(),
                    self.secret_hasher.as_ref(),
                ) {
                    let _ = hasher.verify_secret(pwd, hash).await;
                }
                let tenant_ref =
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Denied,
                    tenant_ref,
                    Some(ActorRef::user(user.id)),
                    AuditDetails::LoginFailure {
                        user_id: Some(user.id),
                        principal_hash: None,
                        reason_code: "account_locked".into(),
                        method: rciam_domain::models::audit::LoginMethod::Password,
                    },
                ));
                return Err(DomainError::Unauthorized {
                    code: "invalid_credentials".into(),
                    description: "invalid credentials".into(),
                    www_authenticate: String::new(),
                });
            }

            let ok = if let (Some(pwd), Some(hash), Some(hasher)) = (
                password,
                user.password_hash.as_ref(),
                self.secret_hasher.as_ref(),
            ) {
                hasher.verify_secret(pwd, hash).await?
            } else {
                false
            };
            if !ok {
                let _ = crate::threat_protection::record_failed_password_attempt(
                    tenant,
                    user.id,
                    self.users.as_ref(),
                    self.audit.as_ref(),
                )
                .await;
                return Err(DomainError::Unauthorized {
                    code: "invalid_credentials".into(),
                    description: "invalid credentials".into(),
                    www_authenticate: String::new(),
                });
            }
            let _ = crate::threat_protection::clear_failed_password_attempts(
                tenant,
                user.id,
                self.users.as_ref(),
            )
            .await;
            user.failed_login_attempts = 0;
            user.last_failed_login_at = None;
            user.locked_until = None;
        }

        // Consume single-use token only after authentication succeeds so password retries work.
        let token_hash = hash_pending_link_token(pending_token.trim());
        let consumed = fed_identities
            .consume_pending_link(tenant.id, &token_hash)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "link confirmation token has already been used or expired; please restart sign-in".into(),
            })?;
        let pending: PendingFederatedLink =
            serde_json::from_value(consumed.payload).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or malformed link confirmation token".into(),
            })?;

        let now = Utc::now();
        if let Some(existing_link) = fed_identities
            .find_by_external_subject(tenant.id, idp.id, &pending.external_subject)
            .await?
        {
            if existing_link.user_id != user.id {
                return Err(DomainError::Conflict(
                    "this external identity is already linked to another account".into(),
                ));
            }
            fed_identities
                .touch_last_login(
                    tenant.id,
                    existing_link.id,
                    now,
                    Some(&pending.email),
                    pending.email_verified,
                )
                .await?;
        } else {
            let link = UserFederatedIdentity {
                id: Uuid::now_v7(),
                tenant_id: tenant.id,
                user_id: user.id,
                idp_id: idp.id,
                idp_slug: Some(idp.slug.clone()),
                idp_display_name: Some(idp.display_name.clone()),
                external_subject: pending.external_subject.clone(),
                email: Some(pending.email.clone()),
                email_verified: pending.email_verified,
                linked_at: now,
                last_login_at: now,
            };
            fed_identities.create(&link).await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                Some(ActorRef::user(user.id)),
                AuditDetails::FederationAccountLinked {
                    idp_id: idp.id,
                    user_id: user.id,
                    external_subject: pending.external_subject.clone(),
                    link_method: "confirmed".into(),
                },
            ));
        }

        let ident = FederatedIdentity {
            subject: pending.external_subject,
            email: EmailAddress::parse(&pending.email).ok(),
            email_verified: pending.email_verified,
            display_name: pending.display_name,
            session_index: pending.upstream_sid,
            raw_id_token: pending.upstream_id_token,
            raw_claims: pending.raw_claims,
        };
        let persist_session = pending.flow_session_id.is_none();
        let session = self
            .complete_linked_login(
                tenant,
                &idp,
                &mut user,
                ident,
                pending.attributes,
                pending.mapped_groups,
                pending.mapped_roles,
                &pending.protocol,
                persist_session,
                false,
            )
            .await?;

        Ok(FederationCallbackResult {
            session,
            return_to: pending.return_to,
            flow_session_id: pending.flow_session_id,
            idp_slug: idp.slug,
            protocol: idp.protocol,
        })
    }

    /// Initiates self-service linking of an upstream `jit_linked` IdP for the authenticated user.
    pub async fn start_self_service_link(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        idp_slug: &str,
    ) -> Result<String, DomainError> {
        let user = self.require_active_local_user(tenant, session_id).await?;
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!("identity provider '{idp_slug}' not found"))
            })?;
        if !idp.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "identity provider is disabled".into(),
            });
        }
        if idp.provisioning_mode != FederationProvisioningMode::JitLinked {
            return Err(DomainError::Validation(
                "identity provider does not use jit_linked provisioning mode".into(),
            ));
        }

        let return_to = Some(format!(
            "/t/{}/account/security?linked={}",
            tenant.slug, idp.slug
        ));
        let now = Utc::now();
        match idp.protocol {
            FederationProtocol::Oidc => {
                let cfg = idp
                    .oidc
                    .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;
                let state = self.new_state_value();
                let nonce = Uuid::new_v4().simple().to_string();
                self.save_state(&FederationAuthState {
                    state: state.clone(),
                    tenant_id: tenant.id,
                    idp_slug: idp.slug.clone(),
                    nonce: Some(nonce.clone()),
                    code_verifier: None,
                    return_to,
                    flow_session_id: None,
                    dry_run_id: None,
                    link_user_id: Some(user.id),
                    expires_at: now + Duration::minutes(10),
                    created_at: now,
                })
                .await?;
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
                Ok(url.into())
            }
            FederationProtocol::Saml2 => {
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
                self.save_state(&FederationAuthState {
                    state: relay_state,
                    tenant_id: tenant.id,
                    idp_slug: idp.slug,
                    nonce: authn_info.request_id,
                    code_verifier: None,
                    return_to,
                    flow_session_id: None,
                    dry_run_id: None,
                    link_user_id: Some(user.id),
                    expires_at: now + Duration::minutes(10),
                    created_at: now,
                })
                .await?;
                Ok(authn_info.redirect_url)
            }
        }
    }

    /// Lists linked federated identities and available `jit_linked` IdPs for the current user.
    pub async fn list_self_service_identities(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<SelfServiceIdentitiesSummary, DomainError> {
        let user = self.require_active_local_user(tenant, session_id).await?;
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let linked = fed_identities.list_for_user(tenant.id, user.id).await?;
        let idps = self.repo.list_idps(tenant.id).await?;
        let available_idps = idps
            .into_iter()
            .filter(|i| i.enabled && i.provisioning_mode == FederationProvisioningMode::JitLinked)
            .map(|i| LinkableIdpSummary {
                already_linked: linked.iter().any(|l| l.idp_id == i.id),
                slug: i.slug,
                display_name: i.display_name,
                protocol: i.protocol,
            })
            .collect();
        let active_passkeys = match self.authenticators.as_ref() {
            Some(repo) => {
                repo.count_active_by_kind(tenant.id, user.id, AuthenticatorKind::Passkey)
                    .await?
            }
            None => 0,
        };
        let can_unlink_last =
            user.password_hash.is_some() || active_passkeys > 0 || linked.len() > 1;
        Ok(SelfServiceIdentitiesSummary {
            linked,
            available_idps,
            can_unlink_last,
        })
    }

    /// Unlinks a federated identity for the authenticated user, enforcing last-auth-method
    /// protection and revoking IdP-synced group and role provenance grants.
    pub async fn unlink_self_service_identity(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        identity_id: Uuid,
    ) -> Result<UserFederatedIdentity, DomainError> {
        let user = self.require_active_local_user(tenant, session_id).await?;
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;

        let removed = match fed_identities
            .delete_for_user_if_allowed(tenant.id, user.id, identity_id)
            .await?
        {
            UnlinkIdentityOutcome::Deleted(removed) => removed,
            UnlinkIdentityOutcome::NotFound => {
                return Err(DomainError::NotFound("federated identity not found".into()));
            }
            UnlinkIdentityOutcome::LastAuthMethod => {
                return Err(DomainError::Validation(
                    "Cannot unlink your last sign-in method. Set a password or add a passkey first."
                        .into(),
                ));
            }
        };

        let _ = self
            .users
            .sync_idp_groups(tenant.id, user.id, removed.idp_id, &[])
            .await?;
        if let Some(rbac) = self.rbac.as_ref() {
            rbac.sync_idp_roles(tenant.id, user.id, removed.idp_id, &[])
                .await?;
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::FederationAccountUnlinked {
                idp_id: removed.idp_id,
                user_id: user.id,
                external_subject: removed.external_subject.clone(),
                unlinked_by: "self_service".into(),
            },
        ));
        Ok(removed)
    }

    /// Admin endpoint helper: lists all federated identities linked to `user_id`.
    pub async fn admin_list_user_identities(
        &self,
        tenant: &Tenant,
        user_id: UserId,
    ) -> Result<Vec<UserFederatedIdentity>, DomainError> {
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let exists = self.users.find_by_id(tenant.id, user_id).await?.is_some();
        if !exists {
            return Err(DomainError::NotFound(format!("user {user_id} not found")));
        }
        fed_identities.list_for_user(tenant.id, user_id).await
    }

    /// Admin endpoint helper: unlinks a federated identity from `user_id` and revokes
    /// IdP-synced group and role provenance grants.
    pub async fn admin_unlink_user_identity(
        &self,
        tenant: &Tenant,
        user_id: UserId,
        identity_id: Uuid,
        actor: ActorRef,
    ) -> Result<(), DomainError> {
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let exists = self.users.find_by_id(tenant.id, user_id).await?.is_some();
        if !exists {
            return Err(DomainError::NotFound(format!("user {user_id} not found")));
        }
        let removed = fed_identities
            .delete_by_id(tenant.id, user_id, identity_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("federated identity not found".into()))?;

        let _ = self
            .users
            .sync_idp_groups(tenant.id, user_id, removed.idp_id, &[])
            .await?;
        if let Some(rbac) = self.rbac.as_ref() {
            rbac.sync_idp_roles(tenant.id, user_id, removed.idp_id, &[])
                .await?;
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(actor),
            AuditDetails::FederationAccountUnlinked {
                idp_id: removed.idp_id,
                user_id,
                external_subject: removed.external_subject,
                unlinked_by: "admin".into(),
            },
        ));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn jit_provision_and_login_outcome(
        &self,
        tenant: &Tenant,
        idp: &IdentityProvider,
        ident: FederatedIdentity,
        amr_protocol: &str,
        persist_session: bool,
        auth_state: &FederationAuthState,
        active_session_user_id: Option<UserId>,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        if let Some(target_user_id) = auth_state.link_user_id {
            if active_session_user_id != Some(target_user_id) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "session mismatch during account linking; please try again from Account Security"
                        .into(),
                });
            }
            if idp.provisioning_mode != FederationProvisioningMode::JitLinked {
                return Err(DomainError::Validation(
                    "identity provider does not use jit_linked provisioning mode".into(),
                ));
            }
            let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
                DomainError::Internal("federated identity repository unavailable".into())
            })?;
            let mut user = self
                .users
                .find_by_id(tenant.id, target_user_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("user not found".into()))?;
            if !user.enabled {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "account is disabled".into(),
                });
            }
            let now = Utc::now();
            let mut mapped_attributes = serde_json::Map::new();
            apply_attribute_mapping(
                &idp.attribute_mapping,
                &ident.raw_claims,
                &mut mapped_attributes,
            );
            let (mapped_groups, mapped_roles) = idp.rbac_mapping.derive(&ident.raw_claims);
            let email_opt = ident.email.as_ref().map(|e| e.as_str().to_owned());

            if let Some(existing_link) = fed_identities
                .find_by_external_subject(tenant.id, idp.id, &ident.subject)
                .await?
            {
                if existing_link.user_id != target_user_id {
                    return Err(DomainError::Conflict(
                        "this external identity is already linked to another account".into(),
                    ));
                }
                fed_identities
                    .touch_last_login(
                        tenant.id,
                        existing_link.id,
                        now,
                        email_opt.as_deref(),
                        ident.email_verified,
                    )
                    .await?;
            } else {
                let link = UserFederatedIdentity {
                    id: Uuid::now_v7(),
                    tenant_id: tenant.id,
                    user_id: target_user_id,
                    idp_id: idp.id,
                    idp_slug: Some(idp.slug.clone()),
                    idp_display_name: Some(idp.display_name.clone()),
                    external_subject: ident.subject.clone(),
                    email: email_opt,
                    email_verified: ident.email_verified,
                    linked_at: now,
                    last_login_at: now,
                };
                fed_identities.create(&link).await?;
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    Some(ActorRef::user(target_user_id)),
                    AuditDetails::FederationAccountLinked {
                        idp_id: idp.id,
                        user_id: target_user_id,
                        external_subject: ident.subject,
                        link_method: "self_service".into(),
                    },
                ));
            }
            let mut attrs_changed = false;
            for (k, v) in mapped_attributes {
                if user.attributes.get(&k) != Some(&v) {
                    user.attributes.insert(k, v);
                    attrs_changed = true;
                }
            }
            if attrs_changed {
                user.updated_at = now;
                self.users.update_user(&user).await?;
            }
            let _ = self
                .users
                .sync_idp_groups(tenant.id, target_user_id, idp.id, &mapped_groups)
                .await?;
            if let Some(rbac) = self.rbac.as_ref() {
                rbac.sync_idp_roles(tenant.id, target_user_id, idp.id, &mapped_roles)
                    .await?;
            }
            return Ok(FederationCallbackOutcome::LinkCompleted {
                idp_slug: idp.slug.clone(),
                return_to: auth_state.return_to.clone(),
            });
        }

        if idp.provisioning_mode == FederationProvisioningMode::Transient {
            let session = self
                .jit_provision_and_login(tenant, idp, ident, amr_protocol, persist_session)
                .await?;
            return Ok(FederationCallbackOutcome::Login(FederationCallbackResult {
                session,
                return_to: auth_state.return_to.clone(),
                flow_session_id: auth_state.flow_session_id,
                idp_slug: idp.slug.clone(),
                protocol: idp.protocol,
            }));
        }

        // Mode B: jit_linked persistent account linking.
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let now = Utc::now();
        let mut mapped_attributes = serde_json::Map::new();
        apply_attribute_mapping(
            &idp.attribute_mapping,
            &ident.raw_claims,
            &mut mapped_attributes,
        );
        let (mapped_groups, mapped_roles) = idp.rbac_mapping.derive(&ident.raw_claims);
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));

        // 1. Existing persistent link lookup.
        if let Some(existing_link) = fed_identities
            .find_by_external_subject(tenant.id, idp.id, &ident.subject)
            .await?
        {
            let mut user = self
                .users
                .find_by_id(tenant.id, existing_link.user_id)
                .await?
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "linked account no longer exists".into(),
                })?;
            if !user.enabled {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "account is disabled".into(),
                });
            }
            let email_opt = ident.email.as_ref().map(|e| e.as_str().to_owned());
            fed_identities
                .touch_last_login(
                    tenant.id,
                    existing_link.id,
                    now,
                    email_opt.as_deref(),
                    ident.email_verified,
                )
                .await?;
            let session = self
                .complete_linked_login(
                    tenant,
                    idp,
                    &mut user,
                    ident,
                    mapped_attributes,
                    mapped_groups,
                    mapped_roles,
                    amr_protocol,
                    persist_session,
                    false,
                )
                .await?;
            return Ok(FederationCallbackOutcome::Login(FederationCallbackResult {
                session,
                return_to: auth_state.return_to.clone(),
                flow_session_id: auth_state.flow_session_id,
                idp_slug: idp.slug.clone(),
                protocol: idp.protocol,
            }));
        }

        // 2. No existing link — check email conflict against local users.
        if let Some(email) = ident.email.clone()
            && let Some(existing_user) = self.users.find_by_email(tenant.id, &email).await?
        {
            return self
                .resolve_email_conflict_outcome(
                    tenant,
                    idp,
                    existing_user,
                    ident,
                    email,
                    mapped_attributes,
                    mapped_groups,
                    mapped_roles,
                    amr_protocol,
                    persist_session,
                    auth_state,
                    active_session_user_id,
                )
                .await;
        }

        // 3. No link and no email match — atomically JIT-provision local user + link row.
        let email = match ident.email.clone() {
            Some(e) => e,
            None => EmailAddress::parse(format!(
                "{}@{}.federated.local",
                ident
                    .subject
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
                idp.slug
            ))?,
        };
        let mut new_user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: email.clone(),
            email_verified: ident.email_verified,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: ident.display_name.clone(),
            password_hash: None,
            attributes: mapped_attributes.clone(),
            tags: idp.tags.clone(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let link = UserFederatedIdentity {
            id: Uuid::now_v7(),
            tenant_id: tenant.id,
            user_id: new_user.id,
            idp_id: idp.id,
            idp_slug: Some(idp.slug.clone()),
            idp_display_name: Some(idp.display_name.clone()),
            external_subject: ident.subject.clone(),
            email: Some(email.as_str().to_owned()),
            email_verified: ident.email_verified,
            linked_at: now,
            last_login_at: now,
        };
        match fed_identities
            .provision_user_and_link(&new_user, &link)
            .await?
        {
            ProvisionUserAndLinkResult::Created => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref,
                    Some(ActorRef::user(new_user.id)),
                    AuditDetails::FederationAccountLinked {
                        idp_id: idp.id,
                        user_id: new_user.id,
                        external_subject: ident.subject.clone(),
                        link_method: "jit".into(),
                    },
                ));

                let session = self
                    .complete_linked_login(
                        tenant,
                        idp,
                        &mut new_user,
                        ident,
                        serde_json::Map::new(),
                        mapped_groups,
                        mapped_roles,
                        amr_protocol,
                        persist_session,
                        true,
                    )
                    .await?;
                Ok(FederationCallbackOutcome::Login(FederationCallbackResult {
                    session,
                    return_to: auth_state.return_to.clone(),
                    flow_session_id: auth_state.flow_session_id,
                    idp_slug: idp.slug.clone(),
                    protocol: idp.protocol,
                }))
            }
            ProvisionUserAndLinkResult::EmailConflict => {
                let existing_user = self
                    .users
                    .find_by_email(tenant.id, &email)
                    .await?
                    .ok_or_else(|| {
                        DomainError::Conflict(
                            "account conflict while provisioning user; please retry sign-in".into(),
                        )
                    })?;
                self.resolve_email_conflict_outcome(
                    tenant,
                    idp,
                    existing_user,
                    ident,
                    email,
                    mapped_attributes,
                    mapped_groups,
                    mapped_roles,
                    amr_protocol,
                    persist_session,
                    auth_state,
                    active_session_user_id,
                )
                .await
            }
            ProvisionUserAndLinkResult::IdentityConflict => {
                let existing_link = fed_identities
                    .find_by_external_subject(tenant.id, idp.id, &ident.subject)
                    .await?
                    .ok_or_else(|| {
                        DomainError::Conflict(
                            "federated identity conflict; please retry sign-in".into(),
                        )
                    })?;
                let mut user = self
                    .users
                    .find_by_id(tenant.id, existing_link.user_id)
                    .await?
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "linked account no longer exists".into(),
                    })?;
                if !user.enabled {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "account is disabled".into(),
                    });
                }
                let email_opt = ident.email.as_ref().map(|e| e.as_str().to_owned());
                fed_identities
                    .touch_last_login(
                        tenant.id,
                        existing_link.id,
                        now,
                        email_opt.as_deref(),
                        ident.email_verified,
                    )
                    .await?;
                let session = self
                    .complete_linked_login(
                        tenant,
                        idp,
                        &mut user,
                        ident,
                        mapped_attributes,
                        mapped_groups,
                        mapped_roles,
                        amr_protocol,
                        persist_session,
                        false,
                    )
                    .await?;
                Ok(FederationCallbackOutcome::Login(FederationCallbackResult {
                    session,
                    return_to: auth_state.return_to.clone(),
                    flow_session_id: auth_state.flow_session_id,
                    idp_slug: idp.slug.clone(),
                    protocol: idp.protocol,
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_email_conflict_outcome(
        &self,
        tenant: &Tenant,
        idp: &IdentityProvider,
        mut existing_user: User,
        ident: FederatedIdentity,
        email: EmailAddress,
        mapped_attributes: serde_json::Map<String, serde_json::Value>,
        mapped_groups: Vec<String>,
        mapped_roles: Vec<String>,
        amr_protocol: &str,
        persist_session: bool,
        auth_state: &FederationAuthState,
        active_session_user_id: Option<UserId>,
    ) -> Result<FederationCallbackOutcome, DomainError> {
        let fed_identities = self.federated_identities.as_ref().ok_or_else(|| {
            DomainError::Internal("federated identity repository unavailable".into())
        })?;
        let now = Utc::now();
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        match idp.email_linking_policy {
            EmailLinkingPolicy::AutoLinkVerifiedEmail => {
                // HARD SECURITY INVARIANT: never auto-link unless BOTH sides verified email.
                if !ident.email_verified || !existing_user.email_verified {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        tenant_ref,
                        Some(ActorRef::user(existing_user.id)),
                        AuditDetails::FederationFailure {
                            idp_id: idp.id,
                            protocol: amr_protocol.to_owned(),
                            reason_code: "unverified_email_link_rejected".into(),
                        },
                    ));
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "Automatic account linking requires a verified email address on both your existing account and the identity provider. Please sign in to your existing account and link this provider from Account Security.".into(),
                    });
                }
                if !existing_user.enabled {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "account is disabled".into(),
                    });
                }
                let link = UserFederatedIdentity {
                    id: Uuid::now_v7(),
                    tenant_id: tenant.id,
                    user_id: existing_user.id,
                    idp_id: idp.id,
                    idp_slug: Some(idp.slug.clone()),
                    idp_display_name: Some(idp.display_name.clone()),
                    external_subject: ident.subject.clone(),
                    email: Some(email.as_str().to_owned()),
                    email_verified: true,
                    linked_at: now,
                    last_login_at: now,
                };
                fed_identities.create(&link).await?;
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref,
                    Some(ActorRef::user(existing_user.id)),
                    AuditDetails::FederationAccountLinked {
                        idp_id: idp.id,
                        user_id: existing_user.id,
                        external_subject: ident.subject.clone(),
                        link_method: "auto_verified_email".into(),
                    },
                ));
                let session = self
                    .complete_linked_login(
                        tenant,
                        idp,
                        &mut existing_user,
                        ident,
                        mapped_attributes,
                        mapped_groups,
                        mapped_roles,
                        amr_protocol,
                        persist_session,
                        false,
                    )
                    .await?;
                Ok(FederationCallbackOutcome::Login(FederationCallbackResult {
                    session,
                    return_to: auth_state.return_to.clone(),
                    flow_session_id: auth_state.flow_session_id,
                    idp_slug: idp.slug.clone(),
                    protocol: idp.protocol,
                }))
            }
            EmailLinkingPolicy::RejectConflict => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Denied,
                    tenant_ref,
                    Some(ActorRef::user(existing_user.id)),
                    AuditDetails::FederationFailure {
                        idp_id: idp.id,
                        protocol: amr_protocol.to_owned(),
                        reason_code: "email_link_conflict".into(),
                    },
                ));
                Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "An account with this email already exists. Please sign in with your existing method and link this identity provider from Account Security.".into(),
                })
            }
            EmailLinkingPolicy::RequireConfirmation => {
                let pending = PendingFederatedLink {
                    tenant_id: tenant.id.as_uuid(),
                    user_id: existing_user.id.as_uuid(),
                    idp_id: idp.id,
                    idp_slug: idp.slug.clone(),
                    idp_display_name: idp.display_name.clone(),
                    protocol: amr_protocol.to_owned(),
                    external_subject: ident.subject.clone(),
                    email: email.as_str().to_owned(),
                    email_verified: ident.email_verified,
                    display_name: ident.display_name.clone(),
                    attributes: mapped_attributes,
                    mapped_groups,
                    mapped_roles,
                    return_to: auth_state.return_to.clone(),
                    flow_session_id: auth_state.flow_session_id,
                    upstream_sid: ident.session_index.clone(),
                    upstream_id_token: ident.raw_id_token.clone(),
                    raw_claims: ident.raw_claims,
                    exp: (now + Duration::seconds(PENDING_LINK_TTL_SECS)).timestamp(),
                };
                let token = self.store_pending_link(tenant, &pending).await?;
                Ok(FederationCallbackOutcome::PendingLinkConfirmation {
                    token,
                    idp_slug: idp.slug.clone(),
                    idp_display_name: idp.display_name.clone(),
                    email: email.as_str().to_owned(),
                    email_verified: ident.email_verified,
                    has_password: existing_user.password_hash.is_some(),
                    has_active_session_for_user: active_session_user_id == Some(existing_user.id),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_linked_login(
        &self,
        tenant: &Tenant,
        idp: &IdentityProvider,
        user: &mut User,
        ident: FederatedIdentity,
        mapped_attributes: serde_json::Map<String, serde_json::Value>,
        mapped_groups: Vec<String>,
        mapped_roles: Vec<String>,
        amr_protocol: &str,
        persist_session: bool,
        jit_provisioned: bool,
    ) -> Result<Session, DomainError> {
        let mut changed = false;
        for (k, v) in mapped_attributes {
            if user.attributes.get(&k) != Some(&v) {
                user.attributes.insert(k, v);
                changed = true;
            }
        }
        if let Some(ref dn) = ident.display_name
            && user.display_name.as_deref() != Some(dn.as_str())
        {
            user.display_name = Some(dn.clone());
            changed = true;
        }
        if changed {
            user.updated_at = Utc::now();
            self.users.update_user(user).await?;
        }

        let mut ctx = HookPipeline::build_context(
            tenant,
            HookStage::PostAuth,
            "",
            None,
            vec![],
            Some(user),
            mapped_groups,
        );
        ctx.roles = mapped_roles;
        ctx.upstream_claims = Some(ident.raw_claims);
        let hook_out = self
            .hooks
            .run_if_configured(tenant, HookStage::PostAuth, ctx)
            .await?;

        if let Some(u) = hook_out.user {
            let mut hook_changed = false;
            if user.attributes != u.attributes {
                user.attributes = u.attributes;
                hook_changed = true;
            }
            if user.display_name != u.display_name {
                user.display_name = u.display_name;
                hook_changed = true;
            }
            if hook_changed {
                user.updated_at = Utc::now();
                self.users.update_user(user).await?;
            }
        }

        let _ = self
            .users
            .sync_idp_groups(tenant.id, user.id, idp.id, &hook_out.groups)
            .await?;
        if let Some(rbac) = self.rbac.as_ref() {
            rbac.sync_idp_roles(tenant.id, user.id, idp.id, &hook_out.roles)
                .await?;
        }

        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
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
            provisioning_mode: Default::default(),
            email_linking_policy: Default::default(),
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
            provisioning_mode: Default::default(),
            email_linking_policy: Default::default(),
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
                link_user_id: None,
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

    #[derive(Default)]
    struct MemFedIdentities {
        links: std::sync::Mutex<Vec<UserFederatedIdentity>>,
        pending: std::sync::Mutex<Vec<PendingFederatedLinkRecord>>,
        users: std::sync::Mutex<Option<Arc<MemLinkingUsers>>>,
        passkey_count: std::sync::atomic::AtomicU32,
        force_email_conflict: std::sync::atomic::AtomicBool,
    }

    impl MemFedIdentities {
        fn lock_links(&self) -> std::sync::MutexGuard<'_, Vec<UserFederatedIdentity>> {
            self.links.lock().unwrap()
        }
    }

    #[async_trait::async_trait]
    impl FederatedIdentityRepository for MemFedIdentities {
        async fn find_by_external_subject(
            &self,
            tenant_id: TenantId,
            idp_id: Uuid,
            external_subject: &str,
        ) -> Result<Option<UserFederatedIdentity>, DomainError> {
            Ok(self
                .lock_links()
                .iter()
                .find(|l| {
                    l.tenant_id == tenant_id
                        && l.idp_id == idp_id
                        && l.external_subject == external_subject
                })
                .cloned())
        }

        async fn list_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Vec<UserFederatedIdentity>, DomainError> {
            Ok(self
                .lock_links()
                .iter()
                .filter(|l| l.tenant_id == tenant_id && l.user_id == user_id)
                .cloned()
                .collect())
        }

        async fn count_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<i64, DomainError> {
            Ok(self
                .lock_links()
                .iter()
                .filter(|l| l.tenant_id == tenant_id && l.user_id == user_id)
                .count() as i64)
        }

        async fn create(&self, link: &UserFederatedIdentity) -> Result<(), DomainError> {
            let mut guard = self.lock_links();
            if guard.iter().any(|l| {
                l.tenant_id == link.tenant_id
                    && l.idp_id == link.idp_id
                    && l.external_subject == link.external_subject
            }) {
                return Err(DomainError::Conflict(
                    "this external identity is already linked to an account".into(),
                ));
            }
            guard.push(link.clone());
            Ok(())
        }

        async fn touch_last_login(
            &self,
            tenant_id: TenantId,
            id: Uuid,
            last_login_at: chrono::DateTime<Utc>,
            email: Option<&str>,
            email_verified: bool,
        ) -> Result<(), DomainError> {
            if let Some(l) = self
                .lock_links()
                .iter_mut()
                .find(|l| l.tenant_id == tenant_id && l.id == id)
            {
                l.last_login_at = last_login_at;
                if let Some(e) = email {
                    l.email = Some(e.to_owned());
                    l.email_verified = email_verified;
                }
            }
            Ok(())
        }

        async fn delete_by_id(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            id: Uuid,
        ) -> Result<Option<UserFederatedIdentity>, DomainError> {
            let mut guard = self.lock_links();
            if let Some(pos) = guard
                .iter()
                .position(|l| l.tenant_id == tenant_id && l.user_id == user_id && l.id == id)
            {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }

        async fn provision_user_and_link(
            &self,
            user: &User,
            link: &UserFederatedIdentity,
        ) -> Result<ProvisionUserAndLinkResult, DomainError> {
            if self
                .force_email_conflict
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(ProvisionUserAndLinkResult::EmailConflict);
            }
            let users_opt = self.users.lock().unwrap().clone();
            if let Some(users) = &users_opt {
                let mut u_guard = users.users.lock().unwrap();
                if u_guard.iter().any(|u| {
                    u.tenant_id == user.tenant_id && u.email.as_str() == user.email.as_str()
                }) {
                    return Ok(ProvisionUserAndLinkResult::EmailConflict);
                }
                let mut l_guard = self.lock_links();
                if l_guard.iter().any(|l| {
                    l.tenant_id == link.tenant_id
                        && l.idp_id == link.idp_id
                        && l.external_subject == link.external_subject
                }) {
                    return Ok(ProvisionUserAndLinkResult::IdentityConflict);
                }
                u_guard.push(user.clone());
                l_guard.push(link.clone());
                return Ok(ProvisionUserAndLinkResult::Created);
            }
            let mut l_guard = self.lock_links();
            if l_guard.iter().any(|l| {
                l.tenant_id == link.tenant_id
                    && l.idp_id == link.idp_id
                    && l.external_subject == link.external_subject
            }) {
                return Ok(ProvisionUserAndLinkResult::IdentityConflict);
            }
            l_guard.push(link.clone());
            Ok(ProvisionUserAndLinkResult::Created)
        }

        async fn delete_for_user_if_allowed(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            id: Uuid,
        ) -> Result<UnlinkIdentityOutcome, DomainError> {
            let users_opt = self.users.lock().unwrap().clone();
            let has_password = if let Some(users) = &users_opt {
                let Some(u) = users
                    .users
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|u| u.tenant_id == tenant_id && u.id == user_id)
                    .cloned()
                else {
                    return Ok(UnlinkIdentityOutcome::NotFound);
                };
                u.password_hash.is_some()
            } else {
                true
            };

            let mut guard = self.lock_links();
            let Some(pos) = guard
                .iter()
                .position(|l| l.tenant_id == tenant_id && l.user_id == user_id && l.id == id)
            else {
                return Ok(UnlinkIdentityOutcome::NotFound);
            };
            let active_passkeys = self.passkey_count.load(std::sync::atomic::Ordering::SeqCst);
            let linked_count = guard
                .iter()
                .filter(|l| l.tenant_id == tenant_id && l.user_id == user_id)
                .count();
            if !has_password && active_passkeys == 0 && linked_count <= 1 {
                return Ok(UnlinkIdentityOutcome::LastAuthMethod);
            }
            Ok(UnlinkIdentityOutcome::Deleted(guard.remove(pos)))
        }

        async fn save_pending_link(
            &self,
            record: &PendingFederatedLinkRecord,
        ) -> Result<(), DomainError> {
            self.pending.lock().unwrap().push(record.clone());
            Ok(())
        }

        async fn get_pending_link(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<PendingFederatedLinkRecord>, DomainError> {
            let now = Utc::now();
            Ok(self
                .pending
                .lock()
                .unwrap()
                .iter()
                .find(|r| {
                    r.tenant_id == tenant_id && r.token_hash == token_hash && r.expires_at > now
                })
                .cloned())
        }

        async fn consume_pending_link(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<PendingFederatedLinkRecord>, DomainError> {
            let now = Utc::now();
            let mut guard = self.pending.lock().unwrap();
            if let Some(pos) = guard.iter().position(|r| {
                r.tenant_id == tenant_id && r.token_hash == token_hash && r.expires_at > now
            }) {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
    }

    #[derive(Default)]
    struct MemLinkingUsers {
        users: std::sync::Mutex<Vec<User>>,
        idp_groups: std::sync::Mutex<std::collections::HashMap<(UserId, Uuid), Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl UserRepository for MemLinkingUsers {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.id == id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            tenant_id: TenantId,
            email: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.email.as_str() == email.as_str())
                .cloned())
        }
        async fn find_by_username(
            &self,
            _t: TenantId,
            _u: &str,
        ) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn find_by_external_id(
            &self,
            _t: TenantId,
            _s: Uuid,
            _e: &str,
        ) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .filter(|u| u.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            let mut guard = self.users.lock().unwrap();
            if let Some(pos) = guard.iter().position(|u| u.id == user.id) {
                guard[pos] = user.clone();
            } else {
                guard.push(user.clone());
            }
            Ok(())
        }
        async fn update_user(&self, user: &User) -> Result<(), DomainError> {
            let mut guard = self.users.lock().unwrap();
            if let Some(pos) = guard.iter().position(|u| u.id == user.id) {
                guard[pos] = user.clone();
            }
            Ok(())
        }
        async fn update_password(
            &self,
            _t: TenantId,
            _u: UserId,
            _p: SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(&self, _t: TenantId, _u: UserId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups_for_user(
            &self,
            _t: TenantId,
            _u: UserId,
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn list_groups_for_users(
            &self,
            _t: TenantId,
            _u: &[UserId],
        ) -> Result<
            std::collections::HashMap<UserId, Vec<rciam_domain::models::user::Group>>,
            DomainError,
        > {
            Ok(std::collections::HashMap::new())
        }
        async fn list_groups(
            &self,
            _t: TenantId,
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn count_group_members(
            &self,
            _t: TenantId,
        ) -> Result<std::collections::HashMap<rciam_domain::values::ids::GroupId, usize>, DomainError>
        {
            Ok(std::collections::HashMap::new())
        }
        async fn upsert_group(
            &self,
            _g: &rciam_domain::models::user::Group,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_user_groups(
            &self,
            _t: TenantId,
            _u: UserId,
            _g: &[rciam_domain::values::ids::GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_group_members(
            &self,
            _t: TenantId,
            _g: rciam_domain::values::ids::GroupId,
            _u: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn record_failed_login(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            policy: &rciam_domain::models::tenant::LockoutPolicy,
            now: chrono::DateTime<Utc>,
        ) -> Result<rciam_domain::models::user::FailedLoginResult, DomainError> {
            let mut guard = self.users.lock().unwrap();
            let Some(u) = guard
                .iter_mut()
                .find(|u| u.tenant_id == tenant_id && u.id == user_id)
            else {
                return Ok(rciam_domain::models::user::FailedLoginResult {
                    failed_login_attempts: 0,
                    locked_until: None,
                    newly_locked: false,
                });
            };
            u.failed_login_attempts += 1;
            u.last_failed_login_at = Some(now);
            let mut newly_locked = false;
            if policy.enabled && u.failed_login_attempts >= policy.max_failed_attempts {
                u.locked_until = Some(
                    now + Duration::seconds(i64::try_from(policy.base_lockout_secs).unwrap_or(300)),
                );
                newly_locked = true;
            }
            Ok(rciam_domain::models::user::FailedLoginResult {
                failed_login_attempts: u.failed_login_attempts,
                locked_until: u.locked_until,
                newly_locked,
            })
        }
        async fn reset_failed_logins(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            let mut guard = self.users.lock().unwrap();
            if let Some(u) = guard
                .iter_mut()
                .find(|u| u.tenant_id == tenant_id && u.id == user_id)
            {
                u.failed_login_attempts = 0;
                u.last_failed_login_at = None;
                u.locked_until = None;
            }
            Ok(())
        }
        async fn sync_idp_groups(
            &self,
            _tenant_id: TenantId,
            user_id: UserId,
            idp_id: Uuid,
            group_names: &[String],
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            self.idp_groups
                .lock()
                .unwrap()
                .insert((user_id, idp_id), group_names.to_vec());
            Ok(Vec::new())
        }
    }

    #[derive(Default)]
    struct MemLinkingSessions(std::sync::Mutex<Vec<Session>>);

    #[async_trait::async_trait]
    impl SessionRepository for MemLinkingSessions {
        async fn create(&self, session: &Session) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(session.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            tenant_id: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id && s.revoked_at.is_none())
                .cloned())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id)
                .cloned())
        }
        async fn list_active_for_tenant(&self, _t: TenantId) -> Result<Vec<Session>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_active_by_upstream(
            &self,
            _t: TenantId,
            _idp: &str,
            _sid: Option<&str>,
            _sub: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            Ok(Vec::new())
        }
        async fn touch_activity(
            &self,
            _t: TenantId,
            _id: SessionId,
            _at: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn extend(
            &self,
            _t: TenantId,
            _id: SessionId,
            _new_exp: chrono::DateTime<Utc>,
            _at: chrono::DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn revoke(&self, _t: TenantId, _id: SessionId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubHasher;

    #[async_trait::async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, s: &SecretString) -> Result<SecretString, DomainError> {
            use secrecy::ExposeSecret;
            Ok(SecretString::from(format!("hash:{}", s.expose_secret())))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            use secrecy::ExposeSecret;
            Ok(format!("hash:{}", secret.expose_secret()) == hash.expose_secret())
        }
    }

    struct StubAuths(u32);

    #[async_trait::async_trait]
    impl AuthenticatorRepository for StubAuths {
        async fn create(
            &self,
            _a: &rciam_domain::models::mfa::Authenticator,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_by_id(
            &self,
            _t: TenantId,
            _id: Uuid,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn list_for_user(
            &self,
            _t: TenantId,
            _u: UserId,
        ) -> Result<Vec<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(Vec::new())
        }
        async fn count_active_by_kind(
            &self,
            _t: TenantId,
            _u: UserId,
            kind: AuthenticatorKind,
        ) -> Result<u32, DomainError> {
            Ok(if kind == AuthenticatorKind::Passkey {
                self.0
            } else {
                0
            })
        }
        async fn rename(
            &self,
            _t: TenantId,
            _id: Uuid,
            _n: &str,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn update_status(
            &self,
            _t: TenantId,
            _id: Uuid,
            _s: rciam_domain::models::mfa::AuthenticatorStatus,
            _a: &str,
            _r: Option<&str>,
            _now: chrono::DateTime<Utc>,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn touch_last_used(
            &self,
            _t: TenantId,
            _id: Uuid,
            _now: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_webauthn_credential(
            &self,
            _c: &rciam_domain::models::mfa::WebAuthnCredential,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_webauthn_by_credential_id(
            &self,
            _t: TenantId,
            _rp: &str,
            _cid: &[u8],
        ) -> Result<Option<rciam_domain::models::mfa::WebAuthnCredential>, DomainError> {
            Ok(None)
        }
        async fn list_webauthn_for_user(
            &self,
            _t: TenantId,
            _u: UserId,
        ) -> Result<Vec<rciam_domain::models::mfa::WebAuthnCredential>, DomainError> {
            Ok(Vec::new())
        }
        async fn update_webauthn_counter_and_backup(
            &self,
            _t: TenantId,
            _id: Uuid,
            _sc: i64,
            _bs: bool,
            _json: &serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct MemLinkingRbac(std::sync::Mutex<Vec<(UserId, Uuid, Vec<String>)>>);

    #[async_trait::async_trait]
    impl RbacRepository for MemLinkingRbac {
        async fn list_roles(
            &self,
            _t: TenantId,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_role(
            &self,
            _t: TenantId,
            _id: Uuid,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn find_role_by_name(
            &self,
            _t: TenantId,
            _c: Option<&str>,
            _n: &str,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn count_roles(&self, _t: TenantId) -> Result<i64, DomainError> {
            Ok(0)
        }
        async fn create_role(
            &self,
            r: &rciam_domain::models::rbac::Role,
        ) -> Result<rciam_domain::models::rbac::Role, DomainError> {
            Ok(r.clone())
        }
        async fn update_role(
            &self,
            _r: &rciam_domain::models::rbac::Role,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn delete_role(&self, _t: TenantId, _id: Uuid) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn list_permissions(
            &self,
            _t: TenantId,
            _r: Option<Uuid>,
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_permission(
            &self,
            _t: TenantId,
            _id: Uuid,
        ) -> Result<Option<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(None)
        }
        async fn count_permissions(&self, _t: TenantId) -> Result<i64, DomainError> {
            Ok(0)
        }
        async fn create_permission(
            &self,
            p: &rciam_domain::models::rbac::Permission,
        ) -> Result<rciam_domain::models::rbac::Permission, DomainError> {
            Ok(p.clone())
        }
        async fn delete_permission(&self, _t: TenantId, _id: Uuid) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn list_role_permissions(
            &self,
            _t: TenantId,
            _id: Uuid,
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_role_permissions(
            &self,
            _t: TenantId,
            _id: Uuid,
            _p: &[Uuid],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_user_roles(
            &self,
            _t: TenantId,
            _u: UserId,
        ) -> Result<Vec<rciam_domain::models::rbac::RoleAssignment>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_user_roles(
            &self,
            _t: TenantId,
            _u: UserId,
            _o: Option<rciam_domain::values::ids::OrganizationId>,
            _r: &[Uuid],
            _g: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_group_roles(
            &self,
            _t: TenantId,
            _g: rciam_domain::values::ids::GroupId,
        ) -> Result<Vec<rciam_domain::models::rbac::RoleAssignment>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_group_roles(
            &self,
            _t: TenantId,
            _g: rciam_domain::values::ids::GroupId,
            _o: Option<rciam_domain::values::ids::OrganizationId>,
            _r: &[Uuid],
            _b: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_client_roles(
            &self,
            _t: TenantId,
            _c: &str,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_client_roles(
            &self,
            _t: TenantId,
            _c: &str,
            _r: &[Uuid],
            _g: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn resolve_roles(
            &self,
            _q: &rciam_domain::models::rbac::RoleResolutionQuery,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn permissions_for_roles(
            &self,
            _t: TenantId,
            _r: &[Uuid],
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
        async fn sync_idp_roles(
            &self,
            _t: TenantId,
            user_id: UserId,
            idp_id: Uuid,
            role_names: &[String],
        ) -> Result<(), DomainError> {
            self.0
                .lock()
                .unwrap()
                .push((user_id, idp_id, role_names.to_vec()));
            Ok(())
        }
    }

    fn test_linking_tenant() -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: rciam_domain::values::web::TenantSlug::parse("link-test").unwrap(),
            display_name: "Link Test".into(),
            issuer: rciam_domain::values::web::IssuerUrl::parse("https://auth.example/t/link-test")
                .unwrap(),
            settings: Default::default(),
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_linking_idp(tenant_id: TenantId, policy: EmailLinkingPolicy) -> IdentityProvider {
        let mut idp = sample_oidc_idp("openid profile email", false, true);
        idp.tenant_id = tenant_id;
        idp.provisioning_mode = FederationProvisioningMode::JitLinked;
        idp.email_linking_policy = policy;
        idp.rbac_mapping = rciam_domain::models::federation::IdpRbacMapping {
            group_claim: Some("groups".into()),
            group_value_mapping: Default::default(),
            role_mapping_rules: vec![],
        };
        idp
    }

    fn test_linking_user(
        tenant_id: TenantId,
        email: &str,
        email_verified: bool,
        password: Option<&str>,
    ) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(),
            tenant_id,
            email: EmailAddress::parse(email).unwrap(),
            email_verified,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: password.map(|p| SecretString::from(format!("hash:{p}"))),
            attributes: serde_json::Map::new(),
            tags: BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_auth_state(
        tenant_id: TenantId,
        idp_slug: &str,
        link_user_id: Option<UserId>,
    ) -> FederationAuthState {
        let now = Utc::now();
        FederationAuthState {
            state: "st".into(),
            tenant_id,
            idp_slug: idp_slug.into(),
            nonce: None,
            code_verifier: None,
            return_to: Some("/after".into()),
            flow_session_id: None,
            dry_run_id: None,
            link_user_id,
            expires_at: now + Duration::minutes(10),
            created_at: now,
        }
    }

    struct LinkTestFedRepo(IdentityProvider);
    #[async_trait::async_trait]
    impl FederationRepository for LinkTestFedRepo {
        async fn find_idp_by_slug(
            &self,
            _: TenantId,
            slug: &str,
        ) -> Result<Option<IdentityProvider>, DomainError> {
            Ok((self.0.slug == slug).then(|| self.0.clone()))
        }
        async fn list_idps(&self, _: TenantId) -> Result<Vec<IdentityProvider>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn upsert_idp(&self, _: &IdentityProvider) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_state(&self, _: &FederationAuthState) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_state(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<FederationAuthState>, DomainError> {
            Ok(None)
        }
    }

    struct LinkStubOidc;
    #[async_trait::async_trait]
    impl OidcFederationClient for LinkStubOidc {
        async fn exchange_code(
            &self,
            _: &OidcIdpConfig,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<FederatedIdentity, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn verify_logout_token(
            &self,
            _: &OidcIdpConfig,
            _: &str,
        ) -> Result<rciam_domain::models::federation::OidcLogoutClaims, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
    }

    struct LinkStubSaml;
    #[async_trait::async_trait]
    impl SamlFederationClient for LinkStubSaml {
        fn build_authn_request_url(
            &self,
            _: &str,
            _: &str,
            _: &SamlIdpConfig,
            _: &str,
        ) -> Result<String, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
        async fn parse_saml_response(
            &self,
            _: &str,
            _: &SamlIdpConfig,
        ) -> Result<FederatedIdentity, DomainError> {
            Err(DomainError::Internal("unused".into()))
        }
    }

    struct LinkStubScript;
    #[async_trait::async_trait]
    impl rciam_domain::ports::scripting::ScriptEngine for LinkStubScript {
        async fn run_hook(
            &self,
            _: HookStage,
            _: &str,
            ctx: rciam_domain::models::auth_context::AuthContext,
            _: &[rciam_domain::models::auth_context::ResolvedExternalApi],
        ) -> Result<rciam_domain::models::auth_context::AuthContext, DomainError> {
            Ok(ctx)
        }
    }

    fn make_linking_service(
        idp: IdentityProvider,
        users: Arc<MemLinkingUsers>,
        sessions: Arc<MemLinkingSessions>,
        links: Arc<MemFedIdentities>,
        rbac: Arc<MemLinkingRbac>,
        passkey_count: u32,
    ) -> FederationService {
        *links.users.lock().unwrap() = Some(users.clone());
        links
            .passkey_count
            .store(passkey_count, std::sync::atomic::Ordering::SeqCst);
        FederationService::new(
            Arc::new(LinkTestFedRepo(idp)),
            users,
            sessions,
            Arc::new(LinkStubOidc),
            Arc::new(LinkStubSaml),
            HookPipeline::new(Arc::new(LinkStubScript)),
        )
        .with_federated_identities(links)
        .with_rbac_repo(rbac)
        .with_authenticators(Arc::new(StubAuths(passkey_count)))
        .with_secret_hasher(Arc::new(StubHasher))
    }

    #[tokio::test]
    async fn jit_linked_provisions_user_syncs_and_revokes_idp_groups_and_guards_last_method() {
        let tenant = test_linking_tenant();
        let idp = test_linking_idp(tenant.id, EmailLinkingPolicy::RequireConfirmation);
        let users = Arc::new(MemLinkingUsers::default());
        let sessions = Arc::new(MemLinkingSessions::default());
        let links = Arc::new(MemFedIdentities::default());
        let rbac = Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new())));
        let svc = make_linking_service(
            idp.clone(),
            users.clone(),
            sessions.clone(),
            links.clone(),
            rbac.clone(),
            0,
        );

        let mut claims = serde_json::Map::new();
        claims.insert("groups".into(), serde_json::json!(["sre"]));
        let ident = FederatedIdentity {
            subject: "ext-1".into(),
            email: Some(EmailAddress::parse("new@example.com").unwrap()),
            email_verified: true,
            display_name: Some("New User".into()),
            session_index: None,
            raw_id_token: None,
            raw_claims: claims,
        };
        let state = test_auth_state(tenant.id, &idp.slug, None);
        let out = svc
            .jit_provision_and_login_outcome(
                &tenant,
                &idp,
                ident.clone(),
                "oidc",
                true,
                &state,
                None,
            )
            .await
            .unwrap();
        let res = match out {
            FederationCallbackOutcome::Login(res) => res,
            other => {
                assert!(matches!(other, FederationCallbackOutcome::Login(_)));
                return;
            }
        };
        let uid = res.session.user_id.unwrap();
        assert!(res.session.federated_identity.is_none());
        assert_eq!(users.users.lock().unwrap().len(), 1);
        assert_eq!(links.lock_links().len(), 1);
        assert_eq!(
            users
                .idp_groups
                .lock()
                .unwrap()
                .get(&(uid, idp.id))
                .cloned(),
            Some(vec!["sre".to_owned()])
        );

        // Subsequent login revokes removed IdP group.
        let ident2 = FederatedIdentity {
            raw_claims: serde_json::Map::new(),
            ..ident
        };
        let out2 = svc
            .jit_provision_and_login_outcome(&tenant, &idp, ident2, "oidc", true, &state, None)
            .await
            .unwrap();
        assert!(matches!(out2, FederationCallbackOutcome::Login(_)));
        assert_eq!(users.users.lock().unwrap().len(), 1);
        assert_eq!(
            users
                .idp_groups
                .lock()
                .unwrap()
                .get(&(uid, idp.id))
                .cloned(),
            Some(vec![])
        );

        // Unlink last auth method (no password, no passkey, 1 linked IdP) MUST be blocked.
        let link_id = links.lock_links()[0].id;
        let err = svc
            .unlink_self_service_identity(&tenant, res.session.id, link_id)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // With an active passkey, unlink succeeds and clears IdP groups/roles.
        let svc_pk = make_linking_service(
            idp.clone(),
            users.clone(),
            sessions,
            links.clone(),
            rbac.clone(),
            1,
        );
        svc_pk
            .unlink_self_service_identity(&tenant, res.session.id, link_id)
            .await
            .unwrap();
        assert!(links.lock_links().is_empty());
        assert!(!rbac.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn auto_link_verified_email_enforces_both_sides_verified_invariant() {
        let tenant = test_linking_tenant();
        let idp = test_linking_idp(tenant.id, EmailLinkingPolicy::AutoLinkVerifiedEmail);
        let state = test_auth_state(tenant.id, &idp.slug, None);

        // Case A: upstream unverified -> REJECT
        let users = Arc::new(MemLinkingUsers::default());
        let local = test_linking_user(tenant.id, "alice@example.com", true, Some("pw"));
        users.users.lock().unwrap().push(local.clone());
        let links = Arc::new(MemFedIdentities::default());
        let svc = make_linking_service(
            idp.clone(),
            users.clone(),
            Arc::new(MemLinkingSessions::default()),
            links.clone(),
            Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new()))),
            0,
        );
        let ident_unverified = FederatedIdentity {
            subject: "ext-u".into(),
            email: Some(EmailAddress::parse("alice@example.com").unwrap()),
            email_verified: false,
            display_name: None,
            session_index: None,
            raw_id_token: None,
            raw_claims: serde_json::Map::new(),
        };
        assert!(matches!(
            svc.jit_provision_and_login_outcome(
                &tenant,
                &idp,
                ident_unverified.clone(),
                "oidc",
                true,
                &state,
                None
            )
            .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));
        assert!(links.lock_links().is_empty());

        // Case B: local unverified, upstream verified -> REJECT
        users.users.lock().unwrap()[0].email_verified = false;
        let ident_verified = FederatedIdentity {
            email_verified: true,
            ..ident_unverified
        };
        assert!(matches!(
            svc.jit_provision_and_login_outcome(
                &tenant,
                &idp,
                ident_verified.clone(),
                "oidc",
                true,
                &state,
                None
            )
            .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));
        assert!(links.lock_links().is_empty());

        // Case C: both verified -> LINK & LOGIN
        users.users.lock().unwrap()[0].email_verified = true;
        let ok = svc
            .jit_provision_and_login_outcome(
                &tenant,
                &idp,
                ident_verified,
                "oidc",
                true,
                &state,
                None,
            )
            .await
            .unwrap();
        let res = match ok {
            FederationCallbackOutcome::Login(res) => res,
            other => {
                assert!(matches!(other, FederationCallbackOutcome::Login(_)));
                return;
            }
        };
        assert_eq!(res.session.user_id, Some(local.id));
        assert_eq!(links.lock_links().len(), 1);
    }

    #[tokio::test]
    async fn require_confirmation_and_reject_conflict_and_csrf_guard() {
        let tenant = test_linking_tenant();
        let idp_confirm = test_linking_idp(tenant.id, EmailLinkingPolicy::RequireConfirmation);
        let users = Arc::new(MemLinkingUsers::default());
        let local = test_linking_user(tenant.id, "bob@example.com", true, Some("secret-pw"));
        users.users.lock().unwrap().push(local.clone());
        let links = Arc::new(MemFedIdentities::default());
        let svc = make_linking_service(
            idp_confirm.clone(),
            users.clone(),
            Arc::new(MemLinkingSessions::default()),
            links.clone(),
            Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new()))),
            0,
        );
        let ident = FederatedIdentity {
            subject: "ext-bob".into(),
            email: Some(EmailAddress::parse("bob@example.com").unwrap()),
            email_verified: false,
            display_name: None,
            session_index: None,
            raw_id_token: None,
            raw_claims: serde_json::Map::new(),
        };
        let state = test_auth_state(tenant.id, &idp_confirm.slug, None);
        let out = svc
            .jit_provision_and_login_outcome(
                &tenant,
                &idp_confirm,
                ident.clone(),
                "oidc",
                true,
                &state,
                None,
            )
            .await
            .unwrap();
        let (token, has_password) = match out {
            FederationCallbackOutcome::PendingLinkConfirmation {
                token,
                has_password,
                ..
            } => (token, has_password),
            other => {
                assert!(matches!(
                    other,
                    FederationCallbackOutcome::PendingLinkConfirmation { .. }
                ));
                return;
            }
        };
        assert!(has_password);

        // Tampered token rejected
        assert!(
            svc.confirm_pending_link(
                &tenant,
                &format!("{token}x"),
                Some(&SecretString::from("secret-pw".to_owned())),
                None
            )
            .await
            .is_err()
        );
        // Wrong password rejected
        assert!(matches!(
            svc.confirm_pending_link(&tenant, &token, Some(&SecretString::from("wrong".to_owned())), None).await,
            Err(DomainError::Unauthorized { ref code, .. }) if code == "invalid_credentials"
        ));
        // Correct password links and returns session
        let res = svc
            .confirm_pending_link(
                &tenant,
                &token,
                Some(&SecretString::from("secret-pw".to_owned())),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.session.user_id, Some(local.id));
        assert_eq!(res.return_to.as_deref(), Some("/after"));
        assert_eq!(links.lock_links().len(), 1);

        // RejectConflict rejects email match
        let idp_reject = test_linking_idp(tenant.id, EmailLinkingPolicy::RejectConflict);
        let links2 = Arc::new(MemFedIdentities::default());
        let svc_reject = make_linking_service(
            idp_reject.clone(),
            users.clone(),
            Arc::new(MemLinkingSessions::default()),
            links2.clone(),
            Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new()))),
            0,
        );
        assert!(matches!(
            svc_reject
                .jit_provision_and_login_outcome(
                    &tenant,
                    &idp_reject,
                    ident.clone(),
                    "oidc",
                    true,
                    &state,
                    None
                )
                .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));

        // Self-service link rejects CSRF session mismatch
        let link_state = test_auth_state(tenant.id, &idp_reject.slug, Some(local.id));
        assert!(matches!(
            svc_reject
                .jit_provision_and_login_outcome(
                    &tenant,
                    &idp_reject,
                    ident,
                    "oidc",
                    false,
                    &link_state,
                    Some(UserId::new())
                )
                .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));
        assert!(links2.lock_links().is_empty());
    }

    #[tokio::test]
    async fn pending_link_is_single_use_enforces_lockout_and_email_conflict_preserves_existing_user()
     {
        let mut tenant = test_linking_tenant();
        tenant.settings.lockout_policy.enabled = true;
        tenant.settings.lockout_policy.max_failed_attempts = 2;
        tenant.settings.lockout_policy.base_lockout_secs = 300;

        let idp_confirm = test_linking_idp(tenant.id, EmailLinkingPolicy::RequireConfirmation);
        let users = Arc::new(MemLinkingUsers::default());
        let local = test_linking_user(tenant.id, "carol@example.com", true, Some("correct-pw"));
        users.users.lock().unwrap().push(local.clone());
        let links = Arc::new(MemFedIdentities::default());
        let svc = make_linking_service(
            idp_confirm.clone(),
            users.clone(),
            Arc::new(MemLinkingSessions::default()),
            links.clone(),
            Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new()))),
            0,
        );
        let mut claims = serde_json::Map::new();
        claims.insert("dept".into(), serde_json::json!("eng"));
        let ident = FederatedIdentity {
            subject: "ext-carol".into(),
            email: Some(EmailAddress::parse("carol@example.com").unwrap()),
            email_verified: true,
            display_name: Some("Carol".into()),
            session_index: None,
            raw_id_token: Some("id-token-secret".into()),
            raw_claims: claims,
        };
        let state = test_auth_state(tenant.id, &idp_confirm.slug, None);
        let out = svc
            .jit_provision_and_login_outcome(
                &tenant,
                &idp_confirm,
                ident.clone(),
                "oidc",
                true,
                &state,
                None,
            )
            .await
            .unwrap();
        let token = match out {
            FederationCallbackOutcome::PendingLinkConfirmation { token, .. } => token,
            other => {
                assert!(matches!(
                    other,
                    FederationCallbackOutcome::PendingLinkConfirmation { .. }
                ));
                return;
            }
        };

        // Token must be opaque (not contain plaintext ID token or email)
        assert!(!token.contains("id-token-secret"));
        assert!(!token.contains('.'));

        // Two wrong passwords trigger lockout
        for _ in 0..2 {
            assert!(matches!(
                svc.confirm_pending_link(&tenant, &token, Some(&SecretString::from("bad".to_owned())), None).await,
                Err(DomainError::Unauthorized { ref code, .. }) if code == "invalid_credentials"
            ));
        }
        assert!(users.users.lock().unwrap()[0].locked_until.is_some());
        // Even the right password is rejected while locked
        assert!(matches!(
            svc.confirm_pending_link(&tenant, &token, Some(&SecretString::from("correct-pw".to_owned())), None).await,
            Err(DomainError::Unauthorized { ref code, .. }) if code == "invalid_credentials"
        ));

        // Clear lock, confirm succeeds once and clears failed_login_attempts
        users.users.lock().unwrap()[0].locked_until = None;
        let res = svc
            .confirm_pending_link(
                &tenant,
                &token,
                Some(&SecretString::from("correct-pw".to_owned())),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.session.user_id, Some(local.id));
        assert_eq!(users.users.lock().unwrap()[0].failed_login_attempts, 0);

        // Unlink and verify replaying the consumed token fails
        let link_id = links.lock_links()[0].id;
        svc.unlink_self_service_identity(&tenant, res.session.id, link_id)
            .await
            .unwrap();
        assert!(matches!(
            svc.confirm_pending_link(
                &tenant,
                &token,
                Some(&SecretString::from("correct-pw".to_owned())),
                None
            )
            .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));
        assert!(links.lock_links().is_empty());

        // EmailConflict from provision_user_and_link falls back to policy without overwriting user
        let idp_reject = test_linking_idp(tenant.id, EmailLinkingPolicy::RejectConflict);
        let links2 = Arc::new(MemFedIdentities::default());
        links2
            .force_email_conflict
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let svc_reject = make_linking_service(
            idp_reject.clone(),
            users.clone(),
            Arc::new(MemLinkingSessions::default()),
            links2.clone(),
            Arc::new(MemLinkingRbac(std::sync::Mutex::new(Vec::new()))),
            0,
        );
        // Simulate race: user exists in DB by the time provision_user_and_link runs
        let existing_disabled = test_linking_user(tenant.id, "race@example.com", false, Some("pw"));
        let mut existing_disabled = existing_disabled;
        existing_disabled.enabled = false;
        users.users.lock().unwrap().push(existing_disabled.clone());
        let race_ident = FederatedIdentity {
            subject: "ext-race".into(),
            email: Some(EmailAddress::parse("race@example.com").unwrap()),
            email_verified: true,
            display_name: Some("Attacker".into()),
            session_index: None,
            raw_id_token: None,
            raw_claims: serde_json::Map::new(),
        };
        assert!(matches!(
            svc_reject
                .jit_provision_and_login_outcome(
                    &tenant,
                    &idp_reject,
                    race_ident,
                    "oidc",
                    true,
                    &state,
                    None
                )
                .await,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            })
        ));
        let preserved = users
            .users
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.id == existing_disabled.id)
            .cloned()
            .unwrap();
        assert!(!preserved.enabled);
        assert!(!preserved.email_verified);
    }
}
