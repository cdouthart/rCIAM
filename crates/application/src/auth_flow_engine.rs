use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{Duration, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, LoginMethod, MfaFactor, TenantRef,
};
use rciam_domain::models::auth_context::{AuthContext, HookStage, OrgContext};
use rciam_domain::models::auth_flow::{
    AuthFlow, AuthFlowSession, AuthenticatorConfig, AuthenticatorKind, FlowCondition, FlowNode,
    MfaEnforcement, PromptField, ScriptStepConfig, StepRequirement,
};
use rciam_domain::models::federation::FederationProtocol;
use rciam_domain::models::mfa::{MfaMethod, TotpEnrollment};
use rciam_domain::models::organization::extract_email_domain;
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::{Tenant, TenantBranding};
use rciam_domain::models::token_contract::ClaimType;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::mfa::{EmailSender, PasskeyProvider, TotpProvider};
use rciam_domain::ports::repositories::{
    AuthFlowRepository, AuthFlowSessionRepository, ClientRepository, MfaRepository,
    PasskeyRepository, SessionRepository, UserRepository,
};
use rciam_domain::values::ids::{ClientId, OrganizationId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};
use crate::cel::{compile_cel, eval_cel};
use crate::federation::{FederationCallbackResult, FederationService};
use crate::hooks::HookPipeline;
use crate::organization::OrganizationService;
use crate::recovery::AccountRecoveryService;
use crate::user_stores::UserStoreService;

pub const BUILTIN_BROWSER_DEFAULT: &str = "browser-default";
pub const BUILTIN_LOCAL_MFA_REQUIRED: &str = "local-mfa-required";
pub const BUILTIN_FEDERATED_ONLY: &str = "federated-only";
pub const BUILTIN_IDENTIFIER_FIRST_HRD: &str = "identifier-first-hrd";
pub const MAX_FLOW_FAILED_ATTEMPTS: u32 = 5;

/// Input to start a new authentication flow session.
#[derive(Debug, Clone, Default)]
pub struct StartFlowInput {
    pub client_id: Option<ClientId>,
    pub acr_values: Option<String>,
    pub required_tags: BTreeMap<String, String>,
    pub return_to: Option<String>,
    pub organization: Option<String>,
}

/// Summary of an enabled Identity Provider offered in an `IdentityProvider` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpSummary {
    pub slug: String,
    pub display_name: String,
    pub protocol: FederationProtocol,
}

/// A single eligible authenticator option presented at the current step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptOption {
    pub node_id: String,
    pub kind: AuthenticatorKind,
    pub config: AuthenticatorConfig,
    #[serde(default)]
    pub available_idps: Vec<IdpSummary>,
    #[serde(default)]
    pub prompt_fields: Vec<PromptField>,
    #[serde(default)]
    pub mfa_methods: Vec<MfaMethod>,
}

/// Prompt payload returned to `api-ui` when user interaction is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowPrompt {
    pub flow_session_id: Uuid,
    pub flow_slug: String,
    pub node_id: String,
    pub options: Vec<PromptOption>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

/// Result of starting, inspecting, advancing, or resuming an authentication flow.
#[derive(Debug, Clone)]
pub enum FlowStepOutcome {
    Prompt(FlowPrompt),
    Redirect(String),
    Completed(Session),
}

/// Action for an `MfaEnrollment` step submission.
#[derive(Debug, Clone)]
pub enum MfaEnrollmentSubmission {
    StartTotp,
    ConfirmTotp { code: String },
}

/// User submission for a single flow step.
#[derive(Debug, Clone)]
pub enum StepSubmission {
    Identifier {
        email: EmailAddress,
    },
    IdentifierLogin {
        identifier: String,
    },
    Password {
        email: EmailAddress,
        password: SecretString,
    },
    PasswordLogin {
        identifier: String,
        password: SecretString,
    },
    RecoveryCode {
        code: String,
    },
    Passkey {
        ceremony_id: Uuid,
        rp_id: String,
        rp_origin: String,
        response: serde_json::Value,
    },
    IdentityProvider {
        idp_slug: String,
        return_to: Option<String>,
    },
    Totp {
        code: String,
    },
    EmailOtp {
        code: Option<String>,
    },
    MfaEnrollment(MfaEnrollmentSubmission),
    CustomScript {
        inputs: serde_json::Map<String, serde_json::Value>,
    },
}

/// Orchestrates dynamic, graph-based authentication flows.
#[derive(Clone)]
pub struct AuthFlowEngine {
    flows: Arc<dyn AuthFlowRepository>,
    flow_sessions: Arc<dyn AuthFlowSessionRepository>,
    clients: Arc<dyn ClientRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    federation: FederationService,
    mfa_repo: Arc<dyn MfaRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    totp: Arc<dyn TotpProvider>,
    email_sender: Arc<dyn EmailSender>,
    passkeys: Arc<dyn PasskeyProvider>,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    hooks: HookPipeline,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    user_stores: Option<UserStoreService>,
    recovery: Option<AccountRecoveryService>,
    organizations: Option<OrganizationService>,
    rbac: Option<crate::rbac::RbacService>,
}

impl AuthFlowEngine {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        flows: Arc<dyn AuthFlowRepository>,
        flow_sessions: Arc<dyn AuthFlowSessionRepository>,
        clients: Arc<dyn ClientRepository>,
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        federation: FederationService,
        mfa_repo: Arc<dyn MfaRepository>,
        passkey_repo: Arc<dyn PasskeyRepository>,
        totp: Arc<dyn TotpProvider>,
        email_sender: Arc<dyn EmailSender>,
        passkeys: Arc<dyn PasskeyProvider>,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
        hooks: HookPipeline,
    ) -> Self {
        Self {
            flows,
            flow_sessions,
            clients,
            users,
            sessions,
            federation,
            mfa_repo,
            passkey_repo,
            totp,
            email_sender,
            passkeys,
            signer,
            hasher,
            hooks,
            audit: Arc::new(NoopAuditPublisher),
            pii_hasher: Arc::new(HmacPiiHasher::ephemeral()),
            user_stores: None,
            recovery: None,
            organizations: None,
            rbac: None,
        }
    }

    #[must_use]
    pub fn with_organizations(mut self, organizations: OrganizationService) -> Self {
        self.organizations = Some(organizations);
        self
    }

    #[must_use]
    pub fn with_rbac(mut self, rbac: crate::rbac::RbacService) -> Self {
        self.rbac = Some(rbac);
        self
    }

    /// Returns `true` if the resolved authentication flow contains an `Identifier` step.
    pub async fn flow_has_identifier_step(
        &self,
        tenant: &Tenant,
        client_id: Option<&ClientId>,
        acr_values: Option<&str>,
    ) -> Result<bool, DomainError> {
        let flow = self.resolve_flow(tenant, client_id, acr_values).await?;
        Ok(node_contains_identifier(&flow.root))
    }

    /// Resolves effective UI branding using an active flow session's organization or an explicit hint.
    pub async fn effective_branding_for_flow(
        &self,
        tenant: &Tenant,
        flow_session_id: Option<Uuid>,
        org_hint: Option<&str>,
    ) -> TenantBranding {
        let Some(ref orgs) = self.organizations else {
            return tenant.settings.branding.clone();
        };
        if let Some(fid) = flow_session_id
            && let Ok(sess) = self.load_active_session(tenant.id, fid).await
            && let Some(org_id) = sess.organization_id
            && let Ok(org) = orgs.get_organization(tenant.id, org_id).await
        {
            return OrganizationService::effective_branding(tenant, Some(&org));
        }
        if let Some(hint) = org_hint.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(Some(org)) = orgs.resolve_enabled_by_slug_or_id(tenant.id, hint).await
        {
            return OrganizationService::effective_branding(tenant, Some(&org));
        }
        tenant.settings.branding.clone()
    }

    /// Returns the organization slug associated with an active flow session, if any.
    pub async fn organization_slug_for_flow(
        &self,
        tenant: &Tenant,
        flow_session_id: Uuid,
    ) -> Option<String> {
        let orgs = self.organizations.as_ref()?;
        let sess = self
            .load_active_session(tenant.id, flow_session_id)
            .await
            .ok()?;
        let org_id = sess.organization_id?;
        orgs.get_organization(tenant.id, org_id)
            .await
            .ok()
            .map(|o| o.slug)
    }

    /// Resolves effective UI branding using an explicit organization slug or ID.
    pub async fn effective_branding_for_org(
        &self,
        tenant: &Tenant,
        org_hint: Option<&str>,
    ) -> TenantBranding {
        self.effective_branding_for_flow(tenant, None, org_hint)
            .await
    }

    /// Resolves an organization slug from an active flow session's `custom_data` (survives flow deletion on completion).
    #[must_use]
    pub fn org_slug_from_return_to(return_to: &str) -> Option<String> {
        let (_, query) = return_to.split_once('?')?;
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(k, v)| k == "organization" && !v.trim().is_empty())
            .map(|(_, v)| v.into_owned())
    }

    #[must_use]
    pub fn with_user_store_service(mut self, user_stores: UserStoreService) -> Self {
        self.user_stores = Some(user_stores);
        self
    }

    #[must_use]
    pub fn with_recovery_service(mut self, recovery: AccountRecoveryService) -> Self {
        self.recovery = Some(recovery);
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_pii_hasher(mut self, pii_hasher: Arc<dyn PiiHasher>) -> Self {
        self.pii_hasher = pii_hasher;
        self
    }

    /// Resolves the `AuthFlow` to execute using priority:
    /// `acr_values` -> `Client.auth_flow_slug` -> `TenantSettings.default_auth_flow_slug` -> `browser-default`.
    pub async fn resolve_flow(
        &self,
        tenant: &Tenant,
        client_id: Option<&ClientId>,
        acr_values: Option<&str>,
    ) -> Result<AuthFlow, DomainError> {
        // 1. Check acr_values (space-delimited) against tenant flows then built-in flows.
        if let Some(acr_raw) = acr_values {
            let tenant_flows = self.flows.list_for_tenant(tenant.id).await?;
            let builtins = list_builtin_flows(tenant.id);
            for requested_acr in acr_raw.split_whitespace() {
                if let Some(flow) = tenant_flows
                    .iter()
                    .find(|f| f.enabled && f.acr_value.as_deref() == Some(requested_acr))
                {
                    return Ok(flow.clone());
                }
                if let Some(flow) = builtins
                    .iter()
                    .find(|f| f.enabled && f.acr_value.as_deref() == Some(requested_acr))
                {
                    return Ok(flow.clone());
                }
            }
        }

        // 2. Check Client.auth_flow_slug.
        if let Some(cid) = client_id
            && let Some(client) = self.clients.find(tenant.id, cid).await?
            && let Some(slug) = client.auth_flow_slug.as_deref()
            && let Some(flow) = self.find_flow_by_slug(tenant.id, slug).await?
        {
            return Ok(flow);
        }

        // 3. Check TenantSettings.default_auth_flow_slug.
        if let Some(slug) = tenant.settings.default_auth_flow_slug.as_deref()
            && let Some(flow) = self.find_flow_by_slug(tenant.id, slug).await?
        {
            return Ok(flow);
        }

        // 4. Fallback to browser-default.
        self.find_flow_by_slug(tenant.id, BUILTIN_BROWSER_DEFAULT)
            .await?
            .ok_or_else(|| DomainError::Internal("missing built-in browser-default flow".into()))
    }

    async fn find_flow_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<AuthFlow>, DomainError> {
        if let Some(flow) = self.flows.find_by_slug(tenant_id, slug).await?
            && flow.enabled
        {
            return Ok(Some(flow));
        }
        Ok(builtin_flow(tenant_id, slug))
    }

    async fn find_flow_by_id_or_slug(
        &self,
        tenant_id: TenantId,
        flow_id: Uuid,
        flow_slug: &str,
    ) -> Result<AuthFlow, DomainError> {
        if let Some(flow) = self.flows.find_by_id(tenant_id, flow_id).await? {
            return Ok(flow);
        }
        if let Some(flow) = self.flows.find_by_slug(tenant_id, flow_slug).await? {
            return Ok(flow);
        }
        builtin_flow(tenant_id, flow_slug)
            .ok_or_else(|| DomainError::Validation(format!("auth flow '{flow_slug}' not found")))
    }

    /// Filters `required_tags` to only keys defined on at least one user or identity provider
    /// in the tenant.
    pub async fn filter_defined_tags(
        &self,
        tenant_id: TenantId,
        required_tags: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, DomainError> {
        crate::filter_to_defined_tags(
            tenant_id,
            self.users.as_ref(),
            Some(self.federation.federation_repo()),
            required_tags,
        )
        .await
    }

    /// Starts a new `AuthFlowSession` and returns the initial prompt (or immediate completion).
    pub async fn start_flow(
        &self,
        tenant: &Tenant,
        input: StartFlowInput,
    ) -> Result<FlowStepOutcome, DomainError> {
        let flow = self
            .resolve_flow(
                tenant,
                input.client_id.as_ref(),
                input.acr_values.as_deref(),
            )
            .await?;

        let filtered_tags = self
            .filter_defined_tags(tenant.id, &input.required_tags)
            .await?;

        let resolved_org = if let Some(ref orgs) = self.organizations
            && let Some(raw_org) = input
                .organization
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            Some(
                orgs.resolve_enabled_by_slug_or_id(tenant.id, raw_org)
                    .await?
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::InvalidRequest,
                        description: format!("organization '{raw_org}' not found or disabled"),
                    })?,
            )
        } else {
            None
        };

        let mut initial_custom_data = serde_json::Map::new();
        if let Some(ref org) = resolved_org {
            initial_custom_data.insert(
                "hrd_organization_slug".into(),
                serde_json::Value::String(org.slug.clone()),
            );
        }

        let now = Utc::now();
        let mut flow_session = AuthFlowSession {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            flow_id: flow.id,
            flow_slug: flow.slug.clone(),
            user_id: None,
            federated_identity: None,
            current_node_id: None,
            completed_nodes: Vec::new(),
            amr: Vec::new(),
            acr: flow.acr_value.clone(),
            required_tags: filtered_tags,
            client_id: input.client_id,
            organization_id: resolved_org.as_ref().map(|o| o.id),
            return_to: input.return_to,
            federation_idp_slug: None,
            federation_session_index: None,
            federation_raw_id_token: None,
            user_store_slug: None,
            custom_data: initial_custom_data,
            access_token_claims: serde_json::Map::new(),
            id_token_claims: serde_json::Map::new(),
            failed_attempts: 0,
            expires_at: now + Duration::minutes(15),
            created_at: now,
        };

        self.flow_sessions.create(&flow_session).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::AuthFlowStarted {
                flow_id: flow_session.id,
                flow_slug: flow_session.flow_slug.clone(),
                client_id: flow_session.client_id.clone(),
            },
        ));

        // If an explicit organization was passed and it has an enabled auto-redirect IdP,
        // redirect straight to that IdP before rendering any prompt.
        if let (Some(orgs), Some(org)) = (&self.organizations, &resolved_org)
            && node_has_idp_or_identifier(&flow.root)
            && let Ok(bindings) = orgs.list_idps(tenant.id, org.id).await
            && let Some(auto_idp) = bindings
                .into_iter()
                .find(|b| b.auto_redirect && b.idp_enabled)
        {
            let redirect_url = self
                .federation
                .start_idp_login_for_flow(
                    tenant,
                    &auto_idp.idp_slug,
                    flow_session.return_to.clone(),
                    &flow_session.required_tags,
                    Some(flow_session.id),
                )
                .await?;
            return Ok(FlowStepOutcome::Redirect(redirect_url));
        }

        self.advance_or_finalize(tenant, &flow, &mut flow_session, serde_json::Map::new())
            .await
    }

    /// Returns the active `AuthFlowSession` if it exists and has not expired.
    pub async fn get_active_flow_session(
        &self,
        tenant_id: TenantId,
        flow_session_id: Uuid,
    ) -> Result<AuthFlowSession, DomainError> {
        self.load_active_session(tenant_id, flow_session_id).await
    }

    /// Returns the current prompt for an active `AuthFlowSession`.
    pub async fn get_prompt(
        &self,
        tenant: &Tenant,
        flow_session_id: Uuid,
    ) -> Result<FlowStepOutcome, DomainError> {
        let mut flow_session = self.load_active_session(tenant.id, flow_session_id).await?;
        let flow = self
            .find_flow_by_id_or_slug(tenant.id, flow_session.flow_id, &flow_session.flow_slug)
            .await?;
        self.advance_or_finalize(tenant, &flow, &mut flow_session, serde_json::Map::new())
            .await
    }

    /// Submits user input for a step in an active `AuthFlowSession`.
    pub async fn submit_step(
        &self,
        tenant: &Tenant,
        flow_session_id: Uuid,
        node_id: Option<&str>,
        submission: StepSubmission,
    ) -> Result<FlowStepOutcome, DomainError> {
        let mut flow_session = self.load_active_session(tenant.id, flow_session_id).await?;
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        if flow_session.failed_attempts >= MAX_FLOW_FAILED_ATTEMPTS {
            let _ = self.flow_sessions.delete(tenant.id, flow_session.id).await;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                flow_session.user_id.map(ActorRef::user),
                AuditDetails::AuthFlowStepFailed {
                    flow_id: flow_session.id,
                    step_id: flow_session.current_node_id.clone().unwrap_or_default(),
                    reason_code: "max_failed_attempts_exceeded".into(),
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication flow locked due to too many failed attempts".into(),
            });
        }

        let flow = self
            .find_flow_by_id_or_slug(tenant.id, flow_session.flow_id, &flow_session.flow_slug)
            .await?;

        let frontier = self
            .collect_frontier(tenant, &flow.root, &flow_session)
            .await?;
        let target = select_frontier_node(&frontier, node_id, &submission)?;
        let target_id = target.id.clone();
        let target_kind_enum = target.kind;
        let target_kind = format!("{:?}", target.kind);
        let target_config = target.config.clone();

        let step_result = self
            .execute_step_submission(
                tenant,
                &mut flow_session,
                &target_id,
                target_kind_enum,
                &target_config,
                &tenant_ref,
                submission,
            )
            .await;

        let (completed, metadata) = match step_result {
            Ok(StepExecutionOutcome::Redirect(redirect_url)) => {
                return Ok(FlowStepOutcome::Redirect(redirect_url));
            }
            Ok(StepExecutionOutcome::Advanced {
                completed,
                metadata,
            }) => (completed, metadata),
            Err(StepExecutionError::VerificationFailed(err)) => {
                let failed_attempts = self
                    .flow_sessions
                    .increment_failed_attempts(tenant.id, flow_session.id)
                    .await?
                    .unwrap_or(MAX_FLOW_FAILED_ATTEMPTS);
                flow_session.failed_attempts = failed_attempts;
                if failed_attempts >= MAX_FLOW_FAILED_ATTEMPTS {
                    self.flow_sessions
                        .delete(tenant.id, flow_session.id)
                        .await?;
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        tenant_ref,
                        flow_session.user_id.map(ActorRef::user),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id,
                            reason_code: "max_failed_attempts_exceeded".into(),
                        },
                    ));
                }
                return Err(err);
            }
            Err(StepExecutionError::Other(err)) => return Err(err),
        };

        if completed {
            flow_session.mark_completed(&target_id);
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref,
                flow_session.user_id.map(ActorRef::user),
                AuditDetails::AuthFlowStepCompleted {
                    flow_id: flow_session.id,
                    step_id: target_id,
                    step_kind: target_kind,
                },
            ));
        }

        self.advance_or_finalize(tenant, &flow, &mut flow_session, metadata)
            .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_step_submission(
        &self,
        tenant: &Tenant,
        flow_session: &mut AuthFlowSession,
        target_id: &str,
        target_kind_enum: AuthenticatorKind,
        target_config: &AuthenticatorConfig,
        tenant_ref: &TenantRef,
        submission: StepSubmission,
    ) -> Result<StepExecutionOutcome, StepExecutionError> {
        let mut metadata = serde_json::Map::new();
        let mut completed = true;

        match submission {
            StepSubmission::IdentifierLogin { identifier } => {
                let (hrd_has_bound_idps, auto_redirect_url) = self
                    .try_apply_email_domain_hrd(
                        tenant,
                        tenant_ref,
                        flow_session,
                        target_id,
                        target_config,
                        &identifier,
                        &mut metadata,
                    )
                    .await?;
                if let Some(redirect_url) = auto_redirect_url {
                    return Ok(StepExecutionOutcome::Redirect(redirect_url));
                }

                let db_found = if let Some(ref store_svc) = self.user_stores {
                    store_svc
                        .lookup_identifier(tenant, &identifier, &target_config.user_store_slugs)
                        .await
                        .map_err(StepExecutionError::Other)?
                } else {
                    match EmailAddress::parse(&identifier) {
                        Ok(email) => self
                            .users
                            .find_by_email(tenant.id, &email)
                            .await
                            .map_err(StepExecutionError::Other)?
                            .map(|u| (u, "local".to_owned())),
                        Err(_) => self
                            .users
                            .find_by_identifier(tenant.id, &identifier)
                            .await
                            .map_err(StepExecutionError::Other)?
                            .map(|u| (u, "local".to_owned())),
                    }
                };
                if let Some((user, matched_store)) = db_found {
                    if !self
                        .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), Some(user.id))
                        .await
                        .map_err(StepExecutionError::Other)?
                    {
                        return Err(StepExecutionError::Other(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "user not found".into(),
                        }));
                    }
                    ensure_user_eligible(&user, &flow_session.required_tags)
                        .map_err(StepExecutionError::Other)?;
                    flow_session.user_id = Some(user.id);
                    flow_session.user_store_slug = Some(matched_store.clone());
                    flow_session.custom_data.insert(
                        "user_store".into(),
                        serde_json::Value::String(matched_store),
                    );
                    flow_session.custom_data.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(identifier.clone()),
                    );
                    metadata.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(identifier),
                    );
                } else if hrd_has_bound_idps {
                    // Proceed to the next step so the org's bound enterprise IdPs are offered.
                    metadata.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(identifier),
                    );
                } else if let Some(ref store_svc) = self.user_stores
                    && let Some((_, store)) = store_svc
                        .lookup_external_readonly(
                            tenant,
                            &identifier,
                            &target_config.user_store_slugs,
                        )
                        .await
                        .map_err(StepExecutionError::Other)?
                {
                    // Defer JIT user creation and group sync until password verification succeeds.
                    flow_session.user_store_slug = Some(store.slug.clone());
                    flow_session
                        .custom_data
                        .insert("user_store".into(), serde_json::Value::String(store.slug));
                    flow_session.custom_data.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(identifier),
                    );
                } else {
                    return Err(StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "user not found".into(),
                    }));
                }
            }
            StepSubmission::PasswordLogin {
                identifier,
                password,
            } => {
                let auth_result = if let Some(ref store_svc) = self.user_stores {
                    store_svc
                        .authenticate_identifier(
                            tenant,
                            &identifier,
                            &password,
                            &target_config.user_store_slugs,
                        )
                        .await
                        .map_err(|err| match err {
                            DomainError::OAuth {
                                code: OAuthErrorCode::AccessDenied,
                                ..
                            } => StepExecutionError::VerificationFailed(err),
                            other => StepExecutionError::Other(other),
                        })?
                } else {
                    let found = self
                        .users
                        .find_by_identifier(tenant.id, &identifier)
                        .await
                        .map_err(StepExecutionError::Other)?;
                    match found {
                        Some(u) if u.enabled => {
                            crate::threat_protection::enforce_not_locked(
                                tenant,
                                &u,
                                self.audit.as_ref(),
                                self.hasher.as_ref(),
                                &password,
                                u.password_hash.as_ref(),
                                "invalid username/email or password",
                            )
                            .await
                            .map_err(StepExecutionError::VerificationFailed)?;
                            if let Some(ref hash) = u.password_hash {
                                if self
                                    .hasher
                                    .verify_secret(&password, hash)
                                    .await
                                    .map_err(StepExecutionError::Other)?
                                {
                                    crate::threat_protection::clear_failed_password_attempts(
                                        tenant,
                                        u.id,
                                        self.users.as_ref(),
                                    )
                                    .await
                                    .map_err(StepExecutionError::Other)?;
                                    Some((u, "local".to_owned()))
                                } else {
                                    let _ =
                                        crate::threat_protection::record_failed_password_attempt(
                                            tenant,
                                            u.id,
                                            self.users.as_ref(),
                                            self.audit.as_ref(),
                                        )
                                        .await
                                        .map_err(StepExecutionError::Other)?;
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                };
                let Some((user, matched_store)) = auth_result else {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::LoginFailure {
                            user_id: None,
                            principal_hash: Some(self.pii_hasher.hash_principal(&identifier)),
                            reason_code: "invalid_credentials".into(),
                            method: LoginMethod::Password,
                        },
                    ));
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "invalid_credentials".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid username/email or password".into(),
                    }));
                };
                if !self
                    .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), Some(user.id))
                    .await
                    .map_err(StepExecutionError::Other)?
                {
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid username/email or password".into(),
                    }));
                }
                if let Err(err) = ensure_user_eligible(&user, &flow_session.required_tags) {
                    return Err(StepExecutionError::VerificationFailed(err));
                }
                if !user.email_verified && matched_store == "local" {
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "email address must be verified before signing in".into(),
                    }));
                }
                flow_session.user_id = Some(user.id);
                flow_session.user_store_slug = Some(matched_store.clone());
                flow_session.custom_data.insert(
                    "user_store".into(),
                    serde_json::Value::String(matched_store),
                );
                flow_session.record_amr("pwd");
            }
            StepSubmission::RecoveryCode { code } => {
                let user_id = flow_session.user_id.ok_or_else(|| {
                    StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "primary authentication required before recovery code".into(),
                    })
                })?;
                let recovery = self.recovery.as_ref().ok_or_else(|| {
                    StepExecutionError::Other(DomainError::Internal(
                        "recovery service not configured".into(),
                    ))
                })?;
                let ok = recovery
                    .consume_recovery_code(tenant, user_id, &code)
                    .await
                    .map_err(StepExecutionError::Other)?;
                if !ok {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user_id)),
                        AuditDetails::MfaChallengeFailure {
                            user_id,
                            factor: MfaFactor::RecoveryCode,
                            reason_code: "invalid_recovery_code".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid or already used recovery code".into(),
                    }));
                }
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref.clone(),
                    Some(ActorRef::user(user_id)),
                    AuditDetails::MfaChallengeSuccess {
                        user_id,
                        factor: MfaFactor::RecoveryCode,
                    },
                ));
                flow_session.record_amr("mfa");
            }
            StepSubmission::Identifier { email } => {
                let (hrd_has_bound_idps, auto_redirect_url) = self
                    .try_apply_email_domain_hrd(
                        tenant,
                        tenant_ref,
                        flow_session,
                        target_id,
                        target_config,
                        email.as_str(),
                        &mut metadata,
                    )
                    .await?;
                if let Some(redirect_url) = auto_redirect_url {
                    return Ok(StepExecutionOutcome::Redirect(redirect_url));
                }

                let found_user = self
                    .users
                    .find_by_email(tenant.id, &email)
                    .await
                    .map_err(StepExecutionError::Other)?;
                if let Some(user) = found_user {
                    if !self
                        .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), Some(user.id))
                        .await
                        .map_err(StepExecutionError::Other)?
                    {
                        return Err(StepExecutionError::Other(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "user not found".into(),
                        }));
                    }
                    ensure_user_eligible(&user, &flow_session.required_tags)
                        .map_err(StepExecutionError::Other)?;
                    flow_session.user_id = Some(user.id);
                    metadata.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(email.as_str().to_owned()),
                    );
                } else if hrd_has_bound_idps {
                    metadata.insert(
                        "login_identifier".into(),
                        serde_json::Value::String(email.as_str().to_owned()),
                    );
                } else {
                    return Err(StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "user not found".into(),
                    }));
                }
            }
            StepSubmission::Password { email, password } => {
                let Some(user) = self
                    .users
                    .find_by_email(tenant.id, &email)
                    .await
                    .map_err(StepExecutionError::Other)?
                else {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::LoginFailure {
                            user_id: None,
                            principal_hash: Some(self.pii_hasher.hash_principal(email.as_str())),
                            reason_code: "user_not_found".into(),
                            method: LoginMethod::Password,
                        },
                    ));
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "user_not_found".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid email or password".into(),
                    }));
                };
                if !self
                    .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), Some(user.id))
                    .await
                    .map_err(StepExecutionError::Other)?
                {
                    // Run password verification when a hash is present to avoid timing oracle
                    // distinguishing unassigned users from assigned users with wrong passwords.
                    if let Some(stored_hash) = user.password_hash.as_ref() {
                        let _ = self.hasher.verify_secret(&password, stored_hash).await;
                    }
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::LoginFailure {
                            user_id: None,
                            principal_hash: Some(self.pii_hasher.hash_principal(email.as_str())),
                            reason_code: "user_not_found".into(),
                            method: LoginMethod::Password,
                        },
                    ));
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        None,
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "user_not_found".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid email or password".into(),
                    }));
                }
                if let Err(err) = ensure_user_eligible(&user, &flow_session.required_tags) {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user.id)),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "user_ineligible".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(err));
                }
                let Some(stored_hash) = user.password_hash.as_ref() else {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user.id)),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "password_login_disabled".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "password login not enabled for user".into(),
                    }));
                };
                crate::threat_protection::enforce_not_locked(
                    tenant,
                    &user,
                    self.audit.as_ref(),
                    self.hasher.as_ref(),
                    &password,
                    Some(stored_hash),
                    "invalid username/email or password",
                )
                .await
                .map_err(StepExecutionError::VerificationFailed)?;
                if !self
                    .hasher
                    .verify_secret(&password, stored_hash)
                    .await
                    .map_err(StepExecutionError::Other)?
                {
                    let _ = crate::threat_protection::record_failed_password_attempt(
                        tenant,
                        user.id,
                        self.users.as_ref(),
                        self.audit.as_ref(),
                    )
                    .await
                    .map_err(StepExecutionError::Other)?;
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user.id)),
                        AuditDetails::LoginFailure {
                            user_id: Some(user.id),
                            principal_hash: None,
                            reason_code: "invalid_credentials".into(),
                            method: LoginMethod::Password,
                        },
                    ));
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user.id)),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "invalid_credentials".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid email or password".into(),
                    }));
                }
                crate::threat_protection::clear_failed_password_attempts(
                    tenant,
                    user.id,
                    self.users.as_ref(),
                )
                .await
                .map_err(StepExecutionError::Other)?;
                if !user.email_verified {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user.id)),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "email_not_verified".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "email address must be verified before signing in".into(),
                    }));
                }
                flow_session.user_id = Some(user.id);
                flow_session.record_amr("pwd");
            }
            StepSubmission::Passkey {
                ceremony_id,
                rp_id,
                rp_origin,
                response,
            } => {
                let ceremony = self
                    .passkey_repo
                    .consume_ceremony(tenant.id, ceremony_id, "auth")
                    .await
                    .map_err(StepExecutionError::Other)?
                    .ok_or_else(|| {
                        StepExecutionError::VerificationFailed(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "passkey ceremony expired or invalid".into(),
                        })
                    })?;
                let user_id = ceremony.user_id.ok_or_else(|| {
                    StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "missing user in passkey ceremony".into(),
                    })
                })?;
                let user = self
                    .users
                    .find_by_id(tenant.id, user_id)
                    .await
                    .map_err(StepExecutionError::Other)?
                    .ok_or_else(|| {
                        StepExecutionError::VerificationFailed(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "user not found".into(),
                        })
                    })?;
                if !self
                    .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), Some(user.id))
                    .await
                    .map_err(StepExecutionError::Other)?
                {
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "user not found".into(),
                    }));
                }
                ensure_user_eligible(&user, &flow_session.required_tags)
                    .map_err(StepExecutionError::VerificationFailed)?;
                let stored_passkeys = self
                    .passkey_repo
                    .list_passkeys_for_user(tenant.id, user.id)
                    .await
                    .map_err(StepExecutionError::Other)?;
                let passkey_values = stored_passkeys
                    .into_iter()
                    .map(|p| p.passkey_json)
                    .collect();
                let updated = self
                    .passkeys
                    .finish_authentication_with_update(
                        &rp_id,
                        &rp_origin,
                        response,
                        ceremony.state_json,
                        passkey_values,
                    )
                    .await
                    .map_err(StepExecutionError::VerificationFailed)?;
                if let Some((cred_id, updated_json)) = updated {
                    self.passkey_repo
                        .update_passkey_credential(tenant.id, user.id, &cred_id, updated_json)
                        .await
                        .map_err(StepExecutionError::Other)?;
                }
                flow_session.user_id = Some(user.id);
                flow_session.record_amr("hwk");
            }
            StepSubmission::IdentityProvider {
                idp_slug,
                return_to,
            } => {
                if !target_config.idp_slugs.is_empty()
                    && !target_config.idp_slugs.iter().any(|s| s == &idp_slug)
                {
                    return Err(StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: format!(
                            "identity provider '{idp_slug}' is not allowed in this step"
                        ),
                    }));
                }
                flow_session.current_node_id = Some(target_id.to_owned());
                self.flow_sessions
                    .update(flow_session)
                    .await
                    .map_err(StepExecutionError::Other)?;
                let effective_return_to = return_to.or_else(|| flow_session.return_to.clone());
                let redirect_url = self
                    .federation
                    .start_idp_login_for_flow(
                        tenant,
                        &idp_slug,
                        effective_return_to,
                        &flow_session.required_tags,
                        Some(flow_session.id),
                    )
                    .await
                    .map_err(StepExecutionError::Other)?;
                return Ok(StepExecutionOutcome::Redirect(redirect_url));
            }
            StepSubmission::Totp { code } => {
                let user_id = flow_session.user_id.ok_or_else(|| {
                    StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "primary authentication required before TOTP".into(),
                    })
                })?;
                let totp = self
                    .mfa_repo
                    .find_totp_for_user(tenant.id, user_id)
                    .await
                    .map_err(StepExecutionError::Other)?
                    .filter(|t| t.verified)
                    .ok_or_else(|| {
                        StepExecutionError::VerificationFailed(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "TOTP not enrolled".into(),
                        })
                    })?;
                let last_used_step = self
                    .mfa_repo
                    .get_totp_last_used_step(tenant.id, user_id)
                    .await
                    .map_err(StepExecutionError::Other)?
                    .or(totp.last_used_step);
                let matched_step = self
                    .totp
                    .verify_code_at_step(&totp.secret_base32, &code, last_used_step)
                    .await
                    .map_err(StepExecutionError::Other)?;
                let valid = match matched_step {
                    Some(step) => self
                        .mfa_repo
                        .record_totp_step(tenant.id, user_id, step)
                        .await
                        .map_err(StepExecutionError::Other)?,
                    None => false,
                };
                if !valid {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user_id)),
                        AuditDetails::MfaChallengeFailure {
                            user_id,
                            factor: MfaFactor::Totp,
                            reason_code: "invalid_code".into(),
                        },
                    ));
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user_id)),
                        AuditDetails::AuthFlowStepFailed {
                            flow_id: flow_session.id,
                            step_id: target_id.to_owned(),
                            reason_code: "invalid_totp_code".into(),
                        },
                    ));
                    return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid TOTP code".into(),
                    }));
                }
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref.clone(),
                    Some(ActorRef::user(user_id)),
                    AuditDetails::MfaChallengeSuccess {
                        user_id,
                        factor: MfaFactor::Totp,
                    },
                ));
                flow_session.record_amr("otp");
            }
            StepSubmission::EmailOtp { code } => {
                if !tenant.settings.authenticators.email_otp.enabled {
                    return Err(StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "email OTP sign-in is disabled for this tenant".into(),
                    }));
                }
                let user_id = flow_session.user_id.ok_or_else(|| {
                    StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "primary authentication required before Email OTP".into(),
                    })
                })?;
                if let Some(code_val) = code {
                    let code_hash = self.signer.sha256_hex(code_val.trim());
                    let valid = self
                        .mfa_repo
                        .consume_email_otp(tenant.id, user_id, &code_hash)
                        .await
                        .map_err(StepExecutionError::Other)?
                        .is_some();
                    if !valid {
                        self.audit.publish(AuditEventDraft::new(
                            AuditOutcome::Failure,
                            tenant_ref.clone(),
                            Some(ActorRef::user(user_id)),
                            AuditDetails::MfaChallengeFailure {
                                user_id,
                                factor: MfaFactor::EmailOtp,
                                reason_code: "invalid_code".into(),
                            },
                        ));
                        self.audit.publish(AuditEventDraft::new(
                            AuditOutcome::Failure,
                            tenant_ref.clone(),
                            Some(ActorRef::user(user_id)),
                            AuditDetails::AuthFlowStepFailed {
                                flow_id: flow_session.id,
                                step_id: target_id.to_owned(),
                                reason_code: "invalid_email_otp".into(),
                            },
                        ));
                        return Err(StepExecutionError::VerificationFailed(DomainError::OAuth {
                            code: OAuthErrorCode::AccessDenied,
                            description: "invalid Email OTP code".into(),
                        }));
                    }
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Success,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user_id)),
                        AuditDetails::MfaChallengeSuccess {
                            user_id,
                            factor: MfaFactor::EmailOtp,
                        },
                    ));
                    // NIST SP 800-63B-4: Email OTP emits distinct `otp_email` and never elevates ACR to AAL2+.
                    flow_session.record_amr("otp_email");
                    if flow_session.acr.as_deref() == Some("urn:rciam:aal2")
                        || flow_session.acr.as_deref() == Some("urn:rciam:aal3")
                    {
                        flow_session.acr = Some("urn:rciam:aal1".into());
                    }
                } else {
                    self.send_email_otp_for_user(tenant, user_id)
                        .await
                        .map_err(StepExecutionError::Other)?;
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Success,
                        tenant_ref.clone(),
                        Some(ActorRef::user(user_id)),
                        AuditDetails::MfaChallengeSent {
                            user_id,
                            factor: MfaFactor::EmailOtp,
                        },
                    ));
                    metadata.insert("email_otp_sent".into(), serde_json::Value::Bool(true));
                    completed = false;
                }
            }
            StepSubmission::MfaEnrollment(action) => {
                let user_id = flow_session.user_id.ok_or_else(|| {
                    StepExecutionError::Other(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "primary authentication required before MFA enrollment".into(),
                    })
                })?;
                match action {
                    MfaEnrollmentSubmission::StartTotp => {
                        let user = self
                            .users
                            .find_by_id(tenant.id, user_id)
                            .await
                            .map_err(StepExecutionError::Other)?
                            .ok_or(StepExecutionError::Other(DomainError::TenantNotFound))?;
                        let (secret, uri) = self
                            .totp
                            .generate_secret(&tenant.display_name, user.email.as_str())
                            .await
                            .map_err(StepExecutionError::Other)?;
                        let enrollment = TotpEnrollment {
                            id: Uuid::new_v4(),
                            tenant_id: tenant.id,
                            user_id: user.id,
                            secret_base32: secret,
                            verified: false,
                            last_used_step: None,
                            created_at: Utc::now(),
                        };
                        self.mfa_repo
                            .save_totp(&enrollment)
                            .await
                            .map_err(StepExecutionError::Other)?;
                        metadata.insert("otpauth_uri".into(), serde_json::Value::String(uri));
                        completed = false;
                    }
                    MfaEnrollmentSubmission::ConfirmTotp { code } => {
                        let enrollment = self
                            .mfa_repo
                            .find_totp_for_user(tenant.id, user_id)
                            .await
                            .map_err(StepExecutionError::Other)?
                            .ok_or_else(|| {
                                StepExecutionError::VerificationFailed(DomainError::Validation(
                                    "no pending TOTP enrollment".into(),
                                ))
                            })?;
                        let last_used_step = self
                            .mfa_repo
                            .get_totp_last_used_step(tenant.id, user_id)
                            .await
                            .map_err(StepExecutionError::Other)?
                            .or(enrollment.last_used_step);
                        let matched_step = self
                            .totp
                            .verify_code_at_step(&enrollment.secret_base32, &code, last_used_step)
                            .await
                            .map_err(StepExecutionError::Other)?;
                        let valid = match matched_step {
                            Some(step) => self
                                .mfa_repo
                                .record_totp_step(tenant.id, user_id, step)
                                .await
                                .map_err(StepExecutionError::Other)?,
                            None => false,
                        };
                        if !valid {
                            return Err(StepExecutionError::VerificationFailed(
                                DomainError::Validation("invalid TOTP verification code".into()),
                            ));
                        }
                        self.mfa_repo
                            .mark_totp_verified(tenant.id, enrollment.id)
                            .await
                            .map_err(StepExecutionError::Other)?;
                        self.audit.publish(AuditEventDraft::new(
                            AuditOutcome::Success,
                            tenant_ref.clone(),
                            Some(ActorRef::user(user_id)),
                            AuditDetails::MfaEnrolled {
                                user_id,
                                factor: MfaFactor::Totp,
                            },
                        ));
                        flow_session.record_amr("otp");
                    }
                }
            }
            StepSubmission::CustomScript { inputs } => {
                // Only a genuine, configured CustomScript node may be completed by a
                // CustomScript submission; never allow free-form inputs to satisfy
                // any other step or a script node without a script.
                let Some(script_cfg) = target_config
                    .script_config
                    .as_ref()
                    .filter(|_| target_kind_enum == AuthenticatorKind::CustomScript)
                else {
                    return Err(StepExecutionError::Other(DomainError::Validation(format!(
                        "flow step '{target_id}' is not a configured custom script step"
                    ))));
                };
                for (k, v) in inputs {
                    flow_session.custom_data.insert(k, v);
                }
                self.execute_script_step(tenant, flow_session, script_cfg)
                    .await
                    .map_err(StepExecutionError::VerificationFailed)?;
            }
        }

        Ok(StepExecutionOutcome::Advanced {
            completed,
            metadata,
        })
    }

    /// Resumes an `AuthFlowSession` after an upstream OIDC or SAML callback completes.
    pub async fn resume_from_federation(
        &self,
        tenant: &Tenant,
        flow_session_id: Uuid,
        callback: FederationCallbackResult,
    ) -> Result<FlowStepOutcome, DomainError> {
        let mut flow_session = self.load_active_session(tenant.id, flow_session_id).await?;
        let flow = self
            .find_flow_by_id_or_slug(tenant.id, flow_session.flow_id, &flow_session.flow_slug)
            .await?;

        flow_session.user_id = callback.session.user_id;
        flow_session.federated_identity = callback.session.federated_identity.as_deref().cloned();
        for method in &callback.session.amr {
            flow_session.record_amr(method);
        }
        flow_session.federation_idp_slug = Some(callback.idp_slug);
        flow_session.federation_session_index = callback.session.upstream_sid.clone();
        flow_session.federation_raw_id_token = callback.session.upstream_id_token.clone();
        if let Some(sub) = callback.session.upstream_subject {
            flow_session
                .custom_data
                .insert("upstream_subject".into(), serde_json::Value::String(sub));
        }

        if let Some(node_id) = flow_session.current_node_id.take()
            && !flow_session.completed_nodes.iter().any(|c| c == &node_id)
        {
            flow_session.mark_completed(&node_id);
        } else {
            // Advance past any uncompleted Identifier step (e.g. explicit ?organization=
            // auto-redirect from start_flow on identifier-first-hrd) so we locate and
            // complete the IdentityProvider step.
            for _ in 0..4 {
                let frontier = self
                    .collect_frontier(tenant, &flow.root, &flow_session)
                    .await?;
                if let Some(idp_node) = frontier
                    .iter()
                    .find(|n| n.kind == AuthenticatorKind::IdentityProvider)
                {
                    flow_session.mark_completed(&idp_node.id);
                    break;
                }
                if frontier.len() == 1 && frontier[0].kind == AuthenticatorKind::Identifier {
                    flow_session.mark_completed(&frontier[0].id);
                    continue;
                }
                break;
            }
        }

        self.advance_or_finalize(tenant, &flow, &mut flow_session, serde_json::Map::new())
            .await
    }

    async fn load_active_session(
        &self,
        tenant_id: TenantId,
        flow_session_id: Uuid,
    ) -> Result<AuthFlowSession, DomainError> {
        let session = self
            .flow_sessions
            .find_by_id(tenant_id, flow_session_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication flow session not found".into(),
            })?;
        if session.expires_at <= Utc::now() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication flow session expired".into(),
            });
        }
        Ok(session)
    }

    async fn advance_or_finalize(
        &self,
        tenant: &Tenant,
        flow: &AuthFlow,
        flow_session: &mut AuthFlowSession,
        metadata: serde_json::Map<String, serde_json::Value>,
    ) -> Result<FlowStepOutcome, DomainError> {
        loop {
            let frontier = self
                .collect_frontier(tenant, &flow.root, flow_session)
                .await?;
            if frontier.is_empty() {
                let session = self.finalize_session(tenant, flow_session).await?;
                return Ok(FlowStepOutcome::Completed(session));
            }

            // Auto-execute non-interactive CustomScript nodes if they are the sole required step.
            if frontier.len() == 1
                && frontier[0].kind == AuthenticatorKind::CustomScript
                && frontier[0]
                    .config
                    .script_config
                    .as_ref()
                    .is_some_and(|c| !c.interactive)
            {
                let node = &frontier[0];
                if let Some(script_cfg) = node.config.script_config.as_ref() {
                    self.execute_script_step(tenant, flow_session, script_cfg)
                        .await?;
                }
                flow_session.mark_completed(&node.id);
                continue;
            }

            let options = self
                .build_prompt_options(tenant, flow_session, &frontier)
                .await?;
            let primary_node_id = options[0].node_id.clone();
            flow_session.current_node_id = Some(primary_node_id.clone());
            self.flow_sessions.update(flow_session).await?;

            return Ok(FlowStepOutcome::Prompt(FlowPrompt {
                flow_session_id: flow_session.id,
                flow_slug: flow.slug.clone(),
                node_id: primary_node_id,
                options,
                metadata,
            }));
        }
    }

    async fn is_user_assigned(
        &self,
        tenant_id: TenantId,
        client_id: Option<&ClientId>,
        user_id: Option<UserId>,
    ) -> Result<bool, DomainError> {
        let Some(cid) = client_id else {
            return Ok(true);
        };
        crate::session::is_user_assigned_to_client(
            self.clients.as_ref(),
            self.users.as_ref(),
            tenant_id,
            cid,
            user_id,
        )
        .await
    }

    async fn finalize_session(
        &self,
        tenant: &Tenant,
        flow_session: &AuthFlowSession,
    ) -> Result<Session, DomainError> {
        // A session may only be issued once at least one real authentication method
        // has been verified. Steps such as `Identifier` (or script-only steps) never
        // record an AMR value, so they can never finalize a session on their own.
        if flow_session.amr.is_empty() {
            let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                flow_session.user_id.map(ActorRef::user),
                AuditDetails::AuthFlowStepFailed {
                    flow_id: flow_session.id,
                    step_id: flow_session.current_node_id.clone().unwrap_or_default(),
                    reason_code: "no_authentication_method".into(),
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description:
                    "authentication flow completed without a verified authentication method".into(),
            });
        }
        let local_user_id = if flow_session.federated_identity.is_some() {
            None
        } else {
            flow_session.user_id
        };
        if !self
            .is_user_assigned(tenant.id, flow_session.client_id.as_ref(), local_user_id)
            .await?
        {
            let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                None,
                AuditDetails::LoginFailure {
                    user_id: None,
                    principal_hash: None,
                    reason_code: "user_not_found".into(),
                    method: LoginMethod::Flow,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            });
        }

        let (mut session, principal_id) = if let Some(fed) = flow_session.federated_identity.clone()
        {
            let pid = fed.principal_id;
            (
                crate::session::new_federated_session(tenant, fed, flow_session.amr.clone()),
                pid,
            )
        } else {
            let user_id = flow_session.user_id.ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication flow completed without an authenticated user".into(),
            })?;
            (
                crate::session::new_session(tenant, user_id, flow_session.amr.clone()),
                user_id,
            )
        };
        session.acr = flow_session.acr.clone();
        session.upstream_idp_slug = flow_session.federation_idp_slug.clone();
        session.upstream_sid = flow_session.federation_session_index.clone();
        session.upstream_id_token = flow_session.federation_raw_id_token.clone();
        session.upstream_subject = flow_session
            .custom_data
            .get("upstream_subject")
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        self.sessions.create(&session).await?;
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(principal_id)),
            AuditDetails::AuthFlowCompleted {
                flow_id: flow_session.id,
                user_id: principal_id,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(principal_id)),
            AuditDetails::LoginSuccess {
                user_id: principal_id,
                method: LoginMethod::Flow,
                mfa_required: false,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(principal_id)),
            AuditDetails::SessionCreated {
                session_id: session.id,
                user_id: principal_id,
                ttl_secs: tenant.settings.session_policy.max_ttl_secs,
            },
        ));
        let _ = self.flow_sessions.delete(tenant.id, flow_session.id).await;
        Ok(session)
    }

    async fn build_prompt_options(
        &self,
        tenant: &Tenant,
        flow_session: &AuthFlowSession,
        frontier: &[FrontierNode],
    ) -> Result<Vec<PromptOption>, DomainError> {
        let mut options = Vec::with_capacity(frontier.len());
        let enabled_idps = if frontier
            .iter()
            .any(|n| n.kind == AuthenticatorKind::IdentityProvider)
        {
            self.federation
                .list_enabled_idps_for_tags(tenant.id, &flow_session.required_tags)
                .await?
        } else {
            Vec::new()
        };

        // Empty org bindings intentionally inherit all tenant IdPs; lookup errors fail closed.
        let org_idp_slugs: Option<Vec<String>> = if let Some(org_id) = flow_session.organization_id
            && let Some(ref orgs) = self.organizations
        {
            match orgs.list_idps(tenant.id, org_id).await {
                Ok(bindings) if !bindings.is_empty() => Some(
                    bindings
                        .into_iter()
                        .filter(|b| b.idp_enabled)
                        .map(|b| b.idp_slug)
                        .collect(),
                ),
                Ok(_) => None,
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant.id,
                        org_id = %org_id,
                        error = %err,
                        "failed to load organization IdP bindings; failing closed"
                    );
                    Some(Vec::new())
                }
            }
        } else {
            None
        };

        for node in frontier {
            let available_idps = if node.kind == AuthenticatorKind::IdentityProvider {
                enabled_idps
                    .iter()
                    .filter(|idp| {
                        node.config.idp_slugs.is_empty()
                            || node.config.idp_slugs.iter().any(|s| s == &idp.slug)
                    })
                    .filter(|idp| {
                        org_idp_slugs
                            .as_ref()
                            .is_none_or(|allowed| allowed.iter().any(|s| s == &idp.slug))
                    })
                    .map(|idp| IdpSummary {
                        slug: idp.slug.clone(),
                        display_name: idp.display_name.clone(),
                        protocol: idp.protocol,
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let prompt_fields = if node.kind == AuthenticatorKind::CustomScript {
                node.config
                    .script_config
                    .as_ref()
                    .map(|c| c.prompt_fields.clone())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let mfa_methods = match node.kind {
                AuthenticatorKind::Totp => vec![MfaMethod::Totp],
                AuthenticatorKind::EmailOtp => vec![MfaMethod::EmailOtp],
                AuthenticatorKind::MfaEnrollment => {
                    if node.config.allowed_mfa_methods.is_empty() {
                        vec![MfaMethod::Totp]
                    } else {
                        node.config.allowed_mfa_methods.clone()
                    }
                }
                _ => Vec::new(),
            };

            options.push(PromptOption {
                node_id: node.id.clone(),
                kind: node.kind,
                config: node.config.clone(),
                available_idps,
                prompt_fields,
                mfa_methods,
            });
        }
        Ok(options)
    }

    async fn collect_frontier(
        &self,
        tenant: &Tenant,
        node: &FlowNode,
        flow_session: &AuthFlowSession,
    ) -> Result<Vec<FrontierNode>, DomainError> {
        if flow_session
            .completed_nodes
            .iter()
            .any(|id| id == node.id())
        {
            return Ok(Vec::new());
        }

        if !self.is_node_active(tenant, node, flow_session).await? {
            return Ok(Vec::new());
        }

        match node {
            FlowNode::Authenticator {
                id, kind, config, ..
            } => {
                if flow_session.federated_identity.is_some()
                    && matches!(
                        kind,
                        AuthenticatorKind::Totp
                            | AuthenticatorKind::EmailOtp
                            | AuthenticatorKind::MfaEnrollment
                    )
                {
                    return Ok(Vec::new());
                }
                if *kind == AuthenticatorKind::Totp
                    && !self
                        .user_has_totp_enrolled(tenant.id, flow_session.user_id)
                        .await?
                {
                    if config.mfa_enforcement == MfaEnforcement::RequiredWithInlineEnrollment {
                        return Ok(vec![FrontierNode {
                            id: id.clone(),
                            kind: AuthenticatorKind::MfaEnrollment,
                            config: config.clone(),
                        }]);
                    }
                    return Ok(Vec::new());
                }
                // If EmailOtp step is Optional or IfEnrolled and user is not enrolled, skip it.
                if *kind == AuthenticatorKind::EmailOtp
                    && matches!(
                        config.mfa_enforcement,
                        MfaEnforcement::Optional | MfaEnforcement::IfEnrolled
                    )
                    && !self
                        .user_has_mfa_enrolled(tenant.id, flow_session.user_id)
                        .await?
                {
                    return Ok(Vec::new());
                }
                Ok(vec![FrontierNode {
                    id: id.clone(),
                    kind: *kind,
                    config: config.clone(),
                }])
            }
            FlowNode::SubFlow { steps, .. } => {
                // If any child in this SubFlow is already completed and all active children are
                // Alternative/Conditional-alternative, the SubFlow itself is satisfied.
                let has_required_child = steps
                    .iter()
                    .any(|s| s.requirement() == StepRequirement::Required);

                if !has_required_child {
                    let any_child_completed = steps
                        .iter()
                        .any(|s| flow_session.completed_nodes.iter().any(|c| c == s.id()));
                    if any_child_completed {
                        return Ok(Vec::new());
                    }

                    // Collect all active alternative/conditional options in this group.
                    let mut group = Vec::new();
                    for child in steps {
                        let mut child_frontier =
                            Box::pin(self.collect_frontier(tenant, child, flow_session)).await?;
                        group.append(&mut child_frontier);
                    }
                    return Ok(group);
                }

                // Sequential execution of Required / Conditional children.
                for child in steps {
                    let child_frontier =
                        Box::pin(self.collect_frontier(tenant, child, flow_session)).await?;
                    if !child_frontier.is_empty() {
                        return Ok(child_frontier);
                    }
                }
                Ok(Vec::new())
            }
        }
    }

    async fn is_node_active(
        &self,
        tenant: &Tenant,
        node: &FlowNode,
        flow_session: &AuthFlowSession,
    ) -> Result<bool, DomainError> {
        match node.requirement() {
            StepRequirement::Disabled => Ok(false),
            StepRequirement::Required | StepRequirement::Alternative => Ok(true),
            StepRequirement::Conditional => match node.condition() {
                Some(cond) => self.evaluate_condition(tenant, cond, flow_session).await,
                None => Ok(false),
            },
        }
    }

    /// Evaluates a `FlowCondition` against the current `AuthFlowSession`.
    pub async fn evaluate_condition(
        &self,
        tenant: &Tenant,
        condition: &FlowCondition,
        flow_session: &AuthFlowSession,
    ) -> Result<bool, DomainError> {
        match condition {
            FlowCondition::HasRegisteredIdps => {
                let idps = self
                    .federation
                    .list_enabled_idps_for_tags(tenant.id, &flow_session.required_tags)
                    .await?;
                Ok(!idps.is_empty())
            }
            FlowCondition::UserHasMfaEnrolled => {
                self.user_has_mfa_enrolled(tenant.id, flow_session.user_id)
                    .await
            }
            FlowCondition::AuthMethodIs { method } => {
                Ok(flow_session.amr.iter().any(|m| m == method))
            }
            FlowCondition::UserStoreIs { slug } => {
                Ok(flow_session.user_store_slug.as_deref() == Some(slug.as_str()))
            }
            FlowCondition::HasOrganization => Ok(flow_session.organization_id.is_some()),
            FlowCondition::HasRole { role } => {
                let effective = self
                    .resolve_effective_rbac_for_flow(tenant, flow_session)
                    .await;
                Ok(effective.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
                    || effective
                        .client_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(role)))
            }
            FlowCondition::HasPermission { permission } => {
                let effective = self
                    .resolve_effective_rbac_for_flow(tenant, flow_session)
                    .await;
                Ok(effective
                    .permissions
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(permission)))
            }
            FlowCondition::OrganizationIs { slug } => {
                if let Some(org_id) = flow_session.organization_id
                    && let Some(ref orgs) = self.organizations
                    && let Ok(org) = orgs.get_organization(tenant.id, org_id).await
                {
                    return Ok(org.slug.eq_ignore_ascii_case(slug));
                }
                Ok(flow_session
                    .custom_data
                    .get("hrd_organization_slug")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(slug)))
            }
            FlowCondition::TagMatches { key, value } => {
                if let Some(uid) = flow_session.user_id
                    && let Some(user) = self.users.find_by_id(tenant.id, uid).await?
                    && let Some(vals) = user.tags.get(key)
                {
                    return Ok(match value {
                        Some(expected) => vals.iter().any(|v| v == expected),
                        None => !vals.is_empty(),
                    });
                }
                if let Some(ref fed) = flow_session.federated_identity
                    && let Some(vals) = fed.tags.get(key)
                {
                    return Ok(match value {
                        Some(expected) => vals.iter().any(|v| v == expected),
                        None => !vals.is_empty(),
                    });
                }
                let req = flow_session.required_tags.get(key);
                Ok(match value {
                    Some(expected) => req.map(String::as_str) == Some(expected.as_str()),
                    None => req.is_some(),
                })
            }
            FlowCondition::Cel { expression } => {
                let user = if let Some(uid) = flow_session.user_id {
                    self.users.find_by_id(tenant.id, uid).await?
                } else if let Some(ref fed) = flow_session.federated_identity {
                    fed.to_transient_user(tenant.id)
                } else {
                    None
                };
                let mut ctx = build_flow_auth_context(
                    tenant,
                    flow_session,
                    user.as_ref(),
                    self.resolve_org_context_for_flow(tenant, flow_session)
                        .await,
                    HookStage::PostAuth,
                );
                let eff = self
                    .resolve_effective_rbac_for_flow(tenant, flow_session)
                    .await;
                ctx.roles = eff.roles;
                ctx.client_roles = eff.client_roles;
                ctx.permissions = eff.permissions;
                if let Some(ref fed) = flow_session.federated_identity
                    && !fed.upstream_claims.is_empty()
                {
                    ctx.upstream_claims = Some(fed.upstream_claims.clone());
                }
                let compiled = compile_cel(expression, ClaimType::Bool)?;
                let val = eval_cel(&compiled, &ctx)?;
                Ok(val.as_bool().unwrap_or(false))
            }
            FlowCondition::And { conditions } => {
                for cond in conditions {
                    if !Box::pin(self.evaluate_condition(tenant, cond, flow_session)).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            FlowCondition::Or { conditions } => {
                for cond in conditions {
                    if Box::pin(self.evaluate_condition(tenant, cond, flow_session)).await? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            FlowCondition::Not { condition } => {
                Ok(!Box::pin(self.evaluate_condition(tenant, condition, flow_session)).await?)
            }
        }
    }

    async fn user_has_totp_enrolled(
        &self,
        tenant_id: TenantId,
        user_id: Option<UserId>,
    ) -> Result<bool, DomainError> {
        let Some(uid) = user_id else {
            return Ok(false);
        };
        Ok(self
            .mfa_repo
            .find_totp_for_user(tenant_id, uid)
            .await?
            .is_some_and(|totp| totp.verified))
    }

    async fn user_has_mfa_enrolled(
        &self,
        tenant_id: TenantId,
        user_id: Option<UserId>,
    ) -> Result<bool, DomainError> {
        if self.user_has_totp_enrolled(tenant_id, user_id).await? {
            return Ok(true);
        }
        let Some(uid) = user_id else {
            return Ok(false);
        };
        let passkeys = self
            .passkey_repo
            .list_passkeys_for_user(tenant_id, uid)
            .await?;
        Ok(!passkeys.is_empty())
    }

    async fn send_email_otp_for_user(
        &self,
        tenant: &Tenant,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        let numeric = u32::from_le_bytes({
            let bytes = Uuid::new_v4().into_bytes();
            [bytes[0], bytes[1], bytes[2], bytes[3]]
        }) % 1_000_000;
        let code = format!("{numeric:06}");
        let code_hash = self.signer.sha256_hex(&code);
        let now = Utc::now();

        let challenge = rciam_domain::models::mfa::EmailOtpChallenge {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: user.id,
            purpose: rciam_domain::models::mfa::EmailOtpPurpose::LoginOtp,
            destination_email: Some(user.email.as_str().to_ascii_lowercase()),
            login_tx_id: None,
            code_hash,
            attempt_count: 0,
            max_attempts: tenant
                .settings
                .authenticators
                .email_otp
                .max_attempts_per_code,
            invalidated_at: None,
            expires_at: now + Duration::minutes(5),
            consumed_at: None,
            created_at: now,
        };
        self.mfa_repo.save_email_otp(&challenge).await?;
        self.email_sender
            .send_otp(&user.email, &tenant.display_name, &code)
            .await
    }

    async fn execute_script_step(
        &self,
        tenant: &Tenant,
        flow_session: &mut AuthFlowSession,
        script_cfg: &ScriptStepConfig,
    ) -> Result<(), DomainError> {
        let user = if let Some(uid) = flow_session.user_id {
            self.users.find_by_id(tenant.id, uid).await?
        } else if let Some(ref fed) = flow_session.federated_identity {
            fed.to_transient_user(tenant.id)
        } else {
            None
        };
        let mut ctx = build_flow_auth_context(
            tenant,
            flow_session,
            user.as_ref(),
            self.resolve_org_context_for_flow(tenant, flow_session)
                .await,
            script_cfg.hook_stage,
        );
        if !flow_session.custom_data.is_empty() {
            ctx.upstream_claims = Some(flow_session.custom_data.clone());
        } else if let Some(ref fed) = flow_session.federated_identity
            && !fed.upstream_claims.is_empty()
        {
            ctx.upstream_claims = Some(fed.upstream_claims.clone());
        }

        let result = self
            .hooks
            .run_inline_script(
                tenant,
                script_cfg.hook_stage,
                script_cfg.script.as_deref(),
                script_cfg.rest_endpoint.as_ref(),
                ctx,
            )
            .await;

        match result {
            Ok(out) => {
                if let Some(reason) = out.denied_reason {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: reason,
                    });
                }
                for (k, v) in out.access_token_claims {
                    flow_session.access_token_claims.insert(k, v);
                }
                for (k, v) in out.id_token_claims {
                    flow_session.id_token_claims.insert(k, v);
                }
                Ok(())
            }
            Err(_) if script_cfg.fail_open => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[derive(Debug, Clone)]
struct FrontierNode {
    id: String,
    kind: AuthenticatorKind,
    config: AuthenticatorConfig,
}

enum StepExecutionOutcome {
    Redirect(String),
    Advanced {
        completed: bool,
        metadata: serde_json::Map<String, serde_json::Value>,
    },
}

enum StepExecutionError {
    VerificationFailed(DomainError),
    Other(DomainError),
}

fn select_frontier_node<'a>(
    frontier: &'a [FrontierNode],
    node_id: Option<&str>,
    submission: &StepSubmission,
) -> Result<&'a FrontierNode, DomainError> {
    // The submission kind is always authoritative: an explicit `node_id` may only
    // select among active nodes of the matching authenticator kind. Otherwise a
    // cheap submission (e.g. `Identifier`) could be used to mark an expensive
    // node (e.g. `Password` or an MFA step) as completed.
    if matches!(submission, StepSubmission::RecoveryCode { .. }) {
        if let Some(id) = node_id {
            let node = frontier.iter().find(|n| n.id == id).ok_or_else(|| {
                DomainError::Validation(format!("flow step '{id}' is not active"))
            })?;
            if !matches!(
                node.kind,
                AuthenticatorKind::Totp | AuthenticatorKind::EmailOtp
            ) {
                return Err(DomainError::Validation(format!(
                    "flow step '{id}' does not accept a recovery code"
                )));
            }
            return Ok(node);
        }
        return frontier
            .iter()
            .find(|n| {
                matches!(
                    n.kind,
                    AuthenticatorKind::Totp | AuthenticatorKind::EmailOtp
                )
            })
            .ok_or_else(|| DomainError::Validation("no active MFA step for recovery code".into()));
    }
    let expected_kind = match submission {
        StepSubmission::Identifier { .. } | StepSubmission::IdentifierLogin { .. } => {
            AuthenticatorKind::Identifier
        }
        StepSubmission::Password { .. } | StepSubmission::PasswordLogin { .. } => {
            AuthenticatorKind::Password
        }
        StepSubmission::Passkey { .. } => AuthenticatorKind::Passkey,
        StepSubmission::IdentityProvider { .. } => AuthenticatorKind::IdentityProvider,
        StepSubmission::Totp { .. } => AuthenticatorKind::Totp,
        StepSubmission::EmailOtp { .. } => AuthenticatorKind::EmailOtp,
        StepSubmission::MfaEnrollment(_) => AuthenticatorKind::MfaEnrollment,
        StepSubmission::CustomScript { .. } => AuthenticatorKind::CustomScript,
        StepSubmission::RecoveryCode { .. } => AuthenticatorKind::Totp,
    };
    if let Some(id) = node_id {
        let node = frontier
            .iter()
            .find(|n| n.id == id)
            .ok_or_else(|| DomainError::Validation(format!("flow step '{id}' is not active")))?;
        if node.kind != expected_kind {
            return Err(DomainError::Validation(format!(
                "flow step '{id}' does not accept a {expected_kind:?} submission"
            )));
        }
        return Ok(node);
    }
    frontier
        .iter()
        .find(|n| n.kind == expected_kind)
        .ok_or_else(|| {
            DomainError::Validation(format!(
                "no active step of kind {:?} in current flow prompt",
                expected_kind
            ))
        })
}

fn ensure_user_eligible(
    user: &User,
    required_tags: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    if !user.enabled {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "user account is disabled".into(),
        });
    }
    if !rciam_domain::models::tags_match_required(&user.tags, required_tags) {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "user does not match required authorization tags".into(),
        });
    }
    Ok(())
}

/// Appends `organization=<org_slug>` to an `/oauth/authorize` `return_to` URL if not already present.
#[must_use]
pub fn append_org_to_authorize_return_to(return_to: &str, org_slug: &str) -> String {
    let trimmed = return_to.trim();
    if trimmed.is_empty() || org_slug.trim().is_empty() {
        return return_to.to_owned();
    }
    let (path, existing_query) = match trimmed.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (trimmed, None),
    };
    if !path.contains("/oauth/authorize") {
        return return_to.to_owned();
    }
    if let Some(q) = existing_query
        && url::form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k == "organization")
    {
        return return_to.to_owned();
    }
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("organization", org_slug.trim())
        .finish();
    match existing_query {
        Some(q) if !q.is_empty() => format!("{path}?{q}&{encoded}"),
        _ => format!("{path}?{encoded}"),
    }
}

fn node_contains_identifier(node: &FlowNode) -> bool {
    match node {
        FlowNode::Authenticator { kind, .. } => *kind == AuthenticatorKind::Identifier,
        FlowNode::SubFlow { steps, .. } => steps.iter().any(node_contains_identifier),
    }
}

fn node_has_idp_or_identifier(node: &FlowNode) -> bool {
    match node {
        FlowNode::Authenticator { kind, .. } => {
            matches!(
                kind,
                AuthenticatorKind::Identifier | AuthenticatorKind::IdentityProvider
            )
        }
        FlowNode::SubFlow { steps, .. } => steps.iter().any(node_has_idp_or_identifier),
    }
}

impl AuthFlowEngine {
    /// Applies Email-Domain HRD matching for an `Identifier` step.
    ///
    /// Returns `(has_enabled_bound_idps, Some(redirect_url))` when auto-redirecting to a bound
    /// enterprise IdP (after marking `target_id` completed and persisting `flow_session`).
    #[allow(clippy::too_many_arguments)]
    async fn try_apply_email_domain_hrd(
        &self,
        tenant: &Tenant,
        tenant_ref: &TenantRef,
        flow_session: &mut AuthFlowSession,
        target_id: &str,
        target_config: &AuthenticatorConfig,
        identifier: &str,
        metadata: &mut serde_json::Map<String, serde_json::Value>,
    ) -> Result<(bool, Option<String>), StepExecutionError> {
        if !target_config.enable_email_domain_hrd || flow_session.organization_id.is_some() {
            return Ok((false, None));
        }
        let Some(ref orgs) = self.organizations else {
            return Ok((false, None));
        };
        let Some((org, bindings)) = orgs
            .resolve_hrd_for_email(tenant, identifier)
            .await
            .map_err(StepExecutionError::Other)?
        else {
            return Ok((false, None));
        };
        let domain = extract_email_domain(identifier).unwrap_or_default();
        flow_session.organization_id = Some(org.id);
        if let Some(ref rt) = flow_session.return_to {
            let updated = append_org_to_authorize_return_to(rt, &org.slug);
            flow_session.return_to = Some(updated.clone());
            metadata.insert("return_to".into(), serde_json::Value::String(updated));
        }
        flow_session.custom_data.insert(
            "hrd_organization_slug".into(),
            serde_json::Value::String(org.slug.clone()),
        );
        flow_session.custom_data.insert(
            "login_identifier".into(),
            serde_json::Value::String(identifier.to_owned()),
        );
        metadata.insert(
            "login_identifier".into(),
            serde_json::Value::String(identifier.to_owned()),
        );
        metadata.insert(
            "organization_slug".into(),
            serde_json::Value::String(org.slug.clone()),
        );
        let enabled_bindings: Vec<_> = bindings.into_iter().filter(|b| b.idp_enabled).collect();
        let has_bound_idps = !enabled_bindings.is_empty();
        let auto_idp = enabled_bindings.iter().find(|b| b.auto_redirect);
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            None,
            AuditDetails::OrganizationHrdMatched {
                organization_id: org.id,
                organization_slug: org.slug.clone(),
                domain,
                auto_redirect: auto_idp.is_some(),
                idp_slug: auto_idp.map(|b| b.idp_slug.clone()),
            },
        ));
        if let Some(idp) = auto_idp {
            flow_session.mark_completed(target_id);
            flow_session.current_node_id = None;
            self.flow_sessions
                .update(flow_session)
                .await
                .map_err(StepExecutionError::Other)?;
            let redirect_url = self
                .federation
                .start_idp_login_for_flow(
                    tenant,
                    &idp.idp_slug,
                    flow_session.return_to.clone(),
                    &flow_session.required_tags,
                    Some(flow_session.id),
                )
                .await
                .map_err(StepExecutionError::Other)?;
            return Ok((has_bound_idps, Some(redirect_url)));
        }
        Ok((has_bound_idps, None))
    }

    async fn resolve_org_context_for_flow(
        &self,
        tenant: &Tenant,
        flow_session: &AuthFlowSession,
    ) -> Option<OrgContext> {
        let org_id: OrganizationId = flow_session.organization_id?;
        let orgs = self.organizations.as_ref()?;
        let org = orgs.get_organization(tenant.id, org_id).await.ok()?;
        let roles = if let Some(user_id) = flow_session.user_id {
            orgs.get_member_roles(tenant.id, org_id, user_id)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Some(OrgContext {
            id: org.id.as_uuid().to_string(),
            slug: org.slug,
            display_name: org.display_name,
            roles,
            metadata: org.metadata,
        })
    }
    async fn resolve_effective_rbac_for_flow(
        &self,
        tenant: &Tenant,
        flow_session: &AuthFlowSession,
    ) -> rciam_domain::models::rbac::EffectiveRbac {
        let Some(ref rbac) = self.rbac else {
            return rciam_domain::models::rbac::EffectiveRbac::default();
        };
        let (group_names, extra_role_names) =
            match (&flow_session.user_id, &flow_session.federated_identity) {
                (None, Some(fed)) => (fed.groups.clone(), fed.mapped_roles.clone()),
                _ => (Vec::new(), Vec::new()),
            };
        let org_ctx = self
            .resolve_org_context_for_flow(tenant, flow_session)
            .await;
        let org = flow_session
            .organization_id
            .map(|id| (id, org_ctx.map_or_else(Vec::new, |o| o.roles)));
        let principal = crate::rbac::RbacPrincipal {
            user_id: flow_session.user_id,
            group_names,
            extra_role_names,
            organization: org,
        };
        let target = crate::rbac::RbacTarget {
            client_id: flow_session
                .client_id
                .as_ref()
                .map(|c| c.as_str().to_owned())
                .unwrap_or_default(),
            resources: Vec::new(),
            scopes: Vec::new(),
            client_assignments: false,
        };
        rbac.resolve_effective(tenant, &principal, &target)
            .await
            .unwrap_or_default()
    }
}

fn build_flow_auth_context(
    tenant: &Tenant,
    flow_session: &AuthFlowSession,
    user: Option<&User>,
    org: Option<OrgContext>,
    stage: HookStage,
) -> AuthContext {
    let client_id_str = flow_session
        .client_id
        .as_ref()
        .map(|c| c.as_str().to_owned())
        .unwrap_or_default();
    let mut ctx = HookPipeline::build_context(
        tenant,
        stage,
        &client_id_str,
        Some("authorization_code"),
        Vec::new(),
        user,
        Vec::new(),
    );
    ctx.org = org;
    ctx
}

/// Returns all built-in authentication flows for a tenant.
#[must_use]
pub fn list_builtin_flows(tenant_id: TenantId) -> Vec<AuthFlow> {
    vec![
        builtin_browser_default(tenant_id),
        builtin_local_mfa_required(tenant_id),
        builtin_federated_only(tenant_id),
        builtin_identifier_first_hrd(tenant_id),
    ]
}

/// Looks up a built-in authentication flow by slug.
#[must_use]
pub fn builtin_flow(tenant_id: TenantId, slug: &str) -> Option<AuthFlow> {
    match slug {
        BUILTIN_BROWSER_DEFAULT => Some(builtin_browser_default(tenant_id)),
        BUILTIN_LOCAL_MFA_REQUIRED => Some(builtin_local_mfa_required(tenant_id)),
        BUILTIN_FEDERATED_ONLY => Some(builtin_federated_only(tenant_id)),
        BUILTIN_IDENTIFIER_FIRST_HRD => Some(builtin_identifier_first_hrd(tenant_id)),
        _ => None,
    }
}

fn builtin_identifier_first_hrd(tenant_id: TenantId) -> AuthFlow {
    let epoch = chrono::DateTime::<Utc>::UNIX_EPOCH;
    AuthFlow {
        id: Uuid::from_u128(4),
        tenant_id,
        slug: BUILTIN_IDENTIFIER_FIRST_HRD.into(),
        display_name: "Identifier First (Email-Domain HRD)".into(),
        description: Some(
            "Prompts for email first and routes verified organization domains to their bound enterprise IdP"
                .into(),
        ),
        acr_value: Some("urn:rciam:loa:hrd".into()),
        root: FlowNode::SubFlow {
            id: "root".into(),
            name: "Identifier First (HRD)".into(),
            requirement: StepRequirement::Required,
            condition: None,
            steps: vec![
                FlowNode::SubFlow {
                    id: "identify".into(),
                    name: "Identify User".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![FlowNode::Authenticator {
                        id: "identifier".into(),
                        kind: AuthenticatorKind::Identifier,
                        requirement: StepRequirement::Required,
                        condition: None,
                        config: AuthenticatorConfig {
                            enable_email_domain_hrd: true,
                            ..AuthenticatorConfig::default()
                        },
                    }],
                },
                FlowNode::SubFlow {
                    id: "primary".into(),
                    name: "Primary Authentication".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "password".into(),
                            kind: AuthenticatorKind::Password,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "passkey".into(),
                            kind: AuthenticatorKind::Passkey,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "idp".into(),
                            kind: AuthenticatorKind::IdentityProvider,
                            requirement: StepRequirement::Conditional,
                            condition: Some(FlowCondition::HasRegisteredIdps),
                            config: AuthenticatorConfig::default(),
                        },
                    ],
                },
                FlowNode::SubFlow {
                    id: "mfa".into(),
                    name: "Multi-Factor Authentication".into(),
                    requirement: StepRequirement::Conditional,
                    condition: Some(FlowCondition::UserHasMfaEnrolled),
                    steps: vec![FlowNode::Authenticator {
                        id: "totp".into(),
                        kind: AuthenticatorKind::Totp,
                        requirement: StepRequirement::Required,
                        condition: None,
                        config: AuthenticatorConfig {
                            mfa_enforcement: MfaEnforcement::IfEnrolled,
                            ..AuthenticatorConfig::default()
                        },
                    }],
                },
            ],
        },
        is_builtin: true,
        enabled: true,
        created_at: epoch,
        updated_at: epoch,
    }
}

fn builtin_browser_default(tenant_id: TenantId) -> AuthFlow {
    let epoch = chrono::DateTime::<Utc>::UNIX_EPOCH;
    AuthFlow {
        id: Uuid::from_u128(1),
        tenant_id,
        slug: BUILTIN_BROWSER_DEFAULT.into(),
        display_name: "Browser Default".into(),
        description: Some("Password, Passkey, or Identity Provider with conditional MFA".into()),
        acr_value: Some("urn:rciam:loa:1".into()),
        root: FlowNode::SubFlow {
            id: "root".into(),
            name: "Browser Default".into(),
            requirement: StepRequirement::Required,
            condition: None,
            steps: vec![
                FlowNode::SubFlow {
                    id: "primary".into(),
                    name: "Primary Authentication".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "password".into(),
                            kind: AuthenticatorKind::Password,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "passkey".into(),
                            kind: AuthenticatorKind::Passkey,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "idp".into(),
                            kind: AuthenticatorKind::IdentityProvider,
                            requirement: StepRequirement::Conditional,
                            condition: Some(FlowCondition::HasRegisteredIdps),
                            config: AuthenticatorConfig::default(),
                        },
                    ],
                },
                FlowNode::SubFlow {
                    id: "mfa".into(),
                    name: "Multi-Factor Authentication".into(),
                    requirement: StepRequirement::Conditional,
                    condition: Some(FlowCondition::UserHasMfaEnrolled),
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "totp".into(),
                            kind: AuthenticatorKind::Totp,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig {
                                mfa_enforcement: MfaEnforcement::IfEnrolled,
                                ..AuthenticatorConfig::default()
                            },
                        },
                        FlowNode::Authenticator {
                            id: "email_otp".into(),
                            kind: AuthenticatorKind::EmailOtp,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig {
                                mfa_enforcement: MfaEnforcement::IfEnrolled,
                                ..AuthenticatorConfig::default()
                            },
                        },
                    ],
                },
            ],
        },
        is_builtin: true,
        enabled: true,
        created_at: epoch,
        updated_at: epoch,
    }
}

fn builtin_local_mfa_required(tenant_id: TenantId) -> AuthFlow {
    let epoch = chrono::DateTime::<Utc>::UNIX_EPOCH;
    AuthFlow {
        id: Uuid::from_u128(2),
        tenant_id,
        slug: BUILTIN_LOCAL_MFA_REQUIRED.into(),
        display_name: "Local MFA Required".into(),
        description: Some("Local authentication with mandatory MFA and inline enrollment".into()),
        acr_value: Some("urn:rciam:loa:2".into()),
        root: FlowNode::SubFlow {
            id: "root".into(),
            name: "Local MFA Required".into(),
            requirement: StepRequirement::Required,
            condition: None,
            steps: vec![
                FlowNode::SubFlow {
                    id: "primary".into(),
                    name: "Primary Authentication".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "password".into(),
                            kind: AuthenticatorKind::Password,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                        FlowNode::Authenticator {
                            id: "passkey".into(),
                            kind: AuthenticatorKind::Passkey,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig::default(),
                        },
                    ],
                },
                FlowNode::SubFlow {
                    id: "mfa".into(),
                    name: "Required MFA".into(),
                    requirement: StepRequirement::Required,
                    condition: None,
                    steps: vec![
                        FlowNode::Authenticator {
                            id: "totp".into(),
                            kind: AuthenticatorKind::Totp,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig {
                                mfa_enforcement: MfaEnforcement::RequiredWithInlineEnrollment,
                                ..AuthenticatorConfig::default()
                            },
                        },
                        FlowNode::Authenticator {
                            id: "email_otp".into(),
                            kind: AuthenticatorKind::EmailOtp,
                            requirement: StepRequirement::Alternative,
                            condition: None,
                            config: AuthenticatorConfig {
                                mfa_enforcement: MfaEnforcement::RequiredWithInlineEnrollment,
                                ..AuthenticatorConfig::default()
                            },
                        },
                        FlowNode::Authenticator {
                            id: "mfa_enrollment".into(),
                            kind: AuthenticatorKind::MfaEnrollment,
                            requirement: StepRequirement::Conditional,
                            condition: Some(FlowCondition::Not {
                                condition: Box::new(FlowCondition::UserHasMfaEnrolled),
                            }),
                            config: AuthenticatorConfig {
                                mfa_enforcement: MfaEnforcement::RequiredWithInlineEnrollment,
                                ..AuthenticatorConfig::default()
                            },
                        },
                    ],
                },
            ],
        },
        is_builtin: true,
        enabled: true,
        created_at: epoch,
        updated_at: epoch,
    }
}

fn builtin_federated_only(tenant_id: TenantId) -> AuthFlow {
    let epoch = chrono::DateTime::<Utc>::UNIX_EPOCH;
    AuthFlow {
        id: Uuid::from_u128(3),
        tenant_id,
        slug: BUILTIN_FEDERATED_ONLY.into(),
        display_name: "Federated Only".into(),
        description: Some("Upstream OIDC/SAML Identity Provider login only".into()),
        acr_value: Some("urn:rciam:loa:fed".into()),
        root: FlowNode::SubFlow {
            id: "root".into(),
            name: "Federated Only".into(),
            requirement: StepRequirement::Required,
            condition: None,
            steps: vec![FlowNode::Authenticator {
                id: "idp".into(),
                kind: AuthenticatorKind::IdentityProvider,
                requirement: StepRequirement::Required,
                condition: None,
                config: AuthenticatorConfig::default(),
            }],
        },
        is_builtin: true,
        enabled: true,
        created_at: epoch,
        updated_at: epoch,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use async_trait::async_trait;
    use rciam_domain::models::auth_context::ResolvedExternalApi;
    use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
    use rciam_domain::models::federation::{
        FederatedIdentity, FederationAuthState, IdentityProvider, OidcIdpConfig,
    };
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::mfa::{
        EmailOtpChallenge, MfaPendingSession, PasskeyCredential, WebAuthnCeremonyState,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::models::user::Group;
    use rciam_domain::ports::federation::{OidcFederationClient, SamlFederationClient};
    use rciam_domain::ports::repositories::FederationRepository;
    use rciam_domain::ports::scripting::ScriptEngine;
    use rciam_domain::values::ids::{GroupId, KeyId, SessionId};
    use rciam_domain::values::oauth::{CodeVerifier, GrantType, PkceChallenge, Scope, ScopeSet};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use secrecy::ExposeSecret;

    use super::*;

    #[allow(clippy::panic)]
    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = Box::pin(fut);
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("mock future returned Pending"),
        }
    }

    #[derive(Default)]
    struct MemFlows(Mutex<Vec<AuthFlow>>);
    #[async_trait]
    impl AuthFlowRepository for MemFlows {
        async fn create(&self, flow: &AuthFlow) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(flow.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<AuthFlow>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|f| f.tenant_id == tenant_id && f.id == id)
                .cloned())
        }
        async fn find_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<AuthFlow>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|f| f.tenant_id == tenant_id && f.slug == slug)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<AuthFlow>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn update(&self, flow: &AuthFlow) -> Result<(), DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard.iter().position(|f| f.id == flow.id) {
                guard[pos] = flow.clone();
            }
            Ok(())
        }
        async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
            let mut guard = self.0.lock().unwrap();
            let before = guard.len();
            guard.retain(|f| !(f.tenant_id == tenant_id && f.id == id));
            Ok(guard.len() < before)
        }
    }

    #[derive(Default)]
    struct MemFlowSessions(Mutex<Vec<AuthFlowSession>>);
    #[async_trait]
    impl AuthFlowSessionRepository for MemFlowSessions {
        async fn create(&self, s: &AuthFlowSession) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(s.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<AuthFlowSession>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id)
                .cloned())
        }
        async fn update(&self, s: &AuthFlowSession) -> Result<(), DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard.iter().position(|x| x.id == s.id) {
                guard[pos] = s.clone();
            }
            Ok(())
        }
        async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
            let mut guard = self.0.lock().unwrap();
            let before = guard.len();
            guard.retain(|s| !(s.tenant_id == tenant_id && s.id == id));
            Ok(guard.len() < before)
        }
        async fn cleanup_expired(&self, before: chrono::DateTime<Utc>) -> Result<u64, DomainError> {
            let mut guard = self.0.lock().unwrap();
            let len_before = guard.len();
            guard.retain(|s| s.expires_at > before);
            Ok((len_before - guard.len()) as u64)
        }
    }

    #[derive(Default)]
    struct MemClients {
        clients: Mutex<Vec<Client>>,
        assignments: Mutex<HashMap<ClientId, rciam_domain::models::client::ClientAssignments>>,
    }
    impl MemClients {
        fn with_clients(clients: Vec<Client>) -> Self {
            Self {
                clients: Mutex::new(clients),
                assignments: Mutex::new(HashMap::new()),
            }
        }
        fn with_assignments(
            clients: Vec<Client>,
            client_id: ClientId,
            assignments: rciam_domain::models::client::ClientAssignments,
        ) -> Self {
            let mut map = HashMap::new();
            map.insert(client_id, assignments);
            Self {
                clients: Mutex::new(clients),
                assignments: Mutex::new(map),
            }
        }
    }
    #[async_trait]
    impl ClientRepository for MemClients {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .clients
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.tenant_id == tenant_id && &c.id == client_id)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self
                .clients
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            self.clients.lock().unwrap().push(client.clone());
            Ok(())
        }
        async fn get_assignments(
            &self,
            _: TenantId,
            client_id: &ClientId,
        ) -> Result<rciam_domain::models::client::ClientAssignments, DomainError> {
            Ok(self
                .assignments
                .lock()
                .unwrap()
                .get(client_id)
                .cloned()
                .unwrap_or_default())
        }
        async fn set_assignments(
            &self,
            _: TenantId,
            client_id: &ClientId,
            assignments: &rciam_domain::models::client::ClientAssignments,
        ) -> Result<(), DomainError> {
            self.assignments
                .lock()
                .unwrap()
                .insert(client_id.clone(), assignments.clone());
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemUsers(Mutex<Vec<User>>);
    #[async_trait]
    impl UserRepository for MemUsers {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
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
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && &u.email == email)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|u| u.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard.iter().position(|u| u.id == user.id) {
                guard[pos] = user.clone();
            } else {
                guard.push(user.clone());
            }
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
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups(&self, _: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(vec![])
        }
        async fn count_group_members(
            &self,
            _: TenantId,
        ) -> Result<HashMap<GroupId, usize>, DomainError> {
            Ok(HashMap::new())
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

    #[derive(Default)]
    struct MemSessions(Mutex<Vec<Session>>);
    #[async_trait]
    impl SessionRepository for MemSessions {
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
        async fn list_active_for_tenant(&self, _: TenantId) -> Result<Vec<Session>, DomainError> {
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
            _: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn extend(
            &self,
            _: TenantId,
            _: SessionId,
            _: chrono::DateTime<Utc>,
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemFederation(Mutex<Vec<IdentityProvider>>);
    #[async_trait]
    impl FederationRepository for MemFederation {
        async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(idp.clone());
            Ok(())
        }
        async fn find_idp_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<IdentityProvider>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.tenant_id == tenant_id && i.slug == slug)
                .cloned())
        }
        async fn list_idps(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<IdentityProvider>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|i| i.tenant_id == tenant_id)
                .cloned()
                .collect())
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

    #[derive(Default)]
    struct MemMfa(Mutex<Option<TotpEnrollment>>);
    #[async_trait]
    impl MfaRepository for MemMfa {
        async fn save_totp(&self, enrollment: &TotpEnrollment) -> Result<(), DomainError> {
            *self.0.lock().unwrap() = Some(enrollment.clone());
            Ok(())
        }
        async fn find_totp_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<TotpEnrollment>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
                .cloned())
        }
        async fn mark_totp_verified(
            &self,
            _tenant_id: TenantId,
            id: Uuid,
        ) -> Result<(), DomainError> {
            if let Some(t) = self.0.lock().unwrap().as_mut().filter(|t| t.id == id) {
                t.verified = true;
            }
            Ok(())
        }
        async fn get_totp_last_used_step(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<i64>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
                .and_then(|t| t.last_used_step))
        }
        async fn record_totp_step(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            step: i64,
        ) -> Result<bool, DomainError> {
            let mut guard = self.0.lock().unwrap();
            let Some(t) = guard
                .as_mut()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
            else {
                return Ok(false);
            };
            if t.last_used_step.is_some_and(|prev| prev >= step) {
                return Ok(false);
            }
            t.last_used_step = Some(step);
            t.verified = true;
            Ok(true)
        }
        async fn save_email_otp(&self, _: &EmailOtpChallenge) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_email_otp(
            &self,
            _: TenantId,
            _: UserId,
            _: &str,
        ) -> Result<Option<EmailOtpChallenge>, DomainError> {
            Ok(None)
        }
        async fn save_pending_mfa(&self, _: &MfaPendingSession) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_pending_mfa(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Option<MfaPendingSession>, DomainError> {
            Ok(None)
        }
    }

    struct StubPasskeyRepo;
    #[async_trait]
    impl PasskeyRepository for StubPasskeyRepo {
        async fn save_passkey(&self, _: &PasskeyCredential) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_passkeys_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<PasskeyCredential>, DomainError> {
            Ok(vec![])
        }
        async fn find_user_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<UserId>, DomainError> {
            Ok(None)
        }
        async fn save_ceremony(&self, _: &WebAuthnCeremonyState) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_ceremony(
            &self,
            _: TenantId,
            _: Uuid,
            _: &str,
        ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
            Ok(None)
        }
    }

    struct StubTotp;
    #[async_trait]
    impl TotpProvider for StubTotp {
        async fn generate_secret(
            &self,
            _: &str,
            email: &str,
        ) -> Result<(SecretString, String), DomainError> {
            Ok((
                SecretString::from("JBSWY3DPEHPK3PXP".to_owned()),
                format!("otpauth://totp/{email}"),
            ))
        }
        async fn verify_code(&self, _: &SecretString, code: &str) -> Result<bool, DomainError> {
            Ok(code == "123456")
        }
    }

    struct StubEmail;
    #[async_trait]
    impl EmailSender for StubEmail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubPasskeys;
    #[async_trait]
    impl PasskeyProvider for StubPasskeys {
        async fn start_registration(
            &self,
            _: &str,
            _: &str,
            _: UserId,
            _: &str,
            _: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({}), serde_json::json!({})))
        }
        async fn finish_registration(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
            _: serde_json::Value,
        ) -> Result<(String, serde_json::Value), DomainError> {
            Ok((String::new(), serde_json::json!({})))
        }
        async fn start_authentication(
            &self,
            _: &str,
            _: &str,
            _: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({}), serde_json::json!({})))
        }
        async fn finish_authentication(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
            _: serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubSigner;
    #[async_trait]
    impl TokenSigner for StubSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unimplemented!()
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unimplemented!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            Ok("jwt".into())
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            Ok("jwe".into())
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            Ok(vec![])
        }
        async fn verify_private_key_jwt(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unimplemented!()
        }
        fn sha256_base64url(&self, v: &str) -> String {
            v.into()
        }
        fn sha256_hex(&self, v: &str) -> String {
            v.into()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            true
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(SecretString::from(secret.expose_secret().to_owned()))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    struct StubScriptEngine;
    #[async_trait]
    impl ScriptEngine for StubScriptEngine {
        async fn run_hook(
            &self,
            _: HookStage,
            script: &str,
            mut ctx: AuthContext,
            _: &[ResolvedExternalApi],
        ) -> Result<AuthContext, DomainError> {
            if script.contains("deny") {
                ctx.denied_reason = Some("denied by script".into());
            }
            ctx.access_token_claims
                .insert("script_ran".into(), serde_json::Value::Bool(true));
            Ok(ctx)
        }
    }

    struct StubOidcFed;
    #[async_trait]
    impl OidcFederationClient for StubOidcFed {
        async fn exchange_code(
            &self,
            _: &OidcIdpConfig,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<FederatedIdentity, DomainError> {
            unreachable!()
        }
    }

    struct StubSamlFed;
    #[async_trait]
    impl SamlFederationClient for StubSamlFed {
        fn build_authn_request_url(
            &self,
            _: &str,
            _: &str,
            _: &rciam_domain::models::federation::SamlIdpConfig,
            _: &str,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn parse_saml_response(
            &self,
            _: &str,
            _: &rciam_domain::models::federation::SamlIdpConfig,
        ) -> Result<FederatedIdentity, DomainError> {
            unreachable!()
        }
    }

    fn make_tenant() -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        }
    }

    fn make_engine(
        flows: Arc<MemFlows>,
        clients: Arc<MemClients>,
        users: Arc<MemUsers>,
        sessions: Arc<MemSessions>,
        mfa: Arc<MemMfa>,
    ) -> AuthFlowEngine {
        let fed_repo = Arc::new(MemFederation::default());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        let federation = FederationService::new(
            fed_repo,
            users.clone(),
            sessions.clone(),
            Arc::new(StubOidcFed),
            Arc::new(StubSamlFed),
            hooks.clone(),
        );
        AuthFlowEngine::new(
            flows,
            Arc::new(MemFlowSessions::default()),
            clients,
            users,
            sessions,
            federation,
            mfa,
            Arc::new(StubPasskeyRepo),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
            hooks,
        )
    }

    #[test]
    fn flow_resolution_respects_priority_order() {
        let mut tenant = make_tenant();
        tenant.settings.default_auth_flow_slug = Some(BUILTIN_FEDERATED_ONLY.into());
        let now = Utc::now();
        let client = Client {
            id: ClientId::parse("app1").unwrap(),
            tenant_id: tenant.id,
            name: "App 1".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::from([GrantType::AuthorizationCode]),
            allowed_scopes: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            auth_flow_slug: Some(BUILTIN_LOCAL_MFA_REQUIRED.into()),
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            token_contract: None,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };

        let engine = make_engine(
            Arc::new(MemFlows::default()),
            Arc::new(MemClients::with_clients(vec![client.clone()])),
            Arc::new(MemUsers::default()),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        // 1. acr_values overrides client & tenant
        let f1 = block_on(engine.resolve_flow(&tenant, Some(&client.id), Some("urn:rciam:loa:1")))
            .unwrap();
        assert_eq!(f1.slug, BUILTIN_BROWSER_DEFAULT);

        // 2. Client.auth_flow_slug overrides tenant
        let f2 = block_on(engine.resolve_flow(&tenant, Some(&client.id), None)).unwrap();
        assert_eq!(f2.slug, BUILTIN_LOCAL_MFA_REQUIRED);

        // 3. TenantSettings.default_auth_flow_slug when no client
        let f3 = block_on(engine.resolve_flow(&tenant, None, None)).unwrap();
        assert_eq!(f3.slug, BUILTIN_FEDERATED_ONLY);

        // 4. Fallback to browser-default
        tenant.settings.default_auth_flow_slug = None;
        let f4 = block_on(engine.resolve_flow(&tenant, None, None)).unwrap();
        assert_eq!(f4.slug, BUILTIN_BROWSER_DEFAULT);
    }

    #[test]
    fn browser_default_password_completes_when_no_mfa_enrolled() {
        let tenant = make_tenant();
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@acme.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some("secret123".into()),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            attributes: Default::default(),
            tags: Default::default(),
            created_at: now,
            updated_at: now,
        };
        let engine = make_engine(
            Arc::new(MemFlows::default()),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        let start = block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap();
        let FlowStepOutcome::Prompt(prompt) = start else {
            panic!("expected initial prompt");
        };
        assert_eq!(prompt.flow_slug, BUILTIN_BROWSER_DEFAULT);
        assert!(
            prompt
                .options
                .iter()
                .any(|o| o.kind == AuthenticatorKind::Password)
        );

        let done = block_on(engine.submit_step(
            &tenant,
            prompt.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap();

        let FlowStepOutcome::Completed(session) = done else {
            panic!("expected completed session");
        };
        assert_eq!(session.user_id, Some(user.id));
        assert_eq!(session.amr, vec!["pwd"]);
        assert_eq!(session.acr.as_deref(), Some("urn:rciam:loa:1"));
    }

    #[test]
    fn local_mfa_required_prompts_inline_enrollment_and_completes() {
        let mut tenant = make_tenant();
        tenant.settings.default_auth_flow_slug = Some(BUILTIN_LOCAL_MFA_REQUIRED.into());
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("bob@acme.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: Some("secret123".into()),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            attributes: Default::default(),
            tags: Default::default(),
            created_at: now,
            updated_at: now,
        };
        let engine = make_engine(
            Arc::new(MemFlows::default()),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected primary prompt");
        };
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected MFA enrollment prompt");
        };
        assert!(
            p2.options
                .iter()
                .any(|o| o.kind == AuthenticatorKind::MfaEnrollment)
        );

        let FlowStepOutcome::Prompt(p3) = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("mfa_enrollment"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp),
        ))
        .unwrap() else {
            panic!("expected otpauth_uri prompt");
        };
        assert!(p3.metadata.contains_key("otpauth_uri"));

        let FlowStepOutcome::Completed(session) = block_on(engine.submit_step(
            &tenant,
            p3.flow_session_id,
            Some("mfa_enrollment"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::ConfirmTotp {
                code: "123456".into(),
            }),
        ))
        .unwrap() else {
            panic!("expected completed session after TOTP confirmation");
        };
        assert_eq!(session.amr, vec!["pwd", "otp"]);
        assert_eq!(session.acr.as_deref(), Some("urn:rciam:loa:2"));
    }

    #[test]
    fn federated_grant_principal_requires_active_session() {
        let mut tenant = make_tenant();
        tenant.settings.session_policy.inactivity_timeout_secs = Some(60);
        let principal = UserId::new();
        let identity = rciam_domain::models::session::TransientFederatedUser {
            idp_id: Uuid::new_v4(),
            idp_slug: "test".into(),
            subject: "subject".into(),
            principal_id: principal,
            email: None,
            email_verified: true,
            display_name: None,
            attributes: Default::default(),
            tags: Default::default(),
            upstream_claims: Default::default(),
            groups: Vec::new(),
            mapped_roles: Vec::new(),
        };
        let mut session = crate::session::new_federated_session(&tenant, identity, vec![]);
        let sid = session.id;
        let sessions = MemSessions(Mutex::new(vec![session.clone()]));
        let users = MemUsers::default();
        let resolve = || {
            block_on(crate::grants::resolve_principal(
                &users,
                Some(&sessions),
                None,
                &tenant,
                None,
                Some(sid),
            ))
        };
        assert_eq!(resolve().unwrap().0.id, principal);
        session.last_activity_at = Utc::now() - Duration::seconds(120);
        *sessions.0.lock().unwrap() = vec![session.clone()];
        assert!(resolve().is_err());
        session.last_activity_at = Utc::now();
        session.revoked_at = Some(Utc::now());
        *sessions.0.lock().unwrap() = vec![session.clone()];
        assert!(resolve().is_err());
        session.revoked_at = None;
        session.expires_at = Utc::now() - Duration::seconds(1);
        *sessions.0.lock().unwrap() = vec![session];
        assert!(resolve().is_err());
        sessions.0.lock().unwrap().clear();
        assert!(resolve().is_err());
    }

    #[test]
    fn condition_evaluator_handles_cel_and_combinators() {
        let tenant = make_tenant();
        let engine = make_engine(
            Arc::new(MemFlows::default()),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers::default()),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );
        let mut session = AuthFlowSession {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            flow_id: Uuid::new_v4(),
            flow_slug: "custom".into(),
            user_id: None,
            federated_identity: None,
            current_node_id: None,
            completed_nodes: vec![],
            amr: vec!["pwd".into()],
            acr: None,
            required_tags: BTreeMap::from([("env".into(), "prod".into())]),
            client_id: None,
            organization_id: None,
            return_to: None,
            federation_idp_slug: None,
            federation_session_index: None,
            federation_raw_id_token: None,
            user_store_slug: None,
            custom_data: serde_json::Map::new(),
            access_token_claims: serde_json::Map::new(),
            id_token_claims: serde_json::Map::new(),
            failed_attempts: 0,
            expires_at: Utc::now() + Duration::minutes(5),
            created_at: Utc::now(),
        };

        let cond = FlowCondition::And {
            conditions: vec![
                FlowCondition::AuthMethodIs {
                    method: "pwd".into(),
                },
                FlowCondition::TagMatches {
                    key: "env".into(),
                    value: Some("prod".into()),
                },
                FlowCondition::Cel {
                    expression: "tenant.slug == 'acme'".into(),
                },
                FlowCondition::Not {
                    condition: Box::new(FlowCondition::UserHasMfaEnrolled),
                },
            ],
        };
        assert!(block_on(engine.evaluate_condition(&tenant, &cond, &session)).unwrap());

        session.amr.clear();
        assert!(!block_on(engine.evaluate_condition(&tenant, &cond, &session)).unwrap());
    }

    #[test]
    fn totp_required_with_inline_enrollment_prompts_mfa_enrollment_when_unenrolled() {
        let mut tenant = make_tenant();
        let now = Utc::now();
        let custom_flow = AuthFlow {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            slug: "totp-inline".into(),
            display_name: "TOTP Inline".into(),
            description: None,
            acr_value: Some("urn:rciam:totp-inline".into()),
            root: FlowNode::SubFlow {
                id: "root".into(),
                name: "Root".into(),
                requirement: StepRequirement::Required,
                condition: None,
                steps: vec![
                    FlowNode::Authenticator {
                        id: "password".into(),
                        kind: AuthenticatorKind::Password,
                        requirement: StepRequirement::Required,
                        condition: None,
                        config: AuthenticatorConfig::default(),
                    },
                    FlowNode::Authenticator {
                        id: "totp".into(),
                        kind: AuthenticatorKind::Totp,
                        requirement: StepRequirement::Required,
                        condition: None,
                        config: AuthenticatorConfig {
                            mfa_enforcement: MfaEnforcement::RequiredWithInlineEnrollment,
                            ..AuthenticatorConfig::default()
                        },
                    },
                ],
            },
            is_builtin: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        tenant.settings.default_auth_flow_slug = Some(custom_flow.slug.clone());

        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@acme.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: Some("secret123".into()),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            attributes: Default::default(),
            tags: Default::default(),
            created_at: now,
            updated_at: now,
        };
        let engine = make_engine(
            Arc::new(MemFlows(Mutex::new(vec![custom_flow]))),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected primary prompt");
        };
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email.clone(),
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected MFA enrollment prompt");
        };
        assert_eq!(p2.options.len(), 1);
        assert_eq!(p2.options[0].kind, AuthenticatorKind::MfaEnrollment);
        assert_eq!(p2.options[0].node_id, "totp");

        let FlowStepOutcome::Prompt(p3) = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("totp"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp),
        ))
        .unwrap() else {
            panic!("expected otpauth_uri prompt");
        };
        assert!(p3.metadata.contains_key("otpauth_uri"));

        let FlowStepOutcome::Completed(session) = block_on(engine.submit_step(
            &tenant,
            p3.flow_session_id,
            Some("totp"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::ConfirmTotp {
                code: "123456".into(),
            }),
        ))
        .unwrap() else {
            panic!("expected completed session after inline TOTP enrollment");
        };
        assert_eq!(session.amr, vec!["pwd", "otp"]);

        // Subsequent login should prompt for TOTP verification (not enrollment).
        let FlowStepOutcome::Prompt(p4) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected primary prompt on second login");
        };
        let FlowStepOutcome::Prompt(p5) = block_on(engine.submit_step(
            &tenant,
            p4.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected TOTP verification prompt on second login");
        };
        assert_eq!(p5.options.len(), 1);
        assert_eq!(p5.options[0].kind, AuthenticatorKind::Totp);
    }

    #[test]
    fn unassigned_user_receives_same_error_as_unknown_user_during_login_flow() {
        let tenant = make_tenant();
        let now = Utc::now();
        let allowed_user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("allowed@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Allowed User".into()),
            password_hash: Some(SecretString::from("secret123".to_owned())),
            attributes: serde_json::Map::new(),
            tags: BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let denied_user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("denied@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Denied User".into()),
            password_hash: Some(SecretString::from("secret123".to_owned())),
            attributes: serde_json::Map::new(),
            tags: BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let client_id = ClientId::parse("restricted-app").unwrap();
        let client = Client {
            id: client_id.clone(),
            tenant_id: tenant.id,
            name: "Restricted App".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::from([GrantType::AuthorizationCode]),
            allowed_scopes: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            token_contract: None,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };

        let engine = make_engine(
            Arc::new(MemFlows::default()),
            Arc::new(MemClients::with_assignments(
                vec![client],
                client_id.clone(),
                rciam_domain::models::client::ClientAssignments {
                    user_ids: vec![allowed_user.id],
                    group_ids: vec![],
                },
            )),
            Arc::new(MemUsers(Mutex::new(vec![
                allowed_user.clone(),
                denied_user.clone(),
            ]))),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        let start = StartFlowInput {
            client_id: Some(client_id),
            ..StartFlowInput::default()
        };

        // Unknown email error
        let FlowStepOutcome::Prompt(p_unknown) =
            block_on(engine.start_flow(&tenant, start.clone())).unwrap()
        else {
            panic!("expected prompt");
        };
        let unknown_err = block_on(engine.submit_step(
            &tenant,
            p_unknown.flow_session_id,
            None,
            StepSubmission::Password {
                email: EmailAddress::parse("nobody@example.com").unwrap(),
                password: SecretString::from("wrong".to_owned()),
            },
        ))
        .unwrap_err();

        // Unassigned existing user gets the exact same error
        let FlowStepOutcome::Prompt(p_denied) =
            block_on(engine.start_flow(&tenant, start.clone())).unwrap()
        else {
            panic!("expected prompt");
        };
        let denied_err = block_on(engine.submit_step(
            &tenant,
            p_denied.flow_session_id,
            None,
            StepSubmission::Password {
                email: denied_user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap_err();

        assert_eq!(denied_err.to_string(), unknown_err.to_string());

        // Assigned user completes login
        let FlowStepOutcome::Prompt(p_allowed) =
            block_on(engine.start_flow(&tenant, start)).unwrap()
        else {
            panic!("expected prompt");
        };
        let outcome = block_on(engine.submit_step(
            &tenant,
            p_allowed.flow_session_id,
            None,
            StepSubmission::Password {
                email: allowed_user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap();
        assert!(matches!(outcome, FlowStepOutcome::Completed(_)));
    }

    fn custom_flow(tenant: &Tenant, slug: &str, steps: Vec<FlowNode>) -> AuthFlow {
        let now = Utc::now();
        AuthFlow {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            slug: slug.into(),
            display_name: slug.into(),
            description: None,
            acr_value: None,
            root: FlowNode::SubFlow {
                id: "root".into(),
                name: "Root".into(),
                requirement: StepRequirement::Required,
                condition: None,
                steps,
            },
            is_builtin: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    fn authenticator(id: &str, kind: AuthenticatorKind, config: AuthenticatorConfig) -> FlowNode {
        FlowNode::Authenticator {
            id: id.into(),
            kind,
            requirement: StepRequirement::Required,
            condition: None,
            config,
        }
    }

    fn verified_user(tenant: &Tenant, email: &str) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse(email).unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: Some("secret123".into()),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            attributes: Default::default(),
            tags: Default::default(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn should_reject_identifier_submission_targeting_password_node() {
        let mut tenant = make_tenant();
        let flow = custom_flow(
            &tenant,
            "id-then-password",
            vec![
                authenticator(
                    "identifier",
                    AuthenticatorKind::Identifier,
                    AuthenticatorConfig::default(),
                ),
                authenticator(
                    "password",
                    AuthenticatorKind::Password,
                    AuthenticatorConfig::default(),
                ),
            ],
        );
        tenant.settings.default_auth_flow_slug = Some(flow.slug.clone());
        let user = verified_user(&tenant, "carol@acme.com");
        let sessions = Arc::new(MemSessions::default());
        let engine = make_engine(
            Arc::new(MemFlows(Mutex::new(vec![flow]))),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            sessions.clone(),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected identifier prompt");
        };
        assert_eq!(p1.node_id, "identifier");
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            Some("identifier"),
            StepSubmission::Identifier {
                email: user.email.clone(),
            },
        ))
        .unwrap() else {
            panic!("expected password prompt");
        };
        assert_eq!(p2.node_id, "password");

        // Replaying an Identifier submission against the password node must not
        // complete the password step.
        let err = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("password"),
            StepSubmission::Identifier {
                email: user.email.clone(),
            },
        ))
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");

        // Without an explicit node id there is no active Identifier step either.
        let err = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            None,
            StepSubmission::Identifier { email: user.email },
        ))
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
        assert!(sessions.0.lock().unwrap().is_empty());
    }

    #[test]
    fn should_reject_custom_script_submission_targeting_mfa_node() {
        let mut tenant = make_tenant();
        let flow = custom_flow(
            &tenant,
            "password-then-mfa",
            vec![
                authenticator(
                    "password",
                    AuthenticatorKind::Password,
                    AuthenticatorConfig::default(),
                ),
                authenticator(
                    "mfa",
                    AuthenticatorKind::Totp,
                    AuthenticatorConfig {
                        mfa_enforcement: MfaEnforcement::RequiredWithInlineEnrollment,
                        ..AuthenticatorConfig::default()
                    },
                ),
            ],
        );
        tenant.settings.default_auth_flow_slug = Some(flow.slug.clone());
        let user = verified_user(&tenant, "dave@acme.com");
        let sessions = Arc::new(MemSessions::default());
        let engine = make_engine(
            Arc::new(MemFlows(Mutex::new(vec![flow]))),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            sessions.clone(),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected password prompt");
        };
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email.clone(),
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected MFA prompt");
        };
        assert_eq!(p2.node_id, "mfa");

        let err = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("mfa"),
            StepSubmission::CustomScript {
                inputs: serde_json::Map::new(),
            },
        ))
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
        assert!(sessions.0.lock().unwrap().is_empty());
    }

    #[test]
    fn should_reject_custom_script_submission_for_node_without_script_config() {
        let mut tenant = make_tenant();
        let flow = custom_flow(
            &tenant,
            "password-then-empty-script",
            vec![
                authenticator(
                    "password",
                    AuthenticatorKind::Password,
                    AuthenticatorConfig::default(),
                ),
                authenticator(
                    "script",
                    AuthenticatorKind::CustomScript,
                    AuthenticatorConfig::default(),
                ),
            ],
        );
        tenant.settings.default_auth_flow_slug = Some(flow.slug.clone());
        let user = verified_user(&tenant, "erin@acme.com");
        let engine = make_engine(
            Arc::new(MemFlows(Mutex::new(vec![flow]))),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            Arc::new(MemSessions::default()),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected password prompt");
        };
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected script prompt");
        };
        assert_eq!(p2.node_id, "script");
        let err = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("script"),
            StepSubmission::CustomScript {
                inputs: serde_json::Map::new(),
            },
        ))
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
    }

    #[test]
    fn should_not_finalize_session_with_empty_amr() {
        let mut tenant = make_tenant();
        let flow = custom_flow(
            &tenant,
            "identifier-only",
            vec![authenticator(
                "identifier",
                AuthenticatorKind::Identifier,
                AuthenticatorConfig::default(),
            )],
        );
        tenant.settings.default_auth_flow_slug = Some(flow.slug.clone());
        let user = verified_user(&tenant, "frank@acme.com");
        let sessions = Arc::new(MemSessions::default());
        let engine = make_engine(
            Arc::new(MemFlows(Mutex::new(vec![flow]))),
            Arc::new(MemClients::default()),
            Arc::new(MemUsers(Mutex::new(vec![user.clone()]))),
            sessions.clone(),
            Arc::new(MemMfa::default()),
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected identifier prompt");
        };
        let err = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            Some("identifier"),
            StepSubmission::Identifier { email: user.email },
        ))
        .unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(sessions.0.lock().unwrap().is_empty());
    }

    #[test]
    fn brute_force_lockout_persists_failed_attempts_and_deletes_session_at_max() {
        let tenant = make_tenant();
        let user = verified_user(&tenant, "lockout@acme.com");
        let flow_sessions = Arc::new(MemFlowSessions::default());
        let fed_repo = Arc::new(MemFederation::default());
        let users = Arc::new(MemUsers(Mutex::new(vec![user.clone()])));
        let sessions = Arc::new(MemSessions::default());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        let federation = FederationService::new(
            fed_repo,
            users.clone(),
            sessions.clone(),
            Arc::new(StubOidcFed),
            Arc::new(StubSamlFed),
            hooks.clone(),
        );
        let engine = AuthFlowEngine::new(
            Arc::new(MemFlows::default()),
            flow_sessions.clone(),
            Arc::new(MemClients::default()),
            users,
            sessions,
            federation,
            Arc::new(MemMfa::default()),
            Arc::new(StubPasskeyRepo),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
            hooks,
        );

        let FlowStepOutcome::Prompt(prompt) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected prompt");
        };

        for expected in 1..MAX_FLOW_FAILED_ATTEMPTS {
            let err = block_on(engine.submit_step(
                &tenant,
                prompt.flow_session_id,
                None,
                StepSubmission::Password {
                    email: user.email.clone(),
                    password: SecretString::from("wrong".to_owned()),
                },
            ))
            .unwrap_err();
            assert!(matches!(err, DomainError::OAuth { .. }), "{err:?}");
            let stored = block_on(flow_sessions.find_by_id(tenant.id, prompt.flow_session_id))
                .unwrap()
                .unwrap();
            assert_eq!(stored.failed_attempts, expected);
        }

        // 5th failed attempt deletes the flow session
        let err5 = block_on(engine.submit_step(
            &tenant,
            prompt.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email.clone(),
                password: SecretString::from("wrong".to_owned()),
            },
        ))
        .unwrap_err();
        assert!(matches!(err5, DomainError::OAuth { .. }), "{err5:?}");
        assert!(
            block_on(flow_sessions.find_by_id(tenant.id, prompt.flow_session_id))
                .unwrap()
                .is_none(),
            "session must be deleted on 5th failed attempt"
        );

        // Even with the right password afterwards, the flow session is gone
        let err6 = block_on(engine.submit_step(
            &tenant,
            prompt.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap_err();
        assert!(matches!(err6, DomainError::OAuth { .. }), "{err6:?}");
    }

    #[test]
    fn pre_locked_flow_session_is_deleted_and_rejected_immediately() {
        let tenant = make_tenant();
        let user = verified_user(&tenant, "prelocked@acme.com");
        let flow_sessions = Arc::new(MemFlowSessions::default());
        let fed_repo = Arc::new(MemFederation::default());
        let users = Arc::new(MemUsers(Mutex::new(vec![user.clone()])));
        let sessions = Arc::new(MemSessions::default());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        let federation = FederationService::new(
            fed_repo,
            users.clone(),
            sessions.clone(),
            Arc::new(StubOidcFed),
            Arc::new(StubSamlFed),
            hooks.clone(),
        );
        let engine = AuthFlowEngine::new(
            Arc::new(MemFlows::default()),
            flow_sessions.clone(),
            Arc::new(MemClients::default()),
            users,
            sessions,
            federation,
            Arc::new(MemMfa::default()),
            Arc::new(StubPasskeyRepo),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
            hooks,
        );

        let FlowStepOutcome::Prompt(prompt) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected prompt");
        };
        let mut s = block_on(flow_sessions.find_by_id(tenant.id, prompt.flow_session_id))
            .unwrap()
            .unwrap();
        s.failed_attempts = MAX_FLOW_FAILED_ATTEMPTS;
        block_on(flow_sessions.update(&s)).unwrap();

        let err = block_on(engine.submit_step(
            &tenant,
            prompt.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));
        assert!(
            block_on(flow_sessions.find_by_id(tenant.id, prompt.flow_session_id))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn totp_same_step_replay_is_rejected_and_counted_as_failed_attempt() {
        let mut tenant = make_tenant();
        tenant.settings.default_auth_flow_slug = Some(BUILTIN_LOCAL_MFA_REQUIRED.into());
        let user = verified_user(&tenant, "totp-replay@acme.com");
        let flow_sessions = Arc::new(MemFlowSessions::default());
        let mfa = Arc::new(MemMfa::default());
        let fed_repo = Arc::new(MemFederation::default());
        let users = Arc::new(MemUsers(Mutex::new(vec![user.clone()])));
        let sessions = Arc::new(MemSessions::default());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        let federation = FederationService::new(
            fed_repo,
            users.clone(),
            sessions.clone(),
            Arc::new(StubOidcFed),
            Arc::new(StubSamlFed),
            hooks.clone(),
        );
        let engine = AuthFlowEngine::new(
            Arc::new(MemFlows::default()),
            flow_sessions.clone(),
            Arc::new(MemClients::default()),
            users,
            sessions,
            federation,
            mfa,
            Arc::new(StubPasskeyRepo),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
            hooks,
        );

        // First login enrolls + consumes TOTP step
        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected prompt");
        };
        let FlowStepOutcome::Prompt(p2) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email.clone(),
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected enrollment prompt");
        };
        let _ = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("mfa_enrollment"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::StartTotp),
        ))
        .unwrap();
        let FlowStepOutcome::Completed(_) = block_on(engine.submit_step(
            &tenant,
            p2.flow_session_id,
            Some("mfa_enrollment"),
            StepSubmission::MfaEnrollment(MfaEnrollmentSubmission::ConfirmTotp {
                code: "123456".into(),
            }),
        ))
        .unwrap() else {
            panic!("expected completed login");
        };

        // Second login within the same 30s TOTP step must be rejected
        let FlowStepOutcome::Prompt(p3) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected prompt");
        };
        let FlowStepOutcome::Prompt(p4) = block_on(engine.submit_step(
            &tenant,
            p3.flow_session_id,
            None,
            StepSubmission::Password {
                email: user.email,
                password: SecretString::from("secret123".to_owned()),
            },
        ))
        .unwrap() else {
            panic!("expected totp prompt");
        };
        let err = block_on(engine.submit_step(
            &tenant,
            p4.flow_session_id,
            Some("totp"),
            StepSubmission::Totp {
                code: "123456".into(),
            },
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));
        let stored = block_on(flow_sessions.find_by_id(tenant.id, p4.flow_session_id))
            .unwrap()
            .unwrap();
        assert_eq!(stored.failed_attempts, 1);
    }

    #[test]
    fn passkey_step_persists_updated_sign_count_credential_and_counts_failures() {
        struct MemPasskeyRepoWithUpdate {
            passkeys: Mutex<Vec<PasskeyCredential>>,
            ceremonies: Mutex<Vec<WebAuthnCeremonyState>>,
        }
        #[async_trait]
        impl PasskeyRepository for MemPasskeyRepoWithUpdate {
            async fn save_passkey(&self, cred: &PasskeyCredential) -> Result<(), DomainError> {
                self.passkeys.lock().unwrap().push(cred.clone());
                Ok(())
            }
            async fn list_passkeys_for_user(
                &self,
                tenant_id: TenantId,
                user_id: UserId,
            ) -> Result<Vec<PasskeyCredential>, DomainError> {
                Ok(self
                    .passkeys
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|p| p.tenant_id == tenant_id && p.user_id == user_id)
                    .cloned()
                    .collect())
            }
            async fn find_user_by_credential_id(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Option<UserId>, DomainError> {
                Ok(None)
            }
            async fn update_passkey_credential(
                &self,
                tenant_id: TenantId,
                user_id: UserId,
                credential_id: &str,
                passkey_json: serde_json::Value,
            ) -> Result<(), DomainError> {
                for p in self.passkeys.lock().unwrap().iter_mut() {
                    if p.tenant_id == tenant_id
                        && p.user_id == user_id
                        && p.credential_id == credential_id
                    {
                        p.passkey_json = passkey_json.clone();
                    }
                }
                Ok(())
            }
            async fn save_ceremony(
                &self,
                state: &WebAuthnCeremonyState,
            ) -> Result<(), DomainError> {
                self.ceremonies.lock().unwrap().push(state.clone());
                Ok(())
            }
            async fn consume_ceremony(
                &self,
                tenant_id: TenantId,
                id: Uuid,
                kind: &str,
            ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
                let mut guard = self.ceremonies.lock().unwrap();
                if let Some(pos) = guard
                    .iter()
                    .position(|c| c.tenant_id == tenant_id && c.id == id && c.kind == kind)
                {
                    return Ok(Some(guard.remove(pos)));
                }
                Ok(None)
            }
        }

        struct UpdatingPasskeyProvider;
        #[async_trait]
        impl PasskeyProvider for UpdatingPasskeyProvider {
            async fn start_registration(
                &self,
                _: &str,
                _: &str,
                _: UserId,
                _: &str,
                _: Vec<serde_json::Value>,
            ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
                Ok((serde_json::json!({}), serde_json::json!({})))
            }
            async fn finish_registration(
                &self,
                _: &str,
                _: &str,
                _: serde_json::Value,
                _: serde_json::Value,
            ) -> Result<(String, serde_json::Value), DomainError> {
                Ok((String::new(), serde_json::json!({})))
            }
            async fn start_authentication(
                &self,
                _: &str,
                _: &str,
                _: Vec<serde_json::Value>,
            ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
                Ok((serde_json::json!({}), serde_json::json!({})))
            }
            async fn finish_authentication(
                &self,
                _: &str,
                _: &str,
                _: serde_json::Value,
                _: serde_json::Value,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn finish_authentication_with_update(
                &self,
                _: &str,
                _: &str,
                response: serde_json::Value,
                _: serde_json::Value,
                _: Vec<serde_json::Value>,
            ) -> Result<Option<(String, serde_json::Value)>, DomainError> {
                if response.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    Ok(Some((
                        "\"cred-1\"".into(),
                        serde_json::json!({"cred": {"counter": 42}}),
                    )))
                } else {
                    Err(DomainError::Validation("invalid passkey assertion".into()))
                }
            }
        }

        let mut tenant = make_tenant();
        let flow = custom_flow(
            &tenant,
            "passkey-only",
            vec![authenticator(
                "passkey",
                AuthenticatorKind::Passkey,
                AuthenticatorConfig::default(),
            )],
        );
        tenant.settings.default_auth_flow_slug = Some(flow.slug.clone());
        let user = verified_user(&tenant, "pk@acme.com");
        let now = Utc::now();
        let ceremony_id = Uuid::new_v4();
        let passkey_repo = Arc::new(MemPasskeyRepoWithUpdate {
            passkeys: Mutex::new(vec![PasskeyCredential {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: user.id,
                credential_id: "\"cred-1\"".into(),
                label: "Key".into(),
                passkey_json: serde_json::json!({"cred": {"counter": 0}}),
                created_at: now,
            }]),
            ceremonies: Mutex::new(vec![WebAuthnCeremonyState {
                id: ceremony_id,
                tenant_id: tenant.id,
                user_id: Some(user.id),
                kind: "auth".into(),
                state_json: serde_json::json!({}),
                expires_at: now + Duration::minutes(5),
                created_at: now,
            }]),
        });
        let flow_sessions = Arc::new(MemFlowSessions::default());
        let fed_repo = Arc::new(MemFederation::default());
        let users = Arc::new(MemUsers(Mutex::new(vec![user])));
        let sessions = Arc::new(MemSessions::default());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        let federation = FederationService::new(
            fed_repo,
            users.clone(),
            sessions.clone(),
            Arc::new(StubOidcFed),
            Arc::new(StubSamlFed),
            hooks.clone(),
        );
        let engine = AuthFlowEngine::new(
            Arc::new(MemFlows(Mutex::new(vec![flow]))),
            flow_sessions.clone(),
            Arc::new(MemClients::default()),
            users,
            sessions,
            federation,
            Arc::new(MemMfa::default()),
            passkey_repo.clone(),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(UpdatingPasskeyProvider),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
            hooks,
        );

        let FlowStepOutcome::Prompt(p1) =
            block_on(engine.start_flow(&tenant, StartFlowInput::default())).unwrap()
        else {
            panic!("expected prompt");
        };

        // Failed passkey attempt increments failed_attempts
        let err = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            Some("passkey"),
            StepSubmission::Passkey {
                ceremony_id: Uuid::new_v4(),
                rp_id: "auth.acme.com".into(),
                rp_origin: "https://auth.acme.com".into(),
                response: serde_json::json!({"ok": false}),
            },
        ))
        .unwrap_err();
        assert!(matches!(err, DomainError::OAuth { .. }));
        assert_eq!(
            block_on(flow_sessions.find_by_id(tenant.id, p1.flow_session_id))
                .unwrap()
                .unwrap()
                .failed_attempts,
            1
        );

        // Valid passkey assertion completes flow and persists updated signCount JSON
        let FlowStepOutcome::Completed(session) = block_on(engine.submit_step(
            &tenant,
            p1.flow_session_id,
            Some("passkey"),
            StepSubmission::Passkey {
                ceremony_id,
                rp_id: "auth.acme.com".into(),
                rp_origin: "https://auth.acme.com".into(),
                response: serde_json::json!({"ok": true}),
            },
        ))
        .unwrap() else {
            panic!("expected completed session");
        };
        assert_eq!(session.amr, vec!["hwk"]);
        assert_eq!(
            passkey_repo.passkeys.lock().unwrap()[0].passkey_json["cred"]["counter"],
            42
        );
    }
}
