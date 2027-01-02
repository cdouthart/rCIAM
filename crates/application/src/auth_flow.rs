use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{Duration, Utc};
use secrecy::SecretString;
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, LoginMethod, LogoutScope,
    SessionRevokedBy, TenantRef,
};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::client::{Client, ClientKind};
use rciam_domain::models::consent::{ConsentDecision, UserConsent};
use rciam_domain::models::organization::Organization;
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token::{AuthorizationCode, PushedAuthorizationRequest};
use rciam_domain::models::user::populate_oidc_profile_claims;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::{ClientJwksFetcher, SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CimdResolver, ClientRepository, ConsentRepository, ResourceRepository, SessionRepository,
    TokenRepository, UserRepository,
};
use rciam_domain::ports::webhook::BackchannelLogoutDispatcher;
use rciam_domain::values::ids::{ClientId, OrganizationId, SessionId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, PkceChallenge, ScopeSet};
use rciam_domain::values::web::{EmailAddress, RedirectUri};

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};
use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;
use crate::organization::OrganizationService;
use crate::resources::ResourcePolicyService;

/// Input for `GET /oauth/authorize`.
#[derive(Debug, Clone)]
pub struct AuthorizeInput {
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub scope: ScopeSet,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<PkceChallenge>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub request_uri: Option<String>,
    pub max_age: Option<i64>,
    pub organization: Option<String>,
    pub organization_id: Option<OrganizationId>,
}

/// Input for `POST /oauth/par` (RFC 9126).
#[derive(Debug, Clone)]
pub struct PushAuthRequestInput {
    pub client_id: Option<ClientId>,
    pub client_secret: Option<SecretString>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub response_type: Option<String>,
    pub redirect_uri: Option<RedirectUri>,
    pub scope: ScopeSet,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<PkceChallenge>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub prompt: Option<String>,
    pub organization: Option<String>,
    pub request_uri_present: bool,
    pub extra_params: BTreeMap<String, String>,
}

/// Outcome of `POST /oauth/par` (RFC 9126 §2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushAuthRequestOutcome {
    pub request_uri: String,
    pub expires_in: u64,
}

/// Result of `GET /oauth/authorize`: either an immediate redirect or a consent prompt.
#[derive(Debug, Clone)]
pub enum AuthorizeOutcome {
    Redirect(String),
    ConsentRequired(Box<ConsentPrompt>),
}

/// Details rendered to the user when an application requires scope consent.
#[derive(Debug, Clone)]
pub struct ConsentPrompt {
    pub client_id: ClientId,
    pub client_name: String,
    pub redirect_uri: RedirectUri,
    pub requested_scopes: ScopeSet,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<PkceChallenge>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub request_uri: Option<String>,
    pub organization: Option<String>,
    pub organization_name: Option<String>,
    pub branding_override: Option<rciam_domain::models::tenant::OrganizationBrandingOverride>,
}

/// Input parameters for OIDC RP-Initiated Logout 1.0 (`GET`/`POST /oauth/logout`).
#[derive(Debug, Clone, Default)]
pub struct RpInitiatedLogoutInput {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub ui_locales: Option<String>,
    pub cookie_session_id: Option<SessionId>,
}

/// Outcome of an OP-side OIDC RP-Initiated Logout request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpInitiatedLogoutOutcome {
    pub post_logout_redirect_uri: Option<String>,
    pub frontchannel_logout_urls: Vec<String>,
    pub revoked_session_ids: Vec<SessionId>,
    pub backchannel_dispatched: usize,
    pub backchannel_failed: usize,
}

/// Orchestrates local authentication, sessions, `/authorize`, and `/userinfo`.
#[derive(Clone)]
pub struct AuthService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    clients: Arc<dyn ClientRepository>,
    cimd: Arc<dyn CimdResolver>,
    tokens: Arc<dyn TokenRepository>,
    consents: Option<Arc<dyn ConsentRepository>>,
    resources: Option<Arc<dyn ResourceRepository>>,
    organizations: Option<OrganizationService>,
    rbac: Option<crate::rbac::RbacService>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    jwks_fetcher: Option<Arc<dyn ClientJwksFetcher>>,
    backchannel_logout: Option<Arc<dyn BackchannelLogoutDispatcher>>,
    hooks: HookPipeline,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    dpop_nonce_secret: [u8; 32],
}

impl AuthService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        clients: Arc<dyn ClientRepository>,
        cimd: Arc<dyn CimdResolver>,
        tokens: Arc<dyn TokenRepository>,
        keys: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
        hooks: HookPipeline,
    ) -> Self {
        Self {
            users,
            sessions,
            clients,
            cimd,
            tokens,
            consents: None,
            resources: None,
            organizations: None,
            rbac: None,
            keys,
            signer,
            hasher,
            jwks_fetcher: None,
            backchannel_logout: None,
            hooks,
            audit: Arc::new(NoopAuditPublisher),
            pii_hasher: Arc::new(HmacPiiHasher::ephemeral()),
            dpop_nonce_secret: crate::grants::generate_dpop_nonce_secret(),
        }
    }

    #[must_use]
    pub fn with_backchannel_logout_dispatcher(
        mut self,
        dispatcher: Arc<dyn BackchannelLogoutDispatcher>,
    ) -> Self {
        self.backchannel_logout = Some(dispatcher);
        self
    }

    #[must_use]
    pub fn with_dpop_nonce_secret(mut self, secret: [u8; 32]) -> Self {
        self.dpop_nonce_secret = secret;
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

    #[must_use]
    pub fn with_consents(mut self, consents: Arc<dyn ConsentRepository>) -> Self {
        self.consents = Some(consents);
        self
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Arc<dyn ResourceRepository>) -> Self {
        self.resources = Some(resources);
        self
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

    /// Validates and touches an active session cookie for hosted self-service flows.
    pub async fn get_active_session(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        crate::session::validate_and_touch_session(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant,
            session_id,
        )
        .await
    }

    /// Validates `organization` and `client.organization_mode` before redirecting to login.
    ///
    /// When `client.organization_mode == Required` and no `organization` was supplied,
    /// allows continuing to interactive login if the resolved flow has an `Identifier` step
    /// (so Email-Domain HRD can discover the organization) and `prompt_none` is false.
    pub async fn validate_pre_login_organization(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        raw_org: Option<&str>,
        par_org_id: Option<OrganizationId>,
        flow_has_identifier_step: bool,
        prompt_none: bool,
    ) -> Result<Option<Organization>, DomainError> {
        let Some(ref orgs) = self.organizations else {
            return Ok(None);
        };
        let client = self.resolve_client(tenant, client_id).await?;
        let param = raw_org.map(str::trim).filter(|s| !s.is_empty());
        if client.organization_mode
            == rciam_domain::models::client::ClientOrganizationMode::Required
            && param.is_none()
            && par_org_id.is_none()
            && flow_has_identifier_step
            && !prompt_none
        {
            return Ok(None);
        }
        orgs.resolve_org_for_oauth(tenant, &client, param, par_org_id)
            .await
    }

    #[must_use]
    pub fn with_jwks_fetcher(mut self, fetcher: Arc<dyn ClientJwksFetcher>) -> Self {
        self.jwks_fetcher = Some(fetcher);
        self
    }

    fn resource_policy(&self) -> ResourcePolicyService {
        match &self.resources {
            Some(repo) => ResourcePolicyService::new(repo.clone()),
            None => ResourcePolicyService::without_repo(),
        }
    }

    /// Authenticates a local user with email + password and creates a server-side session.
    pub async fn login(
        &self,
        tenant: &Tenant,
        email: &EmailAddress,
        password: &SecretString,
    ) -> Result<Session, DomainError> {
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let Some(user) = self.users.find_by_email(tenant.id, email).await? else {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                None,
                AuditDetails::LoginFailure {
                    user_id: None,
                    principal_hash: Some(self.pii_hasher.hash_principal(email.as_str())),
                    reason_code: "user_not_found".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        };

        if !user.enabled {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "account_disabled".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }

        let Some(stored_hash) = user.password_hash.as_ref() else {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "password_login_disabled".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "password login not enabled for user".into(),
            });
        };

        crate::threat_protection::enforce_not_locked(
            tenant,
            &user,
            self.audit.as_ref(),
            self.hasher.as_ref(),
            password,
            Some(stored_hash),
            "invalid email or password",
        )
        .await?;

        if !self.hasher.verify_secret(password, stored_hash).await? {
            let _ = crate::threat_protection::record_failed_password_attempt(
                tenant,
                user.id,
                self.users.as_ref(),
                self.audit.as_ref(),
            )
            .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "invalid_credentials".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        }

        crate::threat_protection::clear_failed_password_attempts(
            tenant,
            user.id,
            self.users.as_ref(),
        )
        .await?;

        if !user.email_verified {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "email_not_verified".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before signing in".into(),
            });
        }

        let session = crate::session::new_session(tenant, user.id, vec!["pwd".into()]);
        self.sessions.create(&session).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(user.id)),
            AuditDetails::LoginSuccess {
                user_id: user.id,
                method: LoginMethod::Password,
                mfa_required: false,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::SessionCreated {
                session_id: session.id,
                user_id: user.id,
                ttl_secs: tenant.settings.session_policy.max_ttl_secs,
            },
        ));
        Ok(session)
    }

    pub async fn logout(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), DomainError> {
        let existing = self.sessions.find_by_id(tenant_id, session_id).await?;
        crate::session::revoke_session_and_tokens(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant_id,
            session_id,
        )
        .await?;
        if let Some(session) = existing {
            let principal_id = session.principal_id().unwrap_or_else(UserId::new);
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::by_id(tenant_id),
                Some(ActorRef::user(principal_id)),
                AuditDetails::LogoutSuccess {
                    user_id: principal_id,
                    session_id: Some(session_id),
                    scope: LogoutScope::Local,
                },
            ));
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::by_id(tenant_id),
                Some(ActorRef::user(principal_id)),
                AuditDetails::SessionRevoked {
                    session_id,
                    user_id: principal_id,
                    revoked_by: SessionRevokedBy::User,
                },
            ));
        }
        Ok(())
    }

    /// Revokes a session and dispatches OIDC Back-Channel Logout notifications to all
    /// participating clients registered with a `backchannel_logout_uri`.
    pub async fn logout_with_tenant(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<RpInitiatedLogoutOutcome, DomainError> {
        let existing = self.sessions.find_by_id(tenant.id, session_id).await?;
        let (dispatched, failed, frontchannel_urls, had_rp_fanout) = self
            .fan_out_logout_for_session(tenant, session_id, None)
            .await?;
        crate::session::revoke_session_and_tokens(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant.id,
            session_id,
        )
        .await?;
        if let Some(session) = existing {
            let principal_id = session.principal_id().unwrap_or_else(UserId::new);
            let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref.clone(),
                Some(ActorRef::user(principal_id)),
                AuditDetails::LogoutSuccess {
                    user_id: principal_id,
                    session_id: Some(session_id),
                    scope: if had_rp_fanout {
                        LogoutScope::FederatedSlo
                    } else {
                        LogoutScope::Local
                    },
                },
            ));
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref,
                Some(ActorRef::user(principal_id)),
                AuditDetails::SessionRevoked {
                    session_id,
                    user_id: principal_id,
                    revoked_by: SessionRevokedBy::User,
                },
            ));
        }
        Ok(RpInitiatedLogoutOutcome {
            post_logout_redirect_uri: None,
            frontchannel_logout_urls: frontchannel_urls,
            revoked_session_ids: vec![session_id],
            backchannel_dispatched: dispatched,
            backchannel_failed: failed,
        })
    }

    /// Executes OIDC RP-Initiated Logout 1.0, revoking local/hinted sessions and fanning out
    /// Back-Channel Logout 1.0 tokens and Front-Channel Logout 1.0 iframe URLs.
    pub async fn rp_initiated_logout(
        &self,
        tenant: &Tenant,
        input: RpInitiatedLogoutInput,
    ) -> Result<RpInitiatedLogoutOutcome, DomainError> {
        let mut hint_sub: Option<String> = None;
        let mut hint_sid: Option<SessionId> = None;
        let mut hint_audiences: Vec<String> = Vec::new();
        let mut hint_azp: Option<String> = None;

        if let Some(raw_hint) = input
            .id_token_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let jwks = self.keys.jwks_document(tenant.id).await?;
            let claims = self
                .signer
                .verify_id_token_hint(&jwks.keys, raw_hint, tenant.issuer.as_str())
                .await?;
            hint_sub = claims
                .get("sub")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            hint_sid = claims
                .get("sid")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
                .map(SessionId::from_uuid);
            hint_audiences = extract_audiences(&claims);
            hint_azp = claims
                .get("azp")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
        }

        let explicit_client_id = input
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(cid) = explicit_client_id
            && !hint_audiences.is_empty()
            && !hint_audiences.iter().any(|a| a == cid)
            && hint_azp.as_deref() != Some(cid)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "client_id does not match id_token_hint audience".into(),
            });
        }

        let resolved_client_id_str = explicit_client_id
            .map(str::to_owned)
            .or_else(|| hint_azp.clone())
            .or_else(|| (hint_audiences.len() == 1).then(|| hint_audiences[0].clone()));

        let resolved_client = if let Some(cid_str) = resolved_client_id_str.as_deref() {
            let cid = ClientId::parse(cid_str).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid client_id".into(),
            })?;
            match self.resolve_client(tenant, &cid).await {
                Ok(client) if client.enabled => Some(client),
                Ok(_) | Err(_) if input.post_logout_redirect_uri.is_some() => {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidRequest,
                        description: "unknown or disabled client for post_logout_redirect_uri"
                            .into(),
                    });
                }
                Ok(_) | Err(_) => None,
            }
        } else {
            None
        };

        let post_logout_redirect_uri = if let Some(raw_uri) = input
            .post_logout_redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(client) = resolved_client.as_ref() else {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description:
                        "id_token_hint or client_id is required when post_logout_redirect_uri is specified"
                            .into(),
                });
            };
            let parsed = RedirectUri::parse(raw_uri).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid post_logout_redirect_uri".into(),
            })?;
            if !client
                .post_logout_redirect_uris
                .iter()
                .any(|u| u.as_str() == parsed.as_str())
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "post_logout_redirect_uri is not registered for this client"
                        .into(),
                });
            }
            let mut target = url::Url::parse(parsed.as_str()).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid post_logout_redirect_uri".into(),
            })?;
            if let Some(state) = input.state.as_deref().filter(|s| !s.is_empty()) {
                set_query_param(&mut target, "state", state);
            }
            Some(target.into())
        } else {
            None
        };

        let mut sessions_to_revoke: Vec<SessionId> = Vec::new();
        if let Some(cookie_sid) = input.cookie_session_id {
            sessions_to_revoke.push(cookie_sid);
        }
        if let (Some(sid), Some(sub)) = (hint_sid, hint_sub.as_deref())
            && !sessions_to_revoke.contains(&sid)
            && let Some(sess) = self.sessions.find_by_id(tenant.id, sid).await?
            && sess
                .principal_id()
                .is_some_and(|p| p.as_uuid().to_string() == sub)
        {
            sessions_to_revoke.push(sid);
        }

        let mut total_dispatched = 0usize;
        let mut total_failed = 0usize;
        let mut frontchannel_urls: Vec<String> = Vec::new();
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));

        for sid in &sessions_to_revoke {
            let existing = self.sessions.find_by_id(tenant.id, *sid).await?;
            let fallback_sub = existing
                .as_ref()
                .and_then(Session::principal_id)
                .map(|p| p.as_uuid().to_string())
                .or_else(|| hint_sub.clone());
            let fallback = match (resolved_client.as_ref(), fallback_sub.as_deref()) {
                (Some(c), Some(s)) => Some((c, s)),
                _ => None,
            };

            let (dispatched, failed, fc_urls, had_rp_fanout) = self
                .fan_out_logout_for_session(tenant, *sid, fallback)
                .await?;
            total_dispatched += dispatched;
            total_failed += failed;
            for u in fc_urls {
                if !frontchannel_urls.contains(&u) {
                    frontchannel_urls.push(u);
                }
            }

            crate::session::revoke_session_and_tokens(
                self.sessions.as_ref(),
                Some(self.tokens.as_ref()),
                tenant.id,
                *sid,
            )
            .await?;

            if let Some(session) = existing {
                let principal_id = session.principal_id().unwrap_or_else(UserId::new);
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref.clone(),
                    Some(ActorRef::user(principal_id)),
                    AuditDetails::LogoutSuccess {
                        user_id: principal_id,
                        session_id: Some(*sid),
                        scope: if had_rp_fanout {
                            LogoutScope::FederatedSlo
                        } else {
                            LogoutScope::Local
                        },
                    },
                ));
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref.clone(),
                    Some(ActorRef::user(principal_id)),
                    AuditDetails::SessionRevoked {
                        session_id: *sid,
                        user_id: principal_id,
                        revoked_by: SessionRevokedBy::User,
                    },
                ));
            }
        }

        Ok(RpInitiatedLogoutOutcome {
            post_logout_redirect_uri,
            frontchannel_logout_urls: frontchannel_urls,
            revoked_session_ids: sessions_to_revoke,
            backchannel_dispatched: total_dispatched,
            backchannel_failed: total_failed,
        })
    }

    async fn fan_out_logout_for_session(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        fallback_participant: Option<(&Client, &str)>,
    ) -> Result<(usize, usize, Vec<String>, bool), DomainError> {
        let participants = self
            .sessions
            .list_client_participants(tenant.id, session_id)
            .await?;

        let mut targets: Vec<(Client, String)> = Vec::new();
        for p in participants {
            match self.resolve_client(tenant, &p.client_id).await {
                Ok(client) if client.enabled => {
                    if !targets.iter().any(|(c, _)| c.id == client.id) {
                        targets.push((client, p.subject));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        tenant = %tenant.slug,
                        client_id = %p.client_id,
                        error = %e,
                        "skipping logout fan-out for unresolvable client"
                    );
                }
            }
        }

        if let Some((fb_client, fb_sub)) = fallback_participant
            && !targets.iter().any(|(c, _)| c.id == fb_client.id)
        {
            targets.push((fb_client.clone(), fb_sub.to_owned()));
        }

        let mut dispatched = 0usize;
        let mut failed = 0usize;
        let mut frontchannel_urls = Vec::new();
        let mut had_rp_fanout = false;
        let mut cached_signing_key: Option<rciam_domain::models::key::SigningKey> = None;
        let now_ts = Utc::now().timestamp();

        for (client, subject) in targets {
            if let Some(bc_uri) = client.backchannel_logout_uri.as_deref() {
                had_rp_fanout = true;
                if let Some(dispatcher) = self.backchannel_logout.as_ref() {
                    let signing_key = match &cached_signing_key {
                        Some(k) => k,
                        None => {
                            let k = self.keys.ensure_active_key_for_tenant(tenant).await?;
                            cached_signing_key.insert(k)
                        }
                    };
                    let logout_claims = build_backchannel_logout_claims(
                        tenant.issuer.as_str(),
                        &subject,
                        client.id.as_str(),
                        session_id,
                        now_ts,
                    );
                    match self
                        .signer
                        .sign_jwt_with_typ(signing_key, "logout+jwt", &logout_claims)
                        .await
                    {
                        Ok(logout_token) => {
                            match dispatcher
                                .dispatch_logout_token(bc_uri, &logout_token)
                                .await
                            {
                                Ok(()) => {
                                    dispatched += 1;
                                    if let Err(e) = self
                                        .sessions
                                        .mark_client_logged_out(tenant.id, session_id, &client.id)
                                        .await
                                    {
                                        tracing::warn!(
                                            tenant = %tenant.slug,
                                            client_id = %client.id,
                                            error = %e,
                                            "failed to mark client logged out"
                                        );
                                    }
                                }
                                Err(e) => {
                                    failed += 1;
                                    tracing::warn!(
                                        tenant = %tenant.slug,
                                        client_id = %client.id,
                                        backchannel_logout_uri = bc_uri,
                                        error = %e,
                                        "backchannel logout dispatch failed"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            failed += 1;
                            tracing::warn!(
                                tenant = %tenant.slug,
                                client_id = %client.id,
                                error = %e,
                                "failed to sign backchannel logout_token"
                            );
                        }
                    }
                }
            }

            if let Some(fc_uri) = client.frontchannel_logout_uri.as_deref() {
                had_rp_fanout = true;
                if let Some(url) =
                    build_frontchannel_url(fc_uri, tenant.issuer.as_str(), session_id)
                {
                    frontchannel_urls.push(url);
                }
            }
        }

        Ok((dispatched, failed, frontchannel_urls, had_rp_fanout))
    }

    /// Validates `/oauth/par` (RFC 9126) and persists a single-use PAR record.
    pub async fn push_authorization_request(
        &self,
        tenant: &Tenant,
        input: PushAuthRequestInput,
    ) -> Result<PushAuthRequestOutcome, DomainError> {
        if !tenant.settings.par.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "pushed authorization requests are disabled for this tenant".into(),
            });
        }
        if input.request_uri_present {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "request_uri parameter is not allowed at the PAR endpoint".into(),
            });
        }

        let client_id = input.client_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "client_id is required".into(),
        })?;
        let client = self.resolve_client(tenant, &client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }

        let valid_audiences = vec![
            tenant.issuer.endpoint("/oauth/par"),
            tenant.issuer.endpoint("/oauth/token"),
            tenant.issuer.as_str().to_owned(),
        ];
        crate::client_auth::authenticate_client_with_options(
            &client,
            input.client_secret.as_ref(),
            input.client_assertion_type.as_deref(),
            input.client_assertion.as_deref(),
            &valid_audiences,
            self.hasher.as_ref(),
            self.signer.as_ref(),
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            self.audit.as_ref(),
            Some(self.tokens.as_ref()),
            self.jwks_fetcher.as_deref(),
        )
        .await?;

        if input.response_type.as_deref() != Some("code") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "response_type must be 'code'".into(),
            });
        }

        let redirect_uri = input.redirect_uri.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "redirect_uri is required".into(),
        })?;

        if !client
            .allowed_grants
            .contains(&GrantType::AuthorizationCode)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "client is not authorized for authorization_code".into(),
            });
        }
        if !client.redirect_uris.contains(&redirect_uri) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "redirect_uri is not registered for client".into(),
            });
        }
        if client.kind == ClientKind::Public
            && tenant.settings.require_pkce_for_public_clients
            && input.code_challenge.is_none()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "PKCE code_challenge (S256) is required for public clients".into(),
            });
        }
        if let Some(ref prompt) = input.prompt {
            let tokens: Vec<&str> = prompt.split_whitespace().collect();
            if tokens.contains(&"none") && tokens.len() > 1 {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "prompt=none cannot be combined with other prompt values".into(),
                });
            }
        }
        for scope in input.scope.iter() {
            if !client.allowed_scopes.contains(scope) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidScope,
                    description: format!("scope '{scope}' is not allowed for client"),
                });
            }
        }
        let validated_resources = self
            .resource_policy()
            .validate_request(
                tenant,
                &client,
                Some(GrantType::AuthorizationCode),
                Some(&input.scope),
                &input.resources,
            )
            .await?
            .identifiers;

        let resolved_org = if let Some(ref orgs) = self.organizations {
            let param = input
                .organization
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            orgs.resolve_org_for_oauth(tenant, &client, param, None)
                .await?
        } else {
            None
        };

        let request_uri = format!(
            "urn:ietf:params:oauth:request_uri:{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let request_uri_hash = self.signer.sha256_hex(&request_uri);
        let expires_in = tenant.settings.par.request_uri_ttl_secs.max(1);
        let now = Utc::now();
        let expires_at = now + Duration::seconds(i64::try_from(expires_in).unwrap_or(60));
        let par = PushedAuthorizationRequest {
            request_uri_hash,
            tenant_id: tenant.id,
            client_id: client.id,
            organization_id: resolved_org.as_ref().map(|o| o.id),
            redirect_uri,
            scope: input.scope,
            state: input.state,
            nonce: input.nonce,
            code_challenge: input.code_challenge,
            dpop_jkt: input.dpop_jkt,
            resources: validated_resources,
            prompt: input.prompt,
            extra_params: input.extra_params,
            expires_at,
            consumed_at: None,
            created_at: now,
        };
        self.tokens.save_par(&par).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::client(&par.client_id)),
            AuditDetails::ParCreated {
                client_id: par.client_id.clone(),
                scopes: par.scope.iter().map(ToString::to_string).collect(),
            },
        ));

        Ok(PushAuthRequestOutcome {
            request_uri,
            expires_in,
        })
    }

    /// Looks up an active PAR record for `/oauth/authorize` without consuming it.
    pub async fn resolve_par_for_authorize(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        request_uri: &str,
    ) -> Result<PushedAuthorizationRequest, DomainError> {
        let hash = self.signer.sha256_hex(request_uri);
        let par = self
            .tokens
            .find_active_par(tenant.id, &hash)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid, expired, or already used request_uri".into(),
            })?;
        if par.client_id != *client_id {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "request_uri was not issued to this client".into(),
            });
        }
        Ok(par)
    }

    async fn consume_par_if_present(
        &self,
        tenant: &Tenant,
        request_uri: Option<&str>,
    ) -> Result<(), DomainError> {
        if let Some(req_uri) = request_uri {
            let hash = self.signer.sha256_hex(req_uri);
            self.tokens
                .consume_par(tenant.id, &hash)
                .await?
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "invalid, expired, or already used request_uri".into(),
                })?;
        }
        Ok(())
    }

    /// Verifies that `client_id` exists, is enabled, and has `redirect_uri` registered.
    pub async fn validate_client_redirect_uri(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        redirect_uri: &RedirectUri,
    ) -> Result<(), DomainError> {
        let client = self.resolve_client(tenant, client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }
        if !client.redirect_uris.contains(redirect_uri) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "redirect_uri is not registered for client".into(),
            });
        }
        Ok(())
    }

    /// Validates `/oauth/authorize` and either returns a consent prompt or issues
    /// a single-use authorization code redirect URL.
    pub async fn authorize(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        input: AuthorizeInput,
    ) -> Result<AuthorizeOutcome, DomainError> {
        if input.request_uri.is_none() && tenant.settings.par.require_pushed_authorization_requests
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "pushed authorization request (request_uri) is required".into(),
            });
        }
        let scopes_vec: Vec<String> = input.scope.iter().map(|s| s.as_str().to_owned()).collect();
        let pre_ctx = HookPipeline::build_context(
            tenant,
            HookStage::PreAuth,
            input.client_id.as_str(),
            Some("authorization_code"),
            scopes_vec.clone(),
            None,
            vec![],
        );
        self.hooks
            .run_if_configured(tenant, HookStage::PreAuth, pre_ctx)
            .await?;

        let session = crate::session::validate_and_touch_session(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant,
            session_id,
        )
        .await?
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "authentication required".into(),
        })?;

        if let Some(max_age) = input.max_age {
            let age_secs = Utc::now()
                .signed_duration_since(session.created_at)
                .num_seconds();
            if age_secs > max_age {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "authentication required".into(),
                });
            }
        }

        let client = self.resolve_client(tenant, &input.client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }

        if !crate::session::is_user_assigned_to_client(
            self.clients.as_ref(),
            self.users.as_ref(),
            tenant.id,
            &client.id,
            session.user_id,
        )
        .await?
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            });
        }

        if !client
            .allowed_grants
            .contains(&GrantType::AuthorizationCode)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "client is not authorized for authorization_code".into(),
            });
        }

        let (user, groups, upstream_claims) = if let Some(uid) = session.user_id {
            let u = self.users.find_by_id(tenant.id, uid).await?;
            let g = self
                .users
                .list_groups_for_user(tenant.id, uid)
                .await?
                .into_iter()
                .map(|g| g.name)
                .collect();
            (u, g, None)
        } else if let Some(ref fed) = session.federated_identity {
            let up = (!fed.upstream_claims.is_empty()).then(|| fed.upstream_claims.clone());
            (fed.to_transient_user(tenant.id), Vec::new(), up)
        } else {
            (None, Vec::new(), None)
        };
        if let Some(ref u) = user
            && !u.enabled
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        if let Some(ref u) = user
            && !u.email_verified
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }
        let mut post_ctx = HookPipeline::build_context(
            tenant,
            HookStage::PostAuth,
            input.client_id.as_str(),
            Some("authorization_code"),
            scopes_vec,
            user.as_ref(),
            groups,
        );
        post_ctx.upstream_claims = upstream_claims;
        self.hooks
            .run_if_configured(tenant, HookStage::PostAuth, post_ctx)
            .await?;

        if !client.redirect_uris.contains(&input.redirect_uri) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "redirect_uri is not registered for client".into(),
            });
        }

        if client.kind == ClientKind::Public
            && tenant.settings.require_pkce_for_public_clients
            && input.code_challenge.is_none()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "PKCE code_challenge (S256) is required for public clients".into(),
            });
        }

        for scope in input.scope.iter() {
            if !client.allowed_scopes.contains(scope) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidScope,
                    description: format!("scope '{scope}' is not allowed for client"),
                });
            }
        }
        let resolved_org = if let Some(ref orgs) = self.organizations {
            let org = orgs
                .resolve_org_for_oauth(
                    tenant,
                    &client,
                    input.organization.as_deref(),
                    input.organization_id,
                )
                .await?;
            if let Some(ref o) = org {
                let _ = orgs.authorize_org_access(tenant, o, &session).await?;
            }
            org
        } else {
            None
        };

        let validated_resources = self
            .resource_policy()
            .validate_request(
                tenant,
                &client,
                Some(GrantType::AuthorizationCode),
                Some(&input.scope),
                &input.resources,
            )
            .await?
            .identifiers;
        let input = AuthorizeInput {
            resources: validated_resources.clone(),
            organization_id: resolved_org
                .as_ref()
                .map(|o| o.id)
                .or(input.organization_id),
            organization: resolved_org
                .as_ref()
                .map(|o| o.slug.clone())
                .or(input.organization),
            ..input
        };

        if client.consent_required {
            let already_consented = match (&self.consents, session.user_id) {
                (Some(repo), Some(local_uid)) => repo
                    .find_by_user_and_client(tenant.id, local_uid, &client.id)
                    .await?
                    .is_some_and(|c| {
                        c.decision == ConsentDecision::Approved
                            && input.scope.iter().all(|s| c.granted_scopes.contains(s))
                            && input
                                .resources
                                .iter()
                                .all(|r| c.granted_resources.contains(r))
                    }),
                _ => false,
            };
            if !already_consented {
                return Ok(AuthorizeOutcome::ConsentRequired(Box::new(ConsentPrompt {
                    client_id: client.id,
                    client_name: client.name,
                    redirect_uri: input.redirect_uri,
                    requested_scopes: input.scope,
                    state: input.state,
                    nonce: input.nonce,
                    code_challenge: input.code_challenge,
                    dpop_jkt: input.dpop_jkt,
                    resources: validated_resources,
                    request_uri: input.request_uri,
                    organization: resolved_org.as_ref().map(|o| o.slug.clone()),
                    organization_name: resolved_org.as_ref().map(|o| o.display_name.clone()),
                    branding_override: resolved_org.and_then(|o| o.branding_override),
                })));
            }
        }

        self.consume_par_if_present(tenant, input.request_uri.as_deref())
            .await?;

        let principal_id = session
            .principal_id()
            .ok_or_else(|| DomainError::Internal("session missing principal identity".into()))?;
        let redirect_url = self
            .issue_auth_code_redirect(
                tenant,
                session.user_id,
                principal_id,
                Some(session.id),
                &client,
                input,
            )
            .await?;
        Ok(AuthorizeOutcome::Redirect(redirect_url))
    }

    /// Records the user's consent decision and returns `(user_id, redirect_url)`.
    pub async fn submit_consent(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        input: AuthorizeInput,
        approved: bool,
    ) -> Result<(UserId, String), DomainError> {
        let session = crate::session::validate_and_touch_session(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant,
            session_id,
        )
        .await?
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "authentication required".into(),
        })?;

        if let Some(max_age) = input.max_age {
            let age_secs = Utc::now()
                .signed_duration_since(session.created_at)
                .num_seconds();
            if age_secs > max_age {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "authentication required".into(),
                });
            }
        }

        let client = self.resolve_client(tenant, &input.client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
            });
        }

        if !crate::session::is_user_assigned_to_client(
            self.clients.as_ref(),
            self.users.as_ref(),
            tenant.id,
            &client.id,
            session.user_id,
        )
        .await?
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            });
        }
        if !client
            .allowed_grants
            .contains(&GrantType::AuthorizationCode)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "client is not authorized for authorization_code".into(),
            });
        }
        if !client.redirect_uris.contains(&input.redirect_uri) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "redirect_uri is not registered for client".into(),
            });
        }
        if client.kind == ClientKind::Public
            && tenant.settings.require_pkce_for_public_clients
            && input.code_challenge.is_none()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "PKCE code_challenge (S256) is required for public clients".into(),
            });
        }
        for scope in input.scope.iter() {
            if !client.allowed_scopes.contains(scope) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidScope,
                    description: format!("scope '{scope}' is not allowed for client"),
                });
            }
        }
        let resolved_org = if let Some(ref orgs) = self.organizations {
            let org = orgs
                .resolve_org_for_oauth(
                    tenant,
                    &client,
                    input.organization.as_deref(),
                    input.organization_id,
                )
                .await?;
            if approved && let Some(ref o) = org {
                let _ = orgs.authorize_org_access(tenant, o, &session).await?;
            }
            org
        } else {
            None
        };
        let validated_resources = self
            .resource_policy()
            .validate_request(
                tenant,
                &client,
                Some(GrantType::AuthorizationCode),
                Some(&input.scope),
                &input.resources,
            )
            .await?
            .identifiers;
        let input = AuthorizeInput {
            resources: validated_resources,
            organization_id: resolved_org
                .as_ref()
                .map(|o| o.id)
                .or(input.organization_id),
            organization: resolved_org
                .as_ref()
                .map(|o| o.slug.clone())
                .or(input.organization),
            ..input
        };

        if let (Some(repo), Some(local_uid)) = (&self.consents, session.user_id) {
            let now = Utc::now();
            let consent = UserConsent {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: local_uid,
                client_id: client.id.clone(),
                granted_scopes: if approved {
                    input.scope.clone()
                } else {
                    ScopeSet::default()
                },
                granted_resources: if approved {
                    input.resources.clone()
                } else {
                    Vec::new()
                },
                decision: if approved {
                    ConsentDecision::Approved
                } else {
                    ConsentDecision::Denied
                },
                created_at: now,
                updated_at: now,
            };
            repo.record(&consent).await?;
        }

        self.consume_par_if_present(tenant, input.request_uri.as_deref())
            .await?;

        let principal_id = session
            .principal_id()
            .ok_or_else(|| DomainError::Internal("session missing principal identity".into()))?;
        if approved {
            let url = self
                .issue_auth_code_redirect(
                    tenant,
                    session.user_id,
                    principal_id,
                    Some(session.id),
                    &client,
                    input,
                )
                .await?;
            return Ok((principal_id, url));
        }

        let mut redirect = Url::parse(input.redirect_uri.as_str()).map_err(|e| {
            DomainError::Internal(format!("validated redirect_uri failed to parse: {e}"))
        })?;
        {
            let mut pairs = redirect.query_pairs_mut();
            pairs.append_pair("error", "access_denied");
            pairs.append_pair("error_description", "user denied consent");
            if let Some(state) = &input.state {
                pairs.append_pair("state", state);
            }
        }
        Ok((principal_id, redirect.into()))
    }

    async fn issue_auth_code_redirect(
        &self,
        tenant: &Tenant,
        user_id: Option<UserId>,
        principal_id: UserId,
        session_id: Option<SessionId>,
        client: &Client,
        input: AuthorizeInput,
    ) -> Result<String, DomainError> {
        let raw_code = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let code_hash = self.signer.sha256_hex(&raw_code);
        let now = Utc::now();

        let record = AuthorizationCode {
            code_hash,
            tenant_id: tenant.id,
            client_id: client.id.clone(),
            user_id,
            session_id,
            organization_id: input.organization_id,
            redirect_uri: input.redirect_uri.clone(),
            scope: input.scope,
            code_challenge: input.code_challenge,
            nonce: input.nonce,
            dpop_jkt: input.dpop_jkt,
            resources: input.resources,
            expires_at: now + Duration::minutes(5),
            consumed_at: None,
            created_at: now,
        };
        self.tokens.save_auth_code(&record).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(principal_id)),
            AuditDetails::AuthorizationCodeIssued {
                client_id: record.client_id.clone(),
                user_id: principal_id,
                scopes: record.scope.iter().map(ToString::to_string).collect(),
                pkce_used: record.code_challenge.is_some(),
                dpop_used: record.dpop_jkt.is_some(),
            },
        ));

        let mut redirect = Url::parse(input.redirect_uri.as_str()).map_err(|e| {
            DomainError::Internal(format!("validated redirect_uri failed to parse: {e}"))
        })?;
        {
            let mut pairs = redirect.query_pairs_mut();
            pairs.append_pair("code", &raw_code);
            if let Some(state) = &input.state {
                pairs.append_pair("state", state);
            }
        }
        Ok(redirect.into())
    }

    /// OIDC UserInfo endpoint (`/oauth/userinfo`).
    pub async fn userinfo(
        &self,
        tenant: &Tenant,
        bearer_token: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let htu = tenant.issuer.endpoint("/oauth/userinfo");
        self.userinfo_with_dpop(tenant, "Bearer", bearer_token, None, "GET", &htu)
            .await
    }

    /// OIDC UserInfo endpoint (`/oauth/userinfo`) with RFC 9449 DPoP verification.
    pub async fn userinfo_with_dpop(
        &self,
        tenant: &Tenant,
        auth_scheme: &str,
        token: &str,
        dpop_proof: Option<&str>,
        htm: &str,
        htu: &str,
    ) -> Result<serde_json::Value, DomainError> {
        let jwks = self.keys.jwks_document(tenant.id).await?;
        let effective_token = crate::grants::maybe_decrypt_jwe_token(
            self.signer.as_ref(),
            &self.keys,
            tenant.id,
            token,
        )
        .await?;
        let claims = self
            .signer
            .verify_bearer_jwt(&jwks.keys, &effective_token, tenant.issuer.as_str())
            .await?;

        crate::grants::verify_dpop_resource_binding(
            self.signer.as_ref(),
            Some(self.tokens.as_ref()),
            Some(&self.dpop_nonce_secret),
            tenant,
            &claims,
            auth_scheme,
            token,
            dpop_proof,
            htm,
            htu,
        )
        .await?;

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "token missing sub claim".into(),
            })?;

        let user_id = Uuid::parse_str(sub)
            .map(rciam_domain::values::ids::UserId::from_uuid)
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "token sub is not a user".into(),
            })?;

        let mut active_session = None;
        if let Some(sid_str) = claims.get("sid").and_then(|v| v.as_str())
            && let Ok(sid_uuid) = Uuid::parse_str(sid_str)
        {
            let sid = SessionId::from_uuid(sid_uuid);
            let session = crate::session::validate_and_touch_session(
                self.sessions.as_ref(),
                Some(self.tokens.as_ref()),
                tenant,
                sid,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "session expired or revoked".into(),
            })?;
            active_session = Some(session);
        }

        let (user, group_names, mapped_roles, is_transient) = if let Some(fed) = active_session
            .as_ref()
            .and_then(|s| s.federated_identity.as_ref())
            .filter(|f| f.principal_id == user_id)
        {
            let u = fed
                .to_transient_user(tenant.id)
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "invalid federated user identity".into(),
                })?;
            (u, fed.groups.clone(), fed.mapped_roles.clone(), true)
        } else {
            let u = self
                .users
                .find_by_id(tenant.id, user_id)
                .await?
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "user not found".into(),
                })?;
            if !u.enabled {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "user account is disabled".into(),
                });
            }
            let groups = self
                .users
                .list_groups_for_user(tenant.id, u.id)
                .await?
                .into_iter()
                .map(|g| g.name)
                .collect();
            (u, groups, Vec::new(), false)
        };

        let scopes: std::collections::BTreeSet<&str> = claims
            .get("scope")
            .and_then(|v| v.as_str())
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();

        let mut claims_obj = serde_json::Map::new();
        claims_obj.insert(
            "sub".into(),
            serde_json::json!(user.id.as_uuid().to_string()),
        );
        if scopes.contains("email") {
            claims_obj.insert("email".into(), serde_json::json!(user.email.as_str()));
            claims_obj.insert(
                "email_verified".into(),
                serde_json::json!(user.email_verified),
            );
        }
        if scopes.contains("profile") {
            populate_oidc_profile_claims(&user, &mut claims_obj);
        }
        if scopes.contains("address")
            && let Some(addr) = user.attributes.get("address")
            && !addr.is_null()
        {
            claims_obj.insert("address".into(), addr.clone());
        }
        if scopes.contains("phone") {
            if let Some(phone) = user.attributes.get("phone_number")
                && !phone.is_null()
            {
                claims_obj.insert("phone_number".into(), phone.clone());
            }
            if let Some(verified) = user.attributes.get("phone_number_verified")
                && !verified.is_null()
            {
                claims_obj.insert("phone_number_verified".into(), verified.clone());
            }
        }
        if tenant.settings.include_groups_in_id_token || scopes.contains("groups") {
            claims_obj.insert("groups".into(), serde_json::json!(group_names));
        }
        if let Some(ref rbac) = self.rbac {
            let scope_list: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            let client_id = claims
                .get("client_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let org_id = claims
                .get("org_id")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
                .map(OrganizationId::from_uuid);
            let principal = crate::rbac::RbacPrincipal {
                user_id: (!is_transient).then_some(user.id),
                group_names: if is_transient {
                    group_names.clone()
                } else {
                    Vec::new()
                },
                extra_role_names: mapped_roles,
                organization: org_id.map(|id| (id, Vec::new())),
            };
            let target = crate::rbac::RbacTarget {
                client_id,
                resources: Vec::new(),
                scopes: scope_list.clone(),
                client_assignments: false,
            };
            let effective = rbac.resolve_effective(tenant, &principal, &target).await?;
            let roles_allowed =
                !tenant.settings.rbac.require_roles_scope || scopes.contains("roles");
            if tenant.settings.rbac.include_roles_in_id_token && roles_allowed {
                if !effective.roles.is_empty() {
                    claims_obj.insert("roles".into(), serde_json::json!(effective.roles));
                }
                if !effective.client_roles.is_empty() {
                    claims_obj.insert(
                        "client_roles".into(),
                        serde_json::json!(effective.client_roles),
                    );
                }
            }
        }

        Ok(serde_json::Value::Object(claims_obj))
    }

    async fn resolve_client(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
    ) -> Result<Client, DomainError> {
        if let Some(client) = self.clients.find(tenant.id, client_id).await? {
            return Ok(client);
        }
        if client_id.is_cimd() {
            return self.cimd.resolve(tenant, client_id).await;
        }
        Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "unknown client".into(),
        })
    }
}

fn extract_audiences(claims: &serde_json::Value) -> Vec<String> {
    match claims.get("aud") {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn set_query_param(url: &mut url::Url, key: &str, value: &str) {
    let retained = url
        .query_pairs()
        .filter(|(existing_key, _)| existing_key.as_ref() != key)
        .map(|(existing_key, existing_value)| {
            (existing_key.into_owned(), existing_value.into_owned())
        })
        .collect::<Vec<_>>();
    url.set_query(None);
    {
        let mut pairs = url.query_pairs_mut();
        for (existing_key, existing_value) in retained {
            pairs.append_pair(&existing_key, &existing_value);
        }
        pairs.append_pair(key, value);
    }
}

fn build_backchannel_logout_claims(
    issuer: &str,
    subject: &str,
    audience: &str,
    session_id: SessionId,
    issued_at: i64,
) -> serde_json::Value {
    let mut claims = serde_json::Map::new();
    claims.insert("iss".into(), serde_json::json!(issuer));
    claims.insert("sub".into(), serde_json::json!(subject));
    claims.insert("aud".into(), serde_json::json!(audience));
    claims.insert("iat".into(), serde_json::json!(issued_at));
    claims.insert(
        "exp".into(),
        serde_json::json!(issued_at.saturating_add(120)),
    );
    claims.insert("jti".into(), serde_json::json!(Uuid::new_v4().to_string()));
    claims.insert(
        "sid".into(),
        serde_json::json!(session_id.as_uuid().to_string()),
    );
    claims.insert(
        "events".into(),
        serde_json::json!({
            "http://schemas.openid.net/event/backchannel-logout": {}
        }),
    );
    serde_json::Value::Object(claims)
}

fn build_frontchannel_url(base_uri: &str, issuer: &str, session_id: SessionId) -> Option<String> {
    let mut url = url::Url::parse(base_uri).ok()?;
    set_query_param(&mut url, "iss", issuer);
    set_query_param(&mut url, "sid", &session_id.as_uuid().to_string());
    Some(url.into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn logout_helpers_identify_the_session() {
        let session_id =
            SessionId::from_uuid(Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap());

        let with_sid = build_backchannel_logout_claims(
            "https://issuer.example.com",
            "subject-1",
            "client-1",
            session_id,
            1_700_000_000,
        );
        assert_eq!(with_sid["sid"], session_id.as_uuid().to_string());

        let with_frontchannel_sid = build_frontchannel_url(
            "https://rp.example.com/logout?foo=1&sid=old&iss=evil",
            "https://issuer.example.com",
            session_id,
        )
        .unwrap();
        let parsed = url::Url::parse(&with_frontchannel_sid).unwrap();
        assert_eq!(parsed.query_pairs().filter(|(k, _)| k == "sid").count(), 1);
        assert_eq!(
            parsed.query_pairs().find(|(k, _)| k == "sid").unwrap().1,
            session_id.as_uuid().to_string()
        );

        assert_eq!(parsed.query_pairs().filter(|(k, _)| k == "iss").count(), 1);
        assert_eq!(
            parsed.query_pairs().find(|(k, _)| k == "iss").unwrap().1,
            "https://issuer.example.com"
        );
    }

    #[test]
    fn post_logout_state_replaces_existing_state() {
        let mut target =
            url::Url::parse("https://rp.example.com/signed-out?state=old&foo=1").unwrap();
        set_query_param(&mut target, "state", "new-state");

        let values = target
            .query_pairs()
            .filter(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .collect::<Vec<_>>();
        assert_eq!(values, vec!["new-state".to_string()]);
        assert!(
            target
                .query_pairs()
                .any(|(key, value)| key == "foo" && value == "1")
        );
    }

    use std::collections::{BTreeSet, HashMap};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use async_trait::async_trait;
    use rciam_domain::models::auth_context::{AuthContext, ResolvedExternalApi};
    use rciam_domain::models::client::{ClientAuthMethod, ClientOboPolicy};
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::tenant::{ParPolicy, TenantSettings};
    use rciam_domain::models::token::{DeviceCodeRecord, DpopProofClaims, RefreshTokenRecord};
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::ports::crypto::SecretHasher;
    use rciam_domain::ports::repositories::KeyRepository;
    use rciam_domain::ports::scripting::ScriptEngine;
    use rciam_domain::values::ids::{GroupId, KeyId};
    use rciam_domain::values::oauth::{CodeVerifier, Scope};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use secrecy::ExposeSecret;
    use sha2::{Digest, Sha256};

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

    struct StubScriptEngine;
    #[async_trait]
    impl ScriptEngine for StubScriptEngine {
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

    struct StubUsers(Option<User>);
    #[async_trait]
    impl UserRepository for StubUsers {
        async fn find_by_id(&self, _: TenantId, _: UserId) -> Result<Option<User>, DomainError> {
            Ok(self.0.clone())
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
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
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

    struct StubSessions(Option<Session>);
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
            Ok(self.0.clone())
        }
        async fn find_by_id(
            &self,
            _: TenantId,
            _: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self.0.clone())
        }
        async fn list_active_for_tenant(&self, _: TenantId) -> Result<Vec<Session>, DomainError> {
            Ok(self.0.clone().into_iter().collect())
        }
        async fn find_active_by_upstream(
            &self,
            _: TenantId,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            Ok(Vec::new())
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
            Ok(self.0.clone())
        }
        async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_all_for_user(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubClients(Vec<Client>);
    #[async_trait]
    impl ClientRepository for StubClients {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .0
                .iter()
                .find(|c| c.tenant_id == tenant_id && c.id == *client_id)
                .cloned())
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self.0.clone())
        }
        async fn upsert(&self, _: &Client) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubCimd;
    #[async_trait]
    impl CimdResolver for StubCimd {
        async fn resolve(&self, _: &Tenant, _: &ClientId) -> Result<Client, DomainError> {
            Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "unknown client".into(),
            })
        }
    }

    #[derive(Default)]
    struct StubTokens {
        pars: Mutex<HashMap<String, PushedAuthorizationRequest>>,
        auth_codes: Mutex<Vec<AuthorizationCode>>,
    }
    #[async_trait]
    impl TokenRepository for StubTokens {
        async fn save_auth_code(&self, code: &AuthorizationCode) -> Result<(), DomainError> {
            self.auth_codes.lock().unwrap().push(code.clone());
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
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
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
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            _: Uuid,
            _: chrono::DateTime<Utc>,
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
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn save_par(&self, par: &PushedAuthorizationRequest) -> Result<(), DomainError> {
            self.pars
                .lock()
                .unwrap()
                .insert(par.request_uri_hash.clone(), par.clone());
            Ok(())
        }
        async fn find_active_par(
            &self,
            tenant_id: TenantId,
            request_uri_hash: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            let now = Utc::now();
            let pars = self.pars.lock().unwrap();
            Ok(pars
                .get(request_uri_hash)
                .filter(|p| {
                    p.tenant_id == tenant_id && p.consumed_at.is_none() && p.expires_at > now
                })
                .cloned())
        }
        async fn consume_par(
            &self,
            tenant_id: TenantId,
            request_uri_hash: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            let now = Utc::now();
            let mut pars = self.pars.lock().unwrap();
            let Some(par) = pars.get_mut(request_uri_hash) else {
                return Ok(None);
            };
            if par.tenant_id != tenant_id || par.consumed_at.is_some() || par.expires_at <= now {
                return Ok(None);
            }
            par.consumed_at = Some(now);
            Ok(Some(par.clone()))
        }
    }

    struct StubKeys;
    #[async_trait]
    impl KeyRepository for StubKeys {
        async fn list_valid(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active(&self, _: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(None)
        }
        async fn save(&self, _: &SigningKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate(
            &self,
            _: TenantId,
            _: &KeyId,
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn update_status(
            &self,
            _: TenantId,
            _: &KeyId,
            _: KeyStatus,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_valid_encryption_keys(
            &self,
            _: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn list_active_encryption_keys(
            &self,
            _: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(vec![])
        }
        async fn get_active_encryption_key(
            &self,
            _: TenantId,
        ) -> Result<Option<EncryptionKey>, DomainError> {
            Ok(None)
        }
        async fn save_encryption_key(&self, _: &EncryptionKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate_encryption_key(
            &self,
            _: TenantId,
            _: &KeyId,
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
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
            unimplemented!()
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            unimplemented!()
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            unimplemented!()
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
            unimplemented!()
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unimplemented!()
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unimplemented!()
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unimplemented!()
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
        fn sha256_hex(&self, input: &str) -> String {
            let digest = Sha256::digest(input.as_bytes());
            digest.iter().map(|b| format!("{b:02x}")).collect()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            true
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(secret.clone())
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    fn make_tenant(par: ParPolicy) -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings {
                par,
                ..Default::default()
            },
            created_at: now,
            updated_at: now,
        }
    }

    fn make_confidential_client(tenant_id: TenantId) -> Client {
        let now = Utc::now();
        Client {
            id: ClientId::parse("conf-client").unwrap(),
            tenant_id,
            name: "Confidential Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(SecretString::from("super-secret".to_owned())),
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![RedirectUri::parse("https://app.acme.com/cb").unwrap()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::from([GrantType::AuthorizationCode]),
            allowed_scopes: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
            consent_required: false,
            dpop_bound_access_tokens: false,
            obo_policy: ClientOboPolicy::default(),
            resource_policy: ClientResourcePolicy::default(),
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
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_service(
        client: Client,
        user: Option<User>,
        session: Option<Session>,
        tokens: Arc<StubTokens>,
    ) -> AuthService {
        let signer: Arc<dyn TokenSigner> = Arc::new(StubSigner);
        let keys = KeyManagerService::new(Arc::new(StubKeys), signer.clone());
        let hooks = HookPipeline::new(Arc::new(StubScriptEngine));
        AuthService::new(
            Arc::new(StubUsers(user)),
            Arc::new(StubSessions(session)),
            Arc::new(StubClients(vec![client])),
            Arc::new(StubCimd),
            tokens,
            keys,
            signer,
            Arc::new(StubHasher),
            hooks,
        )
    }

    fn base_par_input(client: &Client) -> PushAuthRequestInput {
        PushAuthRequestInput {
            client_id: Some(client.id.clone()),
            client_secret: Some(SecretString::from("super-secret".to_owned())),
            client_assertion_type: None,
            client_assertion: None,
            response_type: Some("code".into()),
            redirect_uri: Some(client.redirect_uris[0].clone()),
            scope: client.allowed_scopes.clone(),
            state: Some("xyz".into()),
            nonce: Some("n1".into()),
            code_challenge: Some(
                PkceChallenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            ),
            dpop_jkt: None,
            resources: vec![],
            prompt: None,
            organization: None,
            request_uri_present: false,
            extra_params: BTreeMap::new(),
        }
    }

    #[test]
    fn par_creation_and_single_use_consumption_succeeds() {
        let tenant = make_tenant(ParPolicy::default());
        let client = make_confidential_client(tenant.id);
        let user_id = UserId::new();
        let now = Utc::now();
        let user = User {
            id: user_id,
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@acme.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: None,
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            attributes: Default::default(),
            tags: Default::default(),
            created_at: now,
            updated_at: now,
        };
        let session = Session {
            id: SessionId::new(),
            tenant_id: tenant.id,
            user_id: Some(user_id),
            federated_identity: None,
            amr: vec!["pwd".into()],
            acr: None,
            factor_auth_times: std::collections::BTreeMap::new(),
            upstream_idp_slug: None,
            upstream_subject: None,
            upstream_sid: None,
            upstream_id_token: None,
            expires_at: now + Duration::hours(1),
            last_activity_at: now,
            revoked_at: None,
            created_at: now,
        };
        let tokens = Arc::new(StubTokens::default());
        let svc = make_service(client.clone(), Some(user), Some(session.clone()), tokens);

        let outcome =
            block_on(svc.push_authorization_request(&tenant, base_par_input(&client))).unwrap();
        assert!(
            outcome
                .request_uri
                .starts_with("urn:ietf:params:oauth:request_uri:")
        );
        assert_eq!(outcome.expires_in, tenant.settings.par.request_uri_ttl_secs);

        let resolved =
            block_on(svc.resolve_par_for_authorize(&tenant, &client.id, &outcome.request_uri))
                .unwrap();
        assert_eq!(resolved.client_id, client.id);
        assert_eq!(resolved.state.as_deref(), Some("xyz"));

        let auth_input = AuthorizeInput {
            client_id: client.id.clone(),
            redirect_uri: resolved.redirect_uri.clone(),
            scope: resolved.scope.clone(),
            state: resolved.state.clone(),
            nonce: resolved.nonce.clone(),
            code_challenge: resolved.code_challenge.clone(),
            dpop_jkt: resolved.dpop_jkt.clone(),
            resources: resolved.resources.clone(),
            request_uri: Some(outcome.request_uri.clone()),
            max_age: None,
            organization: None,
            organization_id: None,
        };

        let first = block_on(svc.authorize(&tenant, session.id, auth_input.clone())).unwrap();
        assert!(matches!(first, AuthorizeOutcome::Redirect(_)));

        // Reusing the same request_uri must fail with invalid_request.
        let second = block_on(svc.authorize(&tenant, session.id, auth_input));
        assert!(matches!(
            second,
            Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            })
        ));
    }

    #[test]
    fn par_rejects_disabled_tenant_and_request_uri_in_body_and_bad_inputs() {
        let mut tenant = make_tenant(ParPolicy {
            enabled: false,
            ..Default::default()
        });
        let client = make_confidential_client(tenant.id);
        let tokens = Arc::new(StubTokens::default());
        let svc = make_service(client.clone(), None, None, tokens);

        let err =
            block_on(svc.push_authorization_request(&tenant, base_par_input(&client))).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            }
        ));

        tenant.settings.par.enabled = true;

        let mut with_req_uri = base_par_input(&client);
        with_req_uri.request_uri_present = true;
        let err = block_on(svc.push_authorization_request(&tenant, with_req_uri)).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            }
        ));

        let mut bad_secret = base_par_input(&client);
        bad_secret.client_secret = Some(SecretString::from("wrong".to_owned()));
        let err = block_on(svc.push_authorization_request(&tenant, bad_secret)).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                ..
            }
        ));

        let mut bad_prompt = base_par_input(&client);
        bad_prompt.prompt = Some("none login".into());
        let err = block_on(svc.push_authorization_request(&tenant, bad_prompt)).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            }
        ));
    }

    #[test]
    fn authorize_requires_par_when_tenant_policy_enforces_it() {
        let tenant = make_tenant(ParPolicy {
            enabled: true,
            require_pushed_authorization_requests: true,
            request_uri_ttl_secs: 60,
        });
        let client = make_confidential_client(tenant.id);
        let tokens = Arc::new(StubTokens::default());
        let svc = make_service(client.clone(), None, None, tokens);

        let input = AuthorizeInput {
            client_id: client.id.clone(),
            redirect_uri: client.redirect_uris[0].clone(),
            scope: client.allowed_scopes.clone(),
            state: None,
            nonce: None,
            code_challenge: None,
            dpop_jkt: None,
            resources: vec![],
            request_uri: None,
            max_age: None,
            organization: None,
            organization_id: None,
        };
        let err = block_on(svc.authorize(&tenant, SessionId::new(), input)).unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                ..
            }
        ));
    }
}
