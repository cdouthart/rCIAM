use std::sync::Arc;

use chrono::{Duration, Utc};
use secrecy::SecretString;
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::client::{Client, ClientKind};
use rciam_domain::models::consent::{ConsentDecision, UserConsent};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token::AuthorizationCode;
use rciam_domain::models::user::populate_oidc_profile_claims;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::{
    CimdResolver, ClientRepository, ConsentRepository, ResourceRepository, SessionRepository,
    TokenRepository, UserRepository,
};
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, PkceChallenge, ScopeSet};
use rciam_domain::values::web::{EmailAddress, RedirectUri};

use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;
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
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    hooks: HookPipeline,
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
            keys,
            signer,
            hasher,
            hooks,
        }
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

    fn resource_policy(&self) -> ResourcePolicyService {
        match &self.resources {
            Some(repo) => ResourcePolicyService::new(repo.clone()),
            None => ResourcePolicyService::without_repo(),
        }
    }

    /// Authenticates a local user with email + password and creates a server-side session.
    pub async fn login(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
        password: &SecretString,
    ) -> Result<Session, DomainError> {
        let user = self
            .users
            .find_by_email(tenant_id, email)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            })?;

        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }

        let stored_hash = user
            .password_hash
            .as_ref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "password login not enabled for user".into(),
            })?;

        if !self.hasher.verify_secret(password, stored_hash).await? {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        }

        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before signing in".into(),
            });
        }

        let now = Utc::now();
        let session = Session {
            id: SessionId::new(),
            tenant_id,
            user_id: user.id,
            amr: vec!["pwd".into()],
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now,
        };
        self.sessions.create(&session).await?;
        Ok(session)
    }

    pub async fn logout(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), DomainError> {
        self.sessions.revoke(tenant_id, session_id).await
    }

    /// Validates `/oauth/authorize` and either returns a consent prompt or issues
    /// a single-use authorization code redirect URL.
    pub async fn authorize(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        input: AuthorizeInput,
    ) -> Result<AuthorizeOutcome, DomainError> {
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

        let session = self
            .sessions
            .find_active(tenant.id, session_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication required".into(),
            })?;

        let user = self.users.find_by_id(tenant.id, session.user_id).await?;
        if let Some(ref u) = user
            && !u.email_verified
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }
        let groups = self
            .users
            .list_groups_for_user(tenant.id, session.user_id)
            .await?
            .into_iter()
            .map(|g| g.name)
            .collect();
        let post_ctx = HookPipeline::build_context(
            tenant,
            HookStage::PostAuth,
            input.client_id.as_str(),
            Some("authorization_code"),
            scopes_vec,
            user.as_ref(),
            groups,
        );
        self.hooks
            .run_if_configured(tenant, HookStage::PostAuth, post_ctx)
            .await?;

        let client = self.resolve_client(tenant, &input.client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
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
            ..input
        };

        if client.consent_required {
            let already_consented = match &self.consents {
                Some(repo) => repo
                    .find_by_user_and_client(tenant.id, session.user_id, &client.id)
                    .await?
                    .is_some_and(|c| {
                        c.decision == ConsentDecision::Approved
                            && input.scope.iter().all(|s| c.granted_scopes.contains(s))
                            && input
                                .resources
                                .iter()
                                .all(|r| c.granted_resources.contains(r))
                    }),
                None => false,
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
                })));
            }
        }

        let redirect_url = self
            .issue_auth_code_redirect(tenant, session.user_id, &client, input)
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
        let session = self
            .sessions
            .find_active(tenant.id, session_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authentication required".into(),
            })?;

        let client = self.resolve_client(tenant, &input.client_id).await?;
        if !client.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "client is disabled".into(),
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
            ..input
        };

        if let Some(repo) = &self.consents {
            let now = Utc::now();
            let consent = UserConsent {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: session.user_id,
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

        if approved {
            let url = self
                .issue_auth_code_redirect(tenant, session.user_id, &client, input)
                .await?;
            return Ok((session.user_id, url));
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
        Ok((session.user_id, redirect.into()))
    }

    async fn issue_auth_code_redirect(
        &self,
        tenant: &Tenant,
        user_id: UserId,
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

        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        let groups = self.users.list_groups_for_user(tenant.id, user.id).await?;
        let group_names: Vec<String> = groups.into_iter().map(|g| g.name).collect();

        let mut claims_obj = serde_json::Map::new();
        claims_obj.insert(
            "sub".into(),
            serde_json::json!(user.id.as_uuid().to_string()),
        );
        claims_obj.insert("email".into(), serde_json::json!(user.email.as_str()));
        claims_obj.insert(
            "email_verified".into(),
            serde_json::json!(user.email_verified),
        );
        populate_oidc_profile_claims(&user, &mut claims_obj);
        claims_obj.insert("groups".into(), serde_json::json!(group_names));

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
