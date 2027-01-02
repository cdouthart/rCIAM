use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde::Serialize;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::consent::{ConsentDecision, UserConsent};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token::{DeviceCodeRecord, DeviceCodeStatus, RefreshTokenRecord};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::{
    ClientRepository, ConsentRepository, ResourceRepository, SessionRepository, TokenRepository,
    UserRepository,
};
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, Scope, ScopeSet};

use crate::audit::NoopAuditPublisher;
use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding,
    apply_token_contract_full, downscope_resources, resolve_aud_claim,
    resolve_principal_with_rbac_hints,
};
use crate::keys::KeyManagerService;
use crate::rbac::{RbacPrincipal, RbacService, RbacTarget, RbacTokenKind, apply_rbac_claims};
use crate::resources::ResourcePolicyService;

/// RFC 8628 Section 3.2 Device Authorization Response.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// Recorded outcome of a device user-code consent decision.
#[derive(Debug, Clone)]
pub struct DeviceConsentOutcome {
    pub user_id: UserId,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    pub approved: bool,
}

/// Orchestrates RFC 8628 device authorization initiation and user-code approval.
#[derive(Clone)]
pub struct DeviceAuthorizationService {
    clients: Arc<dyn ClientRepository>,
    sessions: Arc<dyn SessionRepository>,
    tokens: Arc<dyn TokenRepository>,
    users: Option<Arc<dyn UserRepository>>,
    consents: Option<Arc<dyn ConsentRepository>>,
    resources: Option<Arc<dyn ResourceRepository>>,
    signer: Arc<dyn TokenSigner>,
    audit: Arc<dyn AuditPublisher>,
}

impl DeviceAuthorizationService {
    #[must_use]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        sessions: Arc<dyn SessionRepository>,
        tokens: Arc<dyn TokenRepository>,
        signer: Arc<dyn TokenSigner>,
    ) -> Self {
        Self {
            clients,
            sessions,
            tokens,
            users: None,
            consents: None,
            resources: None,
            signer,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_users(mut self, users: Arc<dyn UserRepository>) -> Self {
        self.users = Some(users);
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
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

    fn resource_policy(&self) -> ResourcePolicyService {
        match &self.resources {
            Some(repo) => ResourcePolicyService::new(repo.clone()),
            None => ResourcePolicyService::without_repo(),
        }
    }

    pub async fn lookup_pending_device_code(
        &self,
        tenant_id: TenantId,
        user_code: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let normalized = user_code.trim().to_ascii_uppercase();
        if normalized.is_empty() {
            return Ok(None);
        }
        self.tokens
            .find_device_code_by_user_code(tenant_id, &normalized)
            .await
    }

    pub async fn start(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        requested_scope: Option<ScopeSet>,
        raw_resources: Vec<String>,
    ) -> Result<DeviceAuthorizationResponse, DomainError> {
        let client = self
            .clients
            .find(tenant.id, client_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "unknown client".into(),
            })?;

        if !client.enabled || !client.allowed_grants.contains(&GrantType::DeviceCode) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "client is not authorized for device_code grant".into(),
            });
        }

        let scope = match requested_scope {
            Some(s) => {
                for item in s.iter() {
                    if !client.allowed_scopes.contains(item) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!("scope '{item}' is not allowed for client"),
                        });
                    }
                }
                s
            }
            None => client.allowed_scopes.clone(),
        };

        let resources = self
            .resource_policy()
            .validate_request(
                tenant,
                &client,
                Some(GrantType::DeviceCode),
                Some(&scope),
                &raw_resources,
            )
            .await?
            .identifiers;

        let raw_device_code = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let user_code = format_user_code(&Uuid::new_v4());
        let expires_in = 600_u64;
        let interval = 5_u64;
        let now = Utc::now();

        let record = DeviceCodeRecord {
            id: Uuid::new_v4(),
            device_code_hash: self.signer.sha256_hex(&raw_device_code),
            user_code: user_code.clone(),
            tenant_id: tenant.id,
            client_id: client.id,
            scope,
            resources,
            status: DeviceCodeStatus::Pending,
            user_id: None,
            session_id: None,
            expires_at: now + Duration::seconds(600),
            last_polled_at: None,
            consumed_at: None,
            interval_secs: interval,
            created_at: now,
        };
        self.tokens.save_device_code(&record).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::client(&record.client_id)),
            AuditDetails::DeviceCodeIssued {
                client_id: record.client_id.clone(),
                scopes: record.scope.iter().map(ToString::to_string).collect(),
            },
        ));

        let verification_uri = tenant.issuer.endpoint("/oauth/device");
        let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");

        Ok(DeviceAuthorizationResponse {
            device_code: raw_device_code,
            user_code,
            verification_uri,
            verification_uri_complete,
            expires_in,
            interval,
        })
    }

    pub async fn has_active_session(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<bool, DomainError> {
        Ok(crate::session::validate_and_touch_session(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant,
            session_id,
        )
        .await?
        .is_some())
    }

    pub async fn authorize_user_code(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        user_code: &str,
        approved: bool,
    ) -> Result<DeviceConsentOutcome, DomainError> {
        let session = crate::session::validate_and_touch_session(
            self.sessions.as_ref(),
            Some(self.tokens.as_ref()),
            tenant,
            session_id,
        )
        .await?
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "active session required to authorize device".into(),
        })?;

        let normalized = user_code.trim().to_ascii_uppercase();
        let record = self
            .tokens
            .find_device_code_by_user_code(tenant.id, &normalized)
            .await?;

        if approved && let Some(ref rec) = record {
            let assigned = match &self.users {
                Some(users) => {
                    crate::session::is_user_assigned_to_client(
                        self.clients.as_ref(),
                        users.as_ref(),
                        tenant.id,
                        &rec.client_id,
                        session.user_id,
                    )
                    .await?
                }
                None => {
                    let assignments = self
                        .clients
                        .get_assignments(tenant.id, &rec.client_id)
                        .await?;
                    !assignments.is_restricted()
                        || session
                            .user_id
                            .is_some_and(|uid| assignments.user_ids.contains(&uid))
                }
            };
            if !assigned {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "user not found".into(),
                });
            }
        }

        let principal_id = session
            .principal_id()
            .ok_or_else(|| DomainError::Internal("session missing principal identity".into()))?;
        let updated = self
            .tokens
            .authorize_device_code(
                tenant.id,
                &normalized,
                session.user_id,
                Some(session.id),
                approved,
            )
            .await?;

        if !updated {
            return Err(DomainError::Validation(
                "invalid, expired, or already completed user_code".into(),
            ));
        }

        let (client_id, scope) = match record {
            Some(rec) => {
                if let (Some(repo), Some(local_uid)) = (&self.consents, session.user_id) {
                    let now = Utc::now();
                    let consent = UserConsent {
                        id: Uuid::new_v4(),
                        tenant_id: tenant.id,
                        user_id: local_uid,
                        client_id: rec.client_id.clone(),
                        granted_scopes: if approved {
                            rec.scope.clone()
                        } else {
                            ScopeSet::default()
                        },
                        granted_resources: if approved {
                            rec.resources.clone()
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
                (rec.client_id, rec.scope)
            }
            None => (ClientId::parse("unknown")?, ScopeSet::default()),
        };

        self.audit.publish(AuditEventDraft::new(
            if approved {
                AuditOutcome::Success
            } else {
                AuditOutcome::Denied
            },
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(principal_id)),
            AuditDetails::DeviceCodeAuthorized {
                client_id: client_id.clone(),
                user_id: principal_id,
            },
        ));

        Ok(DeviceConsentOutcome {
            user_id: principal_id,
            client_id,
            scope,
            approved,
        })
    }
}

fn format_user_code(uuid: &Uuid) -> String {
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let b = uuid.as_bytes();
    let mut code = String::with_capacity(9);
    for (i, byte) in b.iter().take(8).enumerate() {
        if i == 4 {
            code.push('-');
        }
        let idx = usize::from(*byte) % ALPHABET.len();
        code.push(char::from(ALPHABET[idx]));
    }
    code
}

/// `urn:ietf:params:oauth:grant-type:device_code` grant handler (RFC 8628).
#[derive(Clone)]
pub struct DeviceCodeGrantHandler {
    tokens: Arc<dyn TokenRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Option<Arc<dyn SessionRepository>>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
    rbac: Option<RbacService>,
}

impl DeviceCodeGrantHandler {
    #[must_use]
    pub fn new(
        tokens: Arc<dyn TokenRepository>,
        users: Arc<dyn UserRepository>,
        keys: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
    ) -> Self {
        Self {
            tokens,
            users,
            sessions: None,
            keys,
            signer,
            contracts: None,
            rbac: None,
        }
    }

    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionRepository>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    #[must_use]
    pub fn with_token_contracts(mut self, contracts: TokenContractService) -> Self {
        self.contracts = Some(contracts);
        self
    }

    #[must_use]
    pub fn with_rbac(mut self, rbac: RbacService) -> Self {
        self.rbac = Some(rbac);
        self
    }
}

#[async_trait]
impl GrantHandler for DeviceCodeGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::DeviceCode
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let raw_device_code = ctx
            .device_code
            .as_deref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "device_code is required".into(),
            })?;

        let hash = self.signer.sha256_hex(raw_device_code);
        let record = self
            .tokens
            .find_device_code_by_hash(ctx.tenant.id, &hash)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid device_code".into(),
            })?;

        if record.client_id != ctx.client.id {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "device_code client mismatch".into(),
            });
        }

        let now = Utc::now();
        if record.expires_at <= now {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::ExpiredToken,
                description: "device_code has expired".into(),
            });
        }

        if let Some(last) = record.last_polled_at
            && (now - last).num_seconds() < i64::try_from(record.interval_secs).unwrap_or(5)
            && record.status == DeviceCodeStatus::Pending
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::SlowDown,
                description: "polling too frequently".into(),
            });
        }

        if record.consumed_at.is_some() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "device_code has already been used".into(),
            });
        }

        self.tokens.update_device_code_poll(record.id, now).await?;

        match record.status {
            DeviceCodeStatus::Pending => {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AuthorizationPending,
                    description: "user has not yet completed authorization".into(),
                });
            }
            DeviceCodeStatus::Denied => {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "user denied device authorization".into(),
                });
            }
            DeviceCodeStatus::Approved => {}
        }

        let (user, group_names, mapped_roles, upstream_claims) = resolve_principal_with_rbac_hints(
            self.users.as_ref(),
            self.sessions.as_deref(),
            Some(self.tokens.as_ref()),
            &ctx.tenant,
            record.user_id,
            record.session_id,
        )
        .await?;

        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }

        // Atomically redeem the approved device code so it can only be exchanged once,
        // even when several polling requests race.
        let record = self
            .tokens
            .consume_approved_device_code(ctx.tenant.id, &hash, now)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "device_code has already been used or is no longer valid".into(),
            })?;

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now_ts = now.timestamp();
        let access_ttl = ctx
            .resource_ttl_secs
            .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
        let exp = now_ts.saturating_add(i64::try_from(access_ttl).unwrap_or(900));
        let scope_str = ScopeSet::to_space_delimited(&record.scope);

        let effective_resources = downscope_resources(&ctx.resources, &record.resources)?;

        let mut access_claims = serde_json::json!({
            "iss": ctx.tenant.issuer.as_str(),
            "sub": user.id.as_uuid().to_string(),
            "aud": resolve_aud_claim(&ctx.tenant, &effective_resources),
            "iat": now_ts,
            "exp": exp,
            "jti": Uuid::new_v4().to_string(),
            "client_id": ctx.client.id.as_str(),
            "tenant_id": ctx.tenant.id.as_uuid().to_string(),
            "tenant_slug": ctx.tenant.slug.as_str(),
            "scope": scope_str,
        });
        if let Some(sid) = record.session_id
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("sid".into(), serde_json::json!(sid.as_uuid().to_string()));
        }
        if ctx.tenant.settings.include_groups_in_access_token
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("groups".into(), serde_json::json!(group_names));
        }
        let scope_list: Vec<String> = record.scope.iter().map(|s| s.as_str().to_owned()).collect();
        let effective_rbac = if let Some(ref rbac) = self.rbac {
            let principal = RbacPrincipal {
                user_id: record.user_id,
                group_names: if record.user_id.is_none() {
                    group_names.clone()
                } else {
                    Vec::new()
                },
                extra_role_names: mapped_roles,
                organization: None,
            };
            let target = RbacTarget {
                client_id: ctx.client.id.as_str().to_owned(),
                resources: effective_resources.clone(),
                scopes: scope_list.clone(),
                client_assignments: false,
            };
            rbac.resolve_effective(&ctx.tenant, &principal, &target)
                .await?
        } else {
            rciam_domain::models::rbac::EffectiveRbac::default()
        };
        apply_rbac_claims(
            &ctx.tenant.settings.rbac,
            &effective_rbac,
            &scope_list,
            RbacTokenKind::Access,
            &mut access_claims,
        );
        apply_token_contract_full(
            self.contracts.as_ref(),
            &ctx.tenant,
            &ctx.client,
            ctx.resource_token_contract.as_ref(),
            GrantType::DeviceCode,
            &scope_list,
            Some(&user),
            &group_names,
            upstream_claims,
            None,
            Some(&effective_rbac),
            &mut access_claims,
            None,
        )
        .await?;
        let token_type = apply_dpop_binding(&mut access_claims, ctx.dpop_jkt.as_deref());
        let access_token = self.signer.sign_jwt(&signing_key, &access_claims).await?;

        let offline_scope = Scope::parse("offline_access")?;
        let refresh_token = if record.scope.contains(&offline_scope) {
            let raw_rt = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let rt_ttl =
                i64::try_from(ctx.tenant.settings.refresh_token_ttl_secs).unwrap_or(2_592_000);
            self.tokens
                .save_refresh_token(&RefreshTokenRecord {
                    id: Uuid::new_v4(),
                    family_id: Uuid::new_v4(),
                    parent_id: None,
                    token_hash: self.signer.sha256_hex(&raw_rt),
                    tenant_id: ctx.tenant.id,
                    client_id: ctx.client.id,
                    user_id: record.user_id,
                    session_id: record.session_id,
                    organization_id: None,
                    scope: record.scope,
                    dpop_jkt: ctx.dpop_jkt,
                    resources: effective_resources,
                    expires_at: now + Duration::seconds(rt_ttl),
                    used_at: None,
                    revoked_at: None,
                    created_at: now,
                })
                .await?;
            Some(raw_rt)
        } else {
            None
        };

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: access_ttl,
            scope: (!scope_str.is_empty()).then_some(scope_str),
            refresh_token,
            id_token: None,
            issued_token_type: None,
        })
    }
}
