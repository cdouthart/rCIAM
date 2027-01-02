use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::client::ClientKind;
use rciam_domain::models::token::RefreshTokenRecord;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::{SessionRepository, TokenRepository, UserRepository};
use rciam_domain::values::oauth::{GrantType, Scope, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding,
    apply_token_contract_full, downscope_resources, resolve_aud_claim,
    resolve_principal_with_rbac_hints,
};
use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;
use crate::organization::OrganizationService;
use crate::rbac::{RbacPrincipal, RbacService, RbacTarget, RbacTokenKind, apply_rbac_claims};

/// `authorization_code` grant handler with PKCE (`S256`), OIDC ID token, and rotating refresh token.
#[derive(Clone)]
pub struct AuthorizationCodeGrantHandler {
    tokens: Arc<dyn TokenRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Option<Arc<dyn SessionRepository>>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    hooks: HookPipeline,
    contracts: Option<TokenContractService>,
    organizations: Option<OrganizationService>,
    rbac: Option<RbacService>,
}

impl AuthorizationCodeGrantHandler {
    #[must_use]
    pub fn new(
        tokens: Arc<dyn TokenRepository>,
        users: Arc<dyn UserRepository>,
        keys: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
        hooks: HookPipeline,
    ) -> Self {
        Self {
            tokens,
            users,
            sessions: None,
            keys,
            signer,
            hooks,
            contracts: None,
            organizations: None,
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
    pub fn with_organizations(mut self, organizations: OrganizationService) -> Self {
        self.organizations = Some(organizations);
        self
    }

    #[must_use]
    pub fn with_rbac(mut self, rbac: RbacService) -> Self {
        self.rbac = Some(rbac);
        self
    }
}

#[async_trait]
impl GrantHandler for AuthorizationCodeGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::AuthorizationCode
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let raw_code = ctx.code.as_deref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "code is required".into(),
        })?;
        let redirect_uri = ctx
            .redirect_uri
            .as_ref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "redirect_uri is required".into(),
            })?;

        let code_hash = self.signer.sha256_hex(raw_code);
        let auth_code = match self
            .tokens
            .consume_auth_code(ctx.tenant.id, &code_hash)
            .await?
        {
            Some(code) => code,
            None => {
                if let Some(sid) = self
                    .tokens
                    .find_consumed_auth_code_session(ctx.tenant.id, &code_hash)
                    .await?
                {
                    let _ = self
                        .tokens
                        .revoke_refresh_token_families_by_session(ctx.tenant.id, sid)
                        .await;
                    if let Some(sessions) = &self.sessions {
                        let _ = sessions.revoke(ctx.tenant.id, sid).await;
                    }
                }
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "authorization code is invalid, expired, or already used".into(),
                });
            }
        };

        if auth_code.client_id != ctx.client.id || &auth_code.redirect_uri != redirect_uri {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "authorization code client_id or redirect_uri mismatch".into(),
            });
        }

        if let Some(expected_jkt) = auth_code.dpop_jkt.as_deref()
            && ctx.dpop_jkt.as_deref() != Some(expected_jkt)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof key thumbprint does not match authorization code dpop_jkt"
                    .into(),
            });
        }

        if let Some(challenge) = &auth_code.code_challenge {
            let verifier = ctx
                .code_verifier
                .as_ref()
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "code_verifier is required".into(),
                })?;
            if !self.signer.verify_pkce_s256(verifier, challenge) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "PKCE code_verifier verification failed".into(),
                });
            }
        } else if ctx.client.kind == ClientKind::Public
            && ctx.tenant.settings.require_pkce_for_public_clients
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "PKCE is required for public clients".into(),
            });
        }

        let (user, group_names, mapped_roles, upstream_claims) = resolve_principal_with_rbac_hints(
            self.users.as_ref(),
            self.sessions.as_deref(),
            Some(self.tokens.as_ref()),
            &ctx.tenant,
            auth_code.user_id,
            auth_code.session_id,
        )
        .await?;

        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }

        let org_context = if let Some(org_id) = auth_code.organization_id
            && let Some(ref orgs) = self.organizations
        {
            let maybe_session = match (&self.sessions, auth_code.session_id) {
                (Some(sessions), Some(sid)) => sessions.find_by_id(ctx.tenant.id, sid).await?,
                _ => None,
            };
            Some(
                orgs.build_org_context_for_grant(
                    &ctx.tenant,
                    org_id,
                    auth_code.user_id,
                    maybe_session.as_ref(),
                )
                .await?,
            )
        } else {
            None
        };

        let scope_list: Vec<String> = auth_code
            .scope
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        let effective_resources = downscope_resources(&ctx.resources, &auth_code.resources)?;
        let initial_rbac = if let Some(ref rbac) = self.rbac {
            let principal = RbacPrincipal {
                user_id: auth_code.user_id,
                group_names: if auth_code.user_id.is_none() {
                    group_names.clone()
                } else {
                    Vec::new()
                },
                extra_role_names: mapped_roles,
                organization: auth_code.organization_id.map(|id| {
                    (
                        id,
                        org_context
                            .as_ref()
                            .map_or_else(Vec::new, |o| o.roles.clone()),
                    )
                }),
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
        let mut hook_ctx = HookPipeline::build_context(
            &ctx.tenant,
            HookStage::PreTokenIssue,
            ctx.client.id.as_str(),
            Some(GrantType::AuthorizationCode.as_str()),
            scope_list.clone(),
            Some(&user),
            group_names,
        );
        hook_ctx.roles = initial_rbac.roles.clone();
        hook_ctx.client_roles = initial_rbac.client_roles.clone();
        hook_ctx.permissions = initial_rbac.permissions.clone();
        hook_ctx.upstream_claims = upstream_claims.clone();
        hook_ctx.org = org_context.clone();
        let hook_out = self
            .hooks
            .run_if_configured(&ctx.tenant, HookStage::PreTokenIssue, hook_ctx)
            .await?;
        let effective_rbac = rciam_domain::models::rbac::EffectiveRbac {
            roles: hook_out.roles,
            client_roles: hook_out.client_roles,
            permissions: hook_out.permissions,
            overage: initial_rbac.overage,
        };

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now = Utc::now();
        let now_ts = now.timestamp();
        let access_ttl = ctx
            .resource_ttl_secs
            .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
        let access_exp = now_ts.saturating_add(i64::try_from(access_ttl).unwrap_or(900));
        let scope_str = ScopeSet::to_space_delimited(&auth_code.scope);

        let mut access_claims = serde_json::json!({
            "iss": ctx.tenant.issuer.as_str(),
            "sub": user.id.as_uuid().to_string(),
            "aud": resolve_aud_claim(&ctx.tenant, &effective_resources),
            "iat": now_ts,
            "exp": access_exp,
            "jti": Uuid::new_v4().to_string(),
            "client_id": ctx.client.id.as_str(),
            "tenant_id": ctx.tenant.id.as_uuid().to_string(),
            "tenant_slug": ctx.tenant.slug.as_str(),
            "scope": scope_str,
        });
        if ctx.tenant.settings.include_groups_in_access_token
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("groups".into(), serde_json::json!(hook_out.groups));
        }
        apply_rbac_claims(
            &ctx.tenant.settings.rbac,
            &effective_rbac,
            &scope_list,
            RbacTokenKind::Access,
            &mut access_claims,
        );
        if let Some(sid) = auth_code.session_id
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("sid".into(), serde_json::json!(sid.as_uuid().to_string()));
        }

        let openid_scope = Scope::parse("openid")?;
        let mut maybe_id_claims = if auth_code.scope.contains(&openid_scope) {
            let id_ttl = ctx.tenant.settings.id_token_ttl_secs;
            let id_exp = now_ts.saturating_add(i64::try_from(id_ttl).unwrap_or(900));
            let mut id_claims = serde_json::json!({
                "iss": ctx.tenant.issuer.as_str(),
                "sub": user.id.as_uuid().to_string(),
                "aud": ctx.client.id.as_str(),
                "iat": now_ts,
                "exp": id_exp,
            });
            if ctx.tenant.settings.include_groups_in_id_token
                && let Some(obj) = id_claims.as_object_mut()
            {
                obj.insert("groups".into(), serde_json::json!(hook_out.groups));
            }
            apply_rbac_claims(
                &ctx.tenant.settings.rbac,
                &effective_rbac,
                &scope_list,
                RbacTokenKind::Id,
                &mut id_claims,
            );
            if let Some(nonce) = auth_code.nonce
                && let Some(obj) = id_claims.as_object_mut()
            {
                obj.insert("nonce".into(), serde_json::Value::String(nonce));
            }
            crate::grants::populate_session_claims_in_id_token(
                self.sessions.as_deref(),
                ctx.tenant.id,
                auth_code.session_id,
                &mut id_claims,
            )
            .await?;
            Some(id_claims)
        } else {
            None
        };

        apply_token_contract_full(
            self.contracts.as_ref(),
            &ctx.tenant,
            &ctx.client,
            ctx.resource_token_contract.as_ref(),
            GrantType::AuthorizationCode,
            &scope_list,
            Some(&user),
            &hook_out.groups,
            upstream_claims,
            org_context,
            Some(&effective_rbac),
            &mut access_claims,
            maybe_id_claims.as_mut(),
        )
        .await?;

        HookPipeline::merge_custom_claims(&mut access_claims, &hook_out.access_token_claims);
        let token_type = apply_dpop_binding(&mut access_claims, ctx.dpop_jkt.as_deref());
        let access_token = self.signer.sign_jwt(&signing_key, &access_claims).await?;

        let id_token = if let Some(mut id_claims) = maybe_id_claims {
            HookPipeline::merge_custom_claims(&mut id_claims, &hook_out.id_token_claims);
            Some(
                crate::grants::sign_and_maybe_encrypt_id_token(
                    self.signer.as_ref(),
                    &ctx.client,
                    &signing_key,
                    &id_claims,
                )
                .await?,
            )
        } else {
            None
        };

        if let Some(sid) = auth_code.session_id
            && let Some(sessions) = &self.sessions
        {
            sessions
                .record_client_participation(
                    &rciam_domain::models::session::SessionClientParticipant {
                        tenant_id: ctx.tenant.id,
                        session_id: sid,
                        client_id: ctx.client.id.clone(),
                        subject: user.id.as_uuid().to_string(),
                        created_at: now,
                        logged_out_at: None,
                    },
                )
                .await?;
        }

        let offline_scope = Scope::parse("offline_access")?;
        let refresh_token = if auth_code.scope.contains(&offline_scope) {
            let raw_rt = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let rt_ttl =
                i64::try_from(ctx.tenant.settings.refresh_token_ttl_secs).unwrap_or(2_592_000);
            let record = RefreshTokenRecord {
                id: Uuid::new_v4(),
                family_id: Uuid::new_v4(),
                parent_id: None,
                token_hash: self.signer.sha256_hex(&raw_rt),
                tenant_id: ctx.tenant.id,
                client_id: ctx.client.id,
                user_id: auth_code.user_id,
                session_id: auth_code.session_id,
                organization_id: auth_code.organization_id,
                scope: auth_code.scope,
                dpop_jkt: ctx.dpop_jkt.clone(),
                resources: effective_resources,
                expires_at: now + Duration::seconds(rt_ttl),
                used_at: None,
                revoked_at: None,
                created_at: now,
            };
            self.tokens.save_refresh_token(&record).await?;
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
            id_token,
            issued_token_type: None,
        })
    }
}
