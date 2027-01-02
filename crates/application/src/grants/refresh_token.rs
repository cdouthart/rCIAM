use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::auth_context::HookStage;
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

/// `refresh_token` grant handler with rotation and token-family replay detection.
#[derive(Clone)]
pub struct RefreshTokenGrantHandler {
    tokens: Arc<dyn TokenRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Option<Arc<dyn SessionRepository>>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
    hooks: Option<HookPipeline>,
    organizations: Option<OrganizationService>,
    rbac: Option<RbacService>,
}

impl RefreshTokenGrantHandler {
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
            hooks: None,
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
    pub fn with_hooks(mut self, hooks: HookPipeline) -> Self {
        self.hooks = Some(hooks);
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
impl GrantHandler for RefreshTokenGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::RefreshToken
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let raw_rt = ctx
            .refresh_token
            .as_deref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "refresh_token is required".into(),
            })?;

        let token_hash = self.signer.sha256_hex(raw_rt);
        let record = self
            .tokens
            .find_refresh_token_by_hash(ctx.tenant.id, &token_hash)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid refresh_token".into(),
            })?;

        if record.client_id != ctx.client.id {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "refresh_token does not belong to client".into(),
            });
        }

        if let Some(expected_jkt) = record.dpop_jkt.as_deref()
            && ctx.dpop_jkt.as_deref() != Some(expected_jkt)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidDpopProof,
                description: "DPoP proof key thumbprint does not match refresh token".into(),
            });
        }

        // Replay detection: if a previously rotated refresh token is presented again,
        // revoke the entire token family immediately.
        if record.used_at.is_some() {
            self.tokens
                .revoke_refresh_token_family(ctx.tenant.id, record.family_id)
                .await?;
            return Err(DomainError::TokenReplayDetected {
                family_id: record.family_id,
            });
        }

        let now = Utc::now();
        if record.revoked_at.is_some() || record.expires_at <= now {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "refresh_token is expired or revoked".into(),
            });
        }

        if let Some(sid) = record.session_id
            && let Some(sessions) = &self.sessions
            && crate::session::validate_and_touch_session(
                sessions.as_ref(),
                Some(self.tokens.as_ref()),
                &ctx.tenant,
                sid,
            )
            .await?
            .is_none()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "session is expired or revoked".into(),
            });
        }

        // RFC 6749 §6: requested scope must be a subset of the original refresh token grant.
        let effective_scope = match &ctx.requested_scopes {
            Some(req) if req.iter().next().is_some() => {
                for s in req.iter() {
                    if !record.scope.contains(s) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!(
                                "requested scope '{s}' was not granted in refresh token"
                            ),
                        });
                    }
                }
                req.clone()
            }
            _ => record.scope.clone(),
        };

        let effective_resources = downscope_resources(&ctx.resources, &record.resources)?;

        // Atomically rotate: only one concurrent caller can flip `used_at`. A loser has
        // presented an already-used token and is treated as replay (RFC 9700 §4.14).
        if !self
            .tokens
            .consume_refresh_token(ctx.tenant.id, record.id, now)
            .await?
        {
            self.tokens
                .revoke_refresh_token_family(ctx.tenant.id, record.family_id)
                .await?;
            return Err(DomainError::TokenReplayDetected {
                family_id: record.family_id,
            });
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

        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }

        let org_context = if let Some(org_id) = record.organization_id
            && let Some(ref orgs) = self.organizations
        {
            let maybe_session = match (&self.sessions, record.session_id) {
                (Some(sessions), Some(sid)) => sessions.find_by_id(ctx.tenant.id, sid).await?,
                _ => None,
            };
            Some(
                orgs.build_org_context_for_grant(
                    &ctx.tenant,
                    org_id,
                    record.user_id,
                    maybe_session.as_ref(),
                )
                .await?,
            )
        } else {
            None
        };

        let scope_list: Vec<String> = effective_scope
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        let initial_rbac = if let Some(ref rbac) = self.rbac {
            let principal = RbacPrincipal {
                user_id: record.user_id,
                group_names: if record.user_id.is_none() {
                    group_names.clone()
                } else {
                    Vec::new()
                },
                extra_role_names: mapped_roles,
                organization: record.organization_id.map(|id| {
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
        let (effective_groups, effective_rbac, hook_access_claims, hook_id_claims) =
            if let Some(hooks) = &self.hooks {
                let mut hook_ctx = HookPipeline::build_context(
                    &ctx.tenant,
                    HookStage::PreTokenIssue,
                    ctx.client.id.as_str(),
                    Some(GrantType::RefreshToken.as_str()),
                    scope_list.clone(),
                    Some(&user),
                    group_names,
                );
                hook_ctx.roles = initial_rbac.roles.clone();
                hook_ctx.client_roles = initial_rbac.client_roles.clone();
                hook_ctx.permissions = initial_rbac.permissions.clone();
                hook_ctx.upstream_claims = upstream_claims.clone();
                hook_ctx.org = org_context.clone();
                let hook_out = hooks
                    .run_if_configured(&ctx.tenant, HookStage::PreTokenIssue, hook_ctx)
                    .await?;
                let eff_rbac = rciam_domain::models::rbac::EffectiveRbac {
                    roles: hook_out.roles,
                    client_roles: hook_out.client_roles,
                    permissions: hook_out.permissions,
                    overage: initial_rbac.overage,
                };
                (
                    hook_out.groups,
                    eff_rbac,
                    hook_out.access_token_claims,
                    hook_out.id_token_claims,
                )
            } else {
                (
                    group_names,
                    initial_rbac,
                    Default::default(),
                    Default::default(),
                )
            };

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now_ts = now.timestamp();
        let access_ttl = ctx
            .resource_ttl_secs
            .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
        let access_exp = now_ts.saturating_add(i64::try_from(access_ttl).unwrap_or(900));
        let scope_str = ScopeSet::to_space_delimited(&effective_scope);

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
            obj.insert("groups".into(), serde_json::json!(effective_groups));
        }
        apply_rbac_claims(
            &ctx.tenant.settings.rbac,
            &effective_rbac,
            &scope_list,
            RbacTokenKind::Access,
            &mut access_claims,
        );
        if let Some(sid) = record.session_id
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("sid".into(), serde_json::json!(sid.as_uuid().to_string()));
        }

        let openid_scope = Scope::parse("openid")?;
        let mut maybe_id_claims = if effective_scope.contains(&openid_scope) {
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
                obj.insert("groups".into(), serde_json::json!(effective_groups));
            }
            apply_rbac_claims(
                &ctx.tenant.settings.rbac,
                &effective_rbac,
                &scope_list,
                RbacTokenKind::Id,
                &mut id_claims,
            );
            crate::grants::populate_session_claims_in_id_token(
                self.sessions.as_deref(),
                ctx.tenant.id,
                record.session_id,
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
            GrantType::RefreshToken,
            &scope_list,
            Some(&user),
            &effective_groups,
            upstream_claims,
            org_context,
            Some(&effective_rbac),
            &mut access_claims,
            maybe_id_claims.as_mut(),
        )
        .await?;

        HookPipeline::merge_custom_claims(&mut access_claims, &hook_access_claims);
        let token_type = apply_dpop_binding(&mut access_claims, ctx.dpop_jkt.as_deref());
        let access_token = self.signer.sign_jwt(&signing_key, &access_claims).await?;

        let id_token = if let Some(mut id_claims) = maybe_id_claims {
            HookPipeline::merge_custom_claims(&mut id_claims, &hook_id_claims);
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

        let next_raw_rt = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let rt_ttl = i64::try_from(ctx.tenant.settings.refresh_token_ttl_secs).unwrap_or(2_592_000);
        let next_record = RefreshTokenRecord {
            id: Uuid::new_v4(),
            family_id: record.family_id,
            parent_id: Some(record.id),
            token_hash: self.signer.sha256_hex(&next_raw_rt),
            tenant_id: ctx.tenant.id,
            client_id: ctx.client.id,
            user_id: record.user_id,
            session_id: record.session_id,
            organization_id: record.organization_id,
            scope: effective_scope,
            dpop_jkt: record.dpop_jkt.or(ctx.dpop_jkt),
            resources: effective_resources,
            expires_at: now + Duration::seconds(rt_ttl),
            used_at: None,
            revoked_at: None,
            created_at: now,
        };
        self.tokens.save_refresh_token(&next_record).await?;

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: access_ttl,
            scope: (!scope_str.is_empty()).then_some(scope_str),
            refresh_token: Some(next_raw_rt),
            id_token,
            issued_token_type: None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use chrono::DateTime;
    use rciam_domain::models::auth_context::{AuthContext, ResolvedExternalApi};
    use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, DpopProofClaims, PushedAuthorizationRequest,
    };
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::ports::repositories::KeyRepository;
    use rciam_domain::ports::scripting::ScriptEngine;
    use rciam_domain::values::ids::{ClientId, GroupId, KeyId, SessionId, TenantId, UserId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::{EmailAddress, IssuerUrl, TenantSlug};
    use secrecy::SecretString;

    use super::*;

    struct MemTokens {
        records: Mutex<Vec<RefreshTokenRecord>>,
    }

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
        async fn save_refresh_token(&self, token: &RefreshTokenRecord) -> Result<(), DomainError> {
            self.records.lock().unwrap().push(token.clone());
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<RefreshTokenRecord>, DomainError> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.tenant_id == tenant_id && r.token_hash == token_hash)
                .cloned())
        }
        async fn consume_refresh_token(
            &self,
            tenant_id: TenantId,
            id: Uuid,
            used_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.records.lock().unwrap();
            if let Some(rec) = guard
                .iter_mut()
                .find(|r| r.tenant_id == tenant_id && r.id == id && r.used_at.is_none())
            {
                rec.used_at = Some(used_at);
                return Ok(true);
            }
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

    struct StubUsers(User);
    #[async_trait]
    impl UserRepository for StubUsers {
        async fn find_by_id(&self, _: TenantId, _: UserId) -> Result<Option<User>, DomainError> {
            Ok(Some(self.0.clone()))
        }
        async fn find_by_email(
            &self,
            _: TenantId,
            _: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(Some(self.0.clone()))
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(vec![self.0.clone()])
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

    struct StubKeys(SigningKey);
    #[async_trait]
    impl KeyRepository for StubKeys {
        async fn list_valid(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn list_active(&self, _: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(vec![self.0.clone()])
        }
        async fn get_active(&self, _: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(Some(self.0.clone()))
        }
        async fn save(&self, _: &SigningKey) -> Result<(), DomainError> {
            Ok(())
        }
        async fn deactivate(
            &self,
            _: TenantId,
            _: &KeyId,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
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
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    struct CapturingSigner {
        last_access_claims: Mutex<Option<serde_json::Value>>,
    }

    #[async_trait]
    impl TokenSigner for CapturingSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            claims: &serde_json::Value,
        ) -> Result<String, DomainError> {
            if claims.get("jti").is_some() {
                *self.last_access_claims.lock().unwrap() = Some(claims.clone());
            }
            Ok("signed-tok".into())
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            unreachable!()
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
            unreachable!()
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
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
            unreachable!()
        }
        fn sha256_hex(&self, input: &str) -> String {
            format!("hash:{input}")
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct StubHookScriptEngine;
    #[async_trait]
    impl ScriptEngine for StubHookScriptEngine {
        async fn run_hook(
            &self,
            _: HookStage,
            _: &str,
            mut ctx: AuthContext,
            _: &[ResolvedExternalApi],
        ) -> Result<AuthContext, DomainError> {
            ctx.access_token_claims.insert(
                "hook_claim".into(),
                serde_json::json!("from-pre-token-hook"),
            );
            Ok(ctx)
        }
    }

    #[tokio::test]
    async fn refresh_token_enforces_scope_downscoping_and_runs_pre_token_hook() {
        let now = Utc::now();
        let tenant_id = TenantId::new();
        let mut settings = TenantSettings::default();
        settings.hooks.pre_token_issue = Some("return {};".into());
        let tenant = Tenant {
            id: tenant_id,
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        };
        let user = User {
            id: UserId::new(),
            tenant_id,
            email: EmailAddress::parse("alice@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: None,
            attributes: serde_json::Map::new(),
            tags: BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let mut grants = BTreeSet::new();
        grants.insert(GrantType::RefreshToken);
        let client = Client {
            id: ClientId::parse("c1").unwrap(),
            tenant_id,
            name: "C1".into(),
            kind: ClientKind::Public,
            auth_method: ClientAuthMethod::None,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: grants,
            allowed_scopes: ScopeSet::parse_space_delimited("openid profile email").unwrap(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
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
        let rt_record = RefreshTokenRecord {
            id: Uuid::new_v4(),
            family_id: Uuid::new_v4(),
            parent_id: None,
            token_hash: "hash:raw-rt-1".into(),
            tenant_id,
            client_id: client.id.clone(),
            user_id: Some(user.id),
            session_id: None,
            organization_id: None,
            scope: ScopeSet::parse_space_delimited("openid profile").unwrap(),
            dpop_jkt: None,
            resources: vec![],
            expires_at: now + Duration::hours(1),
            used_at: None,
            revoked_at: None,
            created_at: now,
        };
        let tokens = Arc::new(MemTokens {
            records: Mutex::new(vec![rt_record]),
        });
        let key = SigningKey {
            id: KeyId::parse("k1").unwrap(),
            tenant_id,
            algorithm: SigningAlgorithm::EdDSA,
            status: KeyStatus::Active,
            public_jwk: serde_json::json!({}),
            private_pkcs8_pem: secrecy::SecretString::from("pem"),
            created_at: now,
            retires_at: None,
        };
        let signer = Arc::new(CapturingSigner {
            last_access_claims: Mutex::new(None),
        });
        let keys = KeyManagerService::new(Arc::new(StubKeys(key)), signer.clone());
        let hooks = HookPipeline::new(Arc::new(StubHookScriptEngine));
        let handler = RefreshTokenGrantHandler::new(
            tokens.clone(),
            Arc::new(StubUsers(user)),
            keys,
            signer.clone(),
        )
        .with_hooks(hooks);

        // 1. Escalating scope beyond refresh token grant returns InvalidScope without consuming token
        let escalated = TokenRequestContext {
            tenant: tenant.clone(),
            client: client.clone(),
            requested_scopes: Some(ScopeSet::parse_space_delimited("openid email").unwrap()),
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some("raw-rt-1".into()),
            device_code: None,
            subject_token: None,
            subject_token_type: None,
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: vec![],
            resource_ttl_secs: None,
            resource_token_contract: None,
            assertion: None,
            dpop_jkt: None,
        };
        let err = handler.handle(escalated).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidScope,
                ..
            }
        ));

        // 2. Valid downscoped subset narrows issued scope and runs PreTokenIssue hook
        let downscoped = TokenRequestContext {
            tenant,
            client,
            requested_scopes: Some(ScopeSet::parse_space_delimited("openid").unwrap()),
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some("raw-rt-1".into()),
            device_code: None,
            subject_token: None,
            subject_token_type: None,
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: vec![],
            resource_ttl_secs: Some(180),
            resource_token_contract: None,
            assertion: None,
            dpop_jkt: None,
        };
        let resp = handler.handle(downscoped).await.unwrap();
        assert_eq!(resp.scope.as_deref(), Some("openid"));
        assert_eq!(resp.expires_in, 180);
        let claims = signer.last_access_claims.lock().unwrap().clone().unwrap();
        assert_eq!(claims["hook_claim"], "from-pre-token-hook");
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            180
        );
    }
}
