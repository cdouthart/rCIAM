use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::token::RefreshTokenRecord;
use rciam_domain::models::user::populate_oidc_profile_claims;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::{SessionRepository, TokenRepository, UserRepository};
use rciam_domain::values::oauth::{GrantType, Scope, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding, apply_token_contract,
    downscope_resources, resolve_aud_claim,
};
use crate::keys::KeyManagerService;

/// `refresh_token` grant handler with rotation and token-family replay detection.
#[derive(Clone)]
pub struct RefreshTokenGrantHandler {
    tokens: Arc<dyn TokenRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Option<Arc<dyn SessionRepository>>,
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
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

        self.tokens.mark_refresh_token_used(record.id, now).await?;

        let user = self
            .users
            .find_by_id(ctx.tenant.id, record.user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "user not found".into(),
            })?;

        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before tokens can be issued".into(),
            });
        }

        let groups = self
            .users
            .list_groups_for_user(ctx.tenant.id, user.id)
            .await?;
        let group_names: Vec<String> = groups.into_iter().map(|g| g.name).collect();

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now_ts = now.timestamp();
        let access_ttl = ctx.tenant.settings.access_token_ttl_secs;
        let access_exp = now_ts.saturating_add(i64::try_from(access_ttl).unwrap_or(900));
        let scope_str = ScopeSet::to_space_delimited(&record.scope);

        let effective_resources = downscope_resources(&ctx.resources, &record.resources)?;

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
            obj.insert("groups".into(), serde_json::json!(group_names));
        }
        if let Some(sid) = record.session_id
            && let Some(obj) = access_claims.as_object_mut()
        {
            obj.insert("sid".into(), serde_json::json!(sid.as_uuid().to_string()));
        }

        let openid_scope = Scope::parse("openid")?;
        let mut maybe_id_claims = if record.scope.contains(&openid_scope) {
            let id_ttl = ctx.tenant.settings.id_token_ttl_secs;
            let id_exp = now_ts.saturating_add(i64::try_from(id_ttl).unwrap_or(900));
            let mut id_claims = serde_json::json!({
                "iss": ctx.tenant.issuer.as_str(),
                "sub": user.id.as_uuid().to_string(),
                "aud": ctx.client.id.as_str(),
                "iat": now_ts,
                "exp": id_exp,
                "email": user.email.as_str(),
                "email_verified": user.email_verified,
                "name": user.display_name,
            });
            let profile_scope = Scope::parse("profile")?;
            if record.scope.contains(&profile_scope)
                && let Some(obj) = id_claims.as_object_mut()
            {
                populate_oidc_profile_claims(&user, obj);
            }
            if ctx.tenant.settings.include_groups_in_id_token
                && let Some(obj) = id_claims.as_object_mut()
            {
                obj.insert("groups".into(), serde_json::json!(group_names));
            }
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

        let scope_list: Vec<String> = record.scope.iter().map(|s| s.as_str().to_owned()).collect();
        apply_token_contract(
            self.contracts.as_ref(),
            &ctx.tenant,
            &ctx.client,
            GrantType::RefreshToken,
            &scope_list,
            Some(&user),
            &group_names,
            &mut access_claims,
            maybe_id_claims.as_mut(),
        )
        .await?;

        let token_type = apply_dpop_binding(&mut access_claims, ctx.dpop_jkt.as_deref());
        let access_token = self.signer.sign_jwt(&signing_key, &access_claims).await?;

        let id_token = if let Some(id_claims) = maybe_id_claims {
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
            user_id: user.id,
            session_id: record.session_id,
            scope: record.scope,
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
