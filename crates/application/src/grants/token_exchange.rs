use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::ClientAuthMethod;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::{SessionRepository, UserRepository};
use rciam_domain::values::ids::{OrganizationId, SessionId, UserId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding,
    apply_token_contract_full, resolve_aud_claim,
};
use crate::keys::KeyManagerService;
use crate::rbac::{RbacPrincipal, RbacService, RbacTarget, RbacTokenKind, apply_rbac_claims};

const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// `urn:ietf:params:oauth:grant-type:token-exchange` handler (RFC 8693)
/// with tenant- and client-level agentic On-Behalf-Of (OBO) guardrails.
#[derive(Clone)]
pub struct TokenExchangeGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
    sessions: Option<Arc<dyn SessionRepository>>,
    users: Option<Arc<dyn UserRepository>>,
    rbac: Option<RbacService>,
}

impl TokenExchangeGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            contracts: None,
            sessions: None,
            users: None,
            rbac: None,
        }
    }

    #[must_use]
    pub fn with_token_contracts(mut self, contracts: TokenContractService) -> Self {
        self.contracts = Some(contracts);
        self
    }

    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionRepository>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    #[must_use]
    pub fn with_users(mut self, users: Arc<dyn UserRepository>) -> Self {
        self.users = Some(users);
        self
    }

    #[must_use]
    pub fn with_rbac(mut self, rbac: RbacService) -> Self {
        self.rbac = Some(rbac);
        self
    }
}

#[async_trait]
impl GrantHandler for TokenExchangeGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::TokenExchange
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let policy = &ctx.tenant.settings.token_exchange;
        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "token exchange is disabled for this tenant".into(),
            });
        }

        let subject_token = ctx
            .subject_token
            .as_deref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "subject_token is required".into(),
            })?;
        let subject_type = ctx
            .subject_token_type
            .as_deref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "subject_token_type is required".into(),
            })?;

        if !matches!(subject_type, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!("unsupported subject_token_type '{subject_type}'"),
            });
        }

        if let Some(actor_type) = ctx.actor_token_type.as_deref()
            && !matches!(actor_type, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!("unsupported actor_token_type '{actor_type}'"),
            });
        }

        let jwks = self.keys.jwks_document(ctx.tenant.id).await?;
        let effective_subject_token = crate::grants::maybe_decrypt_jwe_token(
            self.signer.as_ref(),
            &self.keys,
            ctx.tenant.id,
            subject_token,
        )
        .await?;
        let subject_claims = self
            .signer
            .verify_exchange_subject_token(
                &jwks.keys,
                &effective_subject_token,
                ctx.tenant.issuer.as_str(),
            )
            .await?;

        let sub = subject_claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "subject_token missing sub claim".into(),
            })?;

        if let Some(sid_val) = subject_claims.get("sid") {
            let sid_str = sid_val.as_str().ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "subject_token sid claim must be a string".into(),
            })?;
            let sid_uuid = Uuid::parse_str(sid_str).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "subject_token sid claim is not a valid UUID".into(),
            })?;
            if let Some(sessions) = &self.sessions {
                let sid = SessionId::from_uuid(sid_uuid);
                let active = sessions
                    .find_active(ctx.tenant.id, sid)
                    .await?
                    .filter(|s| s.is_active_at(Utc::now(), &ctx.tenant.settings.session_policy));
                if active.is_none() {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidGrant,
                        description: "subject_token session is expired or revoked".into(),
                    });
                }
            }
        }

        let obo = &ctx.client.obo_policy;
        if !obo.allowed_subject_clients.is_empty() {
            let subj_client = subject_claims
                .get("client_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if !obo.allowed_subject_clients.iter().any(|c| c == subj_client) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "subject_token client '{subj_client}' is not allowed for OBO exchange"
                    ),
                });
            }
        }

        let prior_act = subject_claims.get("act").cloned();
        let require_actor = obo
            .require_actor_token
            .unwrap_or(policy.require_actor_token);
        let allow_impersonation = obo
            .allow_impersonation
            .unwrap_or(policy.allow_impersonation);

        let act_claim = if let Some(actor_token) = ctx.actor_token.as_deref() {
            let effective_actor_token = crate::grants::maybe_decrypt_jwe_token(
                self.signer.as_ref(),
                &self.keys,
                ctx.tenant.id,
                actor_token,
            )
            .await?;
            let actor_claims = self
                .signer
                .verify_exchange_subject_token(
                    &jwks.keys,
                    &effective_actor_token,
                    ctx.tenant.issuer.as_str(),
                )
                .await?;
            let actor_sub = actor_claims
                .get("sub")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "actor_token missing sub claim".into(),
                })?;
            Some(nest_act_claim(actor_sub, prior_act))
        } else if require_actor {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "actor_token is required by OBO policy".into(),
            });
        } else if ctx.client.auth_method != ClientAuthMethod::None {
            Some(nest_act_claim(ctx.client.id.as_str(), prior_act))
        } else if !allow_impersonation {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description:
                    "impersonation is disabled; authenticated actor or actor_token required".into(),
            });
        } else {
            prior_act
        };

        if let Some(ref act) = act_claim {
            let depth = count_act_depth(act);
            if depth > usize::from(policy.max_delegation_depth) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "delegation chain depth {depth} exceeds max_delegation_depth {}",
                        policy.max_delegation_depth
                    ),
                });
            }
        }

        let target_aud = ctx
            .audience
            .as_deref()
            .unwrap_or_else(|| ctx.tenant.issuer.as_str());
        let allowed_audiences = if !obo.allowed_audiences.is_empty() {
            &obo.allowed_audiences
        } else {
            &policy.allowed_audiences
        };
        if !allowed_audiences.is_empty()
            && target_aud != ctx.tenant.issuer.as_str()
            && !allowed_audiences.iter().any(|a| a == target_aud)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!("target audience '{target_aud}' is not allowed"),
            });
        }

        let subject_scopes = ScopeSet::parse_space_delimited(
            subject_claims
                .get("scope")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
        )?;

        let effective_scopes = match ctx.requested_scopes {
            Some(req) if req.iter().next().is_some() => {
                for s in req.iter() {
                    if policy.blocked_scopes.iter().any(|b| b == s.as_str()) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!("scope '{s}' is blocked for token exchange"),
                        });
                    }
                    if !ctx.client.allowed_scopes.contains(s) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!("scope '{s}' is not allowed for client"),
                        });
                    }
                    if policy.require_scope_downscoping && !subject_scopes.contains(s) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!(
                                "scope '{s}' exceeds subject_token scopes (downscoping required)"
                            ),
                        });
                    }
                }
                req
            }
            _ => ScopeSet::from_scopes(
                subject_scopes
                    .iter()
                    .filter(|s| {
                        !policy.blocked_scopes.iter().any(|b| b == s.as_str())
                            && ctx.client.allowed_scopes.contains(s)
                    })
                    .cloned(),
            ),
        };
        let scope_str = ScopeSet::to_space_delimited(&effective_scopes);

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now = Utc::now().timestamp();
        let access_ttl = ctx
            .resource_ttl_secs
            .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
        let configured_ttl = access_ttl.min(policy.max_ttl_secs).max(1);
        let mut exp = now.saturating_add(i64::try_from(configured_ttl).unwrap_or(300));
        if let Some(subj_exp) = subject_claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
        {
            exp = exp.min(subj_exp);
        }
        let ttl = u64::try_from((exp - now).max(0)).unwrap_or(0);

        let aud_claim = if !ctx.resources.is_empty() {
            if !allowed_audiences.is_empty() {
                for r in &ctx.resources {
                    if r != ctx.tenant.issuer.as_str() && !allowed_audiences.iter().any(|a| a == r)
                    {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidTarget,
                            description: format!("target resource '{r}' is not allowed"),
                        });
                    }
                }
            }
            resolve_aud_claim(&ctx.tenant, &ctx.resources)
        } else {
            serde_json::Value::String(target_aud.to_owned())
        };

        let mut claims = serde_json::json!({
            "iss": ctx.tenant.issuer.as_str(),
            "sub": sub,
            "aud": aud_claim,
            "iat": now,
            "exp": exp,
            "jti": Uuid::new_v4().to_string(),
            "client_id": ctx.client.id.as_str(),
            "tenant_id": ctx.tenant.id.as_uuid().to_string(),
            "tenant_slug": ctx.tenant.slug.as_str(),
            "scope": scope_str,
        });
        if let Some(act) = act_claim
            && let Some(obj) = claims.as_object_mut()
        {
            obj.insert("act".into(), act);
        }
        let scope_list: Vec<String> = scope_str.split_whitespace().map(str::to_owned).collect();
        let effective_rbac = if let Some(ref rbac) = self.rbac {
            let mut principal = RbacPrincipal::default();
            let mut is_federated_user = false;
            if let Some(sid_str) = subject_claims.get("sid").and_then(|v| v.as_str())
                && let Ok(sid_uuid) = Uuid::parse_str(sid_str)
                && let Some(sessions) = &self.sessions
                && let Some(session) = sessions
                    .find_active(ctx.tenant.id, SessionId::from_uuid(sid_uuid))
                    .await?
                && let Some(fed) = session.federated_identity
            {
                is_federated_user = true;
                principal.group_names = fed.groups;
                principal.extra_role_names = fed.mapped_roles;
            } else if let Ok(uid) = Uuid::parse_str(sub) {
                let candidate = UserId::from_uuid(uid);
                let exists = match &self.users {
                    Some(users) => users
                        .find_by_id(ctx.tenant.id, candidate)
                        .await?
                        .is_some_and(|u| u.enabled),
                    None => true,
                };
                if exists {
                    principal.user_id = Some(candidate);
                }
            }
            if let Some(org_id_str) = subject_claims.get("org_id").and_then(|v| v.as_str())
                && let Ok(org_uuid) = Uuid::parse_str(org_id_str)
            {
                principal.organization = Some((OrganizationId::from_uuid(org_uuid), Vec::new()));
            }
            let target_resources: Vec<String> = if !ctx.resources.is_empty() {
                ctx.resources.clone()
            } else if target_aud != ctx.tenant.issuer.as_str() {
                vec![target_aud.to_owned()]
            } else {
                Vec::new()
            };
            let target = RbacTarget {
                client_id: ctx.client.id.as_str().to_owned(),
                resources: target_resources.clone(),
                scopes: scope_list.clone(),
                client_assignments: !is_federated_user
                    && principal.user_id.is_none()
                    && principal.group_names.is_empty()
                    && principal.extra_role_names.is_empty(),
            };
            let mut eff = rbac
                .resolve_effective(&ctx.tenant, &principal, &target)
                .await?;
            // Strip internal admin permissions when admin scopes are blocked for exchange.
            if policy
                .blocked_scopes
                .iter()
                .any(|s| s == "rciam:admin" || s == "rciam:admin:global")
            {
                eff.permissions
                    .retain(|p| !crate::rbac::is_system_admin_permission(p));
            }
            // Prevent permission escalation on same-audience exchanges (fail closed when absent).
            let subj_auds: Vec<&str> = match subject_claims.get("aud") {
                Some(serde_json::Value::String(s)) => vec![s.as_str()],
                Some(serde_json::Value::Array(arr)) => {
                    arr.iter().filter_map(|v| v.as_str()).collect()
                }
                _ => Vec::new(),
            };
            let same_aud = if target_resources.is_empty() {
                subj_auds.contains(&ctx.tenant.issuer.as_str())
            } else {
                target_resources
                    .iter()
                    .any(|r| subj_auds.contains(&r.as_str()))
            };
            if same_aud {
                match subject_claims.get("permissions").and_then(|v| v.as_array()) {
                    Some(subj_perms) => {
                        let allowed: std::collections::BTreeSet<&str> =
                            subj_perms.iter().filter_map(|v| v.as_str()).collect();
                        eff.permissions.retain(|p| allowed.contains(p.as_str()));
                    }
                    None => {
                        eff.permissions.clear();
                    }
                }
            }
            eff
        } else {
            rciam_domain::models::rbac::EffectiveRbac::default()
        };
        apply_rbac_claims(
            &ctx.tenant.settings.rbac,
            &effective_rbac,
            &scope_list,
            RbacTokenKind::Access,
            &mut claims,
        );
        apply_token_contract_full(
            self.contracts.as_ref(),
            &ctx.tenant,
            &ctx.client,
            ctx.resource_token_contract.as_ref(),
            GrantType::TokenExchange,
            &scope_list,
            None,
            &[],
            None,
            None,
            Some(&effective_rbac),
            &mut claims,
            None,
        )
        .await?;
        let token_type = apply_dpop_binding(&mut claims, ctx.dpop_jkt.as_deref());

        let access_token = self.signer.sign_jwt(&signing_key, &claims).await?;

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: ttl,
            scope: (!scope_str.is_empty()).then_some(scope_str),
            refresh_token: None,
            id_token: None,
            issued_token_type: Some(ACCESS_TOKEN_TYPE),
        })
    }
}

fn nest_act_claim(actor_sub: &str, prior_act: Option<serde_json::Value>) -> serde_json::Value {
    match prior_act {
        Some(prev) => serde_json::json!({ "sub": actor_sub, "act": prev }),
        None => serde_json::json!({ "sub": actor_sub }),
    }
}

fn count_act_depth(act: &serde_json::Value) -> usize {
    let mut depth = 0;
    let mut cur = Some(act);
    while let Some(node) = cur {
        depth += 1;
        cur = node.get("act");
    }
    depth
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use chrono::{DateTime, Duration};
    use rciam_domain::models::client::{Client, ClientKind, ClientOboPolicy};
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::session::Session;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::ports::repositories::KeyRepository;
    use rciam_domain::values::ids::{ClientId, KeyId, TenantId, UserId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    struct TestKeys(SigningKey);
    #[async_trait]
    impl KeyRepository for TestKeys {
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

    struct TestSigner {
        subject_claims: serde_json::Value,
        signed_scope: Mutex<Option<String>>,
    }

    #[async_trait]
    impl TokenSigner for TestSigner {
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
            *self.signed_scope.lock().unwrap() = claims
                .get("scope")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            Ok("exchanged-jwt".into())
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
            Ok(self.subject_claims.clone())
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
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct StubSessions {
        active: Option<Session>,
    }

    #[async_trait]
    impl SessionRepository for StubSessions {
        async fn create(&self, _: &Session) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active(
            &self,
            _: TenantId,
            sid: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self.active.clone().filter(|s| s.id == sid))
        }
        async fn find_by_id(
            &self,
            _: TenantId,
            sid: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self.active.clone().filter(|s| s.id == sid))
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

    #[tokio::test]
    async fn token_exchange_filters_client_allowed_scopes_and_checks_subject_sid() {
        let now = Utc::now();
        let tenant_id = TenantId::new();
        let mut settings = TenantSettings::default();
        settings.token_exchange.enabled = true;
        settings.token_exchange.require_scope_downscoping = false;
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
        let mut grants = BTreeSet::new();
        grants.insert(GrantType::TokenExchange);
        let client = Client {
            id: ClientId::parse("obo-client").unwrap(),
            tenant_id,
            name: "OBO".into(),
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
            allowed_grants: grants,
            allowed_scopes: ScopeSet::parse_space_delimited("openid profile").unwrap(),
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

        let active_sid = SessionId::new();
        let revoked_sid = SessionId::new();
        let active_session = Session {
            id: active_sid,
            tenant_id,
            user_id: Some(UserId::new()),
            amr: vec!["pwd".into()],
            acr: None,
            factor_auth_times: std::collections::BTreeMap::new(),
            upstream_idp_slug: None,
            upstream_sid: None,
            upstream_subject: None,
            upstream_id_token: None,
            federated_identity: None,
            created_at: now,
            last_activity_at: now,
            expires_at: now + Duration::hours(1),
            revoked_at: None,
        };

        // 1. Even with require_scope_downscoping=false & requested_scopes=None, scopes outside client.allowed_scopes are filtered out
        let signer = Arc::new(TestSigner {
            subject_claims: serde_json::json!({
                "sub": "u1",
                "scope": "openid email extra:admin",
                "sid": active_sid.as_uuid().to_string(),
                "exp": (now + Duration::minutes(5)).timestamp(),
            }),
            signed_scope: Mutex::new(None),
        });
        let keys = KeyManagerService::new(Arc::new(TestKeys(key.clone())), signer.clone());
        let handler = TokenExchangeGrantHandler::new(keys, signer.clone()).with_sessions(Arc::new(
            StubSessions {
                active: Some(active_session),
            },
        ));
        let ctx = TokenRequestContext {
            tenant: tenant.clone(),
            client: client.clone(),
            requested_scopes: None,
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: None,
            device_code: None,
            subject_token: Some("subj-tok".into()),
            subject_token_type: Some(ACCESS_TOKEN_TYPE.into()),
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: vec![],
            resource_ttl_secs: None,
            resource_token_contract: None,
            assertion: None,
            dpop_jkt: None,
        };
        let resp = handler.handle(ctx.clone()).await.unwrap();
        assert_eq!(resp.scope.as_deref(), Some("openid"));

        // 2. Revoked / missing session `sid` in subject_token is rejected
        let revoked_signer = Arc::new(TestSigner {
            subject_claims: serde_json::json!({
                "sub": "u1",
                "scope": "openid",
                "sid": revoked_sid.as_uuid().to_string(),
                "exp": (now + Duration::minutes(5)).timestamp(),
            }),
            signed_scope: Mutex::new(None),
        });
        let keys2 = KeyManagerService::new(Arc::new(TestKeys(key)), revoked_signer.clone());
        let handler2 = TokenExchangeGrantHandler::new(keys2, revoked_signer)
            .with_sessions(Arc::new(StubSessions { active: None }));
        let err = handler2.handle(ctx).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn token_exchange_honors_resource_ttl_capped_by_obo_max_ttl_and_resource_contract() {
        use rciam_domain::models::token_contract::{
            ClaimSource, ClaimType, ContractClaimRule, ContractRef, TokenContract, TokenTarget,
        };
        use rciam_domain::ports::repositories::TokenContractRepository;

        struct StubContractRepo(Vec<TokenContract>);
        #[async_trait]
        impl TokenContractRepository for StubContractRepo {
            async fn find_by_slug(
                &self,
                tid: Option<TenantId>,
                slug: &str,
            ) -> Result<Option<TokenContract>, DomainError> {
                Ok(self
                    .0
                    .iter()
                    .find(|c| c.tenant_id == tid && c.slug == slug)
                    .cloned())
            }
            async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError> {
                Ok(vec![])
            }
            async fn list_for_tenant(
                &self,
                _: TenantId,
            ) -> Result<Vec<TokenContract>, DomainError> {
                Ok(self.0.clone())
            }
            async fn upsert(&self, c: &TokenContract) -> Result<TokenContract, DomainError> {
                Ok(c.clone())
            }
            async fn delete(&self, _: Option<TenantId>, _: &str) -> Result<bool, DomainError> {
                Ok(true)
            }
        }

        struct CapturingExchangeSigner {
            subject_claims: serde_json::Value,
            last_claims: Mutex<Option<serde_json::Value>>,
        }
        #[async_trait]
        impl TokenSigner for CapturingExchangeSigner {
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
                *self.last_claims.lock().unwrap() = Some(claims.clone());
                Ok("exchanged-jwt".into())
            }
            async fn encrypt_jwe(
                &self,
                _: &serde_json::Value,
                _: &[u8],
                _: Option<&str>,
            ) -> Result<String, DomainError> {
                unreachable!()
            }
            async fn decrypt_jwe(
                &self,
                _: &[EncryptionKey],
                _: &str,
            ) -> Result<Vec<u8>, DomainError> {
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
                Ok(self.subject_claims.clone())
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
                input.to_owned()
            }
            fn sha256_base64url(&self, _: &str) -> String {
                String::new()
            }
            fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
                false
            }
        }

        let now = Utc::now();
        let tenant_id = TenantId::new();
        let mut settings = TenantSettings {
            access_token_ttl_secs: 900,
            ..Default::default()
        };
        settings.token_exchange.enabled = true;
        settings.token_exchange.max_ttl_secs = 300;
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
        let client = Client {
            id: ClientId::parse("obo-client").unwrap(),
            tenant_id,
            name: "OBO".into(),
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
            allowed_grants: BTreeSet::from([GrantType::TokenExchange]),
            allowed_scopes: ScopeSet::parse_space_delimited("openid").unwrap(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: Some(ContractRef::tenant("client-c")),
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
        let contracts = TokenContractService::new(Arc::new(StubContractRepo(vec![
            TokenContract {
                id: Uuid::new_v4(),
                tenant_id: Some(tenant_id),
                slug: "client-c".into(),
                display_name: "Client".into(),
                extends: None,
                claims: vec![ContractClaimRule {
                    name: "tier".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: true,
                    required_scope: None,
                    source: ClaimSource::Static(serde_json::json!("client-tier")),
                }],
                version: 1,
                created_at: now,
                updated_at: now,
            },
            TokenContract {
                id: Uuid::new_v4(),
                tenant_id: Some(tenant_id),
                slug: "res-c".into(),
                display_name: "Res".into(),
                extends: None,
                claims: vec![ContractClaimRule {
                    name: "tier".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: true,
                    required_scope: None,
                    source: ClaimSource::Static(serde_json::json!("resource-tier")),
                }],
                version: 1,
                created_at: now,
                updated_at: now,
            },
        ])));

        let signer = Arc::new(CapturingExchangeSigner {
            subject_claims: serde_json::json!({
                "sub": "u1",
                "scope": "openid",
                "exp": (now + Duration::hours(1)).timestamp(),
            }),
            last_claims: Mutex::new(None),
        });
        let keys = KeyManagerService::new(Arc::new(TestKeys(key)), signer.clone());
        let handler =
            TokenExchangeGrantHandler::new(keys, signer.clone()).with_token_contracts(contracts);

        // 1. Shorter resource_ttl_secs (120 < 300 max_ttl_secs) narrows TTL and resource contract wins
        let mut ctx = TokenRequestContext {
            tenant,
            client,
            requested_scopes: None,
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: None,
            device_code: None,
            subject_token: Some("subj-tok".into()),
            subject_token_type: Some(ACCESS_TOKEN_TYPE.into()),
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: vec!["https://api.example.com".into()],
            resource_ttl_secs: Some(120),
            resource_token_contract: Some(ContractRef::tenant("res-c")),
            assertion: None,
            dpop_jkt: None,
        };
        let resp_short = handler.handle(ctx.clone()).await.unwrap();
        assert_eq!(resp_short.expires_in, 120);
        let claims = signer.last_claims.lock().unwrap().clone().unwrap();
        assert_eq!(claims["tier"], "resource-tier");

        // 2. Larger resource_ttl_secs (600 > 300 max_ttl_secs) is still capped by OBO max_ttl_secs (300)
        ctx.resource_ttl_secs = Some(600);
        let resp_capped = handler.handle(ctx).await.unwrap();
        assert_eq!(resp_capped.expires_in, 300);
    }
}
