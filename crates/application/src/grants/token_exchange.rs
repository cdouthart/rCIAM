use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::ClientAuthMethod;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding, apply_token_contract,
    resolve_aud_claim,
};
use crate::keys::KeyManagerService;

const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// `urn:ietf:params:oauth:grant-type:token-exchange` handler (RFC 8693)
/// with tenant- and client-level agentic On-Behalf-Of (OBO) guardrails.
#[derive(Clone)]
pub struct TokenExchangeGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
}

impl TokenExchangeGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            contracts: None,
        }
    }

    #[must_use]
    pub fn with_token_contracts(mut self, contracts: TokenContractService) -> Self {
        self.contracts = Some(contracts);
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
            Some(req) => {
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
            None => ScopeSet::from_scopes(
                subject_scopes
                    .iter()
                    .filter(|s| {
                        !policy.blocked_scopes.iter().any(|b| b == s.as_str())
                            && (!policy.require_scope_downscoping
                                || ctx.client.allowed_scopes.contains(s))
                    })
                    .cloned(),
            ),
        };
        let scope_str = ScopeSet::to_space_delimited(&effective_scopes);

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now = Utc::now().timestamp();
        let configured_ttl = ctx
            .tenant
            .settings
            .access_token_ttl_secs
            .min(policy.max_ttl_secs)
            .max(1);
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
        apply_token_contract(
            self.contracts.as_ref(),
            &ctx.tenant,
            &ctx.client,
            GrantType::TokenExchange,
            &scope_list,
            None,
            &[],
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
