use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::ClientKind;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::contracts::TokenContractService;
use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding,
    apply_token_contract_full, resolve_aud_claim,
};
use crate::keys::KeyManagerService;
use crate::rbac::{RbacPrincipal, RbacService, RbacTarget, RbacTokenKind, apply_rbac_claims};

/// `client_credentials` grant handler (RFC 6749 Section 4.4).
#[derive(Clone)]
pub struct ClientCredentialsGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
    contracts: Option<TokenContractService>,
    rbac: Option<RbacService>,
}

impl ClientCredentialsGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            contracts: None,
            rbac: None,
        }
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
impl GrantHandler for ClientCredentialsGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::ClientCredentials
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        if ctx.client.kind != ClientKind::Confidential {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "public clients cannot use client_credentials".into(),
            });
        }

        let granted_scopes = match ctx.requested_scopes {
            Some(req) => {
                for scope in req.iter() {
                    if !ctx.client.allowed_scopes.contains(scope) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!("scope '{}' is not allowed for client", scope),
                        });
                    }
                }
                req
            }
            None => ctx.client.allowed_scopes.clone(),
        };

        let signing_key = self.keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
        let now = Utc::now().timestamp();
        let access_ttl = ctx
            .resource_ttl_secs
            .unwrap_or(ctx.tenant.settings.access_token_ttl_secs);
        let exp = now.saturating_add(i64::try_from(access_ttl).unwrap_or(900));
        let scope_str = ScopeSet::to_space_delimited(&granted_scopes);

        let mut claims = serde_json::json!({
            "iss": ctx.tenant.issuer.as_str(),
            "sub": ctx.client.id.as_str(),
            "aud": resolve_aud_claim(&ctx.tenant, &ctx.resources),
            "iat": now,
            "exp": exp,
            "jti": Uuid::new_v4().to_string(),
            "client_id": ctx.client.id.as_str(),
            "tenant_id": ctx.tenant.id.as_uuid().to_string(),
            "tenant_slug": ctx.tenant.slug.as_str(),
            "scope": scope_str,
        });
        let scope_list: Vec<String> = granted_scopes
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        let effective_rbac = if let Some(ref rbac) = self.rbac {
            let target = RbacTarget {
                client_id: ctx.client.id.as_str().to_owned(),
                resources: ctx.resources.clone(),
                scopes: scope_list.clone(),
                client_assignments: true,
            };
            rbac.resolve_effective(&ctx.tenant, &RbacPrincipal::default(), &target)
                .await?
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
            GrantType::ClientCredentials,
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
            expires_in: access_ttl,
            scope: (!scope_str.is_empty()).then_some(scope_str),
            refresh_token: None,
            id_token: None,
            issued_token_type: None,
        })
    }
}
