use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::{
    AuthContext, ClientContext, HookStage, RequestMetadata, TenantHookContext, UserContext,
};
use rciam_domain::models::client::{Client, ClientKind};
use rciam_domain::models::security::is_reserved_jwt_claim;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token_contract::{
    ClaimSource, ClaimType, ContractClaimRule, ContractRef, ContractScope, TokenContract,
    TokenTarget,
};
use rciam_domain::models::user::User;
use rciam_domain::ports::repositories::{CacheTopic, TokenContractRepository};
use rciam_domain::values::ids::TenantId;

use crate::cache::TtlCache;
use crate::cel::{CompiledCel, compile_cel, eval_cel, resolve_path};

/// Pre-compiled claim source ready for fast evaluation.
#[derive(Debug, Clone)]
pub enum CompiledSource {
    Path(String),
    Static(Value),
    Cel(CompiledCel),
}

/// Pre-compiled claim rule.
#[derive(Debug, Clone)]
pub struct CompiledClaimRule {
    pub name: String,
    pub target: TokenTarget,
    pub claim_type: ClaimType,
    pub required: bool,
    pub required_scope: Option<String>,
    pub source: CompiledSource,
}

/// Resolved & pre-compiled token contract cached in memory.
#[derive(Debug, Clone)]
pub struct CompiledContract {
    pub slug: String,
    pub version: i64,
    pub rules: Vec<CompiledClaimRule>,
}

/// Output of evaluating a `CompiledContract` against an `AuthContext`.
#[derive(Debug, Clone, Default)]
pub struct EvaluatedContractClaims {
    pub access_token_claims: Map<String, Value>,
    pub id_token_claims: Map<String, Value>,
}

/// Resolves, compiles, caches, and evaluates global & tenant token contracts.
#[derive(Clone)]
pub struct TokenContractService {
    repo: Arc<dyn TokenContractRepository>,
    cache: TtlCache<(Option<TenantId>, String), CompiledContract>,
}

impl TokenContractService {
    #[must_use]
    pub fn new(repo: Arc<dyn TokenContractRepository>) -> Self {
        Self {
            repo,
            cache: TtlCache::with_topic(
                Duration::from_secs(300),
                1024,
                CacheTopic::TokenContracts.as_str(),
            ),
        }
    }

    pub fn invalidate_all(&self) {
        self.cache.clear();
    }

    /// Builds a unified `AuthContext` populated from tenant, client, request, user, and groups.
    #[must_use]
    pub fn build_auth_context(
        tenant: &Tenant,
        client: &Client,
        grant_type: Option<&str>,
        scopes: Vec<String>,
        user: Option<&User>,
        groups: Vec<String>,
        upstream_claims: Option<Map<String, Value>>,
    ) -> AuthContext {
        let client_kind = match client.kind {
            ClientKind::Public => "public",
            ClientKind::Confidential => "confidential",
        };
        AuthContext {
            stage: HookStage::PreTokenIssue,
            tenant_id: tenant.id.as_uuid().to_string(),
            tenant_slug: tenant.slug.as_str().to_owned(),
            tenant: TenantHookContext {
                id: tenant.id.as_uuid().to_string(),
                slug: tenant.slug.as_str().to_owned(),
                display_name: tenant.display_name.clone(),
                issuer: tenant.issuer.as_str().to_owned(),
                attributes: tenant.settings.attributes.clone(),
            },
            client: Some(ClientContext {
                id: client.id.as_str().to_owned(),
                name: client.name.clone(),
                kind: client_kind.to_owned(),
                allowed_resources: client
                    .resource_policy
                    .rules
                    .iter()
                    .map(|r| r.resource_identifier.clone())
                    .collect(),
                software_id: client.software_id.clone(),
            }),
            org: None,
            request: RequestMetadata {
                client_id: client.id.as_str().to_owned(),
                grant_type: grant_type.map(str::to_owned),
                scopes,
                resources: Vec::new(),
            },
            user: user.map(|u| UserContext {
                id: u.id.as_uuid().to_string(),
                email: u.email.as_str().to_owned(),
                email_verified: u.email_verified,
                display_name: u.display_name.clone(),
                attributes: u.attributes.clone(),
            }),
            groups,
            roles: Vec::new(),
            client_roles: Vec::new(),
            permissions: Vec::new(),
            upstream_claims,
            access_token_claims: Map::new(),
            id_token_claims: Map::new(),
            rest_response: None,
            denied_reason: None,
        }
    }

    /// Validates a contract (and optional parent) and compiles all CEL rules.
    pub fn validate_and_compile(
        contract: &TokenContract,
        parent: Option<&TokenContract>,
    ) -> Result<CompiledContract, DomainError> {
        Self::compile_inner(contract, parent, true)
    }

    fn compile_inner(
        contract: &TokenContract,
        parent: Option<&TokenContract>,
        reject_reserved: bool,
    ) -> Result<CompiledContract, DomainError> {
        let mut merged: Vec<ContractClaimRule> = Vec::new();
        if let Some(p) = parent {
            if p.extends.is_some() {
                return Err(DomainError::Validation(
                    "token contract inheritance depth cannot exceed 1 (cannot extend a contract that itself extends another)".into(),
                ));
            }
            merged.extend(p.claims.iter().cloned());
        }

        for rule in &contract.claims {
            if let Some(pos) = merged
                .iter()
                .position(|r| r.target == rule.target && r.name == rule.name)
            {
                merged[pos] = rule.clone();
            } else {
                merged.push(rule.clone());
            }
        }

        let mut compiled_rules = Vec::with_capacity(merged.len());
        for rule in merged {
            let name = rule.name.trim().to_owned();
            if name.is_empty() {
                return Err(DomainError::Validation(
                    "contract claim name cannot be empty".into(),
                ));
            }
            if is_reserved_jwt_claim(&name) {
                if reject_reserved {
                    return Err(DomainError::Validation(format!(
                        "claim '{name}' is reserved by OAuth/OIDC and cannot be overridden by a token contract"
                    )));
                }
                tracing::warn!(
                    contract_slug = %contract.slug,
                    claim = %name,
                    "ignoring reserved JWT claim in persisted token contract"
                );
                continue;
            }
            let source = match rule.source {
                ClaimSource::Path(path) => {
                    let trimmed = path.trim().to_owned();
                    if trimmed.is_empty() {
                        return Err(DomainError::Validation(format!(
                            "claim '{name}' path cannot be empty"
                        )));
                    }
                    CompiledSource::Path(trimmed)
                }
                ClaimSource::Static(val) => CompiledSource::Static(val),
                ClaimSource::Cel(expr) => CompiledSource::Cel(compile_cel(&expr, rule.claim_type)?),
            };
            compiled_rules.push(CompiledClaimRule {
                name,
                target: rule.target,
                claim_type: rule.claim_type,
                required: rule.required,
                required_scope: rule.required_scope,
                source,
            });
        }

        Ok(CompiledContract {
            slug: contract.slug.clone(),
            version: contract.version,
            rules: compiled_rules,
        })
    }

    /// Resolves the effective contract for `(tenant, client, has_user)` and compiles/caches it.
    pub async fn resolve_for_client(
        &self,
        tenant: &Tenant,
        client: &Client,
        has_user: bool,
    ) -> Result<Option<CompiledContract>, DomainError> {
        let contract_ref = client
            .token_contract
            .clone()
            .or_else(|| tenant.settings.default_token_contract.clone())
            .unwrap_or_else(|| {
                if has_user {
                    ContractRef::global("default-access-token")
                } else {
                    ContractRef::global("m2m-service")
                }
            });

        let scope_tenant = match contract_ref.scope {
            ContractScope::Global => None,
            ContractScope::Tenant => Some(tenant.id),
        };
        let cache_key = (scope_tenant, contract_ref.slug.clone());
        if let Some(cached) = self.cache.get(&cache_key) {
            return Ok(Some(cached));
        }

        let generation = self.cache.generation();
        let Some(contract) = self
            .repo
            .find_by_slug(scope_tenant, &contract_ref.slug)
            .await?
        else {
            // If a client/tenant explicitly configured a contract that doesn't exist, fail closed.
            if client.token_contract.is_some() || tenant.settings.default_token_contract.is_some() {
                return Err(DomainError::Validation(format!(
                    "configured token contract '{contract_ref}' not found"
                )));
            }
            return Ok(None);
        };

        let parent = match &contract.extends {
            Some(parent_ref) => {
                let parent_tenant = match parent_ref.scope {
                    ContractScope::Global => None,
                    ContractScope::Tenant => Some(tenant.id),
                };
                let p = self
                    .repo
                    .find_by_slug(parent_tenant, &parent_ref.slug)
                    .await?
                    .ok_or_else(|| {
                        DomainError::Validation(format!(
                            "parent token contract '{parent_ref}' not found"
                        ))
                    })?;
                Some(p)
            }
            None => None,
        };

        let compiled = Self::compile_inner(&contract, parent.as_ref(), false)?;
        self.cache
            .insert_if_current(cache_key, compiled.clone(), generation);
        Ok(Some(compiled))
    }

    /// Evaluates a compiled contract against `AuthContext`.
    pub fn evaluate(
        compiled: &CompiledContract,
        ctx: &AuthContext,
    ) -> Result<EvaluatedContractClaims, DomainError> {
        let mut out = EvaluatedContractClaims::default();

        for rule in &compiled.rules {
            if is_reserved_jwt_claim(&rule.name) {
                continue;
            }
            if let Some(req_scope) = &rule.required_scope
                && !ctx.request.scopes.iter().any(|s| s == req_scope)
            {
                continue;
            }

            let raw_val = match &rule.source {
                CompiledSource::Path(path) => resolve_path(ctx, path),
                CompiledSource::Static(val) => Some(val.clone()),
                CompiledSource::Cel(cel) => {
                    let v = eval_cel(cel, ctx)?;
                    if v.is_null() { None } else { Some(v) }
                }
            };

            let Some(val) = raw_val else {
                if rule.required {
                    return Err(DomainError::Validation(format!(
                        "required token contract claim '{}' resolved to null/missing",
                        rule.name
                    )));
                }
                continue;
            };

            if !matches_claim_type(&val, rule.claim_type) {
                return Err(DomainError::Validation(format!(
                    "token contract claim '{}' expected {:?}, got {}",
                    rule.name, rule.claim_type, val
                )));
            }

            match rule.target {
                TokenTarget::AccessToken => {
                    out.access_token_claims.insert(rule.name.clone(), val);
                }
                TokenTarget::IdToken => {
                    out.id_token_claims.insert(rule.name.clone(), val);
                }
                TokenTarget::Both => {
                    out.access_token_claims
                        .insert(rule.name.clone(), val.clone());
                    out.id_token_claims.insert(rule.name.clone(), val);
                }
            }
        }

        Ok(out)
    }

    /// Convenience helper: resolves and evaluates the contract for `(tenant, client, ctx)`.
    pub async fn resolve_and_evaluate(
        &self,
        tenant: &Tenant,
        client: &Client,
        ctx: &AuthContext,
    ) -> Result<EvaluatedContractClaims, DomainError> {
        let Some(compiled) = self
            .resolve_for_client(tenant, client, ctx.user.is_some())
            .await?
        else {
            return Ok(EvaluatedContractClaims::default());
        };
        Self::evaluate(&compiled, ctx)
    }
}

fn matches_claim_type(val: &Value, expected: ClaimType) -> bool {
    match expected {
        ClaimType::Json => true,
        ClaimType::String => val.is_string(),
        ClaimType::Bool => val.is_boolean(),
        ClaimType::Int => val.is_i64() || val.is_u64(),
        ClaimType::StringList => val
            .as_array()
            .is_some_and(|arr| arr.iter().all(Value::is_string)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use chrono::Utc;
    use rciam_domain::models::auth_context::UserContext;
    use uuid::Uuid;

    fn dummy_contract(
        tenant_id: Option<TenantId>,
        slug: &str,
        extends: Option<ContractRef>,
        claims: Vec<ContractClaimRule>,
    ) -> TokenContract {
        let now = Utc::now();
        TokenContract {
            id: Uuid::new_v4(),
            tenant_id,
            slug: slug.into(),
            display_name: slug.into(),
            extends,
            claims,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn inheritance_and_reserved_claims_enforced() {
        let parent = dummy_contract(
            None,
            "base",
            None,
            vec![ContractClaimRule {
                name: "tier".into(),
                target: TokenTarget::AccessToken,
                claim_type: ClaimType::String,
                required: false,
                required_scope: None,
                source: ClaimSource::Static(Value::String("free".into())),
            }],
        );
        let child = dummy_contract(
            Some(TenantId::new()),
            "custom",
            Some(ContractRef::global("base")),
            vec![ContractClaimRule {
                name: "tier".into(),
                target: TokenTarget::AccessToken,
                claim_type: ClaimType::String,
                required: false,
                required_scope: None,
                source: ClaimSource::Static(Value::String("enterprise".into())),
            }],
        );

        let compiled = TokenContractService::validate_and_compile(&child, Some(&parent)).unwrap();
        assert_eq!(compiled.rules.len(), 1);
        assert!(matches!(
            &compiled.rules[0].source,
            CompiledSource::Static(Value::String(s)) if s == "enterprise"
        ));

        let bad = dummy_contract(
            None,
            "bad",
            None,
            vec![ContractClaimRule {
                name: "sub".into(),
                target: TokenTarget::AccessToken,
                claim_type: ClaimType::String,
                required: true,
                required_scope: None,
                source: ClaimSource::Path("user.id".into()),
            }],
        );
        assert!(TokenContractService::validate_and_compile(&bad, None).is_err());
    }

    #[test]
    fn evaluate_path_cel_and_scope_gating() {
        let contract = dummy_contract(
            None,
            "test",
            None,
            vec![
                ContractClaimRule {
                    name: "email".into(),
                    target: TokenTarget::Both,
                    claim_type: ClaimType::String,
                    required: false,
                    required_scope: Some("email".into()),
                    source: ClaimSource::Path("user.email".into()),
                },
                ContractClaimRule {
                    name: "app_roles".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::StringList,
                    required: true,
                    required_scope: None,
                    source: ClaimSource::Cel(
                        "groups.filter(g, g.startsWith('app:')).map(g, g.substring(4))".into(),
                    ),
                },
            ],
        );

        let compiled = TokenContractService::validate_and_compile(&contract, None).unwrap();
        let ctx = AuthContext {
            stage: HookStage::PreTokenIssue,
            tenant_id: "t1".into(),
            tenant_slug: "acme".into(),
            tenant: TenantHookContext::default(),
            client: None,
            org: None,
            request: RequestMetadata {
                client_id: "c1".into(),
                grant_type: Some("authorization_code".into()),
                scopes: vec!["openid".into()], // no "email" scope
                resources: Vec::new(),
            },
            user: Some(UserContext {
                id: "u1".into(),
                email: "alice@acme.com".into(),
                email_verified: true,
                display_name: None,
                attributes: Map::new(),
            }),
            groups: vec!["app:admin".into(), "other".into()],
            roles: Vec::new(),
            client_roles: Vec::new(),
            permissions: Vec::new(),
            upstream_claims: None,
            access_token_claims: Map::new(),
            id_token_claims: Map::new(),
            rest_response: None,
            denied_reason: None,
        };

        let evaluated = TokenContractService::evaluate(&compiled, &ctx).unwrap();
        assert!(!evaluated.access_token_claims.contains_key("email"));
        assert_eq!(
            evaluated.access_token_claims.get("app_roles"),
            Some(&serde_json::json!(["admin"]))
        );
    }

    #[test]
    fn rejects_all_reserved_jwt_claims_in_contracts() {
        use rciam_domain::models::security::RESERVED_JWT_CLAIMS;

        for &claim in RESERVED_JWT_CLAIMS {
            let bad = dummy_contract(
                Some(TenantId::new()),
                "bad-reserved",
                None,
                vec![ContractClaimRule {
                    name: claim.into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: false,
                    required_scope: None,
                    source: ClaimSource::Static(Value::String("rciam:admin:global".into())),
                }],
            );
            let err = TokenContractService::validate_and_compile(&bad, None).unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "expected validation error for reserved claim '{claim}', got {err:?}"
            );
        }

        // Defense in depth: even if a CompiledContract somehow holds a reserved rule
        // (or a legacy persisted contract is compiled with reject_reserved = false),
        // evaluate() never emits any reserved claim.
        let legacy = dummy_contract(
            None,
            "legacy-seeded",
            None,
            vec![
                ContractClaimRule {
                    name: "tenant_slug".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: false,
                    required_scope: None,
                    source: ClaimSource::Static(Value::String("spoofed".into())),
                },
                ContractClaimRule {
                    name: "scope".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: false,
                    required_scope: None,
                    source: ClaimSource::Static(Value::String("rciam:admin:global".into())),
                },
                ContractClaimRule {
                    name: "department".into(),
                    target: TokenTarget::AccessToken,
                    claim_type: ClaimType::String,
                    required: false,
                    required_scope: None,
                    source: ClaimSource::Static(Value::String("security".into())),
                },
            ],
        );
        let compiled_legacy = TokenContractService::compile_inner(&legacy, None, false).unwrap();
        let ctx = AuthContext {
            stage: HookStage::PreTokenIssue,
            tenant_id: "t1".into(),
            tenant_slug: "acme".into(),
            tenant: TenantHookContext::default(),
            client: None,
            org: None,
            request: RequestMetadata {
                client_id: "c1".into(),
                grant_type: Some("client_credentials".into()),
                scopes: vec!["openid".into()],
                resources: Vec::new(),
            },
            user: None,
            groups: Vec::new(),
            roles: Vec::new(),
            client_roles: Vec::new(),
            permissions: Vec::new(),
            upstream_claims: None,
            access_token_claims: Map::new(),
            id_token_claims: Map::new(),
            rest_response: None,
            denied_reason: None,
        };
        let evaluated = TokenContractService::evaluate(&compiled_legacy, &ctx).unwrap();
        assert!(!evaluated.access_token_claims.contains_key("tenant_slug"));
        assert!(!evaluated.access_token_claims.contains_key("scope"));
        assert_eq!(
            evaluated.access_token_claims.get("department"),
            Some(&Value::String("security".into()))
        );
    }
}
