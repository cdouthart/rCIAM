use std::sync::Arc;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::Client;
use rciam_domain::models::resource::{ClientResourceAccessMode, Resource, ResourceDefaultAccess};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::token_contract::ContractRef;
use rciam_domain::ports::repositories::ResourceRepository;
use rciam_domain::values::oauth::{GrantType, ResourceIndicator, ScopeSet};

/// Result of validating RFC 8707 `resource` parameters against tenant resources and client policies.
#[derive(Debug, Clone, Default)]
pub struct ValidatedResources {
    pub identifiers: Vec<String>,
    pub resources: Vec<Resource>,
    pub min_ttl_secs: Option<u64>,
    pub token_contract: Option<ContractRef>,
}

/// Evaluates tenant-level RFC 8707 resource definitions and client access policies.
#[derive(Clone)]
pub struct ResourcePolicyService {
    repo: Option<Arc<dyn ResourceRepository>>,
}

impl ResourcePolicyService {
    #[must_use]
    pub fn new(repo: Arc<dyn ResourceRepository>) -> Self {
        Self { repo: Some(repo) }
    }

    #[must_use]
    pub fn without_repo() -> Self {
        Self { repo: None }
    }

    /// Validates requested RFC 8707 `resource` parameters against:
    /// 1. RFC 8707 syntax (`ResourceIndicator::parse`)
    /// 2. Tenant-level `Resource` definitions (existence & `enabled` status)
    /// 3. Client's `ClientResourcePolicy` (`InheritTenantDefault`, `AllowList`, `DenyList`, `AllowAllRegistered`)
    /// 4. Resource-level and rule-level `allowed_scopes` and `allowed_grants`
    pub async fn validate_request(
        &self,
        tenant: &Tenant,
        client: &Client,
        grant_type: Option<GrantType>,
        requested_scopes: Option<&ScopeSet>,
        raw_resources: &[String],
    ) -> Result<ValidatedResources, DomainError> {
        let mut identifiers = Vec::with_capacity(raw_resources.len());
        for raw in raw_resources {
            let parsed = ResourceIndicator::parse(raw.as_str())?;
            let val = parsed.as_str();
            if !identifiers.iter().any(|existing| existing == val) {
                identifiers.push(val.to_owned());
            }
        }

        if identifiers.is_empty() {
            return Ok(ValidatedResources::default());
        }

        let tenant_resources = match &self.repo {
            Some(repo) => repo.list_for_tenant(tenant.id).await?,
            None => Vec::new(),
        };

        let mut matched_resources = Vec::new();
        let mut min_ttl_secs: Option<u64> = None;

        for val in &identifiers {
            let res_opt = tenant_resources
                .iter()
                .find(|r| r.identifier.as_str() == val);

            if let Some(res) = res_opt {
                if !res.enabled {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidTarget,
                        description: format!("resource '{val}' is disabled for tenant"),
                    });
                }
                if res.allowed_scopes.iter().next().is_some()
                    && let Some(scopes) = requested_scopes
                {
                    for s in scopes.iter() {
                        if !res.allowed_scopes.contains(s) {
                            return Err(DomainError::OAuth {
                                code: OAuthErrorCode::InvalidScope,
                                description: format!(
                                    "scope '{s}' is not allowed for resource '{val}'"
                                ),
                            });
                        }
                    }
                }
                if let Some(ttl) = res.token_ttl_secs {
                    min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
                }
                matched_resources.push(res.clone());
            } else if self.repo.is_some()
                && tenant.settings.resource_policy.require_registered_resources
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidTarget,
                    description: format!("resource '{val}' is not registered for tenant"),
                });
            }

            Self::check_client_policy(tenant, client, val, grant_type.as_ref(), requested_scopes)?;
        }

        let token_contract = if matched_resources.len() == 1 {
            matched_resources[0].token_contract.clone()
        } else {
            None
        };

        Ok(ValidatedResources {
            identifiers,
            resources: matched_resources,
            min_ttl_secs,
            token_contract,
        })
    }

    /// Checks whether `client`'s `ClientResourcePolicy` permits accessing `resource_id`.
    pub fn check_client_policy(
        tenant: &Tenant,
        client: &Client,
        resource_id: &str,
        grant_type: Option<&GrantType>,
        requested_scopes: Option<&ScopeSet>,
    ) -> Result<(), DomainError> {
        let policy = &client.resource_policy;
        let matching_rule = policy
            .rules
            .iter()
            .find(|r| r.resource_identifier == resource_id);

        let allowed = match policy.mode {
            ClientResourceAccessMode::InheritTenantDefault => {
                match tenant.settings.resource_policy.default_client_access {
                    ResourceDefaultAccess::AllowByDefault => true,
                    ResourceDefaultAccess::DenyByDefault => false,
                }
            }
            ClientResourceAccessMode::AllowAllRegistered => true,
            ClientResourceAccessMode::AllowList => matching_rule.is_some(),
            ClientResourceAccessMode::DenyList => matching_rule.is_none(),
        };

        if !allowed {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidTarget,
                description: format!("resource '{resource_id}' is not allowed for client"),
            });
        }

        if let Some(rule) = matching_rule
            && policy.mode != ClientResourceAccessMode::DenyList
        {
            if let Some(ref rule_grants) = rule.allowed_grants
                && let Some(gt) = grant_type
                && !rule_grants.contains(gt)
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::UnauthorizedClient,
                    description: format!(
                        "grant_type '{gt}' is not allowed for client on resource '{resource_id}'"
                    ),
                });
            }
            if let Some(ref rule_scopes) = rule.allowed_scopes
                && let Some(req_scopes) = requested_scopes
            {
                for s in req_scopes.iter() {
                    if !rule_scopes.contains(s) {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidScope,
                            description: format!(
                                "scope '{s}' is not allowed for client on resource '{resource_id}'"
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Resolves `Resource` metadata for a list of resource identifiers (e.g. for consent UI).
    pub async fn resolve_for_display(
        &self,
        tenant: &Tenant,
        identifiers: &[String],
    ) -> Result<Vec<Resource>, DomainError> {
        if identifiers.is_empty() {
            return Ok(Vec::new());
        }
        let Some(repo) = &self.repo else {
            return Ok(Vec::new());
        };
        let all = repo.list_for_tenant(tenant.id).await?;
        Ok(identifiers
            .iter()
            .filter_map(|id| all.iter().find(|r| r.identifier.as_str() == id).cloned())
            .collect())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Utc;
    use rciam_domain::models::client::{ClientAuthMethod, ClientKind, ClientOboPolicy};
    use rciam_domain::models::resource::{
        ClientResourcePolicy, ClientResourceRule, ResourceDefaultAccess, TenantResourcePolicy,
    };
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::values::ids::{ClientId, TenantId};
    use rciam_domain::values::oauth::Scope;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    fn test_tenant(default_access: ResourceDefaultAccess) -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings {
                resource_policy: TenantResourcePolicy {
                    require_registered_resources: true,
                    default_client_access: default_access,
                },
                ..Default::default()
            },
            created_at: now,
            updated_at: now,
        }
    }

    fn test_client(tenant_id: TenantId, resource_policy: ClientResourcePolicy) -> Client {
        let now = Utc::now();
        Client {
            id: ClientId::parse("c1").unwrap(),
            tenant_id,
            name: "Client 1".into(),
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
            allowed_grants: BTreeSet::from([
                GrantType::AuthorizationCode,
                GrantType::ClientCredentials,
            ]),
            allowed_scopes: ScopeSet::from_scopes([
                Scope::parse("openid").unwrap(),
                Scope::parse("orders:read").unwrap(),
                Scope::parse("orders:write").unwrap(),
            ]),
            resource_policy,
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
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
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn client_policy_enforces_deny_by_default_and_rule_overrides() {
        let tenant = test_tenant(ResourceDefaultAccess::DenyByDefault);

        // InheritTenantDefault with DenyByDefault denies access
        let inherit_client = test_client(tenant.id, ClientResourcePolicy::default());
        assert!(
            ResourcePolicyService::check_client_policy(
                &tenant,
                &inherit_client,
                "https://api.acme.com",
                Some(&GrantType::ClientCredentials),
                None,
            )
            .is_err()
        );

        // AllowList with allowed_scopes and allowed_grants overrides
        let rule_client = test_client(
            tenant.id,
            ClientResourcePolicy {
                mode: ClientResourceAccessMode::AllowList,
                rules: vec![ClientResourceRule {
                    resource_identifier: "https://api.acme.com".into(),
                    allowed_scopes: Some(ScopeSet::from_scopes([
                        Scope::parse("orders:read").unwrap()
                    ])),
                    allowed_grants: Some(BTreeSet::from([GrantType::ClientCredentials])),
                }],
            },
        );

        let read_scope = ScopeSet::from_scopes([Scope::parse("orders:read").unwrap()]);
        let write_scope = ScopeSet::from_scopes([Scope::parse("orders:write").unwrap()]);

        // Matching grant and scope succeeds
        assert!(
            ResourcePolicyService::check_client_policy(
                &tenant,
                &rule_client,
                "https://api.acme.com",
                Some(&GrantType::ClientCredentials),
                Some(&read_scope),
            )
            .is_ok()
        );

        // Disallowed scope override fails
        assert!(
            ResourcePolicyService::check_client_policy(
                &tenant,
                &rule_client,
                "https://api.acme.com",
                Some(&GrantType::ClientCredentials),
                Some(&write_scope),
            )
            .is_err()
        );

        // Disallowed grant override fails
        assert!(
            ResourcePolicyService::check_client_policy(
                &tenant,
                &rule_client,
                "https://api.acme.com",
                Some(&GrantType::AuthorizationCode),
                Some(&read_scope),
            )
            .is_err()
        );
    }
}
