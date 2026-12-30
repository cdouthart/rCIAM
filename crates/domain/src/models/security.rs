use std::collections::BTreeSet;

use crate::error::{DomainError, OAuthErrorCode};
use crate::models::tenant::Tenant;

/// Administrative scope granting cross-tenant global management access.
pub const GLOBAL_ADMIN_SCOPE: &str = "rciam:admin:global";

/// Granular permission constants for authenticator and audit management.
pub const PERM_AUTHENTICATORS_READ: &str = "authenticators:read";
pub const PERM_AUTHENTICATORS_WRITE: &str = "authenticators:write";
pub const PERM_AUTHENTICATORS_REVOKE: &str = "authenticators:revoke";
pub const PERM_AUTHENTICATORS_RECOVER: &str = "authenticators:recover";
pub const PERM_AUTHENTICATORS_MANAGE_PRIVILEGED: &str = "authenticators:manage_privileged";
pub const PERM_AUDIT_READ: &str = "audit:read";

/// 3-tier administrative privilege hierarchy used to prevent lateral or upward
/// manipulation of equal/higher-privileged accounts during authenticator management.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrivilegeTier {
    StandardUser = 0,
    TenantAdmin = 1,
    GlobalAdmin = 2,
}

impl PrivilegeTier {
    /// Checks whether an admin at `actor_tier` may manage a target user at `target_tier`.
    ///
    /// - Admins cannot use the admin path to weaken or mutate their own account (`is_self`).
    /// - Managing an equal or higher privilege tier requires `has_manage_privileged_perm`.
    pub fn can_manage(
        actor_tier: Self,
        target_tier: Self,
        has_manage_privileged_perm: bool,
        is_self: bool,
    ) -> Result<(), DomainError> {
        if is_self {
            return Err(access_denied(
                "admins cannot modify or weaken their own authenticators via the admin API",
            ));
        }
        if actor_tier < target_tier {
            return Err(access_denied(
                "insufficient privilege to manage a higher privileged user",
            ));
        }
        if actor_tier == target_tier && !has_manage_privileged_perm {
            return Err(access_denied(
                "insufficient privilege to manage an equal privileged user without authenticators:manage_privileged",
            ));
        }
        Ok(())
    }
}

/// OAuth 2.0 / OIDC / rCIAM security-critical JWT claims that may never be
/// overridden by JS/REST hooks or token contracts.
pub const RESERVED_JWT_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "azp",
    "cnf",
    "act",
    "scope",
    "scp",
    "client_id",
    "tenant_id",
    "tenant_slug",
    "sid",
    "nonce",
    "amr",
    "acr",
    "auth_time",
];

/// Returns `true` if `claim` is a reserved OAuth/OIDC/rCIAM JWT claim.
#[must_use]
pub fn is_reserved_jwt_claim(claim: &str) -> bool {
    RESERVED_JWT_CLAIMS.contains(&claim)
}

/// Controls whether an access token must be bound to the endpoint's resolved tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantIsolation {
    /// Always require `tenant_id` and `tenant_slug` claims to match the endpoint tenant.
    Enforce,
    /// Require `tenant_id` and `tenant_slug` to match unless the token carries at least one
    /// of the listed bypass scopes (for example `rciam:admin:global`).
    EnforceUnlessAnyScope(&'static [&'static str]),
    /// Do not enforce tenant claim matching (issuer, signature, and expiry are still verified).
    None,
}

/// Declarative route security specification supporting scopes, roles, and tenant isolation.
///
/// Designed as a `const`-constructible policy so routes and extractors can declare
/// requirements statically while leaving room for future RBAC permission checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityPolicy {
    /// Token must contain at least one of these scopes (ignored when empty).
    pub any_scopes: &'static [&'static str],
    /// Token must contain all of these scopes.
    pub all_scopes: &'static [&'static str],
    /// Token must contain at least one of these roles (ignored when empty).
    pub any_roles: &'static [&'static str],
    /// Token must contain all of these roles.
    pub all_roles: &'static [&'static str],
    /// Future RBAC extension point: principal must satisfy all of these permissions.
    pub all_permissions: &'static [&'static str],
    /// Tenant binding enforcement rule.
    pub tenant_isolation: TenantIsolation,
}

impl SecurityPolicy {
    /// Creates an empty policy with strict tenant isolation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            any_scopes: &[],
            all_scopes: &[],
            any_roles: &[],
            all_roles: &[],
            all_permissions: &[],
            tenant_isolation: TenantIsolation::Enforce,
        }
    }

    /// Requires at least one scope from `scopes` to be present on the token.
    #[must_use]
    pub const fn any_scopes(mut self, scopes: &'static [&'static str]) -> Self {
        self.any_scopes = scopes;
        self
    }

    /// Requires every scope in `scopes` to be present on the token.
    #[must_use]
    pub const fn all_scopes(mut self, scopes: &'static [&'static str]) -> Self {
        self.all_scopes = scopes;
        self
    }

    /// Requires at least one role from `roles` to be present on the principal.
    #[must_use]
    pub const fn any_roles(mut self, roles: &'static [&'static str]) -> Self {
        self.any_roles = roles;
        self
    }

    /// Requires every role in `roles` to be present on the principal.
    #[must_use]
    pub const fn all_roles(mut self, roles: &'static [&'static str]) -> Self {
        self.all_roles = roles;
        self
    }

    /// Future RBAC extension: requires every permission in `permissions`.
    #[must_use]
    pub const fn all_permissions(mut self, permissions: &'static [&'static str]) -> Self {
        self.all_permissions = permissions;
        self
    }

    /// Sets the tenant isolation rule for this policy.
    #[must_use]
    pub const fn tenant_isolation(mut self, isolation: TenantIsolation) -> Self {
        self.tenant_isolation = isolation;
        self
    }

    /// Evaluates this policy against verified `principal` claims and the endpoint tenant.
    pub fn evaluate(
        &self,
        principal: &PrincipalClaims,
        endpoint_tenant_id: &str,
        endpoint_tenant_slug: &str,
    ) -> Result<(), DomainError> {
        if !self.any_scopes.is_empty()
            && !self
                .any_scopes
                .iter()
                .any(|s| principal.scopes.contains(*s))
        {
            return Err(access_denied(format!(
                "missing required scope (one of: {})",
                self.any_scopes.join(", ")
            )));
        }

        for scope in self.all_scopes {
            if !principal.scopes.contains(*scope) {
                return Err(access_denied(format!("missing required scope '{scope}'")));
            }
        }

        if !self.any_roles.is_empty()
            && !self.any_roles.iter().any(|r| principal.roles.contains(*r))
        {
            return Err(access_denied(format!(
                "missing required role (one of: {})",
                self.any_roles.join(", ")
            )));
        }

        for role in self.all_roles {
            if !principal.roles.contains(*role) {
                return Err(access_denied(format!("missing required role '{role}'")));
            }
        }

        for perm in self.all_permissions {
            if !principal.permissions.contains(*perm) {
                return Err(access_denied(format!(
                    "missing required permission '{perm}'"
                )));
            }
        }

        let enforce_tenant = match self.tenant_isolation {
            TenantIsolation::Enforce => true,
            TenantIsolation::EnforceUnlessAnyScope(bypass) => {
                !bypass.iter().any(|s| principal.scopes.contains(*s))
            }
            TenantIsolation::None => false,
        };

        if enforce_tenant {
            if principal.tenant_id.as_deref() != Some(endpoint_tenant_id) {
                return Err(access_denied(
                    "token tenant_id does not match endpoint tenant",
                ));
            }
            if principal.tenant_slug.as_deref() != Some(endpoint_tenant_slug) {
                return Err(access_denied(
                    "token tenant_slug does not match endpoint tenant",
                ));
            }
        }

        Ok(())
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Verified caller claims extracted from a bearer JWT for policy evaluation and RBAC.
#[derive(Debug, Clone)]
pub struct PrincipalClaims {
    pub subject: String,
    pub issuer: String,
    pub tenant_id: Option<String>,
    pub tenant_slug: Option<String>,
    pub scopes: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub permissions: BTreeSet<String>,
    pub raw: serde_json::Value,
}

impl PrincipalClaims {
    /// Extracts normalized scopes, roles, permissions, and tenant claims from a JWT payload.
    #[must_use]
    pub fn from_jwt_claims(raw: serde_json::Value) -> Self {
        let mut scopes = BTreeSet::new();
        if let Some(scope_str) = raw.get("scope").and_then(|v| v.as_str()) {
            for s in scope_str.split_whitespace() {
                scopes.insert(s.to_owned());
            }
        }
        collect_string_array(raw.get("scp"), &mut scopes);

        let mut roles = BTreeSet::new();
        collect_string_or_array(raw.get("roles"), &mut roles);
        collect_string_or_array(raw.get("role"), &mut roles);
        if let Some(realm_access) = raw.get("realm_access") {
            collect_string_array(realm_access.get("roles"), &mut roles);
        }

        let mut permissions = BTreeSet::new();
        collect_string_array(raw.get("permissions"), &mut permissions);

        Self {
            subject: raw
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            issuer: raw
                .get("iss")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            tenant_id: raw
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            tenant_slug: raw
                .get("tenant_slug")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            scopes,
            roles,
            permissions,
            raw,
        }
    }
}

/// Standard policy for tenant-scoped administrative routes:
/// allows `rciam:admin` (with tenant binding) or `rciam:admin:global` (cross-tenant).
pub const TENANT_ADMIN_POLICY: SecurityPolicy = SecurityPolicy::new()
    .any_scopes(&["rciam:admin", "rciam:admin:global"])
    .tenant_isolation(TenantIsolation::EnforceUnlessAnyScope(&[
        "rciam:admin:global",
    ]));

/// Standard policy for global administrative routes:
/// requires `rciam:admin:global` without tenant binding.
pub const GLOBAL_ADMIN_POLICY: SecurityPolicy = SecurityPolicy::new()
    .all_scopes(&["rciam:admin:global"])
    .tenant_isolation(TenantIsolation::None);

/// Domain-level request execution context passed from inbound HTTP adapters
/// into application services, carrying the resolved tenant and verified caller claims.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub tenant: Tenant,
    pub principal: PrincipalClaims,
}

impl RequestContext {
    /// Creates a new request context for the resolved `tenant` and verified `principal`.
    #[must_use]
    pub const fn new(tenant: Tenant, principal: PrincipalClaims) -> Self {
        Self { tenant, principal }
    }
}

fn collect_string_array(val: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.insert(s.to_owned());
            }
        }
    }
}

fn collect_string_or_array(val: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    if let Some(s) = val.and_then(|v| v.as_str()) {
        out.insert(s.to_owned());
    } else {
        collect_string_array(val, out);
    }
}

fn access_denied(description: impl Into<String>) -> DomainError {
    DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: description.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_evaluates_scopes_roles_permissions_and_tenant_isolation() {
        let policy = SecurityPolicy::new()
            .any_scopes(&["read:users", "rciam:admin"])
            .all_roles(&["billing_admin"])
            .any_roles(&["auditor", "operator"])
            .all_permissions(&["users:read"])
            .tenant_isolation(TenantIsolation::EnforceUnlessAnyScope(&[
                "rciam:admin:global",
            ]));

        let ok_principal = PrincipalClaims::from_jwt_claims(serde_json::json!({
            "sub": "u1",
            "iss": "http://localhost/t/acme",
            "tenant_id": "t-1",
            "tenant_slug": "acme",
            "scope": "openid read:users",
            "roles": ["billing_admin", "operator"],
            "permissions": ["users:read"]
        }));
        assert!(policy.evaluate(&ok_principal, "t-1", "acme").is_ok());

        let wrong_tenant = PrincipalClaims::from_jwt_claims(serde_json::json!({
            "sub": "u1",
            "iss": "http://localhost/t/other",
            "tenant_id": "t-2",
            "tenant_slug": "other",
            "scope": "openid read:users",
            "roles": ["billing_admin", "operator"],
            "permissions": ["users:read"]
        }));
        assert!(policy.evaluate(&wrong_tenant, "t-1", "acme").is_err());

        let missing_role = PrincipalClaims::from_jwt_claims(serde_json::json!({
            "sub": "u1",
            "iss": "http://localhost/t/acme",
            "tenant_id": "t-1",
            "tenant_slug": "acme",
            "scope": "openid read:users",
            "roles": ["billing_admin"],
            "permissions": ["users:read"]
        }));
        assert!(policy.evaluate(&missing_role, "t-1", "acme").is_err());

        let global_bypass = PrincipalClaims::from_jwt_claims(serde_json::json!({
            "sub": "u1",
            "iss": "http://localhost/t/other",
            "tenant_id": "t-2",
            "tenant_slug": "other",
            "scope": "rciam:admin:global read:users",
            "roles": ["billing_admin", "auditor"],
            "permissions": ["users:read"]
        }));
        assert!(policy.evaluate(&global_bypass, "t-1", "acme").is_ok());
    }

    #[test]
    fn privilege_tier_blocks_self_weakening_and_equal_or_higher_targets() {
        assert!(
            PrivilegeTier::can_manage(
                PrivilegeTier::TenantAdmin,
                PrivilegeTier::StandardUser,
                false,
                false
            )
            .is_ok()
        );
        assert!(
            PrivilegeTier::can_manage(
                PrivilegeTier::TenantAdmin,
                PrivilegeTier::StandardUser,
                false,
                true
            )
            .is_err()
        );
        assert!(
            PrivilegeTier::can_manage(
                PrivilegeTier::TenantAdmin,
                PrivilegeTier::TenantAdmin,
                false,
                false
            )
            .is_err()
        );
        assert!(
            PrivilegeTier::can_manage(
                PrivilegeTier::TenantAdmin,
                PrivilegeTier::TenantAdmin,
                true,
                false
            )
            .is_ok()
        );
        assert!(
            PrivilegeTier::can_manage(
                PrivilegeTier::GlobalAdmin,
                PrivilegeTier::TenantAdmin,
                false,
                false
            )
            .is_ok()
        );
    }
}
