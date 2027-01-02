use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::values::ids::{OrganizationId, TenantId, UserId};

/// Maximum number of roles per tenant (guards runaway catalog growth).
pub const MAX_ROLES_PER_TENANT: usize = 1_000;
/// Maximum number of permissions per tenant.
pub const MAX_PERMISSIONS_PER_TENANT: usize = 5_000;
/// Maximum number of role assignments applied in a single replace operation.
pub const MAX_ROLE_ASSIGNMENTS_PER_REQUEST: usize = 100;

const fn default_true() -> bool {
    true
}

const fn default_max_roles() -> usize {
    100
}

const fn default_max_permissions() -> usize {
    200
}

/// Per-tenant RBAC token emission settings (`TenantSettings.rbac`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacSettings {
    #[serde(default = "default_true")]
    pub include_roles_in_access_token: bool,
    #[serde(default = "default_true")]
    pub include_permissions_in_access_token: bool,
    #[serde(default = "default_true")]
    pub include_roles_in_id_token: bool,
    #[serde(default)]
    pub include_permissions_in_id_token: bool,
    /// When `true`, roles are emitted only if the `roles` scope was granted.
    #[serde(default)]
    pub require_roles_scope: bool,
    /// When `true`, emitted permissions are intersected with the granted scopes.
    #[serde(default)]
    pub intersect_permissions_with_scopes: bool,
    #[serde(default = "default_max_roles")]
    pub max_roles_per_token: usize,
    #[serde(default = "default_max_permissions")]
    pub max_permissions_per_token: usize,
}

impl Default for RbacSettings {
    fn default() -> Self {
        Self {
            include_roles_in_access_token: true,
            include_permissions_in_access_token: true,
            include_roles_in_id_token: true,
            include_permissions_in_id_token: false,
            require_roles_scope: false,
            intersect_permissions_with_scopes: false,
            max_roles_per_token: default_max_roles(),
            max_permissions_per_token: default_max_permissions(),
        }
    }
}

/// Tenant- or client-scoped role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub id: Uuid,
    pub tenant_id: TenantId,
    /// `None` = tenant-scoped role; `Some(client_id)` = client-scoped role.
    #[serde(default)]
    pub client_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_system: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Permission, optionally bound to an RFC 8707 resource (API).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub id: Uuid,
    pub tenant_id: TenantId,
    #[serde(default)]
    pub resource_id: Option<Uuid>,
    /// Denormalized resource identifier (RFC 8707 indicator) when `resource_id` is set.
    #[serde(default)]
    pub resource_identifier: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_system: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A role granted to a user or group, optionally scoped to an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleAssignment {
    pub role: Role,
    #[serde(default)]
    pub organization_id: Option<OrganizationId>,
    #[serde(default)]
    pub granted_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Inputs describing which roles apply to a principal for one token issuance.
#[derive(Debug, Clone)]
pub struct RoleResolutionQuery {
    pub tenant_id: TenantId,
    /// Persisted user (local, user-store, or linked). `None` for transient federated and M2M.
    pub user_id: Option<UserId>,
    /// Group names that apply (transient federated groups; persisted groups are loaded via `user_id`).
    pub group_names: Vec<String>,
    /// Tenant-scoped role names asserted directly (transient IdP mapping, org member roles).
    pub extra_role_names: Vec<String>,
    /// Requesting client id (`client_roles` and client-scoped role filtering).
    pub client_id: String,
    /// Active B2B organization, if any.
    pub organization_id: Option<OrganizationId>,
    /// `true` for `client_credentials`: load roles assigned directly to the client.
    pub include_client_assignments: bool,
}

/// Effective RBAC entitlements for one token issuance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRbac {
    /// Tenant-scoped role names (including active-org roles).
    pub roles: Vec<String>,
    /// Roles scoped to the requesting client.
    pub client_roles: Vec<String>,
    /// Audience-filtered effective permissions.
    pub permissions: Vec<String>,
    /// `true` when truncated by `max_roles_per_token` / `max_permissions_per_token`.
    #[serde(default)]
    pub overage: bool,
}

impl EffectiveRbac {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty() && self.client_roles.is_empty() && self.permissions.is_empty()
    }
}

fn valid_ident_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '.' | '_' | '-')
}

/// Validates and normalizes a role name (`^[a-z0-9][a-z0-9:._-]{1,63}$`).
pub fn validate_role_name(raw: &str) -> Result<String, DomainError> {
    let name = raw.trim().to_ascii_lowercase();
    if name.len() < 2 || name.len() > 64 {
        return Err(DomainError::Validation(
            "role name must be between 2 and 64 characters".into(),
        ));
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name.chars().all(valid_ident_char)
    {
        return Err(DomainError::Validation(
            "role name must start with a letter or digit and contain only lowercase letters, digits, ':', '.', '_' or '-'"
                .into(),
        ));
    }
    Ok(name)
}

/// Validates and normalizes a permission name (`^[a-z0-9][a-z0-9:._-]{0,127}$`).
pub fn validate_permission_name(raw: &str) -> Result<String, DomainError> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 128 {
        return Err(DomainError::Validation(
            "permission name must be between 1 and 128 characters".into(),
        ));
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name.chars().all(valid_ident_char)
    {
        return Err(DomainError::Validation(
            "permission name must start with a letter or digit and contain only lowercase letters, digits, ':', '.', '_' or '-'"
                .into(),
        ));
    }
    Ok(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn role_and_permission_names_are_normalized_and_validated() {
        assert_eq!(
            validate_role_name(" Billing_Admin ").unwrap(),
            "billing_admin"
        );
        assert!(validate_role_name("a").is_err());
        assert!(validate_role_name("-bad").is_err());
        assert!(validate_role_name("has space").is_err());
        assert_eq!(
            validate_permission_name("Orders:Write").unwrap(),
            "orders:write"
        );
        assert!(validate_permission_name("").is_err());
        assert!(validate_permission_name("bad/char").is_err());
    }

    #[test]
    fn rbac_settings_defaults_omit_permissions_from_id_tokens() {
        let s = RbacSettings::default();
        assert!(s.include_roles_in_id_token);
        assert!(!s.include_permissions_in_id_token);
        let parsed: RbacSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, s);
    }
}
