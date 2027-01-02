use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::rbac::{
    EffectiveRbac, MAX_PERMISSIONS_PER_TENANT, MAX_ROLE_ASSIGNMENTS_PER_REQUEST,
    MAX_ROLES_PER_TENANT, Permission, RbacSettings, Role, RoleAssignment, RoleResolutionQuery,
    validate_permission_name, validate_role_name,
};
use rciam_domain::models::security::{GLOBAL_ADMIN_SCOPE, PrincipalClaims};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::repositories::RbacRepository;
use rciam_domain::values::ids::{GroupId, OrganizationId, UserId};

use crate::audit::NoopAuditPublisher;

pub const PERM_RBAC_READ: &str = "rbac:read";
pub const PERM_RBAC_WRITE: &str = "rbac:write";

/// Built-in rCIAM platform/admin permissions seeded idempotently per tenant.
pub const SYSTEM_PERMISSIONS: &[(&str, &str)] = &[
    ("authenticators:read", "Read user authenticator metadata"),
    ("authenticators:write", "Manage user authenticator settings"),
    ("authenticators:revoke", "Revoke user authenticators"),
    (
        "authenticators:recover",
        "Issue authenticator recovery invitations",
    ),
    (
        "authenticators:manage_privileged",
        "Manage authenticators for equal-privilege administrators",
    ),
    ("audit:read", "Read tenant audit events"),
    ("rbac:read", "Read roles, permissions, and assignments"),
    ("rbac:write", "Manage roles, permissions, and assignments"),
    ("users:read", "Read tenant users"),
    ("users:write", "Create, update, and manage tenant users"),
];

/// Returns `true` for built-in rCIAM admin permission names (kept in sync with [`SYSTEM_PERMISSIONS`]).
#[must_use]
pub fn is_system_admin_permission(name: &str) -> bool {
    name.starts_with("authenticators:")
        || name.starts_with("audit:")
        || name.starts_with("rbac:")
        || name.starts_with("users:")
}

/// Input for creating a role.
#[derive(Debug, Clone)]
pub struct CreateRoleInput {
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub client_id: Option<String>,
}

/// Input for updating mutable role fields.
#[derive(Debug, Clone, Default)]
pub struct UpdateRoleInput {
    pub display_name: Option<String>,
    pub description: Option<String>,
}

/// Input for creating a permission.
#[derive(Debug, Clone)]
pub struct CreatePermissionInput {
    pub name: String,
    pub description: Option<String>,
    pub resource_id: Option<Uuid>,
}

/// Principal facts used to resolve effective RBAC for one token issuance or diagnostic.
#[derive(Debug, Clone, Default)]
pub struct RbacPrincipal {
    pub user_id: Option<UserId>,
    /// Extra group names (transient federated groups).
    pub group_names: Vec<String>,
    /// Extra tenant role names asserted directly (IdP role mapping).
    pub extra_role_names: Vec<String>,
    /// B2B organization id and organization member role names, when an org is active.
    pub organization: Option<(OrganizationId, Vec<String>)>,
}

/// Audience/scope context for resolving effective RBAC.
#[derive(Debug, Clone, Default)]
pub struct RbacTarget {
    pub client_id: String,
    /// Effective RFC 8707 resource indicators of the token audience (empty = tenant issuer).
    pub resources: Vec<String>,
    pub scopes: Vec<String>,
    /// `true` for `client_credentials` (roles assigned directly to the client).
    pub client_assignments: bool,
}

/// Which token artifact claims are being emitted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbacTokenKind {
    Access,
    Id,
}

/// Application service managing RBAC catalog, assignments, and effective-access resolution.
#[derive(Clone)]
pub struct RbacService {
    repo: Arc<dyn RbacRepository>,
    audit: Arc<dyn AuditPublisher>,
}

/// Pure computation of effective RBAC from resolved roles/permissions.
#[must_use]
pub fn compute_effective(
    settings: &RbacSettings,
    roles: &[Role],
    permissions: &[Permission],
    target: &RbacTarget,
) -> EffectiveRbac {
    let mut tenant_roles = BTreeSet::new();
    let mut client_roles = BTreeSet::new();
    for r in roles {
        match r.client_id.as_deref() {
            None => {
                tenant_roles.insert(r.name.clone());
            }
            Some(c) if c == target.client_id => {
                client_roles.insert(r.name.clone());
            }
            Some(_) => {}
        }
    }

    let scope_set: BTreeSet<&str> = target.scopes.iter().map(String::as_str).collect();
    let mut perms = BTreeSet::new();
    for p in permissions {
        let in_audience = match p.resource_identifier.as_deref() {
            None => target.resources.is_empty(),
            Some(ident) => target.resources.iter().any(|r| r == ident),
        };
        if !in_audience {
            continue;
        }
        if settings.intersect_permissions_with_scopes && !scope_set.contains(p.name.as_str()) {
            continue;
        }
        perms.insert(p.name.clone());
    }

    let mut overage = false;
    let mut cap = |set: BTreeSet<String>, max: usize| -> Vec<String> {
        let mut v: Vec<String> = set.into_iter().collect();
        if v.len() > max {
            v.truncate(max);
            overage = true;
        }
        v
    };
    let roles_out = cap(tenant_roles, settings.max_roles_per_token);
    let client_roles_out = cap(client_roles, settings.max_roles_per_token);
    let perms_out = cap(perms, settings.max_permissions_per_token);
    EffectiveRbac {
        roles: roles_out,
        client_roles: client_roles_out,
        permissions: perms_out,
        overage,
    }
}

/// Applies tenant token-bloat caps to `rbac`, preserving any prior `overage` flag.
#[must_use]
pub fn cap_effective_rbac(settings: &RbacSettings, rbac: &EffectiveRbac) -> EffectiveRbac {
    let mut overage = rbac.overage;
    let mut cap = |items: &[String], max: usize| -> Vec<String> {
        if items.len() > max {
            overage = true;
            items[..max].to_vec()
        } else {
            items.to_vec()
        }
    };
    EffectiveRbac {
        roles: cap(&rbac.roles, settings.max_roles_per_token),
        client_roles: cap(&rbac.client_roles, settings.max_roles_per_token),
        permissions: cap(&rbac.permissions, settings.max_permissions_per_token),
        overage,
    }
}

/// Inserts RBAC claims into a JWT claim object according to tenant settings.
///
/// Reserved/protocol claims are never touched; only `roles`, `client_roles`, `permissions`,
/// and `rbac_overage` are written. Token-bloat caps are re-enforced so `PreTokenIssue` hooks
/// cannot bypass `max_roles_per_token` / `max_permissions_per_token`.
pub fn apply_rbac_claims(
    settings: &RbacSettings,
    rbac: &EffectiveRbac,
    scopes: &[String],
    kind: RbacTokenKind,
    claims: &mut Value,
) {
    let Some(obj) = claims.as_object_mut() else {
        return;
    };
    let capped = cap_effective_rbac(settings, rbac);
    let (include_roles, include_perms) = match kind {
        RbacTokenKind::Access => (
            settings.include_roles_in_access_token,
            settings.include_permissions_in_access_token,
        ),
        RbacTokenKind::Id => (
            settings.include_roles_in_id_token,
            settings.include_permissions_in_id_token,
        ),
    };
    let roles_allowed = !settings.require_roles_scope || scopes.iter().any(|s| s == "roles");
    if include_roles && roles_allowed {
        if !capped.roles.is_empty() {
            obj.insert("roles".into(), json!(capped.roles));
        }
        if !capped.client_roles.is_empty() {
            obj.insert("client_roles".into(), json!(capped.client_roles));
        }
    }
    if include_perms && !capped.permissions.is_empty() {
        obj.insert("permissions".into(), json!(capped.permissions));
    }
    if capped.overage && (include_roles || include_perms) {
        obj.insert("rbac_overage".into(), Value::Bool(true));
    }
}

impl RbacService {
    #[must_use]
    pub fn new(repo: Arc<dyn RbacRepository>) -> Self {
        Self {
            repo,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    fn tenant_ref(tenant: &Tenant) -> TenantRef {
        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()))
    }

    /// Fine-grained admin permission gate. Coarse `rciam:admin` tokens without a
    /// `permissions` claim keep working (backward compatible).
    pub fn require_permission(principal: &PrincipalClaims, perm: &str) -> Result<(), DomainError> {
        if principal.permissions.contains(perm) {
            return Ok(());
        }
        if principal.permissions.is_empty()
            && (principal.scopes.contains("rciam:admin")
                || principal.scopes.contains(GLOBAL_ADMIN_SCOPE))
        {
            return Ok(());
        }
        Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("missing required permission '{perm}'"),
        })
    }

    /// Anti-escalation guard: when the caller carries a non-empty granular `permissions`
    /// claim, they cannot grant permissions (directly or via role assignment) that they do
    /// not already hold.
    pub async fn assert_no_escalation_for_permissions(
        &self,
        tenant: &Tenant,
        principal: &PrincipalClaims,
        permission_ids: &[Uuid],
    ) -> Result<(), DomainError> {
        if principal.permissions.is_empty() || permission_ids.is_empty() {
            return Ok(());
        }
        for pid in permission_ids {
            if let Some(perm) = self.repo.find_permission(tenant.id, *pid).await?
                && !principal.permissions.contains(perm.name.as_str())
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "cannot grant permission '{}' that caller does not hold",
                        perm.name
                    ),
                });
            }
        }
        Ok(())
    }

    /// Anti-escalation guard for role assignment endpoints.
    pub async fn assert_no_escalation_for_roles(
        &self,
        tenant: &Tenant,
        principal: &PrincipalClaims,
        role_ids: &[Uuid],
    ) -> Result<(), DomainError> {
        if principal.permissions.is_empty() || role_ids.is_empty() {
            return Ok(());
        }
        let perms = self.repo.permissions_for_roles(tenant.id, role_ids).await?;
        for perm in perms {
            if !principal.permissions.contains(perm.name.as_str()) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "cannot assign role granting permission '{}' that caller does not hold",
                        perm.name
                    ),
                });
            }
        }
        Ok(())
    }

    /// Idempotently seeds built-in rCIAM system permissions (`authenticators:*`, `audit:read`,
    /// `rbac:*`, `users:*`) for `tenant`.
    pub async fn ensure_system_permissions(&self, tenant: &Tenant) -> Result<(), DomainError> {
        let existing = self.repo.list_permissions(tenant.id, None).await?;
        let now = Utc::now();
        for (name, desc) in SYSTEM_PERMISSIONS {
            if existing
                .iter()
                .any(|p| p.resource_id.is_none() && p.name == *name)
            {
                continue;
            }
            let perm = Permission {
                id: Uuid::now_v7(),
                tenant_id: tenant.id,
                resource_id: None,
                resource_identifier: None,
                name: (*name).to_owned(),
                description: (*desc).to_owned(),
                is_system: true,
                created_at: now,
                updated_at: now,
            };
            match self.repo.create_permission(&perm).await {
                Ok(_) | Err(DomainError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    // ---- Resolution --------------------------------------------------------------------

    /// Resolves effective RBAC for a principal and audience.
    pub async fn resolve_effective(
        &self,
        tenant: &Tenant,
        principal: &RbacPrincipal,
        target: &RbacTarget,
    ) -> Result<EffectiveRbac, DomainError> {
        let mut extra = principal.extra_role_names.clone();
        let organization_id = principal.organization.as_ref().map(|(id, _)| *id);
        if let Some((_, org_roles)) = &principal.organization {
            extra.extend(org_roles.iter().cloned());
        }
        let query = RoleResolutionQuery {
            tenant_id: tenant.id,
            user_id: principal.user_id,
            group_names: principal.group_names.clone(),
            extra_role_names: extra,
            client_id: target.client_id.clone(),
            organization_id,
            include_client_assignments: target.client_assignments,
        };
        let roles = self.repo.resolve_roles(&query).await?;
        let role_ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
        let permissions = self
            .repo
            .permissions_for_roles(tenant.id, &role_ids)
            .await?;
        let effective = compute_effective(&tenant.settings.rbac, &roles, &permissions, target);
        if effective.overage {
            tracing::warn!(
                target: "rciam::metrics",
                tenant_slug = %tenant.slug.as_str(),
                client_id = %target.client_id,
                metric = "rbac_token_overage_total",
                "RBAC entitlements truncated by max_roles_per_token / max_permissions_per_token"
            );
        }
        Ok(effective)
    }

    // ---- Catalog -----------------------------------------------------------------------

    pub async fn list_roles(&self, tenant: &Tenant) -> Result<Vec<Role>, DomainError> {
        self.repo.list_roles(tenant.id).await
    }

    pub async fn get_role(
        &self,
        tenant: &Tenant,
        role_id: Uuid,
    ) -> Result<(Role, Vec<Permission>), DomainError> {
        let role = self
            .repo
            .find_role(tenant.id, role_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("role {role_id} not found")))?;
        let perms = self.repo.list_role_permissions(tenant.id, role_id).await?;
        Ok((role, perms))
    }

    pub async fn create_role(
        &self,
        tenant: &Tenant,
        input: CreateRoleInput,
        actor: Option<ActorRef>,
    ) -> Result<Role, DomainError> {
        let name = validate_role_name(&input.name)?;
        if self.repo.count_roles(tenant.id).await?
            >= i64::try_from(MAX_ROLES_PER_TENANT).unwrap_or(i64::MAX)
        {
            return Err(DomainError::Validation(format!(
                "a tenant may have at most {MAX_ROLES_PER_TENANT} roles"
            )));
        }
        let client_id = input
            .client_id
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        let display_name = input.display_name.unwrap_or_default().trim().to_owned();
        let description = input.description.unwrap_or_default().trim().to_owned();
        if display_name.len() > 200 || description.len() > 1000 {
            return Err(DomainError::Validation(
                "role display_name (<=200) or description (<=1000) is too long".into(),
            ));
        }
        let now = Utc::now();
        let role = Role {
            id: Uuid::now_v7(),
            tenant_id: tenant.id,
            client_id,
            name,
            display_name,
            description,
            is_system: false,
            created_at: now,
            updated_at: now,
        };
        let created = self.repo.create_role(&role).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleCreated {
                role_id: created.id,
                name: created.name.clone(),
                client_id: created.client_id.clone(),
            },
        ));
        Ok(created)
    }

    pub async fn update_role(
        &self,
        tenant: &Tenant,
        role_id: Uuid,
        input: UpdateRoleInput,
        actor: Option<ActorRef>,
    ) -> Result<Role, DomainError> {
        let (mut role, _) = self.get_role(tenant, role_id).await?;
        if role.is_system {
            return Err(DomainError::Conflict(
                "system roles cannot be modified".into(),
            ));
        }
        if let Some(d) = input.display_name {
            role.display_name = d.trim().to_owned();
        }
        if let Some(d) = input.description {
            role.description = d.trim().to_owned();
        }
        if role.display_name.len() > 200 || role.description.len() > 1000 {
            return Err(DomainError::Validation(
                "role display_name (<=200) or description (<=1000) is too long".into(),
            ));
        }
        role.updated_at = Utc::now();
        let updated = self
            .repo
            .update_role(&role)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("role {role_id} not found")))?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleUpdated {
                role_id: updated.id,
                name: updated.name.clone(),
            },
        ));
        Ok(updated)
    }

    pub async fn delete_role(
        &self,
        tenant: &Tenant,
        role_id: Uuid,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let (role, _) = self.get_role(tenant, role_id).await?;
        if role.is_system {
            return Err(DomainError::Conflict(
                "system roles cannot be deleted".into(),
            ));
        }
        if !self.repo.delete_role(tenant.id, role_id).await? {
            return Err(DomainError::NotFound(format!("role {role_id} not found")));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleDeleted {
                role_id,
                name: role.name,
            },
        ));
        Ok(())
    }

    pub async fn list_permissions(
        &self,
        tenant: &Tenant,
        resource_id: Option<Uuid>,
    ) -> Result<Vec<Permission>, DomainError> {
        self.repo.list_permissions(tenant.id, resource_id).await
    }

    pub async fn create_permission(
        &self,
        tenant: &Tenant,
        input: CreatePermissionInput,
        actor: Option<ActorRef>,
    ) -> Result<Permission, DomainError> {
        let name = validate_permission_name(&input.name)?;
        if self.repo.count_permissions(tenant.id).await?
            >= i64::try_from(MAX_PERMISSIONS_PER_TENANT).unwrap_or(i64::MAX)
        {
            return Err(DomainError::Validation(format!(
                "a tenant may have at most {MAX_PERMISSIONS_PER_TENANT} permissions"
            )));
        }
        let description = input.description.unwrap_or_default().trim().to_owned();
        if description.len() > 1000 {
            return Err(DomainError::Validation(
                "permission description must be at most 1000 characters".into(),
            ));
        }
        let now = Utc::now();
        let perm = Permission {
            id: Uuid::now_v7(),
            tenant_id: tenant.id,
            resource_id: input.resource_id,
            resource_identifier: None,
            name,
            description,
            is_system: false,
            created_at: now,
            updated_at: now,
        };
        let created = self.repo.create_permission(&perm).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::PermissionCreated {
                permission_id: created.id,
                name: created.name.clone(),
            },
        ));
        Ok(created)
    }

    pub async fn delete_permission(
        &self,
        tenant: &Tenant,
        permission_id: Uuid,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let perm = self
            .repo
            .find_permission(tenant.id, permission_id)
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!("permission {permission_id} not found"))
            })?;
        if perm.is_system {
            return Err(DomainError::Conflict(
                "system permissions cannot be deleted".into(),
            ));
        }
        self.repo
            .delete_permission(tenant.id, permission_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::PermissionDeleted {
                permission_id,
                name: perm.name,
            },
        ));
        Ok(())
    }

    pub async fn set_role_permissions(
        &self,
        tenant: &Tenant,
        role_id: Uuid,
        permission_ids: Vec<Uuid>,
        actor: Option<ActorRef>,
    ) -> Result<Vec<Permission>, DomainError> {
        let (role, _) = self.get_role(tenant, role_id).await?;
        if role.is_system {
            return Err(DomainError::Conflict(
                "system roles cannot be modified".into(),
            ));
        }
        let ids = dedup_ids(permission_ids)?;
        self.repo
            .set_role_permissions(tenant.id, role_id, &ids)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleUpdated {
                role_id,
                name: role.name,
            },
        ));
        self.repo.list_role_permissions(tenant.id, role_id).await
    }

    // ---- Assignments -------------------------------------------------------------------

    pub async fn list_user_roles(
        &self,
        tenant: &Tenant,
        user_id: UserId,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        self.repo.list_user_roles(tenant.id, user_id).await
    }

    pub async fn set_user_roles(
        &self,
        tenant: &Tenant,
        user_id: UserId,
        organization_id: Option<OrganizationId>,
        role_ids: Vec<Uuid>,
        actor: Option<ActorRef>,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        let ids = dedup_ids(role_ids)?;
        let granted_by = actor_label(actor.as_ref());
        self.repo
            .set_user_roles(
                tenant.id,
                user_id,
                organization_id,
                &ids,
                granted_by.as_deref(),
            )
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleAssignmentChanged {
                subject_kind: "user".into(),
                subject_id: user_id.as_uuid().to_string(),
                role_ids: ids,
                organization_id,
            },
        ));
        self.repo.list_user_roles(tenant.id, user_id).await
    }

    pub async fn list_group_roles(
        &self,
        tenant: &Tenant,
        group_id: GroupId,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        self.repo.list_group_roles(tenant.id, group_id).await
    }

    pub async fn set_group_roles(
        &self,
        tenant: &Tenant,
        group_id: GroupId,
        organization_id: Option<OrganizationId>,
        role_ids: Vec<Uuid>,
        actor: Option<ActorRef>,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        let ids = dedup_ids(role_ids)?;
        let granted_by = actor_label(actor.as_ref());
        self.repo
            .set_group_roles(
                tenant.id,
                group_id,
                organization_id,
                &ids,
                granted_by.as_deref(),
            )
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleAssignmentChanged {
                subject_kind: "group".into(),
                subject_id: group_id.as_uuid().to_string(),
                role_ids: ids,
                organization_id,
            },
        ));
        self.repo.list_group_roles(tenant.id, group_id).await
    }

    pub async fn list_client_roles(
        &self,
        tenant: &Tenant,
        client_id: &str,
    ) -> Result<Vec<Role>, DomainError> {
        self.repo.list_client_roles(tenant.id, client_id).await
    }

    pub async fn set_client_roles(
        &self,
        tenant: &Tenant,
        client_id: &str,
        role_ids: Vec<Uuid>,
        actor: Option<ActorRef>,
    ) -> Result<Vec<Role>, DomainError> {
        let ids = dedup_ids(role_ids)?;
        for id in &ids {
            let role = self
                .repo
                .find_role(tenant.id, *id)
                .await?
                .ok_or_else(|| DomainError::Validation(format!("role {id} does not exist")))?;
            if let Some(owner) = role.client_id.as_deref()
                && owner != client_id
            {
                return Err(DomainError::Validation(format!(
                    "role '{}' is scoped to client '{owner}' and cannot be assigned to '{client_id}'",
                    role.name
                )));
            }
        }
        let granted_by = actor_label(actor.as_ref());
        self.repo
            .set_client_roles(tenant.id, client_id, &ids, granted_by.as_deref())
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::RoleAssignmentChanged {
                subject_kind: "client".into(),
                subject_id: client_id.to_owned(),
                role_ids: ids,
                organization_id: None,
            },
        ));
        self.repo.list_client_roles(tenant.id, client_id).await
    }
}

fn dedup_ids(ids: Vec<Uuid>) -> Result<Vec<Uuid>, DomainError> {
    let mut seen = BTreeSet::new();
    let out: Vec<Uuid> = ids.into_iter().filter(|id| seen.insert(*id)).collect();
    if out.len() > MAX_ROLE_ASSIGNMENTS_PER_REQUEST {
        return Err(DomainError::Validation(format!(
            "at most {MAX_ROLE_ASSIGNMENTS_PER_REQUEST} ids may be supplied per request"
        )));
    }
    Ok(out)
}

fn actor_label(actor: Option<&ActorRef>) -> Option<String> {
    actor
        .map(|a| format!("{a:?}"))
        .map(|s| s.chars().take(200).collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::values::ids::TenantId;

    fn role(name: &str, client: Option<&str>) -> Role {
        let now = Utc::now();
        Role {
            id: Uuid::now_v7(),
            tenant_id: TenantId::new(),
            client_id: client.map(str::to_owned),
            name: name.into(),
            display_name: String::new(),
            description: String::new(),
            is_system: false,
            created_at: now,
            updated_at: now,
        }
    }

    fn perm(name: &str, resource: Option<&str>) -> Permission {
        let now = Utc::now();
        Permission {
            id: Uuid::now_v7(),
            tenant_id: TenantId::new(),
            resource_id: resource.map(|_| Uuid::now_v7()),
            resource_identifier: resource.map(str::to_owned),
            name: name.into(),
            description: String::new(),
            is_system: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn permissions_are_filtered_by_audience_and_roles_split_by_client() {
        let settings = RbacSettings::default();
        let roles = vec![
            role("admin", None),
            role("editor", Some("web")),
            role("x", Some("other")),
        ];
        let perms = vec![
            perm("orders:read", Some("https://api/orders")),
            perm("billing:read", Some("https://api/billing")),
            perm("audit:read", None),
        ];
        let target = RbacTarget {
            client_id: "web".into(),
            resources: vec!["https://api/orders".into()],
            scopes: vec![],
            client_assignments: false,
        };
        let eff = compute_effective(&settings, &roles, &perms, &target);
        assert_eq!(eff.roles, vec!["admin"]);
        assert_eq!(eff.client_roles, vec!["editor"]);
        assert_eq!(eff.permissions, vec!["orders:read"]);

        let issuer_aud = RbacTarget {
            resources: vec![],
            ..target
        };
        let eff = compute_effective(&settings, &roles, &perms, &issuer_aud);
        assert_eq!(eff.permissions, vec!["audit:read"]);
    }

    #[test]
    fn scope_intersection_and_overage_truncation_apply() {
        let settings = RbacSettings {
            intersect_permissions_with_scopes: true,
            max_permissions_per_token: 1,
            ..RbacSettings::default()
        };
        let perms = vec![
            perm("a:read", None),
            perm("b:read", None),
            perm("c:read", None),
        ];
        let target = RbacTarget {
            client_id: "web".into(),
            resources: vec![],
            scopes: vec!["a:read".into(), "b:read".into()],
            client_assignments: false,
        };
        let eff = compute_effective(&settings, &[], &perms, &target);
        assert_eq!(eff.permissions, vec!["a:read"]);
        assert!(eff.overage);
    }

    #[test]
    fn claims_respect_id_token_defaults_and_roles_scope_gate() {
        let rbac = EffectiveRbac {
            roles: vec!["admin".into()],
            client_roles: vec!["editor".into()],
            permissions: vec!["orders:read".into()],
            overage: false,
        };
        let mut id = json!({"sub": "u"});
        apply_rbac_claims(
            &RbacSettings::default(),
            &rbac,
            &[],
            RbacTokenKind::Id,
            &mut id,
        );
        assert_eq!(id["roles"], json!(["admin"]));
        assert_eq!(id["client_roles"], json!(["editor"]));
        assert!(id.get("permissions").is_none());

        let mut at = json!({"sub": "u"});
        apply_rbac_claims(
            &RbacSettings::default(),
            &rbac,
            &[],
            RbacTokenKind::Access,
            &mut at,
        );
        assert_eq!(at["permissions"], json!(["orders:read"]));

        let gated = RbacSettings {
            require_roles_scope: true,
            ..RbacSettings::default()
        };
        let mut at2 = json!({});
        apply_rbac_claims(
            &gated,
            &rbac,
            &["openid".into()],
            RbacTokenKind::Access,
            &mut at2,
        );
        assert!(at2.get("roles").is_none());
        let mut at3 = json!({});
        apply_rbac_claims(
            &gated,
            &rbac,
            &["roles".into()],
            RbacTokenKind::Access,
            &mut at3,
        );
        assert_eq!(at3["roles"], json!(["admin"]));
    }

    #[test]
    fn dedup_ids_caps_request_size() {
        let id = Uuid::now_v7();
        assert_eq!(dedup_ids(vec![id, id]).unwrap(), vec![id]);
        let many: Vec<Uuid> = (0..=MAX_ROLE_ASSIGNMENTS_PER_REQUEST)
            .map(|_| Uuid::now_v7())
            .collect();
        assert!(dedup_ids(many).is_err());
    }

    #[test]
    fn system_admin_permission_matches_every_seeded_system_permission() {
        for (name, _) in SYSTEM_PERMISSIONS {
            assert!(
                is_system_admin_permission(name),
                "SYSTEM_PERMISSIONS entry {name} is not covered by is_system_admin_permission"
            );
        }
        assert!(is_system_admin_permission("users:read"));
        assert!(is_system_admin_permission("users:write"));
        assert!(!is_system_admin_permission("orders:read"));
    }

    #[test]
    fn apply_rbac_claims_recaps_oversized_hook_output_and_sets_overage() {
        let settings = RbacSettings {
            max_roles_per_token: 1,
            max_permissions_per_token: 2,
            ..RbacSettings::default()
        };
        let hook_mutated = EffectiveRbac {
            roles: vec!["a".into(), "b".into()],
            client_roles: vec!["c1".into(), "c2".into()],
            permissions: vec!["p1".into(), "p2".into(), "p3".into()],
            overage: false,
        };
        let mut claims = json!({});
        apply_rbac_claims(
            &settings,
            &hook_mutated,
            &[],
            RbacTokenKind::Access,
            &mut claims,
        );
        assert_eq!(claims["roles"], json!(["a"]));
        assert_eq!(claims["client_roles"], json!(["c1"]));
        assert_eq!(claims["permissions"], json!(["p1", "p2"]));
        assert_eq!(claims["rbac_overage"], json!(true));
    }

    #[tokio::test]
    async fn ensure_system_permissions_is_idempotent_and_propagates_errors() {
        use async_trait::async_trait;
        use std::sync::Mutex;

        struct StubRepo {
            perms: Mutex<Vec<Permission>>,
            fail_create: bool,
        }

        #[async_trait]
        impl RbacRepository for StubRepo {
            async fn list_roles(&self, _: TenantId) -> Result<Vec<Role>, DomainError> {
                Ok(vec![])
            }
            async fn find_role(&self, _: TenantId, _: Uuid) -> Result<Option<Role>, DomainError> {
                Ok(None)
            }
            async fn find_role_by_name(
                &self,
                _: TenantId,
                _: Option<&str>,
                _: &str,
            ) -> Result<Option<Role>, DomainError> {
                Ok(None)
            }
            async fn count_roles(&self, _: TenantId) -> Result<i64, DomainError> {
                Ok(0)
            }
            async fn create_role(&self, r: &Role) -> Result<Role, DomainError> {
                Ok(r.clone())
            }
            async fn update_role(&self, _: &Role) -> Result<Option<Role>, DomainError> {
                Ok(None)
            }
            async fn delete_role(&self, _: TenantId, _: Uuid) -> Result<bool, DomainError> {
                Ok(false)
            }
            async fn list_permissions(
                &self,
                _: TenantId,
                _: Option<Uuid>,
            ) -> Result<Vec<Permission>, DomainError> {
                Ok(self.perms.lock().unwrap().clone())
            }
            async fn find_permission(
                &self,
                _: TenantId,
                id: Uuid,
            ) -> Result<Option<Permission>, DomainError> {
                Ok(self
                    .perms
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|p| p.id == id)
                    .cloned())
            }
            async fn count_permissions(&self, _: TenantId) -> Result<i64, DomainError> {
                Ok(0)
            }
            async fn create_permission(&self, p: &Permission) -> Result<Permission, DomainError> {
                if self.fail_create {
                    return Err(DomainError::Internal("db down".into()));
                }
                self.perms.lock().unwrap().push(p.clone());
                Ok(p.clone())
            }
            async fn delete_permission(&self, _: TenantId, _: Uuid) -> Result<bool, DomainError> {
                Ok(false)
            }
            async fn list_role_permissions(
                &self,
                _: TenantId,
                _: Uuid,
            ) -> Result<Vec<Permission>, DomainError> {
                Ok(vec![])
            }
            async fn set_role_permissions(
                &self,
                _: TenantId,
                _: Uuid,
                _: &[Uuid],
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn list_user_roles(
                &self,
                _: TenantId,
                _: UserId,
            ) -> Result<Vec<RoleAssignment>, DomainError> {
                Ok(vec![])
            }
            async fn set_user_roles(
                &self,
                _: TenantId,
                _: UserId,
                _: Option<OrganizationId>,
                _: &[Uuid],
                _: Option<&str>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn list_group_roles(
                &self,
                _: TenantId,
                _: GroupId,
            ) -> Result<Vec<RoleAssignment>, DomainError> {
                Ok(vec![])
            }
            async fn set_group_roles(
                &self,
                _: TenantId,
                _: GroupId,
                _: Option<OrganizationId>,
                _: &[Uuid],
                _: Option<&str>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn list_client_roles(
                &self,
                _: TenantId,
                _: &str,
            ) -> Result<Vec<Role>, DomainError> {
                Ok(vec![])
            }
            async fn set_client_roles(
                &self,
                _: TenantId,
                _: &str,
                _: &[Uuid],
                _: Option<&str>,
            ) -> Result<(), DomainError> {
                Ok(())
            }
            async fn resolve_roles(
                &self,
                _: &RoleResolutionQuery,
            ) -> Result<Vec<Role>, DomainError> {
                Ok(vec![])
            }
            async fn permissions_for_roles(
                &self,
                _: TenantId,
                _: &[Uuid],
            ) -> Result<Vec<Permission>, DomainError> {
                Ok(self.perms.lock().unwrap().clone())
            }
        }

        let tenant = Tenant {
            id: TenantId::new(),
            slug: rciam_domain::values::web::TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: rciam_domain::values::web::IssuerUrl::parse("https://idp.example/t/acme")
                .unwrap(),
            enabled: true,
            settings: rciam_domain::models::tenant::TenantSettings::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let repo = Arc::new(StubRepo {
            perms: Mutex::new(vec![]),
            fail_create: false,
        });
        let svc = RbacService::new(repo.clone());
        svc.ensure_system_permissions(&tenant).await.unwrap();
        let count_after_first = repo.perms.lock().unwrap().len();
        assert_eq!(count_after_first, SYSTEM_PERMISSIONS.len());
        svc.ensure_system_permissions(&tenant).await.unwrap();
        assert_eq!(repo.perms.lock().unwrap().len(), SYSTEM_PERMISSIONS.len());

        // Anti-escalation check rejects granting a permission the caller does not hold.
        let seeded_id = repo.perms.lock().unwrap()[0].id;
        let caller = PrincipalClaims {
            subject: "admin".into(),
            issuer: tenant.issuer.as_str().to_owned(),
            tenant_id: Some(tenant.id.to_string()),
            tenant_slug: Some("acme".into()),
            scopes: ["rciam:admin".to_owned()].into(),
            roles: BTreeSet::new(),
            permissions: ["rbac:write".to_owned()].into(),
            raw: json!({}),
        };
        assert!(
            svc.assert_no_escalation_for_permissions(&tenant, &caller, &[seeded_id])
                .await
                .is_err()
        );
        assert!(
            svc.assert_no_escalation_for_roles(&tenant, &caller, &[Uuid::now_v7()])
                .await
                .is_err()
        );

        let failing = RbacService::new(Arc::new(StubRepo {
            perms: Mutex::new(vec![]),
            fail_create: true,
        }));
        assert!(failing.ensure_system_permissions(&tenant).await.is_err());
    }
}
