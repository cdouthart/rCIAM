use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::auth_context::OrgContext;
use rciam_domain::models::client::{Client, ClientOrganizationMode};
use rciam_domain::models::organization::{
    DEFAULT_INVITATION_TTL_SECS, MAX_INVITATION_TTL_SECS, MIN_INVITATION_TTL_SECS, Organization,
    OrganizationIdpBinding, OrganizationInvitation, OrganizationMember, OrganizationMemberDetail,
    extract_email_domain, normalize_and_validate_domains, normalize_and_validate_roles,
    validate_org_slug,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::{OrganizationBrandingOverride, Tenant, TenantBranding};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::ports::repositories::{
    FederationRepository, OrganizationRepository, UserRepository,
};
use rciam_domain::values::ids::{OrganizationId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;

/// Input for creating a new B2B organization within a tenant.
#[derive(Debug, Clone)]
pub struct CreateOrganizationInput {
    pub slug: String,
    pub display_name: String,
    pub verified_domains: Vec<String>,
    pub branding_override: Option<OrganizationBrandingOverride>,
    pub metadata: Map<String, Value>,
    pub enabled: Option<bool>,
}

/// Input for partially updating an existing organization.
#[derive(Debug, Clone, Default)]
pub struct UpdateOrganizationInput {
    pub slug: Option<String>,
    pub display_name: Option<String>,
    pub verified_domains: Option<Vec<String>>,
    /// Outer `Some(None)` clears the override; `None` leaves it unchanged.
    pub branding_override: Option<Option<OrganizationBrandingOverride>>,
    pub metadata: Option<Map<String, Value>>,
    pub enabled: Option<bool>,
}

/// Input for creating an organization invitation.
#[derive(Debug, Clone)]
pub struct CreateInvitationInput {
    pub email: String,
    pub roles: Vec<String>,
    pub ttl_secs: Option<i64>,
    pub invited_by: Option<String>,
    pub send_email: bool,
}

/// Result of creating an invitation (contains the plaintext token shown exactly once).
#[derive(Debug, Clone)]
pub struct CreatedInvitation {
    pub invitation: OrganizationInvitation,
    pub token: String,
    pub accept_url: String,
    pub email_sent: bool,
}

/// Non-sensitive summary returned when previewing an invitation before acceptance.
#[derive(Debug, Clone)]
pub struct InvitationPreview {
    pub invitation: OrganizationInvitation,
    pub organization: Organization,
}

fn hash_invitation_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.trim().as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn generate_invitation_token() -> Result<String, DomainError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)
        .map_err(|e| DomainError::Internal(format!("generate invitation token failed: {e}")))?;
    Ok(format!("orginv_{}", URL_SAFE_NO_PAD.encode(buf)))
}

fn extract_org_roles_from_attributes(attrs: &Map<String, Value>) -> Vec<String> {
    let Some(val) = attrs.get("org_roles") else {
        return Vec::new();
    };
    match val {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Value::String(s) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Application service managing B2B organizations, memberships, IdP bindings,
/// invitations, and Email-Domain Home-Realm Discovery (HRD).
#[derive(Clone)]
pub struct OrganizationService {
    orgs: Arc<dyn OrganizationRepository>,
    users: Arc<dyn UserRepository>,
    federation: Arc<dyn FederationRepository>,
    email_sender: Option<Arc<dyn EmailSender>>,
    audit: Arc<dyn AuditPublisher>,
}

impl OrganizationService {
    #[must_use]
    pub fn new(
        orgs: Arc<dyn OrganizationRepository>,
        users: Arc<dyn UserRepository>,
        federation: Arc<dyn FederationRepository>,
    ) -> Self {
        Self {
            orgs,
            users,
            federation,
            email_sender: None,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_email_sender(mut self, email_sender: Arc<dyn EmailSender>) -> Self {
        self.email_sender = Some(email_sender);
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    fn tenant_ref(tenant: &Tenant) -> TenantRef {
        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()))
    }

    pub async fn list_organizations(
        &self,
        tenant_id: TenantId,
        search: Option<&str>,
    ) -> Result<Vec<Organization>, DomainError> {
        self.orgs.list(tenant_id, search).await
    }

    pub async fn list_user_organizations(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<(Organization, Vec<String>)>, DomainError> {
        self.orgs.list_user_organizations(tenant_id, user_id).await
    }

    pub async fn get_organization(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Organization, DomainError> {
        self.orgs
            .find_by_id(tenant_id, org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization {org_id} not found")))
    }

    pub async fn find_by_slug_or_id(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Organization>, DomainError> {
        self.orgs.find_by_slug_or_id(tenant_id, identifier).await
    }

    pub async fn resolve_enabled_by_slug_or_id(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Organization>, DomainError> {
        Ok(self
            .orgs
            .find_by_slug_or_id(tenant_id, identifier)
            .await?
            .filter(|o| o.enabled))
    }

    pub async fn create_organization(
        &self,
        tenant: &Tenant,
        input: CreateOrganizationInput,
        actor: Option<ActorRef>,
    ) -> Result<Organization, DomainError> {
        let slug = validate_org_slug(&input.slug)?;
        let display_name = input.display_name.trim().to_owned();
        if display_name.is_empty() || display_name.len() > 200 {
            return Err(DomainError::Validation(
                "organization display_name must be between 1 and 200 characters".into(),
            ));
        }
        let verified_domains = normalize_and_validate_domains(&input.verified_domains)?;
        if let Some(ref ov) = input.branding_override {
            ov.validate().map_err(DomainError::Validation)?;
        }
        if let Some(conflict) = self
            .orgs
            .has_domain_conflict(tenant.id, &verified_domains, None)
            .await?
        {
            return Err(DomainError::Conflict(format!(
                "verified domain '{conflict}' is already claimed by another organization in this tenant"
            )));
        }

        let now = Utc::now();
        let org = Organization {
            id: OrganizationId::new(),
            tenant_id: tenant.id,
            slug,
            display_name,
            verified_domains,
            branding_override: input.branding_override,
            metadata: input.metadata,
            enabled: input.enabled.unwrap_or(true),
            created_at: now,
            updated_at: now,
        };
        let created = self.orgs.create(&org).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationCreated {
                organization_id: created.id,
                slug: created.slug.clone(),
            },
        ));
        Ok(created)
    }

    pub async fn update_organization(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        input: UpdateOrganizationInput,
        actor: Option<ActorRef>,
    ) -> Result<Organization, DomainError> {
        let mut org = self.get_organization(tenant.id, org_id).await?;
        if let Some(raw_slug) = input.slug {
            org.slug = validate_org_slug(&raw_slug)?;
        }
        if let Some(raw_name) = input.display_name {
            let trimmed = raw_name.trim().to_owned();
            if trimmed.is_empty() || trimmed.len() > 200 {
                return Err(DomainError::Validation(
                    "organization display_name must be between 1 and 200 characters".into(),
                ));
            }
            org.display_name = trimmed;
        }
        if let Some(raw_domains) = input.verified_domains {
            let domains = normalize_and_validate_domains(&raw_domains)?;
            if let Some(conflict) = self
                .orgs
                .has_domain_conflict(tenant.id, &domains, Some(org.id))
                .await?
            {
                return Err(DomainError::Conflict(format!(
                    "verified domain '{conflict}' is already claimed by another organization in this tenant"
                )));
            }
            org.verified_domains = domains;
        }
        if let Some(ov_opt) = input.branding_override {
            if let Some(ref ov) = ov_opt {
                ov.validate().map_err(DomainError::Validation)?;
            }
            org.branding_override = ov_opt;
        }
        if let Some(metadata) = input.metadata {
            org.metadata = metadata;
        }
        if let Some(enabled) = input.enabled {
            org.enabled = enabled;
        }
        org.updated_at = Utc::now();

        let updated = self
            .orgs
            .update(&org)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization {org_id} not found")))?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationUpdated {
                organization_id: updated.id,
                slug: updated.slug.clone(),
            },
        ));
        Ok(updated)
    }

    pub async fn delete_organization(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let org = self.get_organization(tenant.id, org_id).await?;
        let deleted = self.orgs.delete(tenant.id, org_id).await?;
        if !deleted {
            return Err(DomainError::NotFound(format!(
                "organization {org_id} not found"
            )));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationDeleted {
                organization_id: org.id,
                slug: org.slug,
            },
        ));
        Ok(())
    }

    pub async fn list_members(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<OrganizationMemberDetail>, i64), DomainError> {
        let _ = self.get_organization(tenant_id, org_id).await?;
        let clamped_limit = limit.clamp(1, 200);
        let clamped_offset = offset.max(0);
        self.orgs
            .list_members(tenant_id, org_id, search, clamped_limit, clamped_offset)
            .await
    }

    pub async fn add_member(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        user_id: UserId,
        raw_roles: &[String],
        actor: Option<ActorRef>,
    ) -> Result<OrganizationMember, DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let _ = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("user {user_id} not found in tenant")))?;
        let roles = normalize_and_validate_roles(raw_roles)?;
        let now = Utc::now();
        let member = OrganizationMember {
            tenant_id: tenant.id,
            organization_id: org_id,
            user_id,
            roles,
            created_at: now,
            updated_at: now,
        };
        let saved = self.orgs.upsert_member(&member).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationMemberAdded {
                organization_id: org_id,
                user_id,
            },
        ));
        Ok(saved)
    }

    pub async fn update_member_roles(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        user_id: UserId,
        raw_roles: &[String],
        actor: Option<ActorRef>,
    ) -> Result<OrganizationMember, DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let mut existing = self
            .orgs
            .find_member(tenant.id, org_id, user_id)
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!(
                    "user {user_id} is not a member of organization {org_id}"
                ))
            })?;
        existing.roles = normalize_and_validate_roles(raw_roles)?;
        existing.updated_at = Utc::now();
        let saved = self.orgs.upsert_member(&existing).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationMemberUpdated {
                organization_id: org_id,
                user_id,
            },
        ));
        Ok(saved)
    }

    pub async fn remove_member(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        user_id: UserId,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let removed = self.orgs.remove_member(tenant.id, org_id, user_id).await?;
        if !removed {
            return Err(DomainError::NotFound(format!(
                "user {user_id} is not a member of organization {org_id}"
            )));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationMemberRemoved {
                organization_id: org_id,
                user_id,
            },
        ));
        Ok(())
    }

    pub async fn list_idps(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationIdpBinding>, DomainError> {
        let _ = self.get_organization(tenant_id, org_id).await?;
        self.orgs.list_idps(tenant_id, org_id).await
    }

    pub async fn bind_idp(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        idp_id: Uuid,
        auto_redirect: bool,
        actor: Option<ActorRef>,
    ) -> Result<OrganizationIdpBinding, DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let idps = self.federation.list_idps(tenant.id).await?;
        if !idps.iter().any(|i| i.id == idp_id) {
            return Err(DomainError::NotFound(format!(
                "identity provider {idp_id} not found in tenant"
            )));
        }
        if auto_redirect {
            let existing = self.orgs.list_idps(tenant.id, org_id).await?;
            if let Some(other) = existing
                .iter()
                .find(|b| b.auto_redirect && b.idp_id != idp_id)
            {
                return Err(DomainError::Validation(format!(
                    "organization already has auto_redirect enabled for identity provider '{}' — disable it there first",
                    other.idp_slug
                )));
            }
        }
        let binding = self
            .orgs
            .bind_idp(tenant.id, org_id, idp_id, auto_redirect)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationIdpBound {
                organization_id: org_id,
                idp_id,
                auto_redirect,
            },
        ));
        Ok(binding)
    }

    pub async fn unbind_idp(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        idp_id: Uuid,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let removed = self.orgs.unbind_idp(tenant.id, org_id, idp_id).await?;
        if !removed {
            return Err(DomainError::NotFound(format!(
                "identity provider {idp_id} is not bound to organization {org_id}"
            )));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationIdpUnbound {
                organization_id: org_id,
                idp_id,
            },
        ));
        Ok(())
    }

    pub async fn list_invitations(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationInvitation>, DomainError> {
        let _ = self.get_organization(tenant_id, org_id).await?;
        self.orgs.list_invitations(tenant_id, org_id).await
    }

    pub async fn create_invitation(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        input: CreateInvitationInput,
        actor: Option<ActorRef>,
    ) -> Result<CreatedInvitation, DomainError> {
        let org = self.get_organization(tenant.id, org_id).await?;
        let email = EmailAddress::parse(&input.email)?;
        let roles = normalize_and_validate_roles(&input.roles)?;
        let ttl_secs = input.ttl_secs.unwrap_or(DEFAULT_INVITATION_TTL_SECS);
        if !(MIN_INVITATION_TTL_SECS..=MAX_INVITATION_TTL_SECS).contains(&ttl_secs) {
            return Err(DomainError::Validation(format!(
                "invitation ttl_secs must be between {MIN_INVITATION_TTL_SECS} and {MAX_INVITATION_TTL_SECS}"
            )));
        }

        let raw_token = generate_invitation_token()?;
        let token_hash = hash_invitation_token(&raw_token);
        let now = Utc::now();
        let inv = OrganizationInvitation {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            organization_id: org.id,
            email: email.as_str().to_ascii_lowercase(),
            token_hash,
            roles,
            invited_by: input.invited_by,
            expires_at: now + Duration::seconds(ttl_secs),
            accepted_at: None,
            revoked_at: None,
            created_at: now,
        };
        let saved = self.orgs.create_invitation(&inv).await?;

        let issuer_base = tenant.issuer.as_str().trim_end_matches('/');
        let accept_url = format!("{issuer_base}/auth/invitations/accept?token={raw_token}");

        let mut email_sent = false;
        if input.send_email
            && let Some(ref sender) = self.email_sender
        {
            let subject = format!("You're invited to join {}", org.display_name);
            let body = format!(
                "You have been invited to join the organization \"{}\" on {}.\n\nAccept your invitation:\n{accept_url}\n\nThis invitation expires at {}.",
                org.display_name, tenant.display_name, saved.expires_at
            );
            if sender
                .send_security_notice(&email, &tenant.display_name, &subject, &body)
                .await
                .is_ok()
            {
                email_sent = true;
            }
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationInvitationCreated {
                organization_id: org.id,
                invitation_id: saved.id,
            },
        ));

        Ok(CreatedInvitation {
            invitation: saved,
            token: raw_token,
            accept_url,
            email_sent,
        })
    }

    pub async fn revoke_invitation(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        invitation_id: Uuid,
        actor: Option<ActorRef>,
    ) -> Result<(), DomainError> {
        let _ = self.get_organization(tenant.id, org_id).await?;
        let revoked = self
            .orgs
            .revoke_invitation(tenant.id, org_id, invitation_id, Utc::now())
            .await?;
        if !revoked {
            return Err(DomainError::NotFound(format!(
                "pending invitation {invitation_id} not found for organization {org_id}"
            )));
        }
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            actor,
            AuditDetails::OrganizationInvitationRevoked {
                organization_id: org_id,
                invitation_id,
            },
        ));
        Ok(())
    }

    pub async fn preview_invitation(
        &self,
        tenant_id: TenantId,
        raw_token: &str,
    ) -> Result<InvitationPreview, DomainError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "invitation token is required".into(),
            ));
        }
        let token_hash = hash_invitation_token(trimmed);
        let inv = self
            .orgs
            .find_invitation_by_token_hash(tenant_id, &token_hash)
            .await?
            .ok_or_else(|| DomainError::NotFound("invitation not found".into()))?;
        let org = self
            .get_organization(tenant_id, inv.organization_id)
            .await?;
        Ok(InvitationPreview {
            invitation: inv,
            organization: org,
        })
    }

    /// Accepts an organization invitation for the authenticated local user.
    ///
    /// Security invariants:
    /// - Rejects transient federated sessions (memberships are persisted per local user).
    /// - Requires `user.email_verified == true`.
    /// - Requires case-insensitive email match against `invitation.email`.
    /// - Atomically marks the invitation accepted so replay fails.
    pub async fn accept_invitation(
        &self,
        tenant: &Tenant,
        session: &Session,
        raw_token: &str,
    ) -> Result<(Organization, OrganizationMember), DomainError> {
        if session.federated_identity.is_some() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "organization invitations require a local user account".into(),
            });
        }
        let user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "authenticated user session required".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        if !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before accepting an invitation".into(),
            });
        }

        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "invitation token is required".into(),
            ));
        }
        let token_hash = hash_invitation_token(trimmed);
        let inv = self
            .orgs
            .find_invitation_by_token_hash(tenant.id, &token_hash)
            .await?
            .ok_or_else(|| DomainError::NotFound("invitation not found".into()))?;
        let now: DateTime<Utc> = Utc::now();
        if !inv.is_pending_at(now) {
            return Err(DomainError::Validation(format!(
                "invitation is no longer valid (status: {})",
                inv.status_at(now)
            )));
        }
        if !user.email.as_str().eq_ignore_ascii_case(&inv.email) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invitation email does not match the signed-in user".into(),
            });
        }
        let org = self
            .get_organization(tenant.id, inv.organization_id)
            .await?;
        if !org.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "organization is disabled".into(),
            });
        }

        let saved = self
            .orgs
            .accept_invitation_atomic(tenant.id, org.id, inv.id, user.id, &inv.roles, now)
            .await?
            .ok_or_else(|| {
                DomainError::Validation(
                    "invitation has already been used, revoked, or expired".into(),
                )
            })?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::OrganizationInvitationAccepted {
                organization_id: org.id,
                invitation_id: inv.id,
                user_id: user.id,
            },
        ));
        Ok((org, saved))
    }

    /// Resolves the effective organization for an OAuth `/authorize` or `/oauth/par` request
    /// according to `client.organization_mode`.
    pub async fn resolve_org_for_oauth(
        &self,
        tenant: &Tenant,
        client: &Client,
        raw_org_param: Option<&str>,
        resolved_par_org_id: Option<OrganizationId>,
    ) -> Result<Option<Organization>, DomainError> {
        let param = raw_org_param.map(str::trim).filter(|s| !s.is_empty());

        match client.organization_mode {
            ClientOrganizationMode::Disabled => {
                if param.is_some() || resolved_par_org_id.is_some() {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidRequest,
                        description: "organization parameter is not enabled for this client".into(),
                    });
                }
                Ok(None)
            }
            ClientOrganizationMode::Optional => {
                if let Some(org_id) = resolved_par_org_id {
                    let org = self
                        .orgs
                        .find_by_id(tenant.id, org_id)
                        .await?
                        .filter(|o| o.enabled)
                        .ok_or_else(|| DomainError::OAuth {
                            code: OAuthErrorCode::InvalidRequest,
                            description: "organization not found or disabled".into(),
                        })?;
                    return Ok(Some(org));
                }
                if let Some(identifier) = param {
                    let org = self
                        .resolve_enabled_by_slug_or_id(tenant.id, identifier)
                        .await?
                        .ok_or_else(|| DomainError::OAuth {
                            code: OAuthErrorCode::InvalidRequest,
                            description: format!(
                                "organization '{identifier}' not found or disabled"
                            ),
                        })?;
                    return Ok(Some(org));
                }
                Ok(None)
            }
            ClientOrganizationMode::Required => {
                if let Some(org_id) = resolved_par_org_id {
                    let org = self
                        .orgs
                        .find_by_id(tenant.id, org_id)
                        .await?
                        .filter(|o| o.enabled)
                        .ok_or_else(|| DomainError::OAuth {
                            code: OAuthErrorCode::InvalidRequest,
                            description: "organization not found or disabled".into(),
                        })?;
                    return Ok(Some(org));
                }
                let Some(identifier) = param else {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidRequest,
                        description: "organization is required for this client".into(),
                    });
                };
                let org = self
                    .resolve_enabled_by_slug_or_id(tenant.id, identifier)
                    .await?
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::InvalidRequest,
                        description: format!("organization '{identifier}' not found or disabled"),
                    })?;
                Ok(Some(org))
            }
        }
    }

    /// Verifies that the authenticated session is authorized for `org` and returns org roles.
    ///
    /// - Local users must have an `organization_members` row.
    /// - Transient federated users must have authenticated via an IdP bound to `org`.
    pub async fn authorize_org_access(
        &self,
        tenant: &Tenant,
        org: &Organization,
        session: &Session,
    ) -> Result<Vec<String>, DomainError> {
        if !org.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "organization is disabled".into(),
            });
        }
        if let Some(ref fed) = session.federated_identity {
            let bindings = self.orgs.list_idps(tenant.id, org.id).await?;
            if bindings.iter().any(|b| b.idp_id == fed.idp_id) {
                return Ok(extract_org_roles_from_attributes(&fed.attributes));
            }
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description:
                    "federated identity provider is not bound to the requested organization".into(),
            });
        }
        let user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "user is not a member of the requested organization".into(),
        })?;
        let member = self
            .orgs
            .find_member(tenant.id, org.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user is not a member of the requested organization".into(),
            })?;
        Ok(member.roles)
    }

    /// Builds an [`OrgContext`] while re-verifying that the organization is enabled and
    /// the user (or federated session) still has access.
    pub async fn build_org_context_for_grant(
        &self,
        tenant: &Tenant,
        org_id: OrganizationId,
        user_id: Option<UserId>,
        session: Option<&Session>,
    ) -> Result<OrgContext, DomainError> {
        let org = self
            .orgs
            .find_by_id(tenant.id, org_id)
            .await?
            .filter(|o| o.enabled)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "organization not found or disabled".into(),
            })?;

        let roles = if let Some(sess) = session {
            self.authorize_org_access(tenant, &org, sess).await?
        } else {
            let uid = user_id.ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user is not a member of the requested organization".into(),
            })?;
            let member = self
                .orgs
                .find_member(tenant.id, org.id, uid)
                .await?
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "user is not a member of the requested organization".into(),
                })?;
            member.roles
        };

        Ok(OrgContext {
            id: org.id.as_uuid().to_string(),
            slug: org.slug,
            display_name: org.display_name,
            roles,
            metadata: org.metadata,
        })
    }

    /// Resolves an enabled organization and its bound IdPs matching the email domain of `identifier`.
    pub async fn resolve_hrd_for_email(
        &self,
        tenant: &Tenant,
        identifier: &str,
    ) -> Result<Option<(Organization, Vec<OrganizationIdpBinding>)>, DomainError> {
        let Some(domain) = extract_email_domain(identifier) else {
            return Ok(None);
        };
        let Some(org) = self
            .orgs
            .find_by_verified_domain(tenant.id, &domain)
            .await?
        else {
            return Ok(None);
        };
        let bindings = self.orgs.list_idps(tenant.id, org.id).await?;
        Ok(Some((org, bindings)))
    }

    /// Returns the roles assigned to a local user within an organization, if they are a member.
    pub async fn get_member_roles(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        user_id: UserId,
    ) -> Result<Vec<String>, DomainError> {
        Ok(self
            .orgs
            .find_member(tenant_id, org_id, user_id)
            .await?
            .map(|m| m.roles)
            .unwrap_or_default())
    }

    /// Computes effective hosted UI branding by overlaying `org.branding_override`
    /// onto `tenant.settings.branding`.
    #[must_use]
    pub fn effective_branding(tenant: &Tenant, org: Option<&Organization>) -> TenantBranding {
        match org.and_then(|o| o.branding_override.as_ref()) {
            Some(ov) => tenant.settings.branding.apply_override(ov),
            None => tenant.settings.branding.clone(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use rciam_domain::models::client::{ClientAuthMethod, ClientKind, ClientOboPolicy};
    use rciam_domain::models::federation::{FederationProtocol, IdentityProvider, OidcIdpConfig};
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::session::TransientFederatedUser;
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::values::ids::{ClientId, GroupId, SessionId};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    type IdpBindingRow = (TenantId, OrganizationId, Uuid, bool, DateTime<Utc>);

    #[derive(Default)]
    struct MockOrgRepo {
        orgs: Mutex<Vec<Organization>>,
        members: Mutex<Vec<OrganizationMember>>,
        idps: Mutex<Vec<IdpBindingRow>>,
        invitations: Mutex<Vec<OrganizationInvitation>>,
        idp_meta: Mutex<HashMap<Uuid, (String, String, bool)>>,
    }

    #[async_trait]
    impl OrganizationRepository for MockOrgRepo {
        async fn count(&self, tenant_id: TenantId) -> Result<i64, DomainError> {
            Ok(i64::try_from(
                self.orgs
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|o| o.tenant_id == tenant_id)
                    .count(),
            )
            .unwrap())
        }

        async fn list(
            &self,
            tenant_id: TenantId,
            search: Option<&str>,
        ) -> Result<Vec<Organization>, DomainError> {
            let pat = search.map(|s| s.to_ascii_lowercase());
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .filter(|o| o.tenant_id == tenant_id)
                .filter(|o| {
                    pat.as_ref().is_none_or(|p| {
                        o.slug.contains(p) || o.display_name.to_ascii_lowercase().contains(p)
                    })
                })
                .cloned()
                .collect())
        }

        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: OrganizationId,
        ) -> Result<Option<Organization>, DomainError> {
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.id == id)
                .cloned())
        }

        async fn find_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<Organization>, DomainError> {
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.slug == slug)
                .cloned())
        }

        async fn find_by_slug_or_id(
            &self,
            tenant_id: TenantId,
            identifier: &str,
        ) -> Result<Option<Organization>, DomainError> {
            if let Ok(uuid) = Uuid::parse_str(identifier.trim()) {
                self.find_by_id(tenant_id, OrganizationId::from_uuid(uuid))
                    .await
            } else {
                self.find_by_slug(tenant_id, &identifier.trim().to_ascii_lowercase())
                    .await
            }
        }

        async fn find_by_verified_domain(
            &self,
            tenant_id: TenantId,
            domain: &str,
        ) -> Result<Option<Organization>, DomainError> {
            let d = domain.to_ascii_lowercase();
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.enabled && o.verified_domains.contains(&d))
                .cloned())
        }

        async fn has_domain_conflict(
            &self,
            tenant_id: TenantId,
            domains: &[String],
            exclude_org_id: Option<OrganizationId>,
        ) -> Result<Option<String>, DomainError> {
            for o in self.orgs.lock().unwrap().iter() {
                if o.tenant_id != tenant_id || exclude_org_id == Some(o.id) {
                    continue;
                }
                for d in domains {
                    if o.verified_domains.contains(d) {
                        return Ok(Some(d.clone()));
                    }
                }
            }
            Ok(None)
        }

        async fn create(&self, org: &Organization) -> Result<Organization, DomainError> {
            self.orgs.lock().unwrap().push(org.clone());
            Ok(org.clone())
        }

        async fn update(&self, org: &Organization) -> Result<Option<Organization>, DomainError> {
            let mut guard = self.orgs.lock().unwrap();
            let Some(pos) = guard
                .iter()
                .position(|o| o.tenant_id == org.tenant_id && o.id == org.id)
            else {
                return Ok(None);
            };
            guard[pos] = org.clone();
            Ok(Some(org.clone()))
        }

        async fn delete(
            &self,
            tenant_id: TenantId,
            id: OrganizationId,
        ) -> Result<bool, DomainError> {
            let mut guard = self.orgs.lock().unwrap();
            let before = guard.len();
            guard.retain(|o| !(o.tenant_id == tenant_id && o.id == id));
            Ok(guard.len() < before)
        }

        async fn list_members(
            &self,
            _tenant_id: TenantId,
            _org_id: OrganizationId,
            _search: Option<&str>,
            _limit: i64,
            _offset: i64,
        ) -> Result<(Vec<OrganizationMemberDetail>, i64), DomainError> {
            Ok((Vec::new(), 0))
        }

        async fn find_member(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            user_id: UserId,
        ) -> Result<Option<OrganizationMember>, DomainError> {
            Ok(self
                .members
                .lock()
                .unwrap()
                .iter()
                .find(|m| {
                    m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
                })
                .cloned())
        }

        async fn upsert_member(
            &self,
            member: &OrganizationMember,
        ) -> Result<OrganizationMember, DomainError> {
            let mut guard = self.members.lock().unwrap();
            if let Some(pos) = guard.iter().position(|m| {
                m.organization_id == member.organization_id && m.user_id == member.user_id
            }) {
                guard[pos] = member.clone();
            } else {
                guard.push(member.clone());
            }
            Ok(member.clone())
        }

        async fn remove_member(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            user_id: UserId,
        ) -> Result<bool, DomainError> {
            let mut guard = self.members.lock().unwrap();
            let before = guard.len();
            guard.retain(|m| {
                !(m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id)
            });
            Ok(guard.len() < before)
        }

        async fn list_user_organizations(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
        ) -> Result<Vec<(Organization, Vec<String>)>, DomainError> {
            Ok(Vec::new())
        }

        async fn list_idps(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
        ) -> Result<Vec<OrganizationIdpBinding>, DomainError> {
            let meta = self.idp_meta.lock().unwrap();
            Ok(self
                .idps
                .lock()
                .unwrap()
                .iter()
                .filter(|(t, o, ..)| *t == tenant_id && *o == org_id)
                .map(|(t, o, idp_id, auto_redirect, created_at)| {
                    let (slug, name, enabled) = meta
                        .get(idp_id)
                        .cloned()
                        .unwrap_or_else(|| ("idp".into(), "IdP".into(), true));
                    OrganizationIdpBinding {
                        tenant_id: *t,
                        organization_id: *o,
                        idp_id: *idp_id,
                        idp_slug: slug,
                        idp_display_name: name,
                        idp_enabled: enabled,
                        auto_redirect: *auto_redirect,
                        created_at: *created_at,
                    }
                })
                .collect())
        }

        async fn bind_idp(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            idp_id: Uuid,
            auto_redirect: bool,
        ) -> Result<OrganizationIdpBinding, DomainError> {
            let mut guard = self.idps.lock().unwrap();
            if let Some(entry) = guard
                .iter_mut()
                .find(|(t, o, i, ..)| *t == tenant_id && *o == org_id && *i == idp_id)
            {
                entry.3 = auto_redirect;
            } else {
                guard.push((tenant_id, org_id, idp_id, auto_redirect, Utc::now()));
            }
            drop(guard);
            let meta = self.idp_meta.lock().unwrap();
            let (slug, name, enabled) = meta
                .get(&idp_id)
                .cloned()
                .unwrap_or_else(|| ("idp".into(), "IdP".into(), true));
            Ok(OrganizationIdpBinding {
                tenant_id,
                organization_id: org_id,
                idp_id,
                idp_slug: slug,
                idp_display_name: name,
                idp_enabled: enabled,
                auto_redirect,
                created_at: Utc::now(),
            })
        }

        async fn unbind_idp(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            idp_id: Uuid,
        ) -> Result<bool, DomainError> {
            let mut guard = self.idps.lock().unwrap();
            let before = guard.len();
            guard.retain(|(t, o, i, ..)| !(*t == tenant_id && *o == org_id && *i == idp_id));
            Ok(guard.len() < before)
        }

        async fn create_invitation(
            &self,
            inv: &OrganizationInvitation,
        ) -> Result<OrganizationInvitation, DomainError> {
            self.invitations.lock().unwrap().push(inv.clone());
            Ok(inv.clone())
        }

        async fn find_invitation_by_id(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            invitation_id: Uuid,
        ) -> Result<Option<OrganizationInvitation>, DomainError> {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .find(|i| {
                    i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
                })
                .cloned())
        }

        async fn find_invitation_by_token_hash(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<OrganizationInvitation>, DomainError> {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.tenant_id == tenant_id && i.token_hash == token_hash)
                .cloned())
        }

        async fn list_invitations(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
        ) -> Result<Vec<OrganizationInvitation>, DomainError> {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .filter(|i| i.tenant_id == tenant_id && i.organization_id == org_id)
                .cloned()
                .collect())
        }

        async fn mark_invitation_accepted(
            &self,
            tenant_id: TenantId,
            invitation_id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.invitations.lock().unwrap();
            let Some(inv) = guard
                .iter_mut()
                .find(|i| i.tenant_id == tenant_id && i.id == invitation_id)
            else {
                return Ok(false);
            };
            if !inv.is_pending_at(now) {
                return Ok(false);
            }
            inv.accepted_at = Some(now);
            Ok(true)
        }

        async fn accept_invitation_atomic(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            invitation_id: Uuid,
            user_id: UserId,
            invite_roles: &[String],
            now: DateTime<Utc>,
        ) -> Result<Option<OrganizationMember>, DomainError> {
            let mut invs = self.invitations.lock().unwrap();
            let Some(inv) = invs.iter_mut().find(|i| {
                i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
            }) else {
                return Ok(None);
            };
            if !inv.is_pending_at(now) {
                return Ok(None);
            }
            let mut members = self.members.lock().unwrap();
            let mut merged: std::collections::BTreeSet<String> = members
                .iter()
                .find(|m| {
                    m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
                })
                .map(|m| m.roles.iter().cloned().collect())
                .unwrap_or_default();
            merged.extend(invite_roles.iter().cloned());
            if merged.len() > rciam_domain::models::organization::MAX_ROLES_PER_MEMBER {
                return Err(DomainError::Validation(format!(
                    "at most {} roles may be assigned per organization member",
                    rciam_domain::models::organization::MAX_ROLES_PER_MEMBER
                )));
            }
            inv.accepted_at = Some(now);
            let roles: Vec<String> = merged.into_iter().collect();
            let member = if let Some(existing) = members.iter_mut().find(|m| {
                m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
            }) {
                existing.roles = roles;
                existing.updated_at = now;
                existing.clone()
            } else {
                let m = OrganizationMember {
                    tenant_id,
                    organization_id: org_id,
                    user_id,
                    roles,
                    created_at: now,
                    updated_at: now,
                };
                members.push(m.clone());
                m
            };
            Ok(Some(member))
        }

        async fn revoke_invitation(
            &self,
            tenant_id: TenantId,
            org_id: OrganizationId,
            invitation_id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.invitations.lock().unwrap();
            let Some(inv) = guard.iter_mut().find(|i| {
                i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
            }) else {
                return Ok(false);
            };
            if inv.accepted_at.is_some() || inv.revoked_at.is_some() {
                return Ok(false);
            }
            inv.revoked_at = Some(now);
            Ok(true)
        }
    }

    #[derive(Default)]
    struct MockUserRepo(Mutex<Vec<User>>);

    #[async_trait]
    impl UserRepository for MockUserRepo {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.id == id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            tenant_id: TenantId,
            email: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| {
                    u.tenant_id == tenant_id
                        && u.email.as_str().eq_ignore_ascii_case(email.as_str())
                })
                .cloned())
        }
        async fn list_for_tenant(&self, _t: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self.0.lock().unwrap().clone())
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(user.clone());
            Ok(())
        }
        async fn update_user(&self, _user: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_password(
            &self,
            _t: TenantId,
            _u: UserId,
            _h: secrecy::SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(&self, _t: TenantId, _u: UserId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups_for_user(
            &self,
            _t: TenantId,
            _u: UserId,
        ) -> Result<Vec<Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn list_groups_for_users(
            &self,
            _t: TenantId,
            _u: &[UserId],
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
        }
        async fn list_groups(&self, _t: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn count_group_members(
            &self,
            _t: TenantId,
        ) -> Result<HashMap<GroupId, usize>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(&self, _group: &Group) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_user_groups(
            &self,
            _t: TenantId,
            _u: UserId,
            _g: &[GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_group_members(
            &self,
            _t: TenantId,
            _g: GroupId,
            _u: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockFedRepo(Mutex<Vec<IdentityProvider>>);

    #[async_trait]
    impl FederationRepository for MockFedRepo {
        async fn find_idp_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<IdentityProvider>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.tenant_id == tenant_id && i.slug == slug)
                .cloned())
        }
        async fn list_idps(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<IdentityProvider>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|i| i.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(idp.clone());
            Ok(())
        }
        async fn save_state(
            &self,
            _s: &rciam_domain::models::federation::FederationAuthState,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_state(
            &self,
            _t: TenantId,
            _state: &str,
        ) -> Result<Option<rciam_domain::models::federation::FederationAuthState>, DomainError>
        {
            Ok(None)
        }
    }

    fn test_tenant() -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev Tenant".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        }
    }

    fn test_user(tenant_id: TenantId, email: &str, verified: bool) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(),
            tenant_id,
            email: EmailAddress::parse(email).unwrap(),
            email_verified: verified,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("User".into()),
            password_hash: None,
            attributes: Map::new(),
            tags: Default::default(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn test_client(tenant_id: TenantId, mode: ClientOrganizationMode) -> Client {
        let now = Utc::now();
        Client {
            id: ClientId::parse("app-1").unwrap(),
            tenant_id,
            name: "App".into(),
            kind: ClientKind::Public,
            auth_method: ClientAuthMethod::None,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: rciam_domain::values::oauth::ScopeSet::parse_space_delimited("openid")
                .unwrap(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: mode,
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

    fn session_for(tenant_id: TenantId, user_id: UserId) -> Session {
        let now = Utc::now();
        Session {
            id: SessionId::new(),
            tenant_id,
            user_id: Some(user_id),
            federated_identity: None,
            amr: vec!["pwd".into()],
            acr: None,
            factor_auth_times: Default::default(),
            upstream_idp_slug: None,
            upstream_subject: None,
            upstream_sid: None,
            upstream_id_token: None,
            expires_at: now + Duration::hours(1),
            last_activity_at: now,
            revoked_at: None,
            created_at: now,
        }
    }

    #[tokio::test]
    async fn enforces_domain_conflicts_oauth_modes_and_federated_access() {
        let tenant = test_tenant();
        let org_repo = Arc::new(MockOrgRepo::default());
        let user_repo = Arc::new(MockUserRepo::default());
        let fed_repo = Arc::new(MockFedRepo::default());
        let svc = OrganizationService::new(org_repo.clone(), user_repo.clone(), fed_repo.clone());

        let alice = test_user(tenant.id, "alice@acme.test", true);
        let bob = test_user(tenant.id, "bob@other.test", true);
        user_repo.upsert(&alice).await.unwrap();
        user_repo.upsert(&bob).await.unwrap();

        let idp1 = IdentityProvider {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            slug: "acme-okta".into(),
            display_name: "Acme Okta".into(),
            protocol: FederationProtocol::Oidc,
            oidc: Some(OidcIdpConfig {
                issuer_url: "https://idp.acme.test".into(),
                authorization_endpoint: "https://idp.acme.test/auth".into(),
                token_endpoint: "https://idp.acme.test/token".into(),
                jwks_uri: "https://idp.acme.test/jwks".into(),
                end_session_endpoint: None,
                frontchannel_logout_supported: false,
                backchannel_logout_supported: false,
                client_id: "c".into(),
                client_secret: None,
                auth_method:
                    rciam_domain::models::federation::OidcClientAuthMethod::ClientSecretBasic,
                private_key_pem: None,
                private_key_kid: None,
                scopes: "openid".into(),
            }),
            saml: None,
            attribute_mapping: Vec::new(),
            rbac_mapping: Default::default(),
            provisioning_mode: Default::default(),
            email_linking_policy: Default::default(),
            tags: Default::default(),
            enabled: true,
            created_at: Utc::now(),
        };
        let idp2 = IdentityProvider {
            id: Uuid::new_v4(),
            slug: "acme-entra".into(),
            ..idp1.clone()
        };
        fed_repo.upsert_idp(&idp1).await.unwrap();
        fed_repo.upsert_idp(&idp2).await.unwrap();
        org_repo.idp_meta.lock().unwrap().insert(
            idp1.id,
            (idp1.slug.clone(), idp1.display_name.clone(), true),
        );
        org_repo.idp_meta.lock().unwrap().insert(
            idp2.id,
            (idp2.slug.clone(), idp2.display_name.clone(), true),
        );

        let org = svc
            .create_organization(
                &tenant,
                CreateOrganizationInput {
                    slug: "acme".into(),
                    display_name: "Acme Corp".into(),
                    verified_domains: vec!["Acme.TEST".into()],
                    branding_override: None,
                    metadata: Map::new(),
                    enabled: Some(true),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(org.verified_domains, vec!["acme.test"]);

        // Domain conflict rejected
        assert!(
            svc.create_organization(
                &tenant,
                CreateOrganizationInput {
                    slug: "acme-2".into(),
                    display_name: "Acme 2".into(),
                    verified_domains: vec!["acme.test".into()],
                    branding_override: None,
                    metadata: Map::new(),
                    enabled: Some(true),
                },
                None,
            )
            .await
            .is_err()
        );

        // Bind first IdP with auto_redirect; reject second auto_redirect
        svc.bind_idp(&tenant, org.id, idp1.id, true, None)
            .await
            .unwrap();
        assert!(
            svc.bind_idp(&tenant, org.id, idp2.id, true, None)
                .await
                .is_err()
        );

        // OAuth mode enforcement
        assert!(
            svc.resolve_org_for_oauth(
                &tenant,
                &test_client(tenant.id, ClientOrganizationMode::Disabled),
                Some("acme"),
                None,
            )
            .await
            .is_err()
        );
        assert!(
            svc.resolve_org_for_oauth(
                &tenant,
                &test_client(tenant.id, ClientOrganizationMode::Optional),
                None,
                None,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(
            svc.resolve_org_for_oauth(
                &tenant,
                &test_client(tenant.id, ClientOrganizationMode::Required),
                None,
                None,
            )
            .await
            .is_err()
        );
        assert_eq!(
            svc.resolve_org_for_oauth(
                &tenant,
                &test_client(tenant.id, ClientOrganizationMode::Required),
                Some("acme"),
                None,
            )
            .await
            .unwrap()
            .unwrap()
            .id,
            org.id
        );

        // Local member authorization
        svc.add_member(&tenant, org.id, alice.id, &["admin".into()], None)
            .await
            .unwrap();
        assert_eq!(
            svc.authorize_org_access(&tenant, &org, &session_for(tenant.id, alice.id))
                .await
                .unwrap(),
            vec!["admin"]
        );
        assert!(
            svc.authorize_org_access(&tenant, &org, &session_for(tenant.id, bob.id))
                .await
                .is_err()
        );

        // Federated IdP binding check
        let mut fed_attrs = Map::new();
        fed_attrs.insert("org_roles".into(), serde_json::json!(["sso_user"]));
        let fed_session = Session {
            user_id: None,
            federated_identity: Some(Box::new(TransientFederatedUser {
                idp_id: idp1.id,
                idp_slug: idp1.slug.clone(),
                subject: "sub-1".into(),
                principal_id: UserId::new(),
                email: Some("carol@acme.test".into()),
                email_verified: true,
                display_name: Some("Carol".into()),
                attributes: fed_attrs,
                tags: Default::default(),
                upstream_claims: Map::new(),
                groups: Vec::new(),
                mapped_roles: Vec::new(),
            })),
            ..session_for(tenant.id, alice.id)
        };
        assert_eq!(
            svc.authorize_org_access(&tenant, &org, &fed_session)
                .await
                .unwrap(),
            vec!["sso_user"]
        );
    }

    #[tokio::test]
    async fn invitation_lifecycle_enforces_verified_matching_email_and_single_use() {
        let tenant = test_tenant();
        let org_repo = Arc::new(MockOrgRepo::default());
        let user_repo = Arc::new(MockUserRepo::default());
        let fed_repo = Arc::new(MockFedRepo::default());
        let svc = OrganizationService::new(org_repo, user_repo.clone(), fed_repo);

        let org = svc
            .create_organization(
                &tenant,
                CreateOrganizationInput {
                    slug: "acme".into(),
                    display_name: "Acme".into(),
                    verified_domains: vec![],
                    branding_override: None,
                    metadata: Map::new(),
                    enabled: Some(true),
                },
                None,
            )
            .await
            .unwrap();

        let unverified = test_user(tenant.id, "invitee@acme.test", false);
        let wrong_user = test_user(tenant.id, "other@acme.test", true);
        let invitee = test_user(tenant.id, "Invitee@Acme.test", true);
        user_repo.upsert(&unverified).await.unwrap();
        user_repo.upsert(&wrong_user).await.unwrap();
        user_repo.upsert(&invitee).await.unwrap();

        let created = svc
            .create_invitation(
                &tenant,
                org.id,
                CreateInvitationInput {
                    email: "invitee@acme.test".into(),
                    roles: vec!["viewer".into()],
                    ttl_secs: Some(3600),
                    invited_by: Some("admin".into()),
                    send_email: false,
                },
                None,
            )
            .await
            .unwrap();
        assert!(created.token.starts_with("orginv_"));

        assert!(
            svc.accept_invitation(
                &tenant,
                &session_for(tenant.id, unverified.id),
                &created.token
            )
            .await
            .is_err()
        );
        assert!(
            svc.accept_invitation(
                &tenant,
                &session_for(tenant.id, wrong_user.id),
                &created.token
            )
            .await
            .is_err()
        );

        let (_, member) = svc
            .accept_invitation(&tenant, &session_for(tenant.id, invitee.id), &created.token)
            .await
            .unwrap();
        assert_eq!(member.roles, vec!["viewer"]);

        // Replay must fail
        assert!(
            svc.accept_invitation(&tenant, &session_for(tenant.id, invitee.id), &created.token)
                .await
                .is_err()
        );
    }
}
