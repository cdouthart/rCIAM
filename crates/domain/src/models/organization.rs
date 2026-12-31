use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::models::tenant::OrganizationBrandingOverride;
use crate::values::ids::{OrganizationId, TenantId, UserId};

/// Maximum number of organizations allowed per tenant.
pub const MAX_ORGS_PER_TENANT: usize = 500;
/// Maximum number of verified email domains per organization.
pub const MAX_VERIFIED_DOMAINS_PER_ORG: usize = 50;
/// Maximum number of roles per organization member or invitation.
pub const MAX_ROLES_PER_MEMBER: usize = 50;
/// Default invitation lifetime (7 days).
pub const DEFAULT_INVITATION_TTL_SECS: i64 = 604_800;
/// Minimum invitation lifetime (5 minutes).
pub const MIN_INVITATION_TTL_SECS: i64 = 300;
/// Maximum invitation lifetime (30 days).
pub const MAX_INVITATION_TTL_SECS: i64 = 2_592_000;

/// B2B organization scoped to a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: OrganizationId,
    pub tenant_id: TenantId,
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub verified_domains: Vec<String>,
    #[serde(default)]
    pub branding_override: Option<OrganizationBrandingOverride>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const fn default_true() -> bool {
    true
}

/// Organization membership record linking a local user to an organization with optional org roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationMember {
    pub tenant_id: TenantId,
    pub organization_id: OrganizationId,
    pub user_id: UserId,
    #[serde(default)]
    pub roles: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Enriched organization membership view including user email and display name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationMemberDetail {
    pub organization_id: OrganizationId,
    pub user_id: UserId,
    pub email: String,
    pub display_name: Option<String>,
    pub roles: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Binding between an organization and a tenant Identity Provider for HRD and SSO gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationIdpBinding {
    pub tenant_id: TenantId,
    pub organization_id: OrganizationId,
    pub idp_id: Uuid,
    pub idp_slug: String,
    pub idp_display_name: String,
    pub idp_enabled: bool,
    pub auto_redirect: bool,
    pub created_at: DateTime<Utc>,
}

/// Pending, accepted, expired, or revoked invitation to join an organization.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationInvitation {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub organization_id: OrganizationId,
    pub email: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub invited_by: Option<String>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub accepted_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for OrganizationInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrganizationInvitation")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("organization_id", &self.organization_id)
            .field("email", &self.email)
            .field("token_hash", &"[REDACTED]")
            .field("roles", &self.roles)
            .field("invited_by", &self.invited_by)
            .field("expires_at", &self.expires_at)
            .field("accepted_at", &self.accepted_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl OrganizationInvitation {
    /// Returns `true` if the invitation has not been accepted, revoked, or expired at `now`.
    #[must_use]
    pub fn is_pending_at(&self, now: DateTime<Utc>) -> bool {
        self.accepted_at.is_none() && self.revoked_at.is_none() && self.expires_at > now
    }

    /// Computes a human-readable status label at `now`.
    #[must_use]
    pub fn status_at(&self, now: DateTime<Utc>) -> &'static str {
        if self.accepted_at.is_some() {
            "accepted"
        } else if self.revoked_at.is_some() {
            "revoked"
        } else if self.expires_at <= now {
            "expired"
        } else {
            "pending"
        }
    }
}

/// Validates and normalizes an organization slug.
///
/// Must be 2..=64 characters of lowercase ASCII alphanumeric or `-`, start and end
/// with an alphanumeric character, and must not parse as a UUID (so slug vs ID
/// resolution remains unambiguous).
pub fn validate_org_slug(raw: &str) -> Result<String, DomainError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.len() < 2 || slug.len() > 64 {
        return Err(DomainError::Validation(
            "organization slug must be between 2 and 64 characters".into(),
        ));
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(DomainError::Validation(
            "organization slug must start and end with an ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(DomainError::Validation(
            "organization slug may only contain lowercase ASCII letters, digits, and '-'".into(),
        ));
    }
    if Uuid::parse_str(&slug).is_ok() {
        return Err(DomainError::Validation(
            "organization slug must not be a UUID".into(),
        ));
    }
    Ok(slug)
}

/// Validates, lowercases, and deduplicates verified email domains for an organization.
pub fn normalize_and_validate_domains(raw_domains: &[String]) -> Result<Vec<String>, DomainError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in raw_domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if domain.len() > 253 {
            return Err(DomainError::Validation(format!(
                "domain '{domain}' exceeds maximum length of 253 characters"
            )));
        }
        if domain.contains('@')
            || domain.contains('/')
            || domain.contains(':')
            || domain.contains('*')
            || domain.chars().any(char::is_whitespace)
            || !domain.contains('.')
        {
            return Err(DomainError::Validation(format!(
                "invalid verified domain '{domain}': must be a plain DNS domain name (e.g. 'acme.com')"
            )));
        }
        for label in domain.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(DomainError::Validation(format!(
                    "invalid DNS label '{label}' in verified domain '{domain}'"
                )));
            }
        }
        if seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
    if out.len() > MAX_VERIFIED_DOMAINS_PER_ORG {
        return Err(DomainError::Validation(format!(
            "an organization may have at most {MAX_VERIFIED_DOMAINS_PER_ORG} verified domains"
        )));
    }
    Ok(out)
}

/// Validates, trims, and deduplicates organization member/invitation roles.
pub fn normalize_and_validate_roles(raw_roles: &[String]) -> Result<Vec<String>, DomainError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in raw_roles {
        let role = raw.trim().to_owned();
        if role.is_empty() {
            continue;
        }
        if role.len() > 64 {
            return Err(DomainError::Validation(format!(
                "organization role '{role}' exceeds maximum length of 64 characters"
            )));
        }
        if !role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(DomainError::Validation(format!(
                "invalid organization role '{role}': only ASCII alphanumeric, '.', '_', ':', and '-' are allowed"
            )));
        }
        if seen.insert(role.clone()) {
            out.push(role);
        }
    }
    if out.len() > MAX_ROLES_PER_MEMBER {
        return Err(DomainError::Validation(format!(
            "at most {MAX_ROLES_PER_MEMBER} roles may be assigned per organization member"
        )));
    }
    Ok(out)
}

/// Extracts and lowercases the domain portion of an email address (`alice@Acme.COM` -> `acme.com`).
#[must_use]
pub fn extract_email_domain(identifier: &str) -> Option<String> {
    let trimmed = identifier.trim();
    let (_, domain) = trimmed.rsplit_once('@')?;
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || !normalized.contains('.') || normalized.contains('@') {
        return None;
    }
    Some(normalized)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validates_org_slugs() {
        assert_eq!(validate_org_slug("Acme-Corp").unwrap(), "acme-corp");
        assert_eq!(validate_org_slug("ab").unwrap(), "ab");
        assert!(validate_org_slug("a").is_err());
        assert!(validate_org_slug("-acme").is_err());
        assert!(validate_org_slug("acme-").is_err());
        assert!(validate_org_slug("acme_corp").is_err());
        assert!(validate_org_slug("550e8400-e29b-41d4-a716-446655440000").is_err());
    }

    #[test]
    fn normalizes_and_validates_domains() {
        let domains = normalize_and_validate_domains(&[
            " Acme.COM ".into(),
            "acme.com.".into(),
            "sub.acme.test".into(),
            String::new(),
        ])
        .unwrap();
        assert_eq!(domains, vec!["acme.com", "sub.acme.test"]);
        assert!(normalize_and_validate_domains(&["*.acme.com".into()]).is_err());
        assert!(normalize_and_validate_domains(&["https://acme.com".into()]).is_err());
        assert!(normalize_and_validate_domains(&["localhost".into()]).is_err());
        assert!(normalize_and_validate_domains(&["bad@acme.com".into()]).is_err());
    }

    #[test]
    fn normalizes_and_validates_roles() {
        let roles = normalize_and_validate_roles(&[
            "org_admin".into(),
            " billing:read ".into(),
            "org_admin".into(),
        ])
        .unwrap();
        assert_eq!(roles, vec!["org_admin", "billing:read"]);
        assert!(normalize_and_validate_roles(&["invalid role".into()]).is_err());
    }

    #[test]
    fn extracts_email_domain() {
        assert_eq!(
            extract_email_domain("Alice@Acme.COM"),
            Some("acme.com".into())
        );
        assert_eq!(
            extract_email_domain("user@hrd-corp.test."),
            Some("hrd-corp.test".into())
        );
        assert_eq!(extract_email_domain("alice"), None);
        assert_eq!(extract_email_domain("alice@localhost"), None);
    }

    #[test]
    fn invitation_debug_redacts_token_hash() {
        let now = Utc::now();
        let inv = OrganizationInvitation {
            id: Uuid::nil(),
            tenant_id: TenantId::new(),
            organization_id: OrganizationId::new(),
            email: "alice@acme.com".into(),
            token_hash: "super-secret-hash".into(),
            roles: vec!["member".into()],
            invited_by: Some("admin".into()),
            expires_at: now + chrono::Duration::hours(1),
            accepted_at: None,
            revoked_at: None,
            created_at: now,
        };
        let dbg = format!("{inv:?}");
        assert!(!dbg.contains("super-secret-hash"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(inv.is_pending_at(now));
        assert_eq!(inv.status_at(now), "pending");
    }
}
