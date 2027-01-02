use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::TagMap;
use crate::models::tenant::SessionPolicy;
use crate::models::user::User;
use crate::values::ids::{ClientId, SessionId, TenantId, UserId};
use crate::values::web::EmailAddress;

/// Ephemeral identity for a federated user scoped strictly to an authenticated session.
/// Never persisted into the local `users` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransientFederatedUser {
    pub idp_id: Uuid,
    pub idp_slug: String,
    pub subject: String,
    /// Deterministic principal identifier (`sub`) derived from `(tenant_id, idp_id, subject)`.
    pub principal_id: UserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub attributes: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "TagMap::is_empty")]
    pub tags: TagMap,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub upstream_claims: serde_json::Map<String, serde_json::Value>,
    /// Tenant group names derived from upstream claims via the IdP `group_claim` /
    /// `group_value_mapping`. Resolved against `group_roles` at token issuance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Tenant-scoped role names derived from the IdP `role_mapping_rules`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mapped_roles: Vec<String>,
}

impl TransientFederatedUser {
    /// Materializes an in-memory `User` view for token contracts, hooks, and UI rendering.
    /// The returned `User` is never persisted to the local `users` table.
    #[must_use]
    pub fn to_transient_user(&self, tenant_id: TenantId) -> Option<User> {
        let email_str = self.email.clone().unwrap_or_else(|| {
            format!(
                "{}@{}.federated.local",
                self.subject
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
                self.idp_slug
            )
        });
        let email = EmailAddress::parse(&email_str).ok().or_else(|| {
            EmailAddress::parse(format!(
                "fed_{}@federated.local",
                self.principal_id.as_uuid().simple()
            ))
            .ok()
        })?;
        let now = Utc::now();
        Some(User {
            id: self.principal_id,
            tenant_id,
            email,
            email_verified: self.email_verified,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: self.display_name.clone(),
            password_hash: None,
            attributes: self.attributes.clone(),
            tags: self.tags.clone(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        })
    }
}

/// Records a relying party client that received tokens under a user's OP session (`sid`),
/// enabling OIDC Back-Channel and Front-Channel Single Logout fan-out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClientParticipant {
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub client_id: ClientId,
    pub subject: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_out_at: Option<DateTime<Utc>>,
}

/// Server-side authenticated user session (referenced by `HttpOnly` cookie).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub tenant_id: TenantId,
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_identity: Option<Box<TransientFederatedUser>>,
    pub amr: Vec<String>,
    #[serde(default)]
    pub acr: Option<String>,
    /// Per-assurance authentication timestamps (e.g. `"aal1"`, `"aal2"`, `"phishing_resistant"`).
    #[serde(default)]
    pub factor_auth_times: BTreeMap<String, DateTime<Utc>>,
    #[serde(default)]
    pub upstream_idp_slug: Option<String>,
    #[serde(default)]
    pub upstream_subject: Option<String>,
    #[serde(default)]
    pub upstream_sid: Option<String>,
    #[serde(default)]
    pub upstream_id_token: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl Session {
    /// Returns the effective principal ID (`user_id` for local users, or deterministic
    /// `principal_id` for transient federated users).
    #[must_use]
    pub fn principal_id(&self) -> Option<UserId> {
        self.user_id
            .or_else(|| self.federated_identity.as_ref().map(|f| f.principal_id))
    }

    /// Returns `true` when this session belongs to a transient federated user.
    #[must_use]
    pub const fn is_federated(&self) -> bool {
        self.federated_identity.is_some()
    }

    /// Returns the idle expiration timestamp if an inactivity timeout is configured.
    #[must_use]
    pub fn idle_expires_at(&self, policy: &SessionPolicy) -> Option<DateTime<Utc>> {
        policy.inactivity_timeout_secs.map(|secs| {
            let secs_i64 = i64::try_from(secs).unwrap_or(i64::MAX / 2);
            self.last_activity_at + Duration::seconds(secs_i64)
        })
    }

    /// Returns `true` if the session has a recorded authentication timestamp for `level`
    /// within `max_age_secs` of `now`.
    #[must_use]
    pub fn has_recent_assurance(&self, level: &str, max_age_secs: u64, now: DateTime<Utc>) -> bool {
        let Some(auth_at) = self.factor_auth_times.get(level) else {
            return false;
        };
        let window = Duration::seconds(i64::try_from(max_age_secs).unwrap_or(i64::MAX / 2));
        *auth_at <= now && now.signed_duration_since(*auth_at) <= window
    }

    /// Returns `true` if the session is active at `now` under `policy`
    /// (not revoked, before absolute `expires_at`, and within `inactivity_timeout_secs`).
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>, policy: &SessionPolicy) -> bool {
        if self.revoked_at.is_some() || self.expires_at <= now {
            return false;
        }
        if let Some(idle_exp) = self.idle_expires_at(policy)
            && idle_exp <= now
        {
            return false;
        }
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn has_recent_assurance_respects_window_and_future_timestamps() {
        let now = Utc::now();
        let mut factor_auth_times = BTreeMap::new();
        factor_auth_times.insert("aal2".into(), now - Duration::seconds(120));
        factor_auth_times.insert("phishing_resistant".into(), now - Duration::seconds(600));
        factor_auth_times.insert("future".into(), now + Duration::seconds(30));

        let session = Session {
            id: SessionId::new(),
            tenant_id: TenantId::new(),
            user_id: Some(UserId::new()),
            federated_identity: None,
            amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
            acr: Some("urn:rciam:aal2".into()),
            factor_auth_times,
            upstream_idp_slug: None,
            upstream_subject: None,
            upstream_sid: None,
            upstream_id_token: None,
            expires_at: now + Duration::hours(1),
            last_activity_at: now,
            revoked_at: None,
            created_at: now,
        };

        assert!(session.has_recent_assurance("aal2", 300, now));
        assert!(!session.has_recent_assurance("phishing_resistant", 300, now));
        assert!(!session.has_recent_assurance("future", 300, now));
        assert!(!session.has_recent_assurance("missing", 300, now));
    }
}
