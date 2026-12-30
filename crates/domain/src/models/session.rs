use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::TagMap;
use crate::models::tenant::SessionPolicy;
use crate::models::user::User;
use crate::values::ids::{SessionId, TenantId, UserId};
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
            created_at: now,
            updated_at: now,
        })
    }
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
