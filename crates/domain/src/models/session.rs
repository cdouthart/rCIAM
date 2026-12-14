use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::models::tenant::SessionPolicy;
use crate::values::ids::{SessionId, TenantId, UserId};

/// Server-side authenticated user session (referenced by `HttpOnly` cookie).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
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
