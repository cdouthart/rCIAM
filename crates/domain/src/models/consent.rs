use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::values::ids::{ClientId, TenantId, UserId};
use crate::values::oauth::ScopeSet;

/// User decision on an interactive OAuth consent prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentDecision {
    Approved,
    Denied,
}

impl ConsentDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            _ => Err(DomainError::Internal(format!(
                "invalid consent decision: {raw}"
            ))),
        }
    }
}

/// Persisted record of a user's scope consent decision for a specific client.
#[derive(Debug, Clone)]
pub struct UserConsent {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub client_id: ClientId,
    pub granted_scopes: ScopeSet,
    pub granted_resources: Vec<String>,
    pub decision: ConsentDecision,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
