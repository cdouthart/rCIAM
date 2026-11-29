use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::values::ids::{SessionId, TenantId, UserId};

/// Server-side authenticated user session (referenced by `HttpOnly` cookie).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub amr: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

