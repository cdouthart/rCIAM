use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::models::TagMap;
use crate::values::ids::{GroupId, TenantId, UserId};
use crate::values::web::EmailAddress;

/// Tenant-scoped local identity.
#[derive(Debug, Clone)]
pub struct User {
    pub id: UserId,
    pub tenant_id: TenantId,
    pub email: EmailAddress,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub password_hash: Option<SecretString>,
    pub attributes: serde_json::Map<String, serde_json::Value>,
    pub tags: TagMap,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Tenant-scoped user group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub tenant_id: TenantId,
    pub name: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
}

