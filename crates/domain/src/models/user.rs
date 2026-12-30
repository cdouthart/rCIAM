use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::TagMap;
use crate::values::ids::{GroupId, TenantId, UserId};
use crate::values::web::EmailAddress;

/// Outcome of atomically recording a failed password login attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedLoginResult {
    pub failed_login_attempts: u32,
    pub locked_until: Option<DateTime<Utc>>,
    pub newly_locked: bool,
}

/// Tenant-scoped local or store-linked identity.
#[derive(Debug, Clone)]
pub struct User {
    pub id: UserId,
    pub tenant_id: TenantId,
    pub email: EmailAddress,
    pub email_verified: bool,
    pub username: Option<String>,
    pub user_store_id: Option<Uuid>,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<SecretString>,
    pub attributes: serde_json::Map<String, serde_json::Value>,
    pub tags: TagMap,
    pub enabled: bool,
    pub failed_login_attempts: u32,
    pub last_failed_login_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl User {
    /// Returns `true` when the user account is actively locked at `now`.
    #[must_use]
    pub fn is_locked_at(&self, now: DateTime<Utc>) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }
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

/// Single-use email verification token issued during user self-registration.
#[derive(Debug, Clone)]
pub struct EmailVerificationToken {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub email: EmailAddress,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Single-use password reset token issued for local or writable external user stores.
#[derive(Debug, Clone)]
pub struct PasswordResetToken {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Single-use hashed MFA recovery code belonging to a user.
#[derive(Debug, Clone)]
pub struct MfaRecoveryCode {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub code_hash: String,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Standard OpenID Connect Core 1.0 `profile` scope claim keys stored in `User.attributes`.
pub const OIDC_PROFILE_ATTRIBUTE_KEYS: &[&str] = &[
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
];

/// Populates standard OIDC `profile` claims from a `User` into a JSON claims object.
pub fn populate_oidc_profile_claims(
    user: &User,
    target: &mut serde_json::Map<String, serde_json::Value>,
) {
    if let Some(name) = &user.display_name {
        target.insert("name".into(), serde_json::Value::String(name.clone()));
    }
    for key in OIDC_PROFILE_ATTRIBUTE_KEYS {
        if let Some(val) = user.attributes.get(*key)
            && !val.is_null()
        {
            target.insert((*key).to_owned(), val.clone());
        }
    }
    target.insert(
        "updated_at".into(),
        serde_json::Value::Number(user.updated_at.timestamp().into()),
    );
}
