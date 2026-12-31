use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::values::ids::{ClientId, OrganizationId, SessionId, TenantId, UserId};
use crate::values::oauth::{PkceChallenge, ScopeSet};
use crate::values::web::RedirectUri;

/// Single-use OAuth 2.0 authorization code (stored hashed).
#[derive(Debug, Clone)]
pub struct AuthorizationCode {
    pub code_hash: String,
    pub tenant_id: TenantId,
    pub client_id: ClientId,
    pub user_id: Option<UserId>,
    pub session_id: Option<SessionId>,
    pub organization_id: Option<OrganizationId>,
    pub redirect_uri: RedirectUri,
    pub scope: ScopeSet,
    pub code_challenge: Option<PkceChallenge>,
    pub nonce: Option<String>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Rotating refresh token with `family_id` for replay detection and family revocation.
#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub family_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub token_hash: String,
    pub tenant_id: TenantId,
    pub client_id: ClientId,
    pub user_id: Option<UserId>,
    pub session_id: Option<SessionId>,
    pub organization_id: Option<OrganizationId>,
    pub scope: ScopeSet,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Lifecycle state of an RFC 8628 device authorization code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCodeStatus {
    Pending,
    Approved,
    Denied,
}

impl DeviceCodeStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }
}

/// RFC 8628 device authorization record.
#[derive(Debug, Clone)]
pub struct DeviceCodeRecord {
    pub id: Uuid,
    pub device_code_hash: String,
    pub user_code: String,
    pub tenant_id: TenantId,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    pub resources: Vec<String>,
    pub status: DeviceCodeStatus,
    pub user_id: Option<UserId>,
    pub session_id: Option<SessionId>,
    pub expires_at: DateTime<Utc>,
    pub last_polled_at: Option<DateTime<Utc>>,
    /// Set when an approved device code has been redeemed for tokens (single use).
    pub consumed_at: Option<DateTime<Utc>>,
    pub interval_secs: u64,
    pub created_at: DateTime<Utc>,
}

/// Verified claims extracted from an RFC 9449 DPoP proof JWT (`typ: dpop+jwt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProofClaims {
    pub jkt: String,
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub ath: Option<String>,
    pub nonce: Option<String>,
}

/// Single-use RFC 9126 Pushed Authorization Request (PAR) record (stored hashed).
#[derive(Debug, Clone)]
pub struct PushedAuthorizationRequest {
    pub request_uri_hash: String,
    pub tenant_id: TenantId,
    pub client_id: ClientId,
    pub organization_id: Option<OrganizationId>,
    pub redirect_uri: RedirectUri,
    pub scope: ScopeSet,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<PkceChallenge>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub prompt: Option<String>,
    pub extra_params: std::collections::BTreeMap<String, String>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}
