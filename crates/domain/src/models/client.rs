use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::models::resource::ClientResourcePolicy;
use crate::models::token_contract::ContractRef;
use crate::values::ids::{ClientId, GroupId, TenantId, UserId};
use crate::values::oauth::{GrantType, ScopeSet};
use crate::values::web::RedirectUri;

/// Supported `client_secret` automatic rotation policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ClientSecretRotationPolicy {
    /// Secrets are only rotated manually.
    #[default]
    #[serde(rename = "manual")]
    Manual,
    /// Rotate automatically every 30 days.
    #[serde(rename = "30_days")]
    Days30,
    /// Rotate automatically every 60 days.
    #[serde(rename = "60_days")]
    Days60,
    /// Rotate automatically every 90 days.
    #[serde(rename = "90_days")]
    Days90,
    /// Rotate automatically every 180 days.
    #[serde(rename = "180_days")]
    Days180,
    /// Rotate automatically every 365 days.
    #[serde(rename = "365_days")]
    Days365,
}

impl ClientSecretRotationPolicy {
    /// Number of days between automatic rotations, or `None` for [`Self::Manual`].
    #[must_use]
    pub const fn days(self) -> Option<i64> {
        match self {
            Self::Manual => None,
            Self::Days30 => Some(30),
            Self::Days60 => Some(60),
            Self::Days90 => Some(90),
            Self::Days180 => Some(180),
            Self::Days365 => Some(365),
        }
    }

    /// Canonical wire string for this policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Days30 => "30_days",
            Self::Days60 => "60_days",
            Self::Days90 => "90_days",
            Self::Days180 => "180_days",
            Self::Days365 => "365_days",
        }
    }

    /// Computes the next rotation timestamp given the base timestamp (`rotated_at` or `created_at`).
    #[must_use]
    pub fn next_rotation_from(self, base: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.days().map(|days| base + Duration::days(days))
    }
}

impl fmt::Display for ClientSecretRotationPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validates a client secret rotation webhook URL (requires `https://`, or `http://localhost` / `http://127.0.0.1`).
pub fn validate_webhook_url(value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("webhook_url must not be empty or whitespace".into());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        "webhook_url must be a valid https:// URL or http://localhost URL".to_owned()
    })?;
    match parsed.scheme() {
        "https" if parsed.has_host() => Ok(()),
        "http" => match parsed.host() {
            Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case("localhost") => Ok(()),
            Some(url::Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST => Ok(()),
            _ => Err("webhook_url only allows http:// for localhost or 127.0.0.1".into()),
        },
        scheme => Err(format!("webhook_url has disallowed URL scheme '{scheme}'")),
    }
}

/// OAuth 2.0 client classification (RFC 6749 Section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Public,
    Confidential,
}

/// Supported client authentication methods at `/oauth/token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// Per-client guardrails for RFC 8693 Token Exchange / agentic On-Behalf-Of (OBO).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientOboPolicy {
    #[serde(default)]
    pub allow_impersonation: Option<bool>,
    #[serde(default)]
    pub require_actor_token: Option<bool>,
    #[serde(default)]
    pub allowed_subject_clients: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

/// Tenant-scoped OAuth 2.0 / OIDC client registration.
#[derive(Debug, Clone)]
pub struct Client {
    pub id: ClientId,
    pub tenant_id: TenantId,
    pub name: String,
    pub kind: ClientKind,
    pub auth_method: ClientAuthMethod,
    pub secret_hash: Option<SecretString>,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    pub redirect_uris: Vec<RedirectUri>,
    pub allowed_grants: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub resource_policy: ClientResourcePolicy,
    pub consent_required: bool,
    pub dpop_bound_access_tokens: bool,
    pub enabled: bool,
    pub obo_policy: ClientOboPolicy,
    pub token_contract: Option<ContractRef>,
    pub auth_flow_slug: Option<String>,
    pub software_id: Option<String>,
    /// Admin email address notified before and after `client_secret` rotations.
    pub admin_email: Option<String>,
    /// Per-client rotation policy override (`None` inherits the tenant policy).
    pub secret_rotation_policy: Option<ClientSecretRotationPolicy>,
    /// Optional webhook URL invoked when `client_secret` is rotated.
    pub secret_rotation_webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for rotation webhook deliveries.
    pub secret_rotation_webhook_secret: Option<SecretString>,
    /// Timestamp when the current `client_secret` was created or last rotated.
    pub client_secret_rotated_at: Option<DateTime<Utc>>,
    pub client_secret_expires_at: Option<DateTime<Utc>>,
    /// Timestamp when the 7-day upcoming rotation email notification was sent for the current cycle.
    pub client_secret_rotation_notified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Client {
    /// Returns `true` if this client allows any interactive user-based grant type
    /// (`authorization_code` or `device_code`).
    #[must_use]
    pub fn supports_user_assignments(&self) -> bool {
        self.allowed_grants
            .iter()
            .any(GrantType::supports_user_assignments)
    }
}

/// Local user and group assignments restricting login access to a client.
///
/// When both `user_ids` and `group_ids` are empty, access is unrestricted.
/// When either is non-empty, only the listed local users (or local users belonging
/// to any listed group) may complete a login flow for the client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAssignments {
    pub user_ids: Vec<UserId>,
    pub group_ids: Vec<GroupId>,
}

impl ClientAssignments {
    /// Returns `true` if at least one local user or group is assigned.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        !self.user_ids.is_empty() || !self.group_ids.is_empty()
    }
}
