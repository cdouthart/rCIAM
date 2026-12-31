use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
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

/// Returns `true` if `ip` is a loopback, private, link-local, unspecified, broadcast, or multicast address.
#[must_use]
pub fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_broadcast()
                        || v4.is_multicast()
                })
        }
    }
}

/// Validates a client secret rotation webhook URL with strict SSRF protection
/// (requires `https://` and blocks loopback, private, link-local, unspecified,
/// multicast, and internal hostnames).
pub fn validate_webhook_url(value: &str) -> Result<(), String> {
    validate_webhook_url_with_options(value, false)
}

/// Validates a client secret rotation webhook URL.
///
/// When `allow_localhost` is `false` (the default), only public `https://` hosts
/// are permitted. When `allow_localhost` is `true` (for local development / tests),
/// `http://localhost`, `http://127.0.0.1`, and `https://localhost`/`https://127.0.0.1`
/// are also allowed.
pub fn validate_webhook_url_with_options(value: &str, allow_localhost: bool) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("webhook_url must not be empty or whitespace".into());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "webhook_url must be a valid https:// URL".to_owned())?;
    let host = parsed
        .host()
        .ok_or_else(|| "webhook_url must include a host".to_owned())?;

    let is_localhost_host = match &host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };

    match parsed.scheme() {
        "https" => {}
        "http" if allow_localhost && is_localhost_host => return Ok(()),
        "http" if allow_localhost => {
            return Err("webhook_url only allows http:// for localhost or 127.0.0.1".into());
        }
        scheme => return Err(format!("webhook_url has disallowed URL scheme '{scheme}'")),
    }

    if allow_localhost && is_localhost_host {
        return Ok(());
    }

    match host {
        url::Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(format!(
                    "webhook_url host '{domain}' is blocked by private network SSRF policy"
                ));
            }
            if let Ok(ip) = lower.parse::<std::net::IpAddr>()
                && is_non_public_ip(ip)
            {
                return Err(format!(
                    "webhook_url IP '{ip}' is blocked by private network SSRF policy"
                ));
            }
            Ok(())
        }
        url::Host::Ipv4(ip) => {
            if is_non_public_ip(std::net::IpAddr::V4(ip)) {
                return Err(format!(
                    "webhook_url IP '{ip}' is blocked by private network SSRF policy"
                ));
            }
            Ok(())
        }
        url::Host::Ipv6(ip) => {
            if is_non_public_ip(std::net::IpAddr::V6(ip)) {
                return Err(format!(
                    "webhook_url IP '{ip}' is blocked by private network SSRF policy"
                ));
            }
            Ok(())
        }
    }
}

/// Validates an OIDC Back-Channel or Front-Channel logout URI.
///
/// Requires `https://` with a host (or `http://localhost` / `http://127.0.0.1` for local dev),
/// and forbids URL fragments per OIDC Back-Channel / Front-Channel Logout 1.0.
/// Outbound SSRF protection for back-channel dispatch is enforced at request time.
pub fn validate_logout_uri(field: &str, value: &str) -> Result<String, DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Validation(format!(
            "{field} must not be empty or whitespace"
        )));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| DomainError::Validation(format!("invalid {field}: {e}")))?;
    if parsed.fragment().is_some() {
        return Err(DomainError::Validation(format!(
            "{field} must not contain a fragment"
        )));
    }
    let Some(host) = parsed.host() else {
        return Err(DomainError::Validation(format!(
            "{field} must include a host"
        )));
    };
    let is_localhost = match &host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    match parsed.scheme() {
        "https" => Ok(parsed.into()),
        "http" if is_localhost => Ok(parsed.into()),
        scheme => Err(DomainError::Validation(format!(
            "{field} has disallowed URL scheme '{scheme}'; use https:// (or http://localhost for development)"
        ))),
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

/// Per-client B2B organization requirement for OAuth 2.0 / OIDC authorization flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClientOrganizationMode {
    /// Organizations are disabled; passing `organization` is rejected.
    #[default]
    Disabled,
    /// Organizations are optional; when supplied, membership/IdP binding is enforced.
    Optional,
    /// An active organization is required before issuing tokens.
    Required,
}

impl ClientOrganizationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            other => Err(DomainError::Validation(format!(
                "invalid organization_mode '{other}': expected disabled, optional, or required"
            ))),
        }
    }
}

impl fmt::Display for ClientOrganizationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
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
    pub post_logout_redirect_uris: Vec<RedirectUri>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: bool,
    pub allowed_grants: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub resource_policy: ClientResourcePolicy,
    pub consent_required: bool,
    pub dpop_bound_access_tokens: bool,
    pub enabled: bool,
    pub obo_policy: ClientOboPolicy,
    pub token_contract: Option<ContractRef>,
    pub auth_flow_slug: Option<String>,
    pub organization_mode: ClientOrganizationMode,
    pub software_id: Option<String>,
    /// Admin email address notified before and after `client_secret` rotations.
    pub admin_email: Option<String>,
    /// Per-client rotation policy override (`None` inherits the tenant policy).
    pub secret_rotation_policy: Option<ClientSecretRotationPolicy>,
    /// Optional webhook URL invoked when `client_secret` is rotated.
    pub secret_rotation_webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for rotation webhook deliveries.
    pub secret_rotation_webhook_secret: Option<SecretString>,
    /// Previous `client_secret` hash retained temporarily during a rotation grace period.
    pub previous_secret_hash: Option<SecretString>,
    /// Expiry timestamp for `previous_secret_hash` during a rotation grace period.
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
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
