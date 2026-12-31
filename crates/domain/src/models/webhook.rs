use std::fmt;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::models::audit::AuditEventType;
use crate::values::ids::TenantId;

pub const DEFAULT_WEBHOOK_MAX_RETRIES: i32 = 5;
pub const MAX_WEBHOOK_MAX_RETRIES: i32 = 20;
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: i32 = 10_000;
pub const MIN_WEBHOOK_TIMEOUT_MS: i32 = 1_000;
pub const MAX_WEBHOOK_TIMEOUT_MS: i32 = 30_000;
pub const MAX_WEBHOOKS_PER_TENANT: usize = 50;
pub const MAX_EVENT_TYPES_PER_WEBHOOK: usize = 100;
pub const MAX_WEBHOOK_NAME_LEN: usize = 128;
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;
pub const MAX_WEBHOOK_SECRET_LEN: usize = 256;
pub const DEFAULT_DELIVERY_PAGE_LIMIT: i64 = 50;
pub const MAX_DELIVERY_PAGE_LIMIT: i64 = 200;

/// Event type used for synthetic webhook connectivity tests (`POST .../test`).
pub const WEBHOOK_TEST_EVENT_TYPE: &str = "Webhook.Test";

/// Tenant-scoped general-purpose event webhook subscription.
#[derive(Clone)]
pub struct WebhookSubscription {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub name: String,
    pub url: String,
    pub signing_secret: SecretString,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub max_retries: i32,
    pub timeout_ms: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for WebhookSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSubscription")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("name", &self.name)
            .field("url", &self.url)
            .field("signing_secret", &"[REDACTED]")
            .field("event_types", &self.event_types)
            .field("enabled", &self.enabled)
            .field("max_retries", &self.max_retries)
            .field("timeout_ms", &self.timeout_ms)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Lifecycle state of an outbound webhook delivery attempt sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryStatus {
    Pending,
    Delivered,
    Retrying,
    DeadLetter,
}

impl WebhookDeliveryStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Retrying => "retrying",
            Self::DeadLetter => "dead_letter",
        }
    }

    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "retrying" => Some(Self::Retrying),
            "dead_letter" => Some(Self::DeadLetter),
            _ => None,
        }
    }
}

impl fmt::Display for WebhookDeliveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persistent delivery record for a single `(subscription_id, event_id)` pair.
///
/// `id` doubles as the stable `X-rCIAM-Delivery-Id` header across retries and dead-letter redrives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub subscription_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: WebhookDeliveryStatus,
    pub attempt_count: i32,
    pub max_retries: i32,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub last_http_status: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Query filter and pagination options for listing webhook deliveries.
#[derive(Debug, Clone, Default)]
pub struct WebhookDeliveryFilter {
    pub status: Option<WebhookDeliveryStatus>,
    pub event_type: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

impl WebhookDeliveryFilter {
    /// Returns the limit clamped to `1..=MAX_DELIVERY_PAGE_LIMIT`.
    #[must_use]
    pub fn effective_limit(&self) -> i64 {
        if self.limit <= 0 {
            DEFAULT_DELIVERY_PAGE_LIMIT
        } else {
            self.limit.min(MAX_DELIVERY_PAGE_LIMIT)
        }
    }

    /// Returns the non-negative offset.
    #[must_use]
    pub fn effective_offset(&self) -> i64 {
        self.offset.max(0)
    }
}

/// Validates and deduplicates event subscription patterns.
///
/// Allowed patterns:
/// - `"*"` (all events)
/// - exact `AuditEventType` wire name (e.g. `"User.Created"`)
/// - `"<Prefix>.*"` where at least one `AuditEventType` starts with `"<Prefix>."`
pub fn validate_event_type_patterns(patterns: &[String]) -> Result<Vec<String>, DomainError> {
    let mut normalized = Vec::with_capacity(patterns.len());
    for raw in patterns {
        let p = raw.trim();
        if p.is_empty() {
            return Err(DomainError::Validation(
                "event_types entries must not be empty".into(),
            ));
        }
        let valid = if p == "*" || AuditEventType::parse_str(p).is_some() {
            true
        } else if let Some(prefix) = p.strip_suffix(".*") {
            let dot_prefix = format!("{prefix}.");
            !prefix.is_empty()
                && AuditEventType::ALL
                    .iter()
                    .any(|ev| ev.as_str().starts_with(&dot_prefix))
        } else {
            false
        };
        if !valid {
            return Err(DomainError::Validation(format!(
                "invalid event type pattern '{p}'"
            )));
        }
        if !normalized.iter().any(|existing: &String| existing == p) {
            normalized.push(p.to_owned());
        }
    }
    if normalized.is_empty() {
        return Err(DomainError::Validation(
            "event_types must contain at least one event pattern".into(),
        ));
    }
    if normalized.len() > MAX_EVENT_TYPES_PER_WEBHOOK {
        return Err(DomainError::Validation(format!(
            "event_types must not exceed {MAX_EVENT_TYPES_PER_WEBHOOK} entries"
        )));
    }
    Ok(normalized)
}

/// Returns `true` when `event_type` matches any pattern in `patterns`.
#[must_use]
pub fn matches_event_types(patterns: &[String], event_type: &str) -> bool {
    patterns.iter().any(|pattern| {
        if pattern == "*" || pattern == event_type {
            return true;
        }
        if let Some(prefix) = pattern.strip_suffix(".*") {
            let Some((ev_prefix, _)) = event_type.split_once('.') else {
                return false;
            };
            return ev_prefix == prefix;
        }
        false
    })
}

/// Validates a human-readable webhook subscription name.
pub fn validate_webhook_name(name: &str) -> Result<String, DomainError> {
    let trimmed = name.trim();
    if trimmed.chars().count() > MAX_WEBHOOK_NAME_LEN {
        return Err(DomainError::Validation(format!(
            "webhook name must not exceed {MAX_WEBHOOK_NAME_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DomainError::Validation(
            "webhook name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates `max_retries` bounds (`0..=20`).
pub fn validate_webhook_max_retries(value: i32) -> Result<i32, DomainError> {
    if !(0..=MAX_WEBHOOK_MAX_RETRIES).contains(&value) {
        return Err(DomainError::Validation(format!(
            "max_retries must be between 0 and {MAX_WEBHOOK_MAX_RETRIES}"
        )));
    }
    Ok(value)
}

/// Validates per-request delivery `timeout_ms` bounds (`1000..=30000`).
pub fn validate_webhook_timeout_ms(value: i32) -> Result<i32, DomainError> {
    if !(MIN_WEBHOOK_TIMEOUT_MS..=MAX_WEBHOOK_TIMEOUT_MS).contains(&value) {
        return Err(DomainError::Validation(format!(
            "timeout_ms must be between {MIN_WEBHOOK_TIMEOUT_MS} and {MAX_WEBHOOK_TIMEOUT_MS}"
        )));
    }
    Ok(value)
}

/// Validates an explicit caller-supplied webhook HMAC signing secret.
pub fn validate_webhook_signing_secret(secret: &str) -> Result<String, DomainError> {
    let trimmed = secret.trim();
    let char_count = trimmed.chars().count();
    if !(MIN_WEBHOOK_SECRET_LEN..=MAX_WEBHOOK_SECRET_LEN).contains(&char_count) {
        return Err(DomainError::Validation(format!(
            "signing_secret must be between {MIN_WEBHOOK_SECRET_LEN} and {MAX_WEBHOOK_SECRET_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DomainError::Validation(
            "signing_secret must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn event_type_pattern_validation_and_dedup() {
        let valid = validate_event_type_patterns(&[
            " User.Created ".into(),
            "User.Created".into(),
            "Login.*".into(),
            "*".into(),
        ])
        .unwrap();
        assert_eq!(valid, vec!["User.Created", "Login.*", "*"]);

        assert!(validate_event_type_patterns(&[]).is_err());
        assert!(validate_event_type_patterns(&["   ".into()]).is_err());
        assert!(validate_event_type_patterns(&["Bogus.Event".into()]).is_err());
        assert!(validate_event_type_patterns(&["Bogus.*".into()]).is_err());
        assert!(validate_event_type_patterns(&[".*".into()]).is_err());
    }

    #[test]
    fn matches_event_types_handles_exact_prefix_and_star() {
        let patterns = vec!["User.*".into(), "Login.Success".into()];
        assert!(matches_event_types(&patterns, "User.Created"));
        assert!(matches_event_types(&patterns, "User.Deleted"));
        assert!(matches_event_types(&patterns, "Login.Success"));
        assert!(!matches_event_types(&patterns, "Login.Failure"));
        assert!(!matches_event_types(&patterns, "UserStore.Created"));
        assert!(!matches_event_types(&patterns, "User"));

        assert!(matches_event_types(&["*".into()], "Anything.Happened"));
    }

    #[test]
    fn webhook_bounds_and_debug_redaction() {
        assert!(validate_webhook_max_retries(0).is_ok());
        assert!(validate_webhook_max_retries(20).is_ok());
        assert!(validate_webhook_max_retries(-1).is_err());
        assert!(validate_webhook_max_retries(21).is_err());

        assert!(validate_webhook_timeout_ms(1_000).is_ok());
        assert!(validate_webhook_timeout_ms(30_000).is_ok());
        assert!(validate_webhook_timeout_ms(999).is_err());
        assert!(validate_webhook_timeout_ms(30_001).is_err());

        assert!(validate_webhook_signing_secret("short").is_err());
        assert!(validate_webhook_signing_secret("whsec_0123456789abcdef").is_ok());

        // Multi-byte UTF-8 characters are counted by scalar value, not byte length.
        let multibyte_ok = "é".repeat(MAX_WEBHOOK_NAME_LEN);
        assert!(validate_webhook_name(&multibyte_ok).is_ok());
        let multibyte_too_long = "é".repeat(MAX_WEBHOOK_NAME_LEN + 1);
        assert!(validate_webhook_name(&multibyte_too_long).is_err());

        let sub = WebhookSubscription {
            id: Uuid::nil(),
            tenant_id: TenantId::from_uuid(Uuid::nil()),
            name: "test".into(),
            url: "https://example.com/hook".into(),
            signing_secret: SecretString::from("super_secret_webhook_key_12345"),
            event_types: vec!["User.*".into()],
            enabled: true,
            max_retries: 5,
            timeout_ms: 10_000,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let dbg = format!("{sub:?}");
        assert!(!dbg.contains("super_secret_webhook_key_12345"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
