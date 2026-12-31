use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::Serialize;
use uuid::Uuid;

use crate::error::DomainError;

/// JSON payload delivered via HTTP POST to a registered webhook when a `client_secret` is rotated.
#[derive(Clone, Serialize)]
pub struct ClientSecretWebhookPayload {
    pub event: String,
    pub tenant_id: String,
    pub tenant_slug: String,
    pub client_id: String,
    pub client_name: String,
    pub client_secret: String,
    pub policy: String,
    pub trigger: String,
    pub rotated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_rotation_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for ClientSecretWebhookPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSecretWebhookPayload")
            .field("event", &self.event)
            .field("tenant_id", &self.tenant_id)
            .field("tenant_slug", &self.tenant_slug)
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("client_secret", &"[REDACTED]")
            .field("policy", &self.policy)
            .field("trigger", &self.trigger)
            .field("rotated_at", &self.rotated_at)
            .field(
                "previous_secret_expires_at",
                &self.previous_secret_expires_at,
            )
            .field("next_rotation_at", &self.next_rotation_at)
            .finish()
    }
}

/// Outbound port for dispatching `client_secret` rotation webhooks.
#[async_trait]
pub trait ClientSecretWebhookDispatcher: Send + Sync {
    async fn dispatch(
        &self,
        webhook_url: &str,
        signing_secret: Option<&SecretString>,
        payload: &ClientSecretWebhookPayload,
    ) -> Result<(), DomainError>;
}

/// Outbound port for dispatching OIDC Back-Channel Logout 1.0 `logout_token` JWTs.
#[async_trait]
pub trait BackchannelLogoutDispatcher: Send + Sync {
    async fn dispatch_logout_token(
        &self,
        backchannel_logout_uri: &str,
        logout_token: &str,
    ) -> Result<(), DomainError>;
}

/// Outcome of a single general-purpose event webhook HTTP delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventWebhookDeliveryOutcome {
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

impl EventWebhookDeliveryOutcome {
    /// Returns `true` when the remote endpoint acknowledged delivery with HTTP `2xx`.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.error.is_none() && self.http_status.is_some_and(|s| (200..300).contains(&s))
    }
}

/// Outbound port for delivering signed general-purpose event webhooks.
#[async_trait]
pub trait EventWebhookDispatcher: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn deliver(
        &self,
        url: &str,
        signing_secret: &SecretString,
        delivery_id: Uuid,
        event_type: &str,
        payload: &serde_json::Value,
        timeout: Duration,
    ) -> EventWebhookDeliveryOutcome;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_payload_debug_redacts_client_secret() {
        let payload = ClientSecretWebhookPayload {
            event: "client.secret_rotated".into(),
            tenant_id: "t1".into(),
            tenant_slug: "dev".into(),
            client_id: "c1".into(),
            client_name: "App".into(),
            client_secret: "plain_webhook_secret_123".into(),
            policy: "auto".into(),
            trigger: "scheduled".into(),
            rotated_at: Utc::now(),
            previous_secret_expires_at: None,
            next_rotation_at: None,
        };
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("plain_webhook_secret_123"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
