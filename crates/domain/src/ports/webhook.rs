use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::Serialize;

use crate::error::DomainError;

/// JSON payload delivered via HTTP POST to a registered webhook when a `client_secret` is rotated.
#[derive(Debug, Clone, Serialize)]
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
