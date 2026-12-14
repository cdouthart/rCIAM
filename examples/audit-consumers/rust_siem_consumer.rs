//! Example external SIEM consumer using rCIAM's `ValkeyStreamsTransport`
//! and `AuditEventHandler` trait.
//!
//! Run against a live Valkey instance by integrating into a binary crate that
//! depends on `rciam-domain` and `rciam-adapters-outbound`.

use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use rciam_adapters_outbound::ValkeyStreamsTransport;
use rciam_domain::DomainError;
use rciam_domain::models::audit::{AuditEvent, AuditOutcome};
use rciam_domain::ports::audit::{AuditEventHandler, AuditTransportConsumer};

/// Example handler that forwards high-priority security/auth events to a SIEM.
struct SiemWebhookHandler {
    http: reqwest::Client,
    endpoint: String,
}

#[async_trait]
impl AuditEventHandler for SiemWebhookHandler {
    async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError> {
        // Filter or enrich before forwarding; all events arrive in stream order.
        if event.outcome != AuditOutcome::Success {
            tracing::warn!(
                event_id = %event.event_id,
                event_type = %event.event_type,
                request_id = ?event.correlation.request_id,
                "forwarding security/failure audit event to SIEM"
            );
        }

        let resp = self
            .http
            .post(&self.endpoint)
            .json(event)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("SIEM POST failed: {e}")))?;

        if !resp.status().is_success() {
            // Returning Err prevents XACK so Valkey retries via XAUTOCLAIM.
            return Err(DomainError::Internal(format!(
                "SIEM returned HTTP {}",
                resp.status()
            )));
        }

        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let valkey_url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let stream_key =
        std::env::var("AUDIT_STREAM_KEY").unwrap_or_else(|_| "rciam:audit:events".into());
    let siem_endpoint = std::env::var("SIEM_WEBHOOK_URL")
        .unwrap_or_else(|_| "https://siem.example.internal/ingest".into());

    let transport = ValkeyStreamsTransport::connect(&valkey_url, stream_key, 1_000_000).await?;
    let handler = Arc::new(SiemWebhookHandler {
        http: reqwest::Client::new(),
        endpoint: siem_endpoint,
    });

    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal_shutdown.cancel();
    });

    // Separate consumer group from `rciam-audit-log` so SIEM consumption is independent.
    transport
        .run(
            "siem-webhook",
            "siem-worker-1",
            handler,
            Box::pin(shutdown.cancelled_owned()),
        )
        .await?;

    Ok(())
}

