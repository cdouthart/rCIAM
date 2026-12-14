use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::DomainError;
use crate::models::audit::{AuditEvent, AuditEventDraft};

/// Boxed future that resolves when a consumer should begin graceful shutdown.
pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Application-facing, non-blocking audit event publisher port.
///
/// Implementations must never block the caller on network or broker I/O.
pub trait AuditPublisher: Send + Sync {
    /// Enqueues an audit event draft for asynchronous stamping and publication.
    fn publish(&self, event: AuditEventDraft);
}

/// Transport-facing outbound port for publishing ordered batches of stamped audit events.
#[async_trait]
pub trait AuditTransportPublisher: Send + Sync {
    /// Publishes a batch of events in exact slice order.
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError>;

    /// Verifies that the underlying audit transport is reachable and healthy.
    async fn health_check(&self) -> Result<(), DomainError>;
}

/// Inbound handler invoked by an `AuditTransportConsumer` for each delivered event.
#[async_trait]
pub trait AuditEventHandler: Send + Sync {
    /// Processes a single audit event. Returning `Ok(())` allows the transport to acknowledge it.
    async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError>;
}

/// Transport-facing consumer port for reading ordered audit events from a consumer group.
#[async_trait]
pub trait AuditTransportConsumer: Send + Sync {
    /// Runs the consumer loop until `shutdown` resolves or an unrecoverable error occurs.
    async fn run(
        &self,
        group: &str,
        consumer_name: &str,
        handler: Arc<dyn AuditEventHandler>,
        shutdown: ShutdownSignal,
    ) -> Result<(), DomainError>;
}

/// Deterministic, non-reversible keyed hash for PII identifiers (e.g., unknown login principals, IPs).
pub trait PiiHasher: Send + Sync {
    /// Produces a deterministic, non-reversible token for `value`.
    fn hash_principal(&self, value: &str) -> String;
}
