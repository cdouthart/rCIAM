use async_trait::async_trait;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::AuditEvent;
use rciam_domain::ports::audit::AuditEventHandler;

/// Built-in audit consumer that emits ordered structured JSON log records to `target: "rciam::audit"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StructuredAuditLogConsumer;

impl StructuredAuditLogConsumer {
    /// Creates a new structured audit log consumer.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl AuditEventHandler for StructuredAuditLogConsumer {
    async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError> {
        let details = serde_json::to_string(&event.details).map_err(|err| {
            DomainError::Internal(format!("failed to serialize audit event details: {err}"))
        })?;
        let actor = event
            .actor
            .as_ref()
            .map(|a| format!("{}:{}", a.actor_type, a.actor_id));

        tracing::info!(
            target: "rciam::audit",
            event_id = %event.event_id,
            sequence = event.sequence,
            event_type = %event.event_type,
            category = %event.category,
            outcome = %event.outcome,
            tenant_id = ?event.tenant.tenant_id,
            tenant_slug = ?event.tenant.tenant_slug,
            request_id = ?event.correlation.request_id,
            trace_id = ?event.correlation.trace_id,
            flow_id = ?event.correlation.flow_id,
            session_id = ?event.correlation.session_id,
            client_id = ?event.correlation.client_id,
            actor = ?actor,
            details = %details,
            "audit_event"
        );
        Ok(())
    }
}
