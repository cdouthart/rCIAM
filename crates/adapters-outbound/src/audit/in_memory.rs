use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::AuditEvent;
use rciam_domain::ports::audit::{
    AuditEventHandler, AuditTransportConsumer, AuditTransportPublisher, ShutdownSignal,
};
use tokio::sync::Notify;

const DEFAULT_MAX_BUFFERED_EVENTS: usize = 16_384;

#[derive(Debug, Default)]
struct InMemoryAuditState {
    base_offset: u64,
    events: VecDeque<AuditEvent>,
    group_offsets: HashMap<String, u64>,
}

/// In-memory audit transport preserving exact publish order for tests and local runs.
#[derive(Clone, Debug)]
pub struct InMemoryAuditTransport {
    max_buffered: usize,
    state: Arc<Mutex<InMemoryAuditState>>,
    notify: Arc<Notify>,
}

impl Default for InMemoryAuditTransport {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BUFFERED_EVENTS)
    }
}

impl InMemoryAuditTransport {
    /// Creates an in-memory audit transport retaining up to `max_buffered` recent events.
    #[must_use]
    pub fn new(max_buffered: usize) -> Self {
        Self {
            max_buffered: max_buffered.max(1),
            state: Arc::new(Mutex::new(InMemoryAuditState::default())),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Returns a snapshot of all currently buffered events in publish order.
    ///
    /// # Errors
    /// Returns [`DomainError::Internal`] if the internal state lock is poisoned.
    pub fn snapshot(&self) -> Result<Vec<AuditEvent>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Internal("in-memory audit transport lock poisoned".into()))?;
        Ok(guard.events.iter().cloned().collect())
    }

    fn next_event_for_group(&self, group: &str) -> Result<Option<(u64, AuditEvent)>, DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Internal("in-memory audit transport lock poisoned".into()))?;
        let base_offset = guard.base_offset;
        let current_cursor = {
            let cursor = guard
                .group_offsets
                .entry(group.to_owned())
                .or_insert(base_offset);
            if *cursor < base_offset {
                *cursor = base_offset;
            }
            *cursor
        };
        let relative_idx = usize::try_from(current_cursor - base_offset).unwrap_or(usize::MAX);
        Ok(guard
            .events
            .get(relative_idx)
            .cloned()
            .map(|ev| (current_cursor, ev)))
    }

    fn commit_group_offset(&self, group: &str, processed_offset: u64) -> Result<(), DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Internal("in-memory audit transport lock poisoned".into()))?;
        let entry = guard.group_offsets.entry(group.to_owned()).or_insert(0);
        let next_offset = processed_offset.saturating_add(1);
        if *entry < next_offset {
            *entry = next_offset;
        }
        Ok(())
    }
}

#[async_trait]
impl AuditTransportPublisher for InMemoryAuditTransport {
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError> {
        if events.is_empty() {
            return Ok(());
        }
        {
            let mut guard = self.state.lock().map_err(|_| {
                DomainError::Internal("in-memory audit transport lock poisoned".into())
            })?;
            for event in events {
                guard.events.push_back(event.clone());
                if guard.events.len() > self.max_buffered {
                    guard.events.pop_front();
                    guard.base_offset = guard.base_offset.saturating_add(1);
                }
            }
        }
        self.notify.notify_waiters();
        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

#[async_trait]
impl AuditTransportConsumer for InMemoryAuditTransport {
    async fn run(
        &self,
        group: &str,
        _consumer_name: &str,
        handler: Arc<dyn AuditEventHandler>,
        shutdown: ShutdownSignal,
    ) -> Result<(), DomainError> {
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                () = std::future::ready(()) => {}
            }

            let notified = self.notify.notified();
            if let Some((offset, event)) = self.next_event_for_group(group)? {
                handler.handle(&event).await?;
                self.commit_group_offset(group, offset)?;
                continue;
            }

            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                () = notified => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::Utc;
    use rciam_domain::error::DomainError;
    use rciam_domain::models::audit::{
        ActorRef, AuditDetails, AuditEvent, AuditEventDraft, AuditOutcome, CorrelationContext,
        LoginMethod, TenantRef,
    };
    use rciam_domain::ports::audit::{
        AuditEventHandler, AuditTransportConsumer, AuditTransportPublisher,
    };
    use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::SubscriberExt;
    use uuid::Uuid;

    use super::InMemoryAuditTransport;
    use crate::audit::StructuredAuditLogConsumer;

    fn sample_event(seq: u64) -> Result<AuditEvent, DomainError> {
        let user_id = UserId::from_uuid(Uuid::nil());
        let tenant = TenantRef::new(Some(TenantId::from_uuid(Uuid::nil())), Some("acme".into()));
        let correlation = CorrelationContext {
            request_id: Some(format!("req-{seq}")),
            trace_id: Some(format!("trace-{seq}")),
            flow_id: Some(Uuid::nil()),
            session_id: Some(SessionId::from_uuid(Uuid::nil())),
            client_id: Some(ClientId::parse("web-app")?),
        };
        let draft = AuditEventDraft::new(
            AuditOutcome::Success,
            tenant,
            Some(ActorRef::user(user_id)),
            AuditDetails::LoginSuccess {
                user_id,
                method: LoginMethod::Password,
                mfa_required: false,
            },
        );
        Ok(AuditEvent::from_draft(
            draft,
            Uuid::now_v7(),
            seq,
            Utc::now(),
            &correlation,
        ))
    }

    struct RecordingHandler {
        seen: Mutex<Vec<u64>>,
        target_count: usize,
        done: Arc<Notify>,
    }

    #[async_trait]
    impl AuditEventHandler for RecordingHandler {
        async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError> {
            let mut guard = self
                .seen
                .lock()
                .map_err(|_| DomainError::Internal("recording handler lock poisoned".into()))?;
            guard.push(event.sequence);
            if guard.len() >= self.target_count {
                self.done.notify_one();
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn in_memory_transport_preserves_publish_order_and_shuts_down_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let transport = InMemoryAuditTransport::new(64);
        transport.health_check().await?;

        let pre_events = vec![sample_event(1)?, sample_event(2)?, sample_event(3)?];
        transport.publish_batch(&pre_events).await?;

        let done = Arc::new(Notify::new());
        let handler = Arc::new(RecordingHandler {
            seen: Mutex::new(Vec::new()),
            target_count: 6,
            done: Arc::clone(&done),
        });
        let cancel = CancellationToken::new();

        let consumer_transport = transport.clone();
        let consumer_handler = Arc::clone(&handler) as Arc<dyn AuditEventHandler>;
        let consumer_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            consumer_transport
                .run(
                    "test-group",
                    "consumer-1",
                    consumer_handler,
                    Box::pin(consumer_cancel.cancelled_owned()),
                )
                .await
        });

        let post_events = vec![sample_event(4)?, sample_event(5)?, sample_event(6)?];
        transport.publish_batch(&post_events).await?;

        done.notified().await;
        cancel.cancel();

        let run_result = handle.await?;
        run_result?;

        let seen = handler
            .seen
            .lock()
            .map_err(|_| DomainError::Internal("recording handler lock poisoned".into()))?
            .clone();
        assert_eq!(seen, vec![1, 2, 3, 4, 5, 6]);
        Ok(())
    }

    #[derive(Clone, Default)]
    struct CapturedAuditLogLayer {
        records: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    }

    struct MapVisitor<'a>(&'a mut BTreeMap<String, String>);

    impl Visit for MapVisitor<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_owned(), value.to_string());
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CapturedAuditLogLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() != "rciam::audit" {
                return;
            }
            let mut fields = BTreeMap::new();
            event.record(&mut MapVisitor(&mut fields));
            if let Ok(mut guard) = self.records.lock() {
                guard.push(fields);
            }
        }
    }

    #[tokio::test]
    async fn structured_audit_log_consumer_emits_ordered_records_via_in_memory_transport()
    -> Result<(), Box<dyn std::error::Error>> {
        let layer = CapturedAuditLogLayer::default();
        let records = Arc::clone(&layer.records);
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        let transport = InMemoryAuditTransport::new(64);
        let events = vec![sample_event(10)?, sample_event(11)?, sample_event(12)?];
        transport.publish_batch(&events).await?;

        let handler = Arc::new(StructuredAuditLogConsumer::new());
        let cancel = CancellationToken::new();
        let consumer_transport = transport.clone();
        let consumer_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            consumer_transport
                .run(
                    "rciam-audit-log",
                    "log-consumer-1",
                    handler,
                    Box::pin(consumer_cancel.cancelled_owned()),
                )
                .await
        });

        tokio::task::yield_now().await;
        for _ in 0..20 {
            let count = records
                .lock()
                .map_err(|_| DomainError::Internal("captured log lock poisoned".into()))?
                .len();
            if count >= 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        cancel.cancel();
        handle.await??;

        let captured = records
            .lock()
            .map_err(|_| DomainError::Internal("captured log lock poisoned".into()))?
            .clone();
        assert_eq!(captured.len(), 3);
        let sequences: Vec<&str> = captured
            .iter()
            .filter_map(|m| m.get("sequence").map(String::as_str))
            .collect();
        assert_eq!(sequences, vec!["10", "11", "12"]);
        for record in &captured {
            assert_eq!(
                record.get("event_type").map(String::as_str),
                Some("Login.Success")
            );
            assert_eq!(
                record.get("category").map(String::as_str),
                Some("authentication")
            );
            assert_eq!(record.get("outcome").map(String::as_str), Some("success"));
            assert!(record.contains_key("event_id"));
            assert!(record.contains_key("tenant_id"));
            assert!(record.contains_key("tenant_slug"));
            assert!(record.contains_key("request_id"));
            assert!(record.contains_key("trace_id"));
            assert!(record.contains_key("flow_id"));
            assert!(record.contains_key("session_id"));
            assert!(record.contains_key("client_id"));
            assert!(record.contains_key("actor"));
            assert!(record.contains_key("details"));
        }
        Ok(())
    }
}
