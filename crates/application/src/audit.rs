use std::cell::RefCell;
use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::mpsc;
use uuid::Uuid;

use rciam_domain::models::audit::{AuditEvent, AuditEventDraft, CorrelationContext};
use rciam_domain::ports::audit::{
    AuditPublisher, AuditTransportPublisher, PiiHasher, ShutdownSignal,
};

type HmacSha256 = Hmac<Sha256>;

tokio::task_local! {
    static CURRENT_CORRELATION: RefCell<CorrelationContext>;
}

/// Runs `fut` with `ctx` bound as the task-local [`CorrelationContext`].
pub async fn with_correlation<F>(ctx: CorrelationContext, fut: F) -> F::Output
where
    F: Future,
{
    CURRENT_CORRELATION.scope(RefCell::new(ctx), fut).await
}

/// Returns a clone of the current task-local [`CorrelationContext`], or
/// `CorrelationContext::default()` if none is active.
#[must_use]
pub fn current_correlation() -> CorrelationContext {
    CURRENT_CORRELATION
        .try_with(|cell| cell.borrow().clone())
        .unwrap_or_default()
}

/// Mutates the active task-local [`CorrelationContext`] in place if one is set.
pub fn enrich_correlation<F>(f: F)
where
    F: FnOnce(&mut CorrelationContext),
{
    let _ = CURRENT_CORRELATION.try_with(|cell| f(&mut cell.borrow_mut()));
}

/// Keyed HMAC-SHA256 implementation of [`PiiHasher`] for irreversible principal hashing.
#[derive(Clone)]
pub struct HmacPiiHasher {
    mac_template: HmacSha256,
}

impl HmacPiiHasher {
    /// Constructs a new [`HmacPiiHasher`] from the provided secret key bytes.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mac_template =
            HmacSha256::new_from_slice(key).unwrap_or_else(|_| HmacSha256::new(&[0u8; 64].into()));
        Self { mac_template }
    }

    /// Constructs an ephemeral [`HmacPiiHasher`] with a random 32-byte key.
    ///
    /// Useful as a safe default when no persistent HMAC secret is configured.
    #[must_use]
    pub fn ephemeral() -> Self {
        let mut key = [0u8; 32];
        if getrandom::fill(&mut key).is_err() {
            let id1 = Uuid::new_v4();
            let id2 = Uuid::new_v4();
            key[..16].copy_from_slice(id1.as_bytes());
            key[16..].copy_from_slice(id2.as_bytes());
        }
        Self::new(&key)
    }
}

impl PiiHasher for HmacPiiHasher {
    fn hash_principal(&self, value: &str) -> String {
        let mut mac = self.mac_template.clone();
        mac.update(value.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = String::with_capacity("hmac-sha256:".len() + bytes.len() * 2);
        out.push_str("hmac-sha256:");
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

/// No-op [`AuditPublisher`] for tests or setups where audit emission is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuditPublisher;

impl AuditPublisher for NoopAuditPublisher {
    fn publish(&self, _event: AuditEventDraft) {}
}

/// Non-blocking [`AuditPublisher`] backed by a bounded `tokio::sync::mpsc` channel.
pub struct AsyncAuditPublisher {
    sender: mpsc::Sender<AuditEvent>,
    sequence: AtomicU64,
    pii_hasher: Arc<dyn PiiHasher>,
    dropped: AtomicU64,
}

impl AsyncAuditPublisher {
    /// Creates a new [`AsyncAuditPublisher`] and its paired `mpsc::Receiver<AuditEvent>`.
    #[must_use]
    pub fn new(
        capacity: usize,
        pii_hasher: Arc<dyn PiiHasher>,
    ) -> (Self, mpsc::Receiver<AuditEvent>) {
        let cap = capacity.max(1);
        let (sender, receiver) = mpsc::channel(cap);
        let publisher = Self {
            sender,
            sequence: AtomicU64::new(0),
            pii_hasher,
            dropped: AtomicU64::new(0),
        };
        (publisher, receiver)
    }

    /// Returns the configured [`PiiHasher`].
    #[must_use]
    pub fn pii_hasher(&self) -> &Arc<dyn PiiHasher> {
        &self.pii_hasher
    }

    /// Returns the number of audit events dropped due to backpressure or channel closure.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl AuditPublisher for AsyncAuditPublisher {
    fn publish(&self, draft: AuditEventDraft) {
        let corr = current_correlation();
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let event = AuditEvent::from_draft(draft, Uuid::now_v7(), sequence, Utc::now(), &corr);

        match self.sender.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    dropped_total = total,
                    "audit event channel full; dropping audit event"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    dropped_total = total,
                    "audit event channel closed; dropping audit event"
                );
            }
        }
    }
}

/// Background dispatcher that drains `AuditEvent`s in batches and forwards them
/// to an [`AuditTransportPublisher`] in strict publish order with retry/backoff.
pub struct AuditDispatcher {
    receiver: mpsc::Receiver<AuditEvent>,
    transport: Arc<dyn AuditTransportPublisher>,
    max_batch_size: usize,
    flush_interval: Duration,
    max_retries: u32,
    initial_backoff: Duration,
}

impl AuditDispatcher {
    /// Creates a new [`AuditDispatcher`] with default batching (100 events / 50ms).
    #[must_use]
    pub fn new(
        receiver: mpsc::Receiver<AuditEvent>,
        transport: Arc<dyn AuditTransportPublisher>,
    ) -> Self {
        Self {
            receiver,
            transport,
            max_batch_size: 100,
            flush_interval: Duration::from_millis(50),
            max_retries: 5,
            initial_backoff: Duration::from_millis(50),
        }
    }

    /// Overrides the maximum batch size per transport flush.
    #[must_use]
    pub fn with_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    /// Overrides the maximum time to wait before flushing a partial batch.
    #[must_use]
    pub fn with_flush_interval(mut self, flush_interval: Duration) -> Self {
        self.flush_interval = flush_interval;
        self
    }

    /// Overrides the maximum retry attempts for failed `publish_batch` calls.
    #[must_use]
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Runs the dispatcher loop until all senders are dropped and remaining events are flushed.
    pub async fn run(self) {
        self.run_until(Box::pin(std::future::pending())).await;
    }

    /// Runs the dispatcher loop until `shutdown` resolves or all senders are dropped,
    /// then drains any remaining buffered events before returning.
    pub async fn run_until(mut self, mut shutdown: ShutdownSignal) {
        let mut batch = Vec::with_capacity(self.max_batch_size);
        let mut shutdown_triggered = false;

        loop {
            batch.clear();
            let first = if shutdown_triggered {
                self.receiver.recv().await
            } else {
                tokio::select! {
                    biased;
                    () = &mut shutdown => {
                        shutdown_triggered = true;
                        self.receiver.try_recv().ok()
                    }
                    item = self.receiver.recv() => item,
                }
            };

            let Some(first_event) = first else {
                break;
            };
            batch.push(first_event);

            let deadline = tokio::time::Instant::now() + self.flush_interval;
            while batch.len() < self.max_batch_size {
                match self.receiver.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(mpsc::error::TryRecvError::Empty) => {
                        if shutdown_triggered {
                            break;
                        }
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            () = &mut shutdown => {
                                shutdown_triggered = true;
                                break;
                            }
                            () = tokio::time::sleep(remaining) => break,
                            item = self.receiver.recv() => {
                                match item {
                                    Some(ev) => batch.push(ev),
                                    None => {
                                        self.flush_with_retry(&batch).await;
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.flush_with_retry(&batch).await;
                        return;
                    }
                }
            }

            self.flush_with_retry(&batch).await;

            if shutdown_triggered {
                while let Ok(ev) = self.receiver.try_recv() {
                    let mut tail = vec![ev];
                    while tail.len() < self.max_batch_size {
                        match self.receiver.try_recv() {
                            Ok(next) => tail.push(next),
                            Err(_) => break,
                        }
                    }
                    self.flush_with_retry(&tail).await;
                }
                break;
            }
        }
    }

    async fn flush_with_retry(&self, batch: &[AuditEvent]) {
        if batch.is_empty() {
            return;
        }
        let mut backoff = self.initial_backoff;
        for attempt in 0..=self.max_retries {
            match self.transport.publish_batch(batch).await {
                Ok(()) => return,
                Err(err) => {
                    if attempt == self.max_retries {
                        tracing::error!(
                            batch_len = batch.len(),
                            attempts = attempt + 1,
                            error = %err,
                            "audit batch publish failed after max retries; dropping batch"
                        );
                        return;
                    }
                    tracing::warn!(
                        batch_len = batch.len(),
                        attempt = attempt + 1,
                        error = %err,
                        "audit batch publish failed; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(5));
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use async_trait::async_trait;
    use rciam_domain::error::DomainError;
    use rciam_domain::models::audit::{
        ActorRef, AuditDetails, AuditOutcome, LoginMethod, TenantRef,
    };
    use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};

    use super::*;

    fn sample_draft(user_id: UserId) -> AuditEventDraft {
        AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(TenantId::from_uuid(Uuid::nil())),
            Some(ActorRef::user(user_id)),
            AuditDetails::LoginSuccess {
                user_id,
                method: LoginMethod::Password,
                mfa_required: false,
            },
        )
    }

    struct RecordingTransport {
        events: Mutex<Vec<AuditEvent>>,
        fail_first_n: AtomicUsize,
    }

    impl RecordingTransport {
        fn new(fail_first_n: usize) -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail_first_n: AtomicUsize::new(fail_first_n),
            }
        }

        fn take_events(&self) -> Vec<AuditEvent> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }
    }

    #[async_trait]
    impl AuditTransportPublisher for RecordingTransport {
        async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError> {
            let remaining = self.fail_first_n.load(Ordering::SeqCst);
            if remaining > 0 {
                self.fail_first_n.fetch_sub(1, Ordering::SeqCst);
                return Err(DomainError::Internal("transient transport error".into()));
            }
            self.events.lock().unwrap().extend_from_slice(events);
            Ok(())
        }

        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[test]
    fn hmac_pii_hasher_is_deterministic_keyed_and_non_reversible() {
        let hasher1 = HmacPiiHasher::new(b"secret-key-1");
        let hasher2 = HmacPiiHasher::new(b"secret-key-2");

        let h1a = hasher1.hash_principal("alice@example.com");
        let h1b = hasher1.hash_principal("alice@example.com");
        let h2 = hasher2.hash_principal("alice@example.com");

        assert_eq!(h1a, h1b);
        assert_ne!(h1a, h2);
        assert!(h1a.starts_with("hmac-sha256:"));
        assert!(!h1a.contains("alice@example.com"));
        assert_eq!(h1a.len(), "hmac-sha256:".len() + 64);
    }

    #[tokio::test]
    async fn correlation_propagates_and_enriches_across_async_calls() {
        let hasher = Arc::new(HmacPiiHasher::new(b"test-key"));
        let (publisher, mut rx) = AsyncAuditPublisher::new(16, hasher);

        let client_id = ClientId::parse("spa-app").unwrap();
        let session_id = SessionId::new();
        let flow_id = Uuid::now_v7();
        let ctx = CorrelationContext {
            request_id: Some("req-abc".into()),
            trace_id: Some("trace-xyz".into()),
            flow_id: None,
            session_id: None,
            client_id: None,
        };

        with_correlation(ctx, async {
            enrich_correlation(|c| {
                c.flow_id = Some(flow_id);
                c.session_id = Some(session_id);
                c.client_id = Some(client_id.clone());
            });
            publisher.publish(sample_draft(UserId::from_uuid(Uuid::nil())));
        })
        .await;

        let event = rx.recv().await.unwrap();
        assert_eq!(event.correlation.request_id.as_deref(), Some("req-abc"));
        assert_eq!(event.correlation.trace_id.as_deref(), Some("trace-xyz"));
        assert_eq!(event.correlation.flow_id, Some(flow_id));
        assert_eq!(event.correlation.session_id, Some(session_id));
        assert_eq!(event.correlation.client_id, Some(client_id));
        assert_eq!(event.sequence, 1);
    }

    #[tokio::test]
    async fn async_publisher_preserves_monotonic_sequences_and_handles_backpressure() {
        let hasher = Arc::new(HmacPiiHasher::new(b"test-key"));
        let (publisher, mut rx) = AsyncAuditPublisher::new(4, hasher);
        let publisher = Arc::new(publisher);

        for _ in 0..10 {
            publisher.publish(sample_draft(UserId::from_uuid(Uuid::nil())));
        }

        assert_eq!(publisher.dropped_count(), 6);
        drop(publisher);

        let mut seqs = Vec::new();
        while let Some(ev) = rx.recv().await {
            seqs.push(ev.sequence);
        }
        assert_eq!(seqs, vec![1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn dispatcher_batches_retries_and_preserves_order() {
        let hasher = Arc::new(HmacPiiHasher::new(b"test-key"));
        let (publisher, rx) = AsyncAuditPublisher::new(64, hasher);
        let transport = Arc::new(RecordingTransport::new(2));

        let dispatcher = AuditDispatcher::new(rx, transport.clone())
            .with_batch_size(5)
            .with_flush_interval(Duration::from_millis(10))
            .with_max_retries(3);

        let handle = tokio::spawn(dispatcher.run());

        for _ in 0..12 {
            publisher.publish(sample_draft(UserId::from_uuid(Uuid::nil())));
        }
        drop(publisher);
        handle.await.unwrap();

        let recorded = transport.take_events();
        assert_eq!(recorded.len(), 12);
        let seqs: Vec<u64> = recorded.iter().map(|e| e.sequence).collect();
        assert_eq!(seqs, (1..=12).collect::<Vec<_>>());
    }
}
