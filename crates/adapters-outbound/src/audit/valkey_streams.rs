use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::AuditEvent;
use rciam_domain::ports::audit::{
    AuditEventHandler, AuditTransportConsumer, AuditTransportPublisher, ShutdownSignal,
};
use redis::Value;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};

const DEFAULT_STREAM_KEY: &str = "rciam:audit:events";
const DEFAULT_MAX_LEN: usize = 100_000;
const DEFAULT_READ_BATCH_SIZE: usize = 100;
const DEFAULT_BLOCK_MS: usize = 1_000;
const DEFAULT_CLAIM_MIN_IDLE_MS: u64 = 30_000;
const DEFAULT_CLAIM_INTERVAL_SECS: u64 = 15;
const DEFAULT_CLAIM_COUNT: usize = 100;
const PAYLOAD_FIELD: &str = "payload";

/// Configuration for [`ValkeyStreamsTransport`].
#[derive(Debug, Clone)]
pub struct ValkeyStreamsConfig {
    pub stream_key: String,
    pub max_len: usize,
    pub read_batch_size: usize,
    pub block_ms: usize,
    pub claim_min_idle_ms: u64,
    pub claim_interval: Duration,
    pub claim_count: usize,
}

impl Default for ValkeyStreamsConfig {
    fn default() -> Self {
        Self {
            stream_key: DEFAULT_STREAM_KEY.to_owned(),
            max_len: DEFAULT_MAX_LEN,
            read_batch_size: DEFAULT_READ_BATCH_SIZE,
            block_ms: DEFAULT_BLOCK_MS,
            claim_min_idle_ms: DEFAULT_CLAIM_MIN_IDLE_MS,
            claim_interval: Duration::from_secs(DEFAULT_CLAIM_INTERVAL_SECS),
            claim_count: DEFAULT_CLAIM_COUNT,
        }
    }
}

/// Durable Valkey Streams audit transport using `XADD`, `XGROUP`, `XREADGROUP`, `XACK`, and `XAUTOCLAIM`.
#[derive(Clone)]
pub struct ValkeyStreamsTransport {
    conn: ConnectionManager,
    read_conn: Option<ConnectionManager>,
    config: ValkeyStreamsConfig,
}

impl std::fmt::Debug for ValkeyStreamsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyStreamsTransport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ValkeyStreamsTransport {
    /// Connects to Valkey/Redis using separate connections for blocking reads and other commands.
    ///
    /// # Errors
    /// Returns [`DomainError::Internal`] if the URL is invalid or the connection fails.
    pub async fn connect(url: &str, config: ValkeyStreamsConfig) -> Result<Self, DomainError> {
        let client = redis::Client::open(url)
            .map_err(|err| DomainError::Internal(format!("invalid valkey url: {err}")))?;
        let conn = ConnectionManager::new(client.clone())
            .await
            .map_err(|err| DomainError::Internal(format!("valkey connection failed: {err}")))?;
        let response_timeout = if config.block_ms == 0 {
            None
        } else {
            Some(
                Duration::from_millis(u64::try_from(config.block_ms).unwrap_or(u64::MAX))
                    .saturating_add(Duration::from_secs(5)),
            )
        };
        let read_config = ConnectionManagerConfig::new().set_response_timeout(response_timeout);
        let read_conn = ConnectionManager::new_with_config(client, read_config)
            .await
            .map_err(|err| {
                DomainError::Internal(format!("valkey read connection failed: {err}"))
            })?;
        Ok(Self {
            conn,
            read_conn: Some(read_conn),
            config,
        })
    }

    /// Creates a transport from an existing [`ConnectionManager`].
    ///
    /// Reads poll without blocking so the shared connection remains available for publishing.
    #[must_use]
    pub fn from_connection_manager(conn: ConnectionManager, config: ValkeyStreamsConfig) -> Self {
        Self {
            conn,
            read_conn: None,
            config,
        }
    }

    /// Creates the consumer group on the stream if it does not already exist.
    ///
    /// # Errors
    /// Returns [`DomainError::Internal`] if Valkey rejects the command for a reason
    /// other than `BUSYGROUP`.
    pub async fn ensure_consumer_group(&self, group: &str) -> Result<(), DomainError> {
        let mut conn = self.conn.clone();
        let result: redis::RedisResult<Value> = redis::cmd("XGROUP")
            .arg("CREATE")
            .arg(&self.config.stream_key)
            .arg(group)
            .arg("$")
            .arg("MKSTREAM")
            .query_async(&mut conn)
            .await;

        match result {
            Ok(_) => Ok(()),
            Err(err) if err.to_string().contains("BUSYGROUP") => Ok(()),
            Err(err) => Err(DomainError::Internal(format!(
                "valkey XGROUP CREATE failed: {err}"
            ))),
        }
    }

    async fn ack_entry(&self, group: &str, entry_id: &str) -> Result<(), DomainError> {
        let mut conn = self.conn.clone();
        redis::cmd("XACK")
            .arg(&self.config.stream_key)
            .arg(group)
            .arg(entry_id)
            .query_async::<i64>(&mut conn)
            .await
            .map_err(|err| DomainError::Internal(format!("valkey XACK failed: {err}")))?;
        Ok(())
    }

    async fn process_entries(
        &self,
        group: &str,
        entries: Vec<StreamEntry>,
        handler: &dyn AuditEventHandler,
    ) -> Result<(), DomainError> {
        for entry in entries {
            let Some(payload) = entry.payload else {
                tracing::warn!(
                    stream = %self.config.stream_key,
                    entry_id = %entry.id,
                    "skipping valkey audit stream entry without payload field"
                );
                self.ack_entry(group, &entry.id).await?;
                continue;
            };

            let event: AuditEvent = match serde_json::from_str(&payload) {
                Ok(ev) => ev,
                Err(err) => {
                    tracing::error!(
                        stream = %self.config.stream_key,
                        entry_id = %entry.id,
                        error = %err,
                        "failed to deserialize audit event from valkey stream; acknowledging poison entry"
                    );
                    self.ack_entry(group, &entry.id).await?;
                    continue;
                }
            };

            handler.handle(&event).await?;
            self.ack_entry(group, &entry.id).await?;
        }
        Ok(())
    }

    async fn recover_pending(
        &self,
        group: &str,
        consumer_name: &str,
        handler: &dyn AuditEventHandler,
    ) -> Result<(), DomainError> {
        let mut cursor = "0-0".to_owned();
        loop {
            let mut conn = self.conn.clone();
            let raw: Value = redis::cmd("XAUTOCLAIM")
                .arg(&self.config.stream_key)
                .arg(group)
                .arg(consumer_name)
                .arg(self.config.claim_min_idle_ms)
                .arg(&cursor)
                .arg("COUNT")
                .arg(self.config.claim_count)
                .query_async(&mut conn)
                .await
                .map_err(|err| DomainError::Internal(format!("valkey XAUTOCLAIM failed: {err}")))?;

            let (next_cursor, entries) = parse_xautoclaim_response(raw)?;
            let had_entries = !entries.is_empty();
            if had_entries {
                self.process_entries(group, entries, handler).await?;
            }
            if next_cursor == "0-0" || !had_entries {
                break;
            }
            cursor = next_cursor;
        }
        Ok(())
    }

    async fn read_group_batch(
        &self,
        group: &str,
        consumer_name: &str,
    ) -> Result<Vec<StreamEntry>, DomainError> {
        let mut conn = self.read_conn.as_ref().unwrap_or(&self.conn).clone();
        let mut cmd = redis::cmd("XREADGROUP");
        cmd.arg("GROUP")
            .arg(group)
            .arg(consumer_name)
            .arg("COUNT")
            .arg(self.config.read_batch_size);
        if self.read_conn.is_some() {
            cmd.arg("BLOCK").arg(self.config.block_ms);
        }
        let raw: Value = cmd
            .arg("STREAMS")
            .arg(&self.config.stream_key)
            .arg(">")
            .query_async(&mut conn)
            .await
            .map_err(|err| DomainError::Internal(format!("valkey XREADGROUP failed: {err}")))?;

        parse_xreadgroup_response(raw)
    }
}

#[async_trait]
impl AuditTransportPublisher for ValkeyStreamsTransport {
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError> {
        if events.is_empty() {
            return Ok(());
        }

        let mut pipe = redis::pipe();
        for event in events {
            let json = serde_json::to_string(event).map_err(|err| {
                DomainError::Internal(format!("audit event serialization failed: {err}"))
            })?;
            pipe.cmd("XADD")
                .arg(&self.config.stream_key)
                .arg("MAXLEN")
                .arg("~")
                .arg(self.config.max_len)
                .arg("*")
                .arg(PAYLOAD_FIELD)
                .arg(json);
        }

        let mut conn = self.conn.clone();
        pipe.exec_async(&mut conn)
            .await
            .map_err(|err| DomainError::Internal(format!("valkey XADD pipeline failed: {err}")))?;
        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        let mut conn = self.conn.clone();
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|err| DomainError::Internal(format!("valkey health check failed: {err}")))?;
        if pong == "PONG" {
            Ok(())
        } else {
            Err(DomainError::Internal(format!(
                "unexpected valkey PING response: {pong}"
            )))
        }
    }
}

#[async_trait]
impl AuditTransportConsumer for ValkeyStreamsTransport {
    async fn run(
        &self,
        group: &str,
        consumer_name: &str,
        handler: Arc<dyn AuditEventHandler>,
        shutdown: ShutdownSignal,
    ) -> Result<(), DomainError> {
        self.ensure_consumer_group(group).await?;
        self.recover_pending(group, consumer_name, handler.as_ref())
            .await?;

        tokio::pin!(shutdown);
        let mut claim_interval = tokio::time::interval(self.config.claim_interval);
        claim_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick since we just ran startup recovery.
        claim_interval.tick().await;

        loop {
            let read = self.read_group_batch(group, consumer_name);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    biased;
                    () = &mut shutdown => return Ok(()),
                    _ = claim_interval.tick() => {
                        self.recover_pending(group, consumer_name, handler.as_ref()).await?;
                    }
                    read_result = &mut read => {
                        let entries = read_result?;
                        if !entries.is_empty() {
                            self.process_entries(group, entries, handler.as_ref()).await?;
                        } else if self.read_conn.is_none() {
                            tokio::select! {
                                () = &mut shutdown => return Ok(()),
                                () = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamEntry {
    id: String,
    payload: Option<String>,
}

fn value_to_string(value: Value) -> Result<String, DomainError> {
    match value {
        Value::BulkString(bytes) => String::from_utf8(bytes).map_err(|err| {
            DomainError::Internal(format!("invalid UTF-8 in valkey bulk string: {err}"))
        }),
        Value::SimpleString(s) => Ok(s),
        Value::VerbatimString { text, .. } => Ok(text),
        other => Err(DomainError::Internal(format!(
            "expected string value from valkey, got {other:?}"
        ))),
    }
}

fn parse_stream_entries(raw_entries: Value) -> Result<Vec<StreamEntry>, DomainError> {
    let items = match raw_entries {
        Value::Array(items) => items,
        Value::Nil => return Ok(Vec::new()),
        other => {
            return Err(DomainError::Internal(format!(
                "expected array of stream entries, got {other:?}"
            )));
        }
    };

    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let mut pair = match item {
            Value::Array(pair) if pair.len() >= 2 => pair,
            Value::Nil => continue,
            other => {
                return Err(DomainError::Internal(format!(
                    "expected [id, fields] stream entry, got {other:?}"
                )));
            }
        };
        let fields_val = pair.remove(1);
        let id_val = pair.remove(0);
        let id = value_to_string(id_val)?;
        let payload = extract_payload(fields_val)?;
        entries.push(StreamEntry { id, payload });
    }
    Ok(entries)
}

fn extract_payload(fields_val: Value) -> Result<Option<String>, DomainError> {
    let fields = match fields_val {
        Value::Array(fields) => fields,
        Value::Nil => return Ok(None),
        other => {
            return Err(DomainError::Internal(format!(
                "expected field array in stream entry, got {other:?}"
            )));
        }
    };

    let mut iter = fields.into_iter();
    while let Some(key_val) = iter.next() {
        let Some(val_val) = iter.next() else {
            break;
        };
        let key = value_to_string(key_val)?;
        if key == PAYLOAD_FIELD {
            return Ok(Some(value_to_string(val_val)?));
        }
    }
    Ok(None)
}

fn parse_xreadgroup_response(raw: Value) -> Result<Vec<StreamEntry>, DomainError> {
    let streams = match raw {
        Value::Nil => return Ok(Vec::new()),
        Value::Array(streams) => streams,
        other => {
            return Err(DomainError::Internal(format!(
                "expected array or nil from XREADGROUP, got {other:?}"
            )));
        }
    };

    let mut all_entries = Vec::new();
    for stream in streams {
        let mut parts = match stream {
            Value::Array(parts) if parts.len() >= 2 => parts,
            other => {
                return Err(DomainError::Internal(format!(
                    "expected [stream_key, entries] from XREADGROUP, got {other:?}"
                )));
            }
        };
        let raw_entries = parts.remove(1);
        all_entries.extend(parse_stream_entries(raw_entries)?);
    }
    Ok(all_entries)
}

fn parse_xautoclaim_response(raw: Value) -> Result<(String, Vec<StreamEntry>), DomainError> {
    let mut parts = match raw {
        Value::Array(parts) if parts.len() >= 2 => parts,
        other => {
            return Err(DomainError::Internal(format!(
                "expected array from XAUTOCLAIM, got {other:?}"
            )));
        }
    };
    let raw_entries = parts.remove(1);
    let next_cursor = value_to_string(parts.remove(0))?;
    let entries = parse_stream_entries(raw_entries)?;
    Ok((next_cursor, entries))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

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
    use rciam_domain::values::ids::UserId;
    use redis::Value;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::{
        StreamEntry, ValkeyStreamsConfig, ValkeyStreamsTransport, parse_xautoclaim_response,
        parse_xreadgroup_response,
    };

    #[test]
    fn parse_xreadgroup_handles_nil_and_entries() -> Result<(), Box<dyn std::error::Error>> {
        assert!(parse_xreadgroup_response(Value::Nil)?.is_empty());

        let raw = Value::Array(vec![Value::Array(vec![
            Value::BulkString(b"rciam:audit:events".to_vec()),
            Value::Array(vec![Value::Array(vec![
                Value::BulkString(b"1700000000000-0".to_vec()),
                Value::Array(vec![
                    Value::BulkString(b"payload".to_vec()),
                    Value::BulkString(b"{\"sequence\":1}".to_vec()),
                ]),
            ])]),
        ])]);

        let parsed = parse_xreadgroup_response(raw)?;
        assert_eq!(
            parsed,
            vec![StreamEntry {
                id: "1700000000000-0".to_owned(),
                payload: Some("{\"sequence\":1}".to_owned()),
            }]
        );
        Ok(())
    }

    #[test]
    fn parse_xautoclaim_handles_cursor_and_entries() -> Result<(), Box<dyn std::error::Error>> {
        let raw = Value::Array(vec![
            Value::BulkString(b"0-0".to_vec()),
            Value::Array(vec![Value::Array(vec![
                Value::BulkString(b"1700000000001-0".to_vec()),
                Value::Array(vec![
                    Value::BulkString(b"payload".to_vec()),
                    Value::BulkString(b"{\"sequence\":2}".to_vec()),
                ]),
            ])]),
            Value::Array(vec![]),
        ]);

        let (cursor, entries) = parse_xautoclaim_response(raw)?;
        assert_eq!(cursor, "0-0");
        assert_eq!(
            entries,
            vec![StreamEntry {
                id: "1700000000001-0".to_owned(),
                payload: Some("{\"sequence\":2}".to_owned()),
            }]
        );
        Ok(())
    }

    struct CountingHandler {
        sequences: Mutex<Vec<u64>>,
        target: usize,
        done: Arc<Notify>,
    }

    #[async_trait]
    impl AuditEventHandler for CountingHandler {
        async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError> {
            let mut guard = self
                .sequences
                .lock()
                .map_err(|_| DomainError::Internal("counting handler lock poisoned".into()))?;
            guard.push(event.sequence);
            if guard.len() >= self.target {
                self.done.notify_one();
            }
            Ok(())
        }
    }

    #[tokio::test]
    #[ignore = "requires live Valkey instance (set VALKEY_URL)"]
    async fn valkey_streams_publish_consume_and_ack_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        valkey_streams_roundtrip(false).await
    }

    #[tokio::test]
    #[ignore = "requires live Valkey instance (set VALKEY_URL)"]
    async fn valkey_streams_shared_connection_polling_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        valkey_streams_roundtrip(true).await
    }

    async fn valkey_streams_roundtrip(
        use_existing_connection: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let url = std::env::var("VALKEY_URL")?;
        let stream_key = format!("rciam:audit:test:{}", Uuid::now_v7());
        let config = ValkeyStreamsConfig {
            stream_key,
            claim_interval: Duration::from_millis(100),
            ..ValkeyStreamsConfig::default()
        };

        let transport = if use_existing_connection {
            let client = redis::Client::open(url.as_str())?;
            let conn = redis::aio::ConnectionManager::new(client).await?;
            ValkeyStreamsTransport::from_connection_manager(conn, config)
        } else {
            ValkeyStreamsTransport::connect(&url, config).await?
        };
        transport.health_check().await?;

        let done = Arc::new(Notify::new());
        let handler = Arc::new(CountingHandler {
            sequences: Mutex::new(Vec::new()),
            target: 3,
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
                    "test-consumer",
                    consumer_handler,
                    Box::pin(consumer_cancel.cancelled_owned()),
                )
                .await
        });

        // Let an idle blocking read exceed both the default client timeout and BLOCK duration.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(!handle.is_finished(), "idle consumer exited unexpectedly");

        let user_id = UserId::from_uuid(Uuid::nil());
        let events: Vec<AuditEvent> = (1..=3)
            .map(|seq| {
                let draft = AuditEventDraft::new(
                    AuditOutcome::Success,
                    TenantRef::system(),
                    Some(ActorRef::user(user_id)),
                    AuditDetails::LoginSuccess {
                        user_id,
                        method: LoginMethod::Password,
                        mfa_required: false,
                    },
                );
                AuditEvent::from_draft(
                    draft,
                    Uuid::now_v7(),
                    seq,
                    Utc::now(),
                    &CorrelationContext::default(),
                )
            })
            .collect();

        tokio::time::timeout(Duration::from_millis(500), transport.publish_batch(&events))
            .await??;
        tokio::time::timeout(Duration::from_secs(2), done.notified()).await?;
        cancel.cancel();
        handle.await??;

        let seen = handler
            .sequences
            .lock()
            .map_err(|_| DomainError::Internal("counting handler lock poisoned".into()))?
            .clone();
        assert_eq!(seen, vec![1, 2, 3]);
        Ok(())
    }
}
