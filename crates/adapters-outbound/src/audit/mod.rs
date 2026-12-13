//! Audit event transport adapters and built-in structured log consumer.

pub mod in_memory;
pub mod log_consumer;
pub mod valkey_streams;

pub use in_memory::InMemoryAuditTransport;
pub use log_consumer::StructuredAuditLogConsumer;
pub use valkey_streams::{ValkeyStreamsConfig, ValkeyStreamsTransport};
