# Granular Audit Events & SIEM Integration

rCIAM emits strongly typed, PII-safe audit events for every meaningful identity, authentication, MFA, session, token, client, federation, and administrative interaction.

Event publication is **asynchronous** to the originating HTTP request, **ordered**, and **transport-abstracted** so that both the built-in service audit logger and external consumers (such as SIEM pipelines) can consume events independently at scale.

---

## Architecture

```text
HTTP Request (x-request-id / traceparent)
  │
  ▼
correlation_middleware (crates/adapters-inbound/src/correlation.rs)
  │  binds tokio::task_local! CorrelationContext
  ▼
Application Services (crates/application)
  │  non-blocking try_send() -> bounded mpsc channel
  │  stamps event_id (UUIDv7), monotonic sequence, timestamp, CorrelationContext
  ▼
AuditDispatcher (background task)
  │  drains in batches, preserves publish order
  ▼
AuditTransportPublisher (trait)
  ├── InMemoryAuditTransport (testing / single-node)
  └── ValkeyStreamsTransport (default durable Compose/prod provider: XADD)
        │
        ├── Consumer Group: rciam-audit-log
        │     └── StructuredAuditLogConsumer (built-in, target: "rciam::audit")
        │
        └── Consumer Group: siem-* (external consumers via XREADGROUP)
```

### Key Guarantees

- **Non-blocking request path:** `AsyncAuditPublisher::publish` uses `tokio::sync::mpsc::Sender::try_send` into a bounded channel (`channel_capacity`, default `16384`). Request latency is never impacted by broker I/O.
- **Publish-order preservation:** Each event is stamped with a monotonic `sequence` (`AtomicU64`) and drained sequentially by `AuditDispatcher` into `AuditTransportPublisher::publish_batch`.
- **Correlation propagation:** `correlation_middleware` extracts `x-request-id` (or generates a UUIDv7) and W3C `traceparent` `trace_id`, sets `x-request-id` on the HTTP response, and binds `CorrelationContext` in a `tokio::task_local!`. Handlers enrich `flow_id`, `session_id`, and `client_id` mid-request.
- **No plain-text PII:** Event payloads use opaque IDs (`user_id`, `client_id`, `group_id`, `session_id`, `idp_id`). When a `user_id` is unknown (e.g., failed login for an unknown email or rate-limited IP), `HmacPiiHasher` emits a deterministic `hmac-sha256:<hex>` lookup key using `audit.pii_hmac_secret`.

---

## Configuration

Configure auditing in `config/default.toml`, `config/local.toml`, or via `RCIAM_` environment variables:

```toml
[audit]
enabled = true
transport = "valkey_streams" # "in_memory" | "valkey_streams"
channel_capacity = 16384
pii_hmac_secret = "change-me-in-production"
built_in_consumer_enabled = true

[audit.valkey]
url = "redis://127.0.0.1:6379"
stream_key = "rciam:audit:events"
consumer_group = "rciam-audit-log"
max_len = 1000000
```

Environment variable overrides (used by `docker-compose.yml`):

- `RCIAM_AUDIT__ENABLED=true`
- `RCIAM_AUDIT__TRANSPORT=valkey_streams`
- `RCIAM_AUDIT__PII_HMAC_SECRET=<secret>`
- `RCIAM_AUDIT__VALKEY__URL=redis://valkey:6379`
- `RCIAM_AUDIT__VALKEY__STREAM_KEY=rciam:audit:events`
- `RCIAM_AUDIT__VALKEY__CONSUMER_GROUP=rciam-audit-log`

---

## Built-In Audit Log Consumer

When `audit.built_in_consumer_enabled = true`, `rciam-server` spawns `StructuredAuditLogConsumer` in `apps/server/src/workers/mod.rs`. It consumes from `audit.valkey.consumer_group` (`rciam-audit-log`) and emits ordered structured records to the `rciam::audit` tracing target:

The Valkey transport uses a separate connection for blocking reads, so idle reads do not delay audit publishing. Allow two Valkey connections per server instance.

```json
{
  "timestamp": "2026-12-13T15:30:00.123Z",
  "level": "INFO",
  "target": "rciam::audit",
  "fields": {
    "message": "audit_event",
    "event_id": "0193c1a2-7b4d-7000-8000-000000000001",
    "sequence": 42,
    "event_type": "AccessToken.Issued",
    "category": "token",
    "outcome": "success",
    "tenant_id": "0193c1a0-0000-7000-8000-000000000001",
    "tenant_slug": "dev",
    "request_id": "req-123",
    "flow_id": "flow-456",
    "session_id": "0193c1a1-0000-7000-8000-000000000002",
    "client_id": "dev-confidential",
    "details": "{\"type\":\"access_token_issued\",\"data\":{\"client_id\":\"dev-confidential\",\"grant_type\":\"authorization_code\",\"scopes\":[\"openid\",\"profile\"],\"dpop_bound\":false}}"
  }
}
```

---

## Event Envelope & Taxonomy

Every `AuditEvent` serialized to the transport (under the Valkey Stream field `payload`) has the following top-level structure:

| Field | Type | Description |
| :--- | :--- | :--- |
| `event_id` | UUIDv7 | Unique time-ordered event identifier |
| `sequence` | `u64` | Monotonic per-producer publish sequence |
| `timestamp` | ISO-8601 UTC | Event creation timestamp |
| `event_type` | string | Dot-delimited event name (e.g. `Login.Success`) |
| `category` | string | `identity`, `authentication`, `session`, `token`, `client`, `federation`, `mfa`, `admin`, `security` |
| `outcome` | string | `success`, `failure`, `denied` |
| `tenant` | object | `{ "tenant_id": "<uuid\|null>", "tenant_slug": "<string\|null>" }` |
| `actor` | object \| null | `{ "actor_type": "user\|client\|admin\|system", "actor_id": "<opaque_id>" }` |
| `correlation` | object | `{ "request_id", "trace_id", "flow_id", "session_id", "client_id" }` |
| `details` | object | Tagged union `{ "type": "...", "data": { ... } }` (PII-free) |

### Supported Event Types

- **Identity:** `User.Created`, `User.Updated`, `User.Deleted`, `User.EmailVerified`, `User.EmailVerificationResent`, `User.PasswordChanged`, `User.GroupsUpdated`, `Group.Created`, `Group.Updated`, `Group.Deleted`
- **Authentication:** `Login.Success`, `Login.Failure`, `Logout.Success`, `AuthFlow.Started`, `AuthFlow.StepCompleted`, `AuthFlow.StepFailed`, `AuthFlow.Completed`
- **MFA:** `Mfa.Enrolled`, `Mfa.ChallengeSent`, `Mfa.ChallengeSuccess`, `Mfa.ChallengeFailure`
- **Session:** `Session.Created`, `Session.Extended`, `Session.Revoked`
- **Token & OAuth:** `AuthorizationCode.Issued`, `Par.Created`, `DeviceCode.Issued`, `DeviceCode.Authorized`, `AccessToken.Issued`, `AccessToken.Refresh`, `IdToken.Issued`, `Token.Revoked`, `Token.Introspected`, `Token.ReplayDetected`
- **Client:** `ClientAuth.Success`, `ClientAuth.Failure`, `Client.Created`, `Client.Updated`, `Client.SecretRotationWarningSent`, `Client.SecretRotated`
- **Federation:** `Federation.Initiated`, `Federation.Success`, `Federation.Failure`, `Federation.LogoutReceived`
- **Admin & Security:** `Tenant.Created`, `Tenant.Updated`, `Key.Generated`, `Key.Rotated`, `Key.Deactivated`, `Idp.Created`, `Idp.Updated`, `AuthFlowConfig.Created`, `AuthFlowConfig.Updated`, `AuthFlowConfig.Deleted`, `TokenContract.Upserted`, `TokenContract.Deleted`, `Hooks.Updated`, `GlobalScope.Upserted`, `GlobalScope.Deleted`, `GlobalSettings.Updated`, `Config.Imported`, `Hook.Rejected`, `RateLimit.Exceeded`

---

## Implementing Custom Transports

To add a new transport (e.g., Kafka or Valkey Pub/Sub), implement `AuditTransportPublisher` and `AuditTransportConsumer` from `rciam_domain::ports::audit`:

```rust
#[async_trait]
pub trait AuditTransportPublisher: Send + Sync {
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError>;
    async fn health_check(&self) -> Result<(), DomainError>;
}

#[async_trait]
pub trait AuditTransportConsumer: Send + Sync {
    async fn run(
        &self,
        group: &str,
        consumer_name: &str,
        handler: Arc<dyn AuditEventHandler>,
        shutdown: ShutdownSignal,
    ) -> Result<(), DomainError>;
}
```

---

## Example Consumers

See [`examples/audit-consumers/`](../examples/audit-consumers/) for ready-to-adapt external SIEM consumer examples:

- **Rust (`ValkeyStreamsTransport` + `AuditEventHandler`):** [`examples/audit-consumers/rust_siem_consumer.rs`](../examples/audit-consumers/rust_siem_consumer.rs)
- **Python (`redis-py` / `valkey-py` consumer group -> SIEM webhook):** [`examples/audit-consumers/python_siem_consumer.py`](../examples/audit-consumers/python_siem_consumer.py)

---

## Tamper-Evident Persistent Audit Log (`audit_events`)

In addition to streaming to Valkey Streams, `rciam-server` persists audit events into an append-only PostgreSQL `audit_events` table (`migrations/0012_unified_authenticators_and_audit.sql`) with per-tenant SHA-256 hash chaining (`prev_hash` → `event_hash`, serialized with `pg_advisory_xact_lock`).

### New Authenticator Lifecycle Events

| Event Type | Category | Description |
| :--- | :--- | :--- |
| `Authenticator.Renamed` | `mfa` | User or admin renamed an authenticator |
| `Authenticator.Suspended` | `mfa` | Admin temporarily suspended an authenticator (reason required) |
| `Authenticator.Reactivated` | `mfa` | Admin reactivated a suspended authenticator (revoked devices cannot be reactivated) |
| `Authenticator.Revoked` | `mfa` | Authenticator revoked (reason required; optionally revokes sessions) |
| `Authenticator.ReenrollmentRequired` | `mfa` | Admin forced re-enrollment before next full session |
| `Authenticator.CounterAnomaly` | `mfa` | WebAuthn signature counter regression detected (risk signal) |
| `EmailChange.Initiated` / `EmailChange.Completed` | `identity` | Verified email address change workflow |
| `EnrollmentInvitation.Issued` | `mfa` | Single-use short-lived enrollment invitation issued |
| `RecoveryState.Entered` | `mfa` | Account entered recovery state (e.g., last strong factor revoked) |

### Tenant Admin Audit API

| Endpoint | Purpose |
| :--- | :--- |
| `GET /t/{tenant_slug}/admin/audit/events` | Paginated query filtered by `target_user_id`, `category`, `event_type`, `since`, `until`, `before_seq`, `limit` |
| `GET /t/{tenant_slug}/admin/audit/events/export` | Export tenant audit events as `jsonl` (default) or `csv` (`?format=csv`) |
| `GET /t/{tenant_slug}/admin/audit/verify-chain` | Recompute and verify the tenant's SHA-256 hash chain integrity |

