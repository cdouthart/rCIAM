# Observability (Prometheus & OpenTelemetry)

rCIAM ships native, feature-gated observability in `rciam-server` (`metrics` and `otel` Cargo features, both enabled by default):

- **Prometheus `/metrics`:** Served exclusively on a dedicated internal listener (`server.metrics_bind_addr`, default `127.0.0.1:9090`). The server refuses to start if `server.metrics_bind_addr` matches `server.bind_addr`, and `/metrics` is intentionally absent from the public HTTP router, OpenAPI 3.1 document, and Kubernetes Ingress.
- **OpenTelemetry OTLP Traces:** Pure-Rust OTLP HTTP/protobuf (`reqwest` + `rustls`, no `protoc` or OpenSSL dependency) exporting spans with W3C `traceparent` / `tracestate` context propagation and parent-based ratio sampling.
- **`rciam::metrics` Bridge:** A `tracing_subscriber::Layer` translates structured `rciam::metrics` events into native Prometheus counters while **explicitly dropping `tenant_id`** to preserve bounded label cardinality.

## Configuration

### TOML (`config/default.toml`)

```toml
[server]
bind_addr = "127.0.0.1:8080"
# Set to "" to disable the dedicated internal listener.
metrics_bind_addr = "127.0.0.1:9090"

[observability]
metrics_enabled = true
db_pool_sample_interval_secs = 15

[observability.otel]
enabled = false
# Falls back to OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, OTEL_EXPORTER_OTLP_ENDPOINT,
# or http://127.0.0.1:4318/v1/traces.
# endpoint = "http://otel-collector:4318/v1/traces"
service_name = "rciam-server"
sample_ratio = 1.0
```

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RCIAM_SERVER__METRICS_BIND_ADDR` | `127.0.0.1:9090` | Internal listener bind address (`""` disables it). |
| `RCIAM_OBSERVABILITY__METRICS_ENABLED` | `true` | Enables Prometheus recorder, bridge layer, and `/metrics`. |
| `RCIAM_OBSERVABILITY__DB_POOL_SAMPLE_INTERVAL_SECS` | `15` | SQLx pool gauge snapshot interval (seconds). |
| `RCIAM_OBSERVABILITY__OTEL__ENABLED` | `false` | Enables OTLP HTTP/protobuf trace export. |
| `RCIAM_OBSERVABILITY__OTEL__ENDPOINT` | *(unset)* | Explicit OTLP traces endpoint (`http://` or `https://`). |
| `RCIAM_OBSERVABILITY__OTEL__SERVICE_NAME` | `rciam-server` | Resource `service.name` attribute. |
| `RCIAM_OBSERVABILITY__OTEL__SAMPLE_RATIO` | `1.0` | Finite parent-based head sampling ratio in `[0.0, 1.0]`. |

### Cargo Feature Flags (`apps/server`)

- Default: `metrics`, `otel`
- Minimal build: `cargo build -p rciam-server --no-default-features`
- Metrics only: `cargo build -p rciam-server --no-default-features --features metrics`
- OTel only: `cargo build -p rciam-server --no-default-features --features otel`

## Metric Catalog & Cardinality Guarantees

All metrics strictly exclude high-cardinality or PII labels (`tenant_id`, `user_id`, `client_id`, raw UUIDs, email addresses, IP addresses). HTTP routes use Axum `MatchedPath` templates (e.g., `/t/{tenant_slug}/admin/users/{user_id}/unlock`).

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `rciam_build_info` | Gauge | `version` | Constant `1` gauge for the running server version. |
| `rciam_http_requests_total` | Counter | `method`, `route`, `status`, `status_class` | Total HTTP requests on matched routes. |
| `rciam_http_request_duration_seconds` | Histogram | `method`, `route`, `status_class` | HTTP request latency distribution. |
| `rciam_http_requests_in_flight` | Gauge | *(none)* | Currently executing HTTP requests (RAII-guarded). |
| `rciam_db_pool_connections_total` | Gauge | *(none)* | Total connections in the SQLx PostgreSQL pool. |
| `rciam_db_pool_connections_idle` | Gauge | *(none)* | Idle connections in the SQLx PostgreSQL pool. |
| `rciam_db_pool_connections_active` | Gauge | *(none)* | Active checked-out connections in the SQLx pool. |
| `rciam_db_pool_connections_max` | Gauge | *(none)* | Configured maximum SQLx pool connections. |
| `rciam_cache_lookups_total` | Counter | `topic`, `result` (`hit`/`miss`) | TTL cache lookups (`tenant`, `jwks`, `token_contracts`, `discovery`). |
| `rciam_cache_invalidations_total` | Counter | `topic` | Cluster cache invalidations received via PG `LISTEN`/`NOTIFY`. |
| `rciam_oauth_grants_total` | Counter | `grant_type`, `outcome`, `error_code` | OAuth 2.0 token grant attempts and RFC error codes. |
| `rciam_oauth_grant_duration_seconds` | Histogram | `grant_type`, `outcome` | OAuth 2.0 token grant execution latency. |
| `rciam_federation_requests_total` | Counter | `protocol`, `operation`, `outcome` | Upstream OIDC/SAML operations (`code_exchange`, `backchannel_logout`, `acs_verify`, `slo_verify`). |
| `rciam_federation_duration_seconds` | Histogram | `protocol`, `operation`, `outcome` | Upstream OIDC/SAML operation latency. |
| `rciam_rate_limit_decisions_total` | Counter | `outcome` (`allowed`/`limited`/`fallback`) | HTTP rate-limiter decisions. |
| `rciam_account_lockouts_total` | Counter | `outcome` (`locked`/`blocked_while_locked`) | Persistent account lockout transitions and blocks. |
| `rciam_hibp_checks_total` | Counter | `outcome` | HIBP screening (`clean`, `breached_blocked`, `breached_warned`, `error_fail_open`, `error_fail_closed`). |
| `rciam_authenticator_otp_send_total` | Counter | `purpose`, `outcome` | Bridged from `rciam::metrics` (`authenticator.otp.send`). |
| `rciam_authenticator_otp_verify_total` | Counter | `purpose`, `outcome` | Bridged from `rciam::metrics` (`authenticator.otp.verify`). |
| `rciam_authenticator_mail_delivery_total` | Counter | `job_type`, `outcome` | Bridged from `rciam::metrics` (`authenticator.mail.delivery`). |
| `rciam_authenticator_webauthn_verify_total` | Counter | `outcome` | Bridged from `rciam::metrics` (`authenticator.webauthn.verify`). |
| `rciam_authenticator_admin_actions_total` | Counter | `action` | Bridged from `rciam::metrics` (`authenticator.admin.action`). |
| `rciam_webhook_deliveries_total` | Counter | `outcome` | Bridged from `rciam::metrics` (`webhook.delivery`: `enqueued`, `delivered`, `retrying`, `dead_letter`). |
| `rciam_events_total` | Counter | `metric`, `outcome` | Fallback for uncategorized `rciam::metrics` events. |

## Kubernetes & Helm Deployment

The Helm chart (`deploy/helm/rciam`) exposes the internal `metrics` port (`9090`) on the `server` Deployment and Service (never on `Ingress`):

- Pod annotations (`prometheus.io/scrape`, `prometheus.io/port`, `prometheus.io/path`) are enabled by default via `server.metrics.podAnnotations: true`.
- Optional Prometheus Operator `ServiceMonitor` (`deploy/helm/rciam/templates/servicemonitor.yaml`):
  ```yaml
  server:
    metrics:
      serviceMonitor:
        enabled: true
        interval: 30s
        scrapeTimeout: 10s
        additionalLabels:
          release: kube-prometheus-stack
  networkPolicy:
    metricsNamespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: monitoring
  ```

## Example PromQL Alert Rules

```promql
# High 5xx HTTP error ratio
sum(rate(rciam_http_requests_total{status_class="5xx"}[5m]))
  / clamp_min(sum(rate(rciam_http_requests_total[5m])), 1) > 0.02

# PostgreSQL pool saturation (>85% active)
rciam_db_pool_connections_active / clamp_min(rciam_db_pool_connections_max, 1) > 0.85

# WebAuthn counter anomaly (potential cloned authenticator)
increase(rciam_authenticator_webauthn_verify_total{outcome="counter_anomaly"}[5m]) > 0

# Distributed rate-limit store fallback active
increase(rciam_rate_limit_decisions_total{outcome="fallback"}[5m]) > 0
```

> [!WARNING]
> `/metrics` is unauthenticated. The Helm default `server.metrics.bindAddr: 0.0.0.0:9090` is only safe when the pod network is restricted: enable `networkPolicy` and set `networkPolicy.metricsNamespaceSelector` to your Prometheus namespace, never route port 9090 through an Ingress or public Service, and prefer `ServiceMonitor` scraping inside the cluster.
