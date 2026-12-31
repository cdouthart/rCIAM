#[cfg(not(feature = "metrics"))]
use std::net::SocketAddr;

use axum::body::Body;
use axum::http::Request;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::AppConfig;

#[cfg(feature = "metrics")]
pub use prom::{
    PrometheusHandle, RciamMetricsBridgeLayer, record_db_pool_metrics, spawn_metrics_server,
};

#[cfg(not(feature = "metrics"))]
#[derive(Clone)]
pub struct PrometheusHandle;

#[cfg(not(feature = "metrics"))]
pub fn record_db_pool_metrics(_pool: &sqlx::PgPool) {}

/// Runtime handles returned by [`init_observability`].
pub struct ObservabilityRuntime {
    pub prometheus_handle: Option<PrometheusHandle>,
    #[cfg(feature = "otel")]
    tracer_provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl ObservabilityRuntime {
    /// Flushes and shuts down background telemetry exporters gracefully.
    pub fn shutdown(self) {
        #[cfg(feature = "otel")]
        if let Some(provider) = self.tracer_provider
            && let Err(err) = provider.shutdown()
        {
            tracing::warn!(error = %err, "failed to shut down OpenTelemetry tracer provider");
        }
    }
}

/// Builds the HTTP request tracing span and attaches any inbound W3C Trace Context
/// (`traceparent` / `tracestate`) when the `otel` feature is enabled.
pub fn make_http_span(req: &Request<Body>) -> tracing::Span {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let span = tracing::info_span!(
        "http.request",
        method = %req.method(),
        uri = %req.uri().path(),
        request_id = %request_id,
    );
    #[cfg(feature = "otel")]
    {
        use opentelemetry::propagation::Extractor;
        use tracing_opentelemetry::OpenTelemetrySpanExt;

        struct HeaderExtractor<'a>(&'a axum::http::HeaderMap);

        impl Extractor for HeaderExtractor<'_> {
            fn get(&self, key: &str) -> Option<&str> {
                self.0.get(key).and_then(|v| v.to_str().ok())
            }

            fn keys(&self) -> Vec<&str> {
                self.0.keys().map(axum::http::HeaderName::as_str).collect()
            }
        }

        let parent_cx = opentelemetry::global::get_text_map_propagator(|propagator| {
            propagator.extract(&HeaderExtractor(req.headers()))
        });
        let _ = span.set_parent(parent_cx);
    }
    span
}

/// Initializes structured tracing, the optional Prometheus recorder & `rciam::metrics`
/// bridge layer, and the optional OpenTelemetry OTLP HTTP/protobuf trace exporter.
pub fn init_observability(
    cfg: &AppConfig,
    enable_exporters: bool,
) -> anyhow::Result<ObservabilityRuntime> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let json_logs = std::env::var("RCIAM_LOG_FORMAT")
        .unwrap_or_default()
        .eq_ignore_ascii_case("json");

    #[cfg(feature = "metrics")]
    let (prometheus_handle, bridge_layer) = if enable_exporters && cfg.observability.metrics_enabled
    {
        let handle = prom::install_prometheus_recorder()?;
        (Some(handle), Some(RciamMetricsBridgeLayer))
    } else {
        (None, None)
    };
    #[cfg(not(feature = "metrics"))]
    let prometheus_handle: Option<PrometheusHandle> = None;

    #[cfg(feature = "otel")]
    let (tracer_provider, otel_layer) = {
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        if enable_exporters && cfg.observability.otel.enabled {
            let provider = otel::build_tracer_provider(&cfg.observability.otel)?;
            let tracer = opentelemetry::trace::TracerProvider::tracer(&provider, "rciam-server");
            let layer = tracing_opentelemetry::layer().with_tracer(tracer);
            (Some(provider), Some(layer))
        } else {
            (None, None)
        }
    };

    let registry = tracing_subscriber::registry().with(env_filter);

    #[cfg(all(feature = "metrics", feature = "otel"))]
    {
        let registry = registry.with(bridge_layer).with(otel_layer);
        if json_logs {
            registry
                .with(tracing_subscriber::fmt::layer().json())
                .try_init()
                .ok();
        } else {
            registry
                .with(tracing_subscriber::fmt::layer())
                .try_init()
                .ok();
        }
    }
    #[cfg(all(feature = "metrics", not(feature = "otel")))]
    {
        let registry = registry.with(bridge_layer);
        if json_logs {
            registry
                .with(tracing_subscriber::fmt::layer().json())
                .try_init()
                .ok();
        } else {
            registry
                .with(tracing_subscriber::fmt::layer())
                .try_init()
                .ok();
        }
    }
    #[cfg(all(not(feature = "metrics"), feature = "otel"))]
    {
        let registry = registry.with(otel_layer);
        if json_logs {
            registry
                .with(tracing_subscriber::fmt::layer().json())
                .try_init()
                .ok();
        } else {
            registry
                .with(tracing_subscriber::fmt::layer())
                .try_init()
                .ok();
        }
    }
    #[cfg(all(not(feature = "metrics"), not(feature = "otel")))]
    {
        if json_logs {
            registry
                .with(tracing_subscriber::fmt::layer().json())
                .try_init()
                .ok();
        } else {
            registry
                .with(tracing_subscriber::fmt::layer())
                .try_init()
                .ok();
        }
    }

    if enable_exporters && cfg.observability.metrics_enabled && cfg!(not(feature = "metrics")) {
        tracing::warn!(
            "observability.metrics_enabled is true, but rciam-server was compiled without the `metrics` feature"
        );
    }
    if enable_exporters && cfg.observability.otel.enabled && cfg!(not(feature = "otel")) {
        tracing::warn!(
            "observability.otel.enabled is true, but rciam-server was compiled without the `otel` feature"
        );
    }

    Ok(ObservabilityRuntime {
        prometheus_handle,
        #[cfg(feature = "otel")]
        tracer_provider,
    })
}

/// Spawns the dedicated internal Prometheus listener if configured and compiled with `metrics`.
#[cfg(not(feature = "metrics"))]
pub fn spawn_metrics_server(
    _bind_addr: SocketAddr,
    _handle: PrometheusHandle,
    _pool: sqlx::PgPool,
    _shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    anyhow::bail!("metrics feature is disabled")
}

#[cfg(feature = "metrics")]
mod prom {
    use std::fmt;
    use std::net::SocketAddr;

    use anyhow::Context;
    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    pub use metrics_exporter_prometheus::PrometheusHandle;
    use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::Context as LayerContext;

    const DURATION_BUCKETS: &[f64] = &[
        0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    ];

    pub fn install_prometheus_recorder() -> anyhow::Result<PrometheusHandle> {
        let recorder = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Suffix("_duration_seconds".to_owned()),
                DURATION_BUCKETS,
            )
            .context("failed to configure Prometheus histogram buckets")?
            .build_recorder();
        let handle = recorder.handle();
        // Ignore SetRecorderError if a global recorder was already installed in-process (e.g., tests).
        let _ = metrics::set_global_recorder(recorder);
        register_metric_descriptions();
        metrics::gauge!("rciam_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
        Ok(handle)
    }

    fn register_metric_descriptions() {
        metrics::describe_gauge!(
            "rciam_build_info",
            "Constant 1 gauge carrying the running rciam-server version."
        );
        metrics::describe_counter!(
            "rciam_http_requests_total",
            "Total HTTP requests handled by rciam-server."
        );
        metrics::describe_histogram!(
            "rciam_http_request_duration_seconds",
            "HTTP request latency distribution in seconds."
        );
        metrics::describe_gauge!(
            "rciam_http_requests_in_flight",
            "Number of HTTP requests currently being processed."
        );
        metrics::describe_gauge!(
            "rciam_db_pool_connections_total",
            "Current total connections owned by the SQLx PostgreSQL pool."
        );
        metrics::describe_gauge!(
            "rciam_db_pool_connections_idle",
            "Current idle connections in the SQLx PostgreSQL pool."
        );
        metrics::describe_gauge!(
            "rciam_db_pool_connections_active",
            "Current checked-out active connections in the SQLx PostgreSQL pool."
        );
        metrics::describe_gauge!(
            "rciam_db_pool_connections_max",
            "Configured maximum connections for the SQLx PostgreSQL pool."
        );
        metrics::describe_counter!(
            "rciam_cache_lookups_total",
            "Total in-memory TTL cache lookups partitioned by topic and hit/miss result."
        );
        metrics::describe_counter!(
            "rciam_cache_invalidations_total",
            "Total cluster cache invalidation notifications applied by topic."
        );
        metrics::describe_counter!(
            "rciam_oauth_grants_total",
            "Total OAuth 2.0 token grant attempts by grant_type, outcome, and error_code."
        );
        metrics::describe_histogram!(
            "rciam_oauth_grant_duration_seconds",
            "OAuth 2.0 token grant execution latency in seconds."
        );
        metrics::describe_counter!(
            "rciam_federation_requests_total",
            "Total upstream OIDC/SAML federation operations by protocol, operation, and outcome."
        );
        metrics::describe_histogram!(
            "rciam_federation_duration_seconds",
            "Upstream OIDC/SAML federation operation latency in seconds."
        );
        metrics::describe_counter!(
            "rciam_rate_limit_decisions_total",
            "Total HTTP rate-limiter decisions (allowed, limited, fallback)."
        );
        metrics::describe_counter!(
            "rciam_account_lockouts_total",
            "Total persistent account lockout events."
        );
        metrics::describe_counter!(
            "rciam_hibp_checks_total",
            "Total Have I Been Pwned k-anonymity password screening outcomes."
        );
        metrics::describe_counter!(
            "rciam_authenticator_otp_send_total",
            "Total email OTP send attempts bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_authenticator_otp_verify_total",
            "Total email OTP verification attempts bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_authenticator_mail_delivery_total",
            "Total background email deliveries bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_authenticator_webauthn_verify_total",
            "Total WebAuthn assertion verifications bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_authenticator_admin_actions_total",
            "Total admin authenticator actions bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_webhook_deliveries_total",
            "Total event webhook delivery lifecycle events bridged from rciam::metrics."
        );
        metrics::describe_counter!(
            "rciam_events_total",
            "Fallback counter for uncategorized rciam::metrics structured tracing events."
        );
    }

    /// Updates SQLx PostgreSQL connection pool gauges.
    pub fn record_db_pool_metrics(pool: &sqlx::PgPool) {
        let total = pool.size();
        let idle = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
        let active = total.saturating_sub(idle);
        let max = pool.options().get_max_connections();

        metrics::gauge!("rciam_db_pool_connections_total").set(f64::from(total));
        metrics::gauge!("rciam_db_pool_connections_idle").set(f64::from(idle));
        metrics::gauge!("rciam_db_pool_connections_active").set(f64::from(active));
        metrics::gauge!("rciam_db_pool_connections_max").set(f64::from(max));
    }

    #[derive(Clone)]
    struct MetricsState {
        handle: PrometheusHandle,
        pool: Option<sqlx::PgPool>,
    }

    /// Builds the dedicated internal Axum router serving `/metrics` and `/healthz`.
    pub fn build_metrics_router(handle: PrometheusHandle, pool: Option<sqlx::PgPool>) -> Router {
        Router::new()
            .route("/metrics", get(metrics_handler))
            .route("/healthz", get(|| async { (StatusCode::OK, "ok") }))
            .with_state(MetricsState { handle, pool })
    }

    async fn metrics_handler(State(state): State<MetricsState>) -> Response {
        if let Some(pool) = &state.pool {
            record_db_pool_metrics(pool);
        }
        let body = state.handle.render();
        let mut resp = (StatusCode::OK, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }

    /// Eagerly binds `bind_addr` and spawns the internal Prometheus scrape server.
    pub fn spawn_metrics_server(
        bind_addr: SocketAddr,
        handle: PrometheusHandle,
        pool: sqlx::PgPool,
        shutdown: CancellationToken,
    ) -> anyhow::Result<JoinHandle<()>> {
        let std_listener = std::net::TcpListener::bind(bind_addr).with_context(|| {
            format!("failed to bind Prometheus metrics listener on {bind_addr}")
        })?;
        std_listener
            .set_nonblocking(true)
            .context("failed to set metrics listener to non-blocking mode")?;
        let listener = tokio::net::TcpListener::from_std(std_listener)
            .context("failed to convert metrics TcpListener to tokio")?;
        let router = build_metrics_router(handle, Some(pool));
        tracing::info!(addr = %bind_addr, "listening for internal Prometheus /metrics scrapes");

        Ok(tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown.cancelled().await;
                })
                .await
            {
                tracing::warn!(error = %err, "metrics HTTP server exited with error");
            }
        }))
    }

    /// `tracing_subscriber::Layer` that bridges structured `rciam::metrics` tracing events
    /// into low-cardinality Prometheus counters, intentionally dropping `tenant_id`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct RciamMetricsBridgeLayer;

    #[derive(Default)]
    struct MetricEventVisitor {
        metric: Option<String>,
        outcome: Option<String>,
        purpose: Option<String>,
        job_type: Option<String>,
        action: Option<String>,
        count: Option<u64>,
    }

    impl MetricEventVisitor {
        fn record_str_field(&mut self, field: &Field, value: &str) {
            match field.name() {
                "metric" => self.metric = Some(value.to_owned()),
                "outcome" => self.outcome = Some(value.to_owned()),
                "purpose" => self.purpose = Some(value.to_owned()),
                "job_type" => self.job_type = Some(value.to_owned()),
                "action" => self.action = Some(value.to_owned()),
                // Explicitly ignore `tenant_id` and any other fields to preserve bounded cardinality.
                _ => {}
            }
        }
    }

    impl Visit for MetricEventVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.record_str_field(field, value);
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            if field.name() == "count" {
                self.count = Some(value);
            }
        }

        fn record_i64(&mut self, field: &Field, value: i64) {
            if field.name() == "count" && value >= 0 {
                self.count = u64::try_from(value).ok();
            }
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            if matches!(
                field.name(),
                "metric" | "outcome" | "purpose" | "job_type" | "action"
            ) {
                let raw = format!("{value:?}");
                let trimmed = raw.trim_matches('"');
                self.record_str_field(field, trimmed);
            }
        }
    }

    impl<S> Layer<S> for RciamMetricsBridgeLayer
    where
        S: Subscriber,
    {
        fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
            if event.metadata().target() != "rciam::metrics" {
                return;
            }
            let mut visitor = MetricEventVisitor::default();
            event.record(&mut visitor);
            let Some(metric) = visitor.metric else {
                return;
            };
            let outcome = visitor.outcome.unwrap_or_else(|| "unknown".to_owned());
            match metric.as_str() {
                "authenticator.otp.send" => {
                    let purpose = visitor.purpose.unwrap_or_else(|| "unknown".to_owned());
                    metrics::counter!(
                        "rciam_authenticator_otp_send_total",
                        "purpose" => purpose,
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
                "authenticator.otp.verify" => {
                    let purpose = visitor.purpose.unwrap_or_else(|| "unknown".to_owned());
                    metrics::counter!(
                        "rciam_authenticator_otp_verify_total",
                        "purpose" => purpose,
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
                "authenticator.mail.delivery" => {
                    let job_type = visitor.job_type.unwrap_or_else(|| "unknown".to_owned());
                    metrics::counter!(
                        "rciam_authenticator_mail_delivery_total",
                        "job_type" => job_type,
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
                "authenticator.webauthn.verify" => {
                    metrics::counter!(
                        "rciam_authenticator_webauthn_verify_total",
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
                "authenticator.admin.action" => {
                    let action = visitor.action.unwrap_or_else(|| "unknown".to_owned());
                    let count = visitor.count.unwrap_or(1);
                    metrics::counter!(
                        "rciam_authenticator_admin_actions_total",
                        "action" => action,
                    )
                    .increment(count);
                }
                "webhook.delivery" => {
                    metrics::counter!(
                        "rciam_webhook_deliveries_total",
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
                other => {
                    metrics::counter!(
                        "rciam_events_total",
                        "metric" => other.to_owned(),
                        "outcome" => outcome,
                    )
                    .increment(1);
                }
            }
        }
    }
}

#[cfg(feature = "otel")]
mod otel {
    use anyhow::Context;
    use opentelemetry::KeyValue;
    use opentelemetry_otlp::{Protocol, WithExportConfig};
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};

    use crate::config::OtelConfig;

    pub fn build_tracer_provider(cfg: &OtelConfig) -> anyhow::Result<SdkTracerProvider> {
        let endpoint = cfg.effective_endpoint();
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(&endpoint)
            .build()
            .with_context(|| format!("failed to build OTLP HTTP span exporter for '{endpoint}'"))?;

        let resource = Resource::builder()
            .with_service_name(cfg.service_name.clone())
            .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
            .build();

        let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(cfg.sample_ratio)));

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(resource)
            .with_sampler(sampler)
            .build();

        tracing::info!(
            endpoint = %endpoint,
            service_name = %cfg.service_name,
            sample_ratio = cfg.sample_ratio,
            "OpenTelemetry OTLP trace exporter initialized"
        );
        Ok(provider)
    }
}

#[cfg(all(test, feature = "metrics"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[test]
    fn bridge_layer_maps_rciam_metrics_and_drops_tenant_id() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let subscriber = tracing_subscriber::registry().with(RciamMetricsBridgeLayer);

        metrics::with_local_recorder(&recorder, || {
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(
                    target: "rciam::metrics",
                    metric = "authenticator.otp.send",
                    tenant_id = "tenant-secret-uuid-1234",
                    purpose = "login",
                    outcome = "sent",
                    "authenticator metric"
                );
                tracing::info!(
                    target: "rciam::metrics",
                    metric = "authenticator.admin.action",
                    tenant_id = "tenant-secret-uuid-1234",
                    action = "bulk_execute",
                    count = 3u64,
                    "authenticator metric"
                );
                tracing::info!(
                    target: "rciam::metrics",
                    metric = "custom.signal",
                    tenant_id = "tenant-secret-uuid-1234",
                    outcome = "ok",
                    "custom metric"
                );
            });
        });

        let rendered = handle.render();
        assert!(
            rendered.contains(
                r#"rciam_authenticator_otp_send_total{purpose="login",outcome="sent"} 1"#
            ),
            "missing otp send counter:\n{rendered}"
        );
        assert!(
            rendered
                .contains(r#"rciam_authenticator_admin_actions_total{action="bulk_execute"} 3"#),
            "missing admin action counter:\n{rendered}"
        );
        assert!(
            rendered.contains(r#"rciam_events_total{metric="custom.signal",outcome="ok"} 1"#),
            "missing fallback event counter:\n{rendered}"
        );
        assert!(
            !rendered.contains("tenant_id"),
            "tenant_id label leaked into Prometheus output:\n{rendered}"
        );
        assert!(
            !rendered.contains("tenant-secret-uuid-1234"),
            "tenant_id value leaked into Prometheus output:\n{rendered}"
        );
    }

    #[tokio::test]
    async fn metrics_router_serves_prometheus_exposition_and_healthz() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            metrics::gauge!("rciam_build_info", "version" => "0.1.0").set(1.0);
        });
        let app = prom::build_metrics_router(handle, None);

        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let scrape = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scrape.status(), StatusCode::OK);
        assert_eq!(
            scrape
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        assert_eq!(
            scrape
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(scrape.into_body(), 1024 * 64)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            text.contains(r#"rciam_build_info{version="0.1.0"} 1"#),
            "unexpected metrics payload:\n{text}"
        );
    }

    #[cfg(feature = "otel")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn otel_http_exporter_sends_spans_to_mock_collector() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tracing_subscriber::layer::SubscriberExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let received_clone = received.clone();

        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 64 * 1024];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                received_clone.lock().unwrap().push(head);
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let cfg = crate::config::OtelConfig {
            enabled: true,
            endpoint: Some(format!("http://{addr}/v1/traces")),
            service_name: "rciam-server-test".to_owned(),
            sample_ratio: 1.0,
        };
        let provider = super::otel::build_tracer_provider(&cfg).unwrap();
        let tracer = opentelemetry::trace::TracerProvider::tracer(&provider, "test-tracer");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("rciam.test.span");
            let _entered = span.enter();
            tracing::info!("inside test span");
        });

        let _ = tokio::task::spawn_blocking(move || provider.shutdown()).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;

        let requests = received.lock().unwrap();
        assert_eq!(requests.len(), 1, "expected 1 OTLP HTTP POST request");
        assert!(
            requests[0].starts_with("POST /v1/traces "),
            "unexpected request line: {}",
            requests[0]
        );
    }

    #[cfg(feature = "metrics")]
    #[test]
    fn metrics_bridge_records_webhook_delivery_counter() {
        use tracing_subscriber::layer::SubscriberExt;

        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let subscriber = tracing_subscriber::registry().with(super::RciamMetricsBridgeLayer);
        metrics::with_local_recorder(&recorder, || {
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(
                    target: "rciam::metrics",
                    metric = "webhook.delivery",
                    outcome = "delivered",
                    "webhook metric"
                );
            });
        });
        let rendered = handle.render();
        assert!(
            rendered.contains(r#"rciam_webhook_deliveries_total{outcome="delivered"} 1"#),
            "missing webhook delivery counter in:\n{rendered}"
        );
    }
}
