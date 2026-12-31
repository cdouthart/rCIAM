mod config;
mod observability;
mod state;
mod workers;

use std::sync::Arc;

use anyhow::Context;
use sqlx::postgres::PgPoolOptions;
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use rciam_adapters_inbound::{RouterOptions, build_router_with_options, openapi_json_pretty};
use rciam_adapters_outbound::postgres::clustering::ValkeyRegistrationChallengeStore;
use rciam_adapters_outbound::{
    HttpEventWebhookDispatcher, InMemoryAuditTransport, LoggingEmailSender, PgChainedAuditTee,
    PostgresAuditEventRepository, PostgresWebhookRepository, SecretCipher, SmtpEmailConfig,
    SmtpEmailSender, SmtpTlsMode, ValkeyFederationStateRepository, ValkeyStreamsConfig,
    ValkeyStreamsTransport,
};
use rciam_application::audit::{
    AsyncAuditPublisher, AuditDispatcher, HmacPiiHasher, NoopAuditPublisher,
};
use rciam_application::{WebhookDirectEnqueueTee, WebhookService};
use rciam_domain::ports::audit::{
    AuditPublisher, AuditTransportConsumer, AuditTransportPublisher, PiiHasher,
};
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::values::web::{IssuerUrl, TenantSlug};
use secrecy::SecretString;

use crate::config::{
    AppConfig, AuditTransportKind, EmailTransportKind, FederationStateBackend, SmtpTlsModeConfig,
    load_bootstrap_manifests_from_spec, validate_observability_config, validate_trusted_proxies,
};
use crate::state::AppState;
use crate::workers::AuditWorkerConfig;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--print-openapi") {
        let doc = openapi_json_pretty().context("failed to serialize OpenAPI 3.1 document")?;
        println!("{doc}");
        return Ok(());
    }
    let migrate_only = args.iter().any(|arg| arg == "--migrate-only");

    let cfg = AppConfig::load()?;
    validate_observability_config(&cfg.server, &cfg.observability)?;
    rciam_adapters_outbound::http_ssrf::validate_extra_ca_config()
        .map_err(|msg| anyhow::anyhow!("invalid outbound HTTP CA configuration: {msg}"))?;
    let obs_runtime = observability::init_observability(&cfg, !migrate_only)?;

    if migrate_only {
        tracing::info!("running database migrations in --migrate-only mode");
        let pool =
            connect_with_retry(&cfg.database.url, cfg.database.max_connections.min(4)).await?;
        sqlx::migrate!("../../migrations").run(&pool).await?;
        tracing::info!("database migrations applied; exiting");
        let _ = tokio::task::spawn_blocking(move || obs_runtime.shutdown()).await;
        return Ok(());
    }
    validate_trusted_proxies(&cfg.server.trusted_proxies)?;
    let config_base_url = cfg
        .server
        .base_url
        .as_deref()
        .map(IssuerUrl::parse_base_url)
        .transpose()
        .context("invalid server.base_url (RCIAM_SERVER__BASE_URL)")?;
    let global_admin_tenant = cfg
        .server
        .global_admin_tenant
        .as_deref()
        .map(TenantSlug::parse)
        .transpose()
        .context("invalid server.global_admin_tenant (RCIAM_SERVER__GLOBAL_ADMIN_TENANT)")?;
    tracing::info!(
        bind_addr = %cfg.server.bind_addr,
        base_url = ?config_base_url.as_ref().map(IssuerUrl::as_str),
        global_admin_tenant = ?global_admin_tenant.as_ref().map(TenantSlug::as_str),
        trusted_proxies = ?cfg.server.trusted_proxies,
        dpop_nonce_secret_configured = cfg.security.dpop_nonce_secret.is_some(),
        master_key_configured = cfg.security.effective_master_key().is_some(),
        registration_hmac_secret_configured = cfg.security.registration_hmac_secret.is_some(),
        "starting rCIAM server"
    );

    let pool = connect_with_retry(&cfg.database.url, cfg.database.max_connections).await?;

    if cfg.database.run_migrations {
        sqlx::migrate!("../../migrations").run(&pool).await?;
        tracing::info!("database migrations applied");
    } else {
        tracing::info!("skipping startup database migrations (database.run_migrations = false)");
    }

    let secret_cipher = match cfg.security.effective_master_key() {
        Some(raw_key) => {
            let mut cipher = SecretCipher::from_master_key(&cfg.security.master_key_id, &raw_key)
                .context(
                    "invalid security.master_key (RCIAM_SECURITY__MASTER_KEY / RCIAM_CRYPTO__MASTER_KEY)",
                )?;
            for (retired_id, retired_key) in &cfg.security.retired_master_keys {
                cipher = cipher
                    .with_retired_key(retired_id, retired_key)
                    .with_context(|| {
                        format!("invalid security.retired_master_keys entry '{retired_id}'")
                    })?;
            }
            cipher
        }
        None => {
            tracing::warn!(
                "security.master_key (RCIAM_SECURITY__MASTER_KEY) is unset; secrets at rest in PostgreSQL are stored without envelope encryption"
            );
            SecretCipher::noop()
        }
    };
    let shutdown = CancellationToken::new();
    let (audit_publisher, pii_hasher, audit_workers, webhook_service) =
        build_audit_pipeline(&cfg, &pool, &secret_cipher).await?;

    let email_sender = build_email_sender(&cfg)?;
    let write_valkey_state = cfg.federation_state.backend == FederationStateBackend::Valkey;
    let federation_state = match &cfg.federation_state.valkey_url {
        Some(url) => Some(Arc::new(
            ValkeyFederationStateRepository::connect(
                url,
                cfg.federation_state.valkey_cluster,
                pool.clone(),
            )
            .await
            .context("failed to initialize federation state store")?,
        )
            as Arc<dyn rciam_domain::ports::repositories::FederationStateRepository>),
        None if write_valkey_state => {
            anyhow::bail!("federation_state.valkey_url is required for the valkey backend")
        }
        None => None,
    };
    let registration_challenge_store = match &cfg.federation_state.valkey_url {
        Some(url) if !cfg.federation_state.valkey_cluster => Some(Arc::new(
            ValkeyRegistrationChallengeStore::connect(url)
                .await
                .context("failed to initialize registration challenge store")?,
        )
            as Arc<dyn rciam_domain::ports::repositories::RegistrationChallengeStore>),
        Some(_) => {
            tracing::warn!(
                "Valkey cluster mode enabled; using in-memory registration challenge store"
            );
            None
        }
        None => None,
    };
    let rate_limit_valkey_url = cfg
        .rate_limit
        .valkey_url
        .as_deref()
        .or(cfg.federation_state.valkey_url.as_deref());
    let rate_limit_valkey_cluster =
        cfg.rate_limit.valkey_cluster || cfg.federation_state.valkey_cluster;
    let rate_limit_store: Option<Arc<dyn rciam_domain::ports::repositories::RateLimitStore>> =
        match rate_limit_valkey_url {
            Some(url) => Some(Arc::new(
                rciam_adapters_outbound::ValkeyRateLimitStore::connect(
                    url,
                    rate_limit_valkey_cluster,
                )
                .await
                .context("failed to initialize Valkey HTTP rate limit store")?,
            )),
            None => None,
        };
    let router_options = RouterOptions {
        audit_publisher: Some(audit_publisher.clone()),
        pii_hasher: Some(pii_hasher.clone()),
        trusted_proxies: cfg.server.trusted_proxies.clone(),
        rate_limit_max_requests: cfg.rate_limit.max_requests,
        rate_limit_window: std::time::Duration::from_secs(cfg.rate_limit.window_secs.max(1)),
        rate_limit_store,
    };
    let otp_rate_limit_store: Option<
        Arc<dyn rciam_domain::ports::repositories::OtpRateLimitStore>,
    > = match &cfg.federation_state.valkey_url {
        Some(url) if !cfg.federation_state.valkey_cluster => Some(Arc::new(
            rciam_adapters_outbound::ValkeyOtpRateLimitStore::connect(url)
                .await
                .context("failed to initialize Valkey OTP rate limit store")?,
        )),
        _ => None,
    };
    let state = AppState::new_with_security_options(
        pool.clone(),
        audit_publisher,
        pii_hasher,
        email_sender.clone(),
        federation_state.map(|store| (store, write_valkey_state)),
        config_base_url,
        global_admin_tenant,
        cfg.security.dpop_nonce_secret.as_deref(),
        cfg.security.registration_hmac_secret.as_deref(),
        cfg.security.email_otp_hmac_secret.as_deref(),
        registration_challenge_store,
        otp_rate_limit_store,
        secret_cipher.clone(),
        cfg.security.allow_localhost_outbound_http,
        cfg.security.hibp_api_base_url.as_deref(),
        Some(webhook_service),
    );
    state
        .admin_service
        .reload_global_settings()
        .await
        .context("failed to load persisted global settings")?;

    if let Some(bootstrap) = &cfg.bootstrap
        && bootstrap.enabled
    {
        seed_bootstrap(&state, &bootstrap.dir).await?;
    }

    let app = build_router_with_options(state.clone(), router_options)
        .layer(TraceLayer::new_for_http().make_span_with(observability::make_http_span));
    let listener = tokio::net::TcpListener::bind(cfg.server.bind_addr).await?;
    let mut worker_handles = workers::spawn_workers(
        pool.clone(),
        audit_workers,
        Some(state.secret_rotation_service.clone()),
        shutdown.clone(),
    );
    worker_handles.push(workers::spawn_email_job_worker(
        pool.clone(),
        email_sender,
        secret_cipher,
        shutdown.clone(),
    ));
    worker_handles.push(workers::spawn_webhook_delivery_worker(
        pool.clone(),
        state.webhook_service.clone(),
        shutdown.clone(),
    ));
    if cfg.observability.metrics_enabled {
        worker_handles.push(workers::spawn_db_pool_metrics_worker(
            pool.clone(),
            cfg.observability.db_pool_sample_interval_secs,
            shutdown.clone(),
        ));
    }
    if let (Some(metrics_addr), Some(prom_handle)) = (
        cfg.server.metrics_bind_addr,
        obs_runtime.prometheus_handle.clone(),
    ) {
        worker_handles.push(observability::spawn_metrics_server(
            metrics_addr,
            prom_handle,
            pool.clone(),
            shutdown.clone(),
        )?);
    }
    worker_handles.push(state.spawn_cache_invalidation_listener(pool, shutdown.clone()));
    tracing::info!(addr = %cfg.server.bind_addr, "listening for HTTP requests");

    let server_shutdown = shutdown.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        server_shutdown.cancel();
    })
    .await?;

    shutdown.cancel();
    for handle in worker_handles {
        if let Err(err) = handle.await {
            tracing::warn!(error = %err, "background worker task panicked");
        }
    }
    let _ = tokio::task::spawn_blocking(move || obs_runtime.shutdown()).await;
    Ok(())
}

fn build_email_sender(cfg: &AppConfig) -> anyhow::Result<Arc<dyn EmailSender>> {
    match cfg.email.transport {
        EmailTransportKind::Logging => {
            tracing::info!(
                log_sensitive_payloads = cfg.email.log_sensitive_payloads,
                "email transport: logging"
            );
            Ok(Arc::new(
                LoggingEmailSender::new().with_sensitive_logging(cfg.email.log_sensitive_payloads),
            ))
        }
        EmailTransportKind::Smtp => {
            let tls = match cfg.email.smtp.tls {
                SmtpTlsModeConfig::None => SmtpTlsMode::None,
                SmtpTlsModeConfig::StartTls => SmtpTlsMode::StartTls,
                SmtpTlsModeConfig::Tls => SmtpTlsMode::Tls,
            };
            tracing::info!(
                host = %cfg.email.smtp.host,
                port = cfg.email.smtp.port,
                tls = ?cfg.email.smtp.tls,
                from = %cfg.email.from_address,
                "email transport: smtp"
            );
            let sender = SmtpEmailSender::new(SmtpEmailConfig {
                host: cfg.email.smtp.host.clone(),
                port: cfg.email.smtp.port,
                username: cfg.email.smtp.username.clone(),
                password: cfg.email.smtp.password.clone().map(SecretString::from),
                from_address: cfg.email.from_address.clone(),
                from_name: cfg.email.from_name.clone(),
                tls,
            })?;
            Ok(Arc::new(sender))
        }
    }
}

async fn build_audit_pipeline(
    cfg: &AppConfig,
    pool: &sqlx::PgPool,
    secret_cipher: &SecretCipher,
) -> anyhow::Result<(
    Arc<dyn AuditPublisher>,
    Arc<dyn PiiHasher>,
    Option<AuditWorkerConfig>,
    WebhookService,
)> {
    if !cfg.audit.enabled {
        tracing::info!("audit event pipeline disabled");
        let noop_audit: Arc<dyn AuditPublisher> = Arc::new(NoopAuditPublisher);
        let webhook_service = WebhookService::new(
            Arc::new(
                PostgresWebhookRepository::new(pool.clone()).with_cipher(secret_cipher.clone()),
            ),
            Arc::new(
                HttpEventWebhookDispatcher::new()
                    .with_allow_localhost(cfg.security.allow_localhost_outbound_http),
            ),
            noop_audit.clone(),
            cfg.security.allow_localhost_outbound_http,
        );
        return Ok((
            noop_audit,
            Arc::new(HmacPiiHasher::ephemeral()),
            None,
            webhook_service,
        ));
    }

    let pii_hasher: Arc<dyn PiiHasher> = if cfg.audit.pii_hmac_secret.is_empty() {
        tracing::warn!(
            "audit.pii_hmac_secret is empty; using ephemeral per-process HMAC key for PII hashing"
        );
        Arc::new(HmacPiiHasher::ephemeral())
    } else {
        Arc::new(HmacPiiHasher::new(cfg.audit.pii_hmac_secret.as_bytes()))
    };

    let (publisher, receiver) =
        AsyncAuditPublisher::new(cfg.audit.channel_capacity, pii_hasher.clone());
    let audit_publisher: Arc<dyn AuditPublisher> = Arc::new(publisher);

    let webhook_service = WebhookService::new(
        Arc::new(PostgresWebhookRepository::new(pool.clone()).with_cipher(secret_cipher.clone())),
        Arc::new(
            HttpEventWebhookDispatcher::new()
                .with_allow_localhost(cfg.security.allow_localhost_outbound_http),
        ),
        audit_publisher.clone(),
        cfg.security.allow_localhost_outbound_http,
    );

    struct AuditTransportWiring {
        publisher: Arc<dyn AuditTransportPublisher>,
        consumer: Option<Arc<dyn AuditTransportConsumer>>,
        webhook_consumer: Option<Arc<dyn AuditTransportConsumer>>,
    }

    let wiring = match cfg.audit.transport {
        AuditTransportKind::InMemory => {
            let transport = Arc::new(InMemoryAuditTransport::new(cfg.audit.channel_capacity));
            let consumer = cfg
                .audit
                .built_in_consumer_enabled
                .then(|| transport.clone() as Arc<dyn AuditTransportConsumer>);
            AuditTransportWiring {
                publisher: transport,
                consumer,
                webhook_consumer: None,
            }
        }
        AuditTransportKind::ValkeyStreams => {
            let valkey_cfg = ValkeyStreamsConfig {
                stream_key: cfg.audit.valkey.stream_key.clone(),
                max_len: cfg.audit.valkey.max_len,
                ..ValkeyStreamsConfig::default()
            };
            let transport = Arc::new(
                ValkeyStreamsTransport::connect(&cfg.audit.valkey.url, valkey_cfg.clone()).await?,
            );
            if cfg.audit.built_in_consumer_enabled {
                transport
                    .ensure_consumer_group(&cfg.audit.valkey.consumer_group)
                    .await
                    .context("failed to pre-create audit log Valkey consumer group")?;
            }
            // Dedicated connection for webhook consumer so blocking XREADGROUP never shares read_conn.
            let webhook_transport =
                Arc::new(ValkeyStreamsTransport::connect(&cfg.audit.valkey.url, valkey_cfg).await?);
            webhook_transport
                .ensure_consumer_group("rciam-webhooks")
                .await
                .context("failed to pre-create rciam-webhooks Valkey consumer group")?;
            let consumer = cfg
                .audit
                .built_in_consumer_enabled
                .then(|| transport.clone() as Arc<dyn AuditTransportConsumer>);
            AuditTransportWiring {
                publisher: transport,
                consumer,
                webhook_consumer: Some(webhook_transport as Arc<dyn AuditTransportConsumer>),
            }
        }
    };

    tracing::info!(
        transport = ?cfg.audit.transport,
        channel_capacity = cfg.audit.channel_capacity,
        built_in_consumer_enabled = cfg.audit.built_in_consumer_enabled,
        "audit event pipeline configured"
    );

    let mut transport_pub: Arc<dyn AuditTransportPublisher> = Arc::new(PgChainedAuditTee::new(
        wiring.publisher,
        Arc::new(PostgresAuditEventRepository::new(pool.clone())),
    ));
    if cfg.audit.transport == AuditTransportKind::InMemory {
        transport_pub = Arc::new(WebhookDirectEnqueueTee::new(
            transport_pub,
            webhook_service.clone(),
        ));
    }

    let dispatcher = AuditDispatcher::new(receiver, transport_pub);
    let audit_workers = AuditWorkerConfig {
        dispatcher,
        consumer_transport: wiring.consumer,
        consumer_group: cfg.audit.valkey.consumer_group.clone(),
        webhook_consumer_transport: wiring.webhook_consumer,
        webhook_service: Some(webhook_service.clone()),
        consumer_name: build_audit_consumer_name(
            std::env::var("HOSTNAME").ok().as_deref(),
            std::process::id(),
        ),
    };

    Ok((
        audit_publisher,
        pii_hasher,
        Some(audit_workers),
        webhook_service,
    ))
}

fn build_audit_consumer_name(hostname: Option<&str>, pid: u32) -> String {
    match hostname.map(str::trim).filter(|h| !h.is_empty()) {
        Some(host) => format!("rciam-server-{host}-{pid}"),
        None => format!("rciam-server-{pid}"),
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received");
}

async fn connect_with_retry(url: &str, max_connections: u32) -> anyhow::Result<sqlx::PgPool> {
    let mut last_err = None;
    for attempt in 1..=15 {
        match PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await
        {
            Ok(pool) => return Ok(pool),
            Err(e) => {
                tracing::warn!(attempt, error = %e, "waiting for PostgreSQL to accept connections");
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
    Err(anyhow::anyhow!(
        "failed to connect to PostgreSQL after 15 attempts: {:?}",
        last_err
    ))
}

async fn seed_bootstrap(state: &AppState, dirs_spec: &str) -> anyhow::Result<()> {
    let manifests = load_bootstrap_manifests_from_spec(dirs_spec)?;
    if manifests.is_empty() {
        tracing::info!(
            dir = %dirs_spec,
            "no bootstrap yaml files found; skipping"
        );
        return Ok(());
    }

    for (file_path, manifest) in manifests {
        let summary = state
            .admin_service
            .import_manifest(manifest, None)
            .await
            .with_context(|| {
                format!(
                    "failed to apply bootstrap manifest '{}'",
                    file_path.display()
                )
            })?;
        tracing::info!(
            file = %file_path.display(),
            global_scopes = summary.global_scopes,
            tenants = summary.tenants,
            groups = summary.groups,
            clients = summary.clients,
            users = summary.users,
            identity_providers = summary.identity_providers,
            "bootstrap manifest applied"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::build_audit_consumer_name;

    #[test]
    fn audit_consumer_name_disambiguates_container_replicas_by_hostname() {
        assert_eq!(
            build_audit_consumer_name(Some("rciam-1-pod"), 1),
            "rciam-server-rciam-1-pod-1"
        );
        assert_eq!(
            build_audit_consumer_name(Some("   "), 42),
            "rciam-server-42"
        );
        assert_eq!(build_audit_consumer_name(None, 1), "rciam-server-1");
    }
}
