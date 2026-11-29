mod config;
mod state;
mod workers;

use std::path::Path;

use sqlx::postgres::PgPoolOptions;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use rciam_adapters_inbound::build_router;

use crate::config::{AppConfig, load_bootstrap_manifest};
use crate::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = AppConfig::load()?;
    tracing::info!(bind_addr = %cfg.server.bind_addr, "starting rCIAM server");

    let pool = connect_with_retry(&cfg.database.url, cfg.database.max_connections).await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;
    tracing::info!("database migrations applied");

    workers::spawn_workers(pool.clone());
    let state = AppState::new(pool);

    if let Some(bootstrap) = &cfg.bootstrap
        && bootstrap.enabled
    {
        if Path::new(&bootstrap.file).exists() {
            seed_bootstrap(&state, &bootstrap.file).await?;
        } else {
            tracing::warn!(path = %bootstrap.file, "bootstrap file not found; skipping");
        }
    }

    let app = build_router(state).layer(TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(cfg.server.bind_addr).await?;
    tracing::info!(addr = %cfg.server.bind_addr, "listening for HTTP requests");

    axum::serve(listener, app).await?;
    Ok(())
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

async fn seed_bootstrap(state: &AppState, path: &str) -> anyhow::Result<()> {
    let manifest = load_bootstrap_manifest(path)?;
    let summary = state.admin_service.import_manifest(manifest, None).await?;
    tracing::info!(
        global_scopes = summary.global_scopes,
        tenants = summary.tenants,
        groups = summary.groups,
        clients = summary.clients,
        users = summary.users,
        identity_providers = summary.identity_providers,
        "bootstrap manifest applied"
    );
    Ok(())
}
