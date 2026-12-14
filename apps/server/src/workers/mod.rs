use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use rciam_adapters_outbound::{
    StructuredAuditLogConsumer, claim_next_job, cleanup_expired_records, mark_job_done,
    spawn_cache_invalidation_listener,
};
use rciam_application::audit::AuditDispatcher;
use rciam_domain::ports::audit::AuditTransportConsumer;

/// Audit background worker components to spawn alongside cluster workers.
pub struct AuditWorkerConfig {
    pub dispatcher: AuditDispatcher,
    pub consumer_transport: Option<Arc<dyn AuditTransportConsumer>>,
    pub consumer_group: String,
    pub consumer_name: String,
}

/// Spawns cluster-safe background workers:
/// 1. Postgres `LISTEN/NOTIFY` cache invalidation listener
/// 2. `FOR UPDATE SKIP LOCKED` job worker + periodic expired-record GC
/// 3. Audit event dispatcher and optional built-in structured log consumer
pub fn spawn_workers(
    pool: PgPool,
    audit: Option<AuditWorkerConfig>,
    shutdown: CancellationToken,
) -> Vec<JoinHandle<()>> {
    spawn_cache_invalidation_listener(pool.clone());

    let mut handles = Vec::new();

    let gc_shutdown = shutdown.clone();
    handles.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                biased;
                () = gc_shutdown.cancelled() => break,
                _ = interval.tick() => {}
            }
            if let Err(e) = cleanup_expired_records(&pool).await {
                tracing::warn!(error = %e, "expired record cleanup failed");
            }
            while let Ok(Some(job)) = claim_next_job(&pool).await {
                tracing::info!(job_id = %job.id, job_type = %job.job_type, "executed background job");
                if let Err(e) = mark_job_done(&pool, job.id).await {
                    tracing::warn!(job_id = %job.id, error = %e, "failed to mark job done");
                }
            }
        }
    }));

    if let Some(audit_cfg) = audit {
        let dispatcher_shutdown = shutdown.clone();
        handles.push(tokio::spawn(async move {
            audit_cfg
                .dispatcher
                .run_until(Box::pin(dispatcher_shutdown.cancelled_owned()))
                .await;
        }));

        if let Some(consumer_transport) = audit_cfg.consumer_transport {
            let group = audit_cfg.consumer_group;
            let consumer_name = audit_cfg.consumer_name;
            let consumer_shutdown = shutdown;
            handles.push(tokio::spawn(async move {
                let handler = Arc::new(StructuredAuditLogConsumer::new());
                if let Err(e) = consumer_transport
                    .run(
                        &group,
                        &consumer_name,
                        handler,
                        Box::pin(consumer_shutdown.cancelled_owned()),
                    )
                    .await
                {
                    tracing::error!(
                        group = %group,
                        consumer = %consumer_name,
                        error = %e,
                        "built-in audit log consumer exited with error"
                    );
                }
            }));
        }
    }

    handles
}
