use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use rciam_adapters_outbound::{
    StructuredAuditLogConsumer, claim_next_job, cleanup_expired_records, mark_job_done,
    with_secret_rotation_lock,
};
use rciam_application::ClientSecretRotationService;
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
/// 1. `FOR UPDATE SKIP LOCKED` job worker + periodic expired-record GC
/// 2. Advisory-locked `client_secret` rotation & 7-day warning notification worker
/// 3. Audit event dispatcher and optional built-in structured log consumer
pub fn spawn_workers(
    pool: PgPool,
    audit: Option<AuditWorkerConfig>,
    secret_rotation: Option<ClientSecretRotationService>,
    shutdown: CancellationToken,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();

    let gc_pool = pool.clone();
    let gc_shutdown = shutdown.clone();
    handles.push(tokio::spawn(async move {
        let jitter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.subsec_nanos() % 30_000);
        let interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_millis(u64::from(jitter)),
            Duration::from_secs(30),
        );
        run_periodically(interval, gc_shutdown, || {
            let pool = gc_pool.clone();
            async move {
                tracing::debug!(
                    size = pool.size(),
                    idle = pool.num_idle(),
                    max = pool.options().get_max_connections(),
                    "database pool snapshot"
                );
                let cleanup_started = std::time::Instant::now();
                match tokio::time::timeout(Duration::from_secs(20), cleanup_expired_records(&pool)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "expired record cleanup failed"),
                    Err(_) => tracing::warn!("expired record cleanup timed out"),
                }
                tracing::debug!(elapsed_seconds = cleanup_started.elapsed().as_secs_f64(), "cleanup cycle finished");
                for _ in 0..100 {
                    match claim_next_job(&pool).await {
                        Ok(Some(job)) => {
                            tracing::info!(job_id = %job.id, job_type = %job.job_type, "executed background job");
                            if let Err(e) = mark_job_done(&pool, job.id).await {
                                tracing::warn!(job_id = %job.id, error = %e, "failed to mark job done");
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to claim background job");
                            break;
                        }
                    }
                }
            }
        })
        .await;
    }));

    if let Some(rotation_service) = secret_rotation {
        let rot_pool = pool;
        let rot_shutdown = shutdown.clone();
        handles.push(tokio::spawn(async move {
            let interval = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(15),
                Duration::from_secs(300),
            );
            run_periodically(interval, rot_shutdown, || {
                let pool = rot_pool.clone();
                let service = rotation_service.clone();
                async move {
                    let now = chrono::Utc::now();
                    match with_secret_rotation_lock(&pool, || async {
                        let summary = service.run_scheduled_sweep(now).await?;
                        if summary.warnings_sent > 0 || summary.secrets_rotated > 0 {
                            tracing::info!(
                                warnings_sent = summary.warnings_sent,
                                secrets_rotated = summary.secrets_rotated,
                                "completed scheduled client_secret rotation sweep"
                            );
                        }
                        Ok(())
                    })
                    .await
                    {
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "client_secret rotation sweep failed");
                        }
                    }
                }
            })
            .await;
        }));
    }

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

async fn run_periodically<F, Fut>(
    mut interval: tokio::time::Interval,
    shutdown: CancellationToken,
    mut run: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = interval.tick() => {}
        }
        run().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn maintenance_continues_after_one_hundred_intervals_and_stops_on_shutdown() {
        let shutdown = CancellationToken::new();
        let count = Arc::new(AtomicUsize::new(0));
        let worker_count = count.clone();
        let worker_shutdown = shutdown.clone();
        let task = tokio::spawn(run_periodically(
            tokio::time::interval(Duration::from_millis(1)),
            worker_shutdown,
            move || {
                let count = worker_count.clone();
                async move {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            },
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while count.load(Ordering::Relaxed) < 101 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        shutdown.cancel();
        task.await.unwrap();
    }
}
