use std::time::Duration;

use sqlx::PgPool;

use rciam_adapters_outbound::{
    claim_next_job, cleanup_expired_records, mark_job_done, spawn_cache_invalidation_listener,
};

/// Spawns cluster-safe background workers:
/// 1. Postgres `LISTEN/NOTIFY` cache invalidation listener
/// 2. `FOR UPDATE SKIP LOCKED` job worker + periodic expired-record GC
pub fn spawn_workers(pool: PgPool) {
    spawn_cache_invalidation_listener(pool.clone());

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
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
    });
}

