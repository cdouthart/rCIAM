use async_trait::async_trait;
use sqlx::postgres::PgListener;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::ports::repositories::CacheInvalidator;
use rciam_domain::values::ids::TenantId;

const CHANNEL: &str = "rciam_cache_invalidation";

/// Broadcasts cache invalidation events to all stateless replicas via Postgres `NOTIFY`.
#[derive(Clone)]
pub struct PostgresCacheInvalidator {
    pool: PgPool,
}

impl PostgresCacheInvalidator {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CacheInvalidator for PostgresCacheInvalidator {
    async fn notify(&self, topic: &str, tenant_id: TenantId) -> Result<(), DomainError> {
        let payload = serde_json::json!({
            "topic": topic,
            "tenant_id": tenant_id.as_uuid(),
        })
        .to_string();

        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(payload)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("pg_notify failed: {e}")))?;

        Ok(())
    }
}

#[derive(Debug, FromRow)]
pub struct BackgroundJob {
    pub id: Uuid,
    pub job_type: String,
    pub tenant_id: Option<Uuid>,
    pub payload: serde_json::Value,
}

/// Atomically claims the next due background job using `FOR UPDATE SKIP LOCKED`
/// so multiple Kubernetes replicas never execute the same job concurrently.
pub async fn claim_next_job(pool: &PgPool) -> Result<Option<BackgroundJob>, DomainError> {
    let job: Option<BackgroundJob> = sqlx::query_as(
        "WITH next_job AS ( \
           SELECT id FROM background_jobs \
           WHERE status = 'pending' AND run_after <= NOW() \
           ORDER BY run_after ASC \
           FOR UPDATE SKIP LOCKED \
           LIMIT 1 \
         ) \
         UPDATE background_jobs \
         SET status = 'running', locked_at = NOW() \
         FROM next_job \
         WHERE background_jobs.id = next_job.id \
         RETURNING background_jobs.id, background_jobs.job_type, background_jobs.tenant_id, background_jobs.payload",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| DomainError::Internal(format!("claim_next_job failed: {e}")))?;

    Ok(job)
}

pub async fn mark_job_done(pool: &PgPool, id: Uuid) -> Result<(), DomainError> {
    sqlx::query("UPDATE background_jobs SET status = 'done' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| DomainError::Internal(format!("mark_job_done failed: {e}")))?;
    Ok(())
}

/// Deletes expired ephemeral records (auth codes, sessions, device codes, MFA challenges).
pub async fn cleanup_expired_records(pool: &PgPool) -> Result<(), DomainError> {
    let tables = [
        "DELETE FROM authorization_codes WHERE ctid IN (SELECT ctid FROM authorization_codes WHERE expires_at < NOW() - INTERVAL '1 hour' LIMIT 1000)",
        "DELETE FROM device_codes WHERE ctid IN (SELECT ctid FROM device_codes WHERE expires_at < NOW() - INTERVAL '1 hour' LIMIT 1000)",
        "DELETE FROM mfa_pending_sessions WHERE ctid IN (SELECT ctid FROM mfa_pending_sessions WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM webauthn_ceremonies WHERE ctid IN (SELECT ctid FROM webauthn_ceremonies WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM federation_auth_states WHERE ctid IN (SELECT ctid FROM federation_auth_states WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM federation_dry_runs WHERE ctid IN (SELECT ctid FROM federation_dry_runs WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM pushed_authorization_requests WHERE ctid IN (SELECT ctid FROM pushed_authorization_requests WHERE expires_at < NOW() OR consumed_at IS NOT NULL LIMIT 1000)",
    ];
    for sql in tables {
        loop {
            let result = sqlx::query(sql)
                .execute(pool)
                .await
                .map_err(|e| DomainError::Internal(format!("cleanup failed: {e}")))?;
            if result.rows_affected() == 0 {
                break;
            }
        }
    }
    Ok(())
}

/// Spawns a background Postgres `LISTEN` loop that logs and handles cluster cache invalidations.
pub fn spawn_cache_invalidation_listener(pool: PgPool) {
    tokio::spawn(async move {
        let Ok(mut listener) = PgListener::connect_with(&pool).await else {
            tracing::warn!("failed to start PgListener for cache invalidation");
            return;
        };
        if let Err(e) = listener.listen(CHANNEL).await {
            tracing::warn!(error = %e, "failed to LISTEN on cache invalidation channel");
            return;
        }
        tracing::info!(
            channel = CHANNEL,
            "listening for distributed cache invalidations"
        );
        while let Ok(notif) = listener.recv().await {
            tracing::info!(
                payload = notif.payload(),
                "received cluster cache invalidation"
            );
        }
    });
}
