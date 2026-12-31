use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use rciam_adapters_outbound::{
    StructuredAuditLogConsumer, cleanup_expired_records, with_secret_rotation_lock,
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
/// 1. Periodic expired-record GC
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
                match tokio::time::timeout(Duration::from_secs(20), cleanup_expired_records(&pool))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "expired record cleanup failed"),
                    Err(_) => tracing::warn!("expired record cleanup timed out"),
                }
                tracing::debug!(
                    elapsed_seconds = cleanup_started.elapsed().as_secs_f64(),
                    "cleanup cycle finished"
                );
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

/// Spawns a cluster-safe asynchronous email dispatch worker draining
/// `send_email_otp` and `send_security_notice` jobs from PostgreSQL `background_jobs`.
pub fn spawn_email_job_worker(
    pool: PgPool,
    email_sender: Arc<dyn rciam_domain::ports::mfa::EmailSender>,
    cipher: rciam_adapters_outbound::SecretCipher,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    const EMAIL_JOB_TYPES: &[&str] = &["send_email_otp", "send_security_notice"];
    const MAX_ATTEMPTS: i32 = 5;

    tokio::spawn(async move {
        let interval = tokio::time::interval(Duration::from_secs(2));
        run_periodically(interval, shutdown, || {
            let pool = pool.clone();
            let sender = email_sender.clone();
            let cipher = cipher.clone();
            async move {
                loop {
                    let job = match rciam_adapters_outbound::claim_next_job_of_types(
                        &pool,
                        EMAIL_JOB_TYPES,
                    )
                    .await
                    {
                        Ok(Some(j)) => j,
                        Ok(None) => break,
                        Err(e) => {
                            tracing::warn!(error = %e, "email job claim failed");
                            break;
                        }
                    };
                    match process_email_job(&job, sender.as_ref(), &cipher).await {
                        Ok(()) => {
                            tracing::info!(
                                target: "rciam::metrics",
                                metric = "authenticator.mail.delivery",
                                job_type = %job.job_type,
                                outcome = "sent",
                                "authenticator metric"
                            );
                            if let Err(e) =
                                rciam_adapters_outbound::mark_job_done(&pool, job.id).await
                            {
                                tracing::warn!(
                                    job_id = %job.id,
                                    error = %e,
                                    "failed to mark email job done"
                                );
                            }
                        }
                        Err(e) => {
                            let err_msg = e.to_string();
                            tracing::warn!(
                                target: "rciam::metrics",
                                metric = "authenticator.mail.delivery",
                                job_type = %job.job_type,
                                outcome = "failed",
                                "authenticator metric"
                            );
                            tracing::warn!(
                                job_id = %job.id,
                                job_type = %job.job_type,
                                error = %err_msg,
                                "email background job failed; scheduling retry"
                            );
                            if let Err(re) = rciam_adapters_outbound::retry_or_fail_job(
                                &pool,
                                job.id,
                                &err_msg,
                                MAX_ATTEMPTS,
                            )
                            .await
                            {
                                tracing::warn!(
                                    job_id = %job.id,
                                    error = %re,
                                    "failed to reschedule or fail email job"
                                );
                            }
                        }
                    }
                }
            }
        })
        .await;
    })
}

async fn process_email_job(
    job: &rciam_adapters_outbound::postgres::clustering::BackgroundJob,
    sender: &dyn rciam_domain::ports::mfa::EmailSender,
    cipher: &rciam_adapters_outbound::SecretCipher,
) -> Result<(), rciam_domain::error::DomainError> {
    use rciam_domain::models::mfa::EmailOtpPurpose;
    use rciam_domain::ports::mfa::EmailOtpTemplateContext;
    use rciam_domain::values::web::EmailAddress;

    let to_raw = job
        .payload
        .get("to")
        .and_then(|v| v.as_str())
        .ok_or_else(|| rciam_domain::error::DomainError::Internal("missing job.to".into()))?;
    let to = EmailAddress::parse(to_raw)?;
    let tenant_name = job
        .payload
        .get("tenant_name")
        .and_then(|v| v.as_str())
        .unwrap_or("rCIAM");

    match job.job_type.as_str() {
        "send_email_otp" => {
            let code_enc = job
                .payload
                .get("code_enc")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    rciam_domain::error::DomainError::Internal("missing job.code_enc".into())
                })?;
            let code = cipher.decrypt(rciam_adapters_outbound::AAD_EMAIL_JOB_CODE, code_enc)?;
            let purpose = job
                .payload
                .get("purpose")
                .and_then(|v| v.as_str())
                .and_then(EmailOtpPurpose::parse_str)
                .unwrap_or(EmailOtpPurpose::LoginOtp);
            let expires_in_minutes = job
                .payload
                .get("expires_in_minutes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(5);
            let locale = job
                .payload
                .get("locale")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let ctx = EmailOtpTemplateContext {
                tenant_name: tenant_name.to_owned(),
                purpose,
                code,
                expires_in_minutes,
                locale,
            };
            sender.send_email_otp_templated(&to, &ctx).await
        }
        "send_security_notice" => {
            let subject = job
                .payload
                .get("subject")
                .and_then(|v| v.as_str())
                .unwrap_or("Security notification");
            let body = job
                .payload
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            sender
                .send_security_notice(&to, tenant_name, subject, body)
                .await
        }
        _ => Ok(()),
    }
}

/// Spawns a periodic sampler that updates SQLx PostgreSQL pool gauges.
pub fn spawn_db_pool_metrics_worker(
    pool: PgPool,
    interval_secs: u64,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let interval = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
        run_periodically(interval, shutdown, || {
            let pool = pool.clone();
            async move {
                crate::observability::record_db_pool_metrics(&pool);
            }
        })
        .await;
    })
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
