use async_trait::async_trait;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::EmailOtpPurpose;
use rciam_domain::ports::repositories::{
    CacheInvalidator, CacheTopic, EmailJobDispatcher, OtpRateLimitStore, RegistrationChallengeStore,
};
use rciam_domain::values::ids::TenantId;

use crate::secret_cipher::SecretCipher;

/// AAD used to encrypt OTP codes persisted transiently inside `background_jobs.payload`.
pub const AAD_EMAIL_JOB_CODE: &[u8] = b"background_jobs.email_otp_code";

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
    async fn notify(&self, topic: CacheTopic, tenant_id: TenantId) -> Result<(), DomainError> {
        let payload = serde_json::json!({
            "topic": topic.as_str(),
            "tenant_id": tenant_id.as_uuid(),
            "published_at_ms": chrono::Utc::now().timestamp_millis(),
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

/// Atomically claims the next due background job matching one of `job_types`
/// using `FOR UPDATE SKIP LOCKED` so multiple Kubernetes replicas never execute
/// the same job concurrently.
pub async fn claim_next_job_of_types(
    pool: &PgPool,
    job_types: &[&str],
) -> Result<Option<BackgroundJob>, DomainError> {
    let job: Option<BackgroundJob> = sqlx::query_as(
        "WITH next_job AS ( \
           SELECT id FROM background_jobs \
           WHERE status = 'pending' AND run_after <= NOW() AND job_type = ANY($1) \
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
    .bind(job_types)
    .fetch_optional(pool)
    .await
    .map_err(|e| DomainError::Internal(format!("claim_next_job_of_types failed: {e}")))?;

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

/// Reschedules a failed background job with bounded exponential backoff, or marks it
/// `'failed'` once `max_attempts` is reached. Attempt count is stored in `payload._attempts`.
pub async fn retry_or_fail_job(
    pool: &PgPool,
    id: Uuid,
    error: &str,
    max_attempts: i32,
) -> Result<(), DomainError> {
    let attempts: i32 = sqlx::query_scalar(
        "SELECT COALESCE((payload->>'_attempts')::int, 0) + 1 FROM background_jobs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| DomainError::Internal(format!("retry_or_fail_job select failed: {e}")))?
    .unwrap_or(max_attempts);

    let truncated_err: String = error.chars().take(500).collect();
    if attempts >= max_attempts {
        sqlx::query(
            "UPDATE background_jobs \
             SET status = 'failed', \
                 locked_at = NULL, \
                 payload = jsonb_set( \
                     jsonb_set(payload, '{_attempts}', to_jsonb($2::int), true), \
                     '{_last_error}', to_jsonb($3::text), true \
                 ) \
             WHERE id = $1",
        )
        .bind(id)
        .bind(attempts)
        .bind(truncated_err)
        .execute(pool)
        .await
        .map_err(|e| DomainError::Internal(format!("retry_or_fail_job fail failed: {e}")))?;
    } else {
        let backoff_secs =
            (5_i64.saturating_mul(3_i64.saturating_pow((attempts - 1).max(0) as u32))).min(300);
        sqlx::query(
            "UPDATE background_jobs \
             SET status = 'pending', \
                 locked_at = NULL, \
                 run_after = NOW() + make_interval(secs => $4::double precision), \
                 payload = jsonb_set( \
                     jsonb_set(payload, '{_attempts}', to_jsonb($2::int), true), \
                     '{_last_error}', to_jsonb($3::text), true \
                 ) \
             WHERE id = $1",
        )
        .bind(id)
        .bind(attempts)
        .bind(truncated_err)
        .bind(backoff_secs as f64)
        .execute(pool)
        .await
        .map_err(|e| DomainError::Internal(format!("retry_or_fail_job retry failed: {e}")))?;
    }
    Ok(())
}

/// Deletes bounded batches of expired ephemeral records on one replica at a time.
pub async fn cleanup_expired_records(pool: &PgPool) -> Result<(), DomainError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| DomainError::Internal(format!("cleanup transaction failed: {e}")))?;
    for statement in [
        "SET LOCAL lock_timeout = '2s'",
        "SET LOCAL statement_timeout = '5s'",
    ] {
        sqlx::query(statement)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("cleanup timeout setup failed: {e}")))?;
    }
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(0x5243_4941_4d47_4301_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| DomainError::Internal(format!("cleanup lock failed: {e}")))?;
    if !acquired {
        return Ok(());
    }
    let tables = [
        "DELETE FROM authorization_codes WHERE ctid IN (SELECT ctid FROM authorization_codes WHERE expires_at < NOW() - INTERVAL '1 hour' LIMIT 1000)",
        "DELETE FROM device_codes WHERE ctid IN (SELECT ctid FROM device_codes WHERE expires_at < NOW() - INTERVAL '1 hour' LIMIT 1000)",
        "DELETE FROM mfa_pending_sessions WHERE ctid IN (SELECT ctid FROM mfa_pending_sessions WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM webauthn_ceremonies WHERE ctid IN (SELECT ctid FROM webauthn_ceremonies WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM federation_auth_states WHERE ctid IN (SELECT ctid FROM federation_auth_states WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM federation_dry_runs WHERE ctid IN (SELECT ctid FROM federation_dry_runs WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM pushed_authorization_requests WHERE ctid IN (SELECT ctid FROM pushed_authorization_requests WHERE expires_at < NOW() OR consumed_at IS NOT NULL LIMIT 1000)",
        "DELETE FROM auth_flow_sessions WHERE ctid IN (SELECT s.ctid FROM auth_flow_sessions s WHERE s.expires_at < NOW() AND NOT EXISTS (SELECT 1 FROM federation_auth_states f WHERE f.flow_session_id = s.id) LIMIT 1000)",
        "DELETE FROM dpop_jti_replay WHERE ctid IN (SELECT ctid FROM dpop_jti_replay WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM assertion_jti_replay WHERE ctid IN (SELECT ctid FROM assertion_jti_replay WHERE expires_at < NOW() LIMIT 1000)",
        "DELETE FROM federation_state_fences WHERE ctid IN (SELECT ctid FROM federation_state_fences WHERE expires_at < NOW() LIMIT 1000)",
    ];
    for sql in tables {
        for _ in 0..4 {
            let result = sqlx::query(sql)
                .execute(&mut *tx)
                .await
                .map_err(|e| DomainError::Internal(format!("cleanup failed: {e}")))?;
            if result.rows_affected() < 1000 {
                break;
            }
        }
    }
    tx.commit()
        .await
        .map_err(|e| DomainError::Internal(format!("cleanup commit failed: {e}")))?;
    Ok(())
}

/// Runs a callback while holding a cluster-wide PostgreSQL advisory lock so that
/// only one replica performs the `client_secret` rotation sweep at a time.
///
/// Uses a dedicated connection (not returned to the pool) so that even if the future
/// is cancelled or panics mid-sweep, closing the connection immediately releases the
/// session-level advisory lock in PostgreSQL.
pub async fn with_secret_rotation_lock<F, Fut>(pool: &PgPool, f: F) -> Result<bool, DomainError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), DomainError>>,
{
    use sqlx::Connection;

    let lock_key = 0x5243_4941_4d52_4f54_i64;
    let mut conn = sqlx::PgConnection::connect_with(&*pool.connect_options())
        .await
        .map_err(|e| DomainError::Internal(format!("rotation lock connect failed: {e}")))?;
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(lock_key)
        .fetch_one(&mut conn)
        .await
        .map_err(|e| DomainError::Internal(format!("rotation lock failed: {e}")))?;
    if !acquired {
        let _ = conn.close().await;
        return Ok(false);
    }
    let result = f().await;
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(lock_key)
        .execute(&mut conn)
        .await;
    let _ = conn.close().await;
    result.map(|()| true)
}

/// Valkey-backed store for cluster-shared single-use registration challenge nonces
/// and fixed-window registration rate limiting.
#[derive(Clone)]
pub struct ValkeyRegistrationChallengeStore {
    conn: ConnectionManager,
}

impl ValkeyRegistrationChallengeStore {
    /// Connects to a standalone Valkey/Redis instance with a 5-second command timeout.
    pub async fn connect(url: &str) -> Result<Self, DomainError> {
        let client = redis::Client::open(url).map_err(|e| {
            DomainError::Internal(format!("invalid registration challenge store URL: {e}"))
        })?;
        let config = ConnectionManagerConfig::new()
            .set_response_timeout(Some(std::time::Duration::from_secs(5)));
        let conn = ConnectionManager::new_with_config(client, config)
            .await
            .map_err(|e| {
                DomainError::Internal(format!(
                    "registration challenge store connection failed: {e}"
                ))
            })?;
        Ok(Self { conn })
    }
}

#[async_trait]
impl RegistrationChallengeStore for ValkeyRegistrationChallengeStore {
    async fn consume_challenge_nonce(
        &self,
        tenant_id: TenantId,
        nonce: &str,
        ttl_secs: u64,
    ) -> Result<bool, DomainError> {
        let key = format!("rciam:reg:nonce:{}:{nonce}", tenant_id.as_uuid());
        let ttl = ttl_secs.max(1);
        let mut conn = self.conn.clone();
        let mut cmd = redis::cmd("SET");
        cmd.arg(&key).arg("1").arg("NX").arg("EX").arg(ttl);
        let res: Option<String> = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            cmd.query_async(&mut conn),
        )
        .await
        .map_err(|_| DomainError::Internal("registration nonce store command timed out".into()))?
        .map_err(|e| {
            DomainError::Internal(format!("registration nonce store command failed: {e}"))
        })?;
        Ok(res.is_some())
    }

    async fn check_rate_limit(
        &self,
        tenant_id: TenantId,
        key: &str,
        max_attempts: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError> {
        if max_attempts == 0 {
            return Ok(false);
        }
        let window = window_secs.max(1);
        let now_secs = u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0);
        let window_bucket = now_secs / window;
        let rl_key = format!("rciam:reg:rl:{}:{window_bucket}:{key}", tenant_id.as_uuid());
        let expire_secs = i64::try_from(window.saturating_add(1)).unwrap_or(i64::MAX);
        let mut conn = self.conn.clone();
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("INCR")
            .arg(&rl_key)
            .cmd("EXPIRE")
            .arg(&rl_key)
            .arg(expire_secs);
        let (count, _): (u64, i64) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pipe.query_async(&mut conn),
        )
        .await
        .map_err(|_| {
            DomainError::Internal("registration rate limit store command timed out".into())
        })?
        .map_err(|e| {
            DomainError::Internal(format!("registration rate limit store command failed: {e}"))
        })?;
        Ok(count <= u64::from(max_attempts))
    }
}

/// Enqueues a durable background job for asynchronous processing by any replica.
pub async fn enqueue_job(
    pool: &PgPool,
    job_type: &str,
    tenant_id: Option<TenantId>,
    payload: serde_json::Value,
) -> Result<Uuid, DomainError> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO background_jobs (id, job_type, tenant_id, payload, status, run_after, created_at) \
         VALUES ($1, $2, $3, $4, 'pending', NOW(), NOW())",
    )
    .bind(id)
    .bind(job_type)
    .bind(tenant_id.map(|t| t.as_uuid()))
    .bind(payload)
    .execute(pool)
    .await
    .map_err(|e| DomainError::Internal(format!("enqueue_job failed: {e}")))?;
    Ok(id)
}

/// PostgreSQL-backed asynchronous email job dispatcher encrypting OTP codes at rest
/// with `SecretCipher` inside `background_jobs.payload`.
#[derive(Clone)]
pub struct PostgresEmailJobDispatcher {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresEmailJobDispatcher {
    #[must_use]
    pub fn new(pool: PgPool, cipher: SecretCipher) -> Self {
        Self { pool, cipher }
    }
}

#[async_trait]
impl EmailJobDispatcher for PostgresEmailJobDispatcher {
    async fn enqueue_email_otp(
        &self,
        tenant_id: TenantId,
        to: &str,
        tenant_name: &str,
        purpose: EmailOtpPurpose,
        code: &str,
        expires_in_minutes: u64,
        locale: Option<&str>,
    ) -> Result<(), DomainError> {
        let code_enc = self.cipher.encrypt(AAD_EMAIL_JOB_CODE, code)?;
        let payload = serde_json::json!({
            "to": to,
            "tenant_name": tenant_name,
            "purpose": purpose.as_str(),
            "code_enc": code_enc,
            "expires_in_minutes": expires_in_minutes,
            "locale": locale,
        });
        enqueue_job(&self.pool, "send_email_otp", Some(tenant_id), payload).await?;
        Ok(())
    }

    async fn enqueue_security_notice(
        &self,
        tenant_id: TenantId,
        to: &str,
        tenant_name: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), DomainError> {
        let payload = serde_json::json!({
            "to": to,
            "tenant_name": tenant_name,
            "subject": subject,
            "body": body,
        });
        enqueue_job(&self.pool, "send_security_notice", Some(tenant_id), payload).await?;
        Ok(())
    }
}

/// Valkey-backed atomic multi-dimensional rate limiter using a Lua script with
/// hash-tagged keys (`rciam:rl:{<namespace>}:<bucket>:<key>`) compatible with
/// both standalone Valkey and Valkey Cluster.
#[derive(Clone)]
pub struct ValkeyOtpRateLimitStore {
    conn: ConnectionManager,
}

impl ValkeyOtpRateLimitStore {
    pub async fn connect(url: &str) -> Result<Self, DomainError> {
        let client = redis::Client::open(url)
            .map_err(|e| DomainError::Internal(format!("invalid Valkey URL: {e}")))?;
        let cfg = ConnectionManagerConfig::new()
            .set_response_timeout(Some(std::time::Duration::from_secs(5)));
        let conn = ConnectionManager::new_with_config(client, cfg)
            .await
            .map_err(|e| DomainError::Internal(format!("Valkey connection failed: {e}")))?;
        Ok(Self { conn })
    }
}

const ATOMIC_INCR_EXPIRE_LUA: &str = r#"
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
"#;

#[async_trait]
impl OtpRateLimitStore for ValkeyOtpRateLimitStore {
    async fn check_and_increment(
        &self,
        namespace: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError> {
        if max_requests == 0 {
            return Ok(false);
        }
        let window = window_secs.max(1);
        let now_secs = u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap_or(0);
        let bucket = now_secs / window;
        let rl_key = format!("rciam:rl:{{{namespace}}}:{bucket}:{key}");
        let expire_secs = i64::try_from(window.saturating_add(1)).unwrap_or(i64::MAX);
        let mut conn = self.conn.clone();
        let script = redis::Script::new(ATOMIC_INCR_EXPIRE_LUA);
        let count: u64 = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            script.key(&rl_key).arg(expire_secs).invoke_async(&mut conn),
        )
        .await
        .map_err(|_| DomainError::Internal("OTP rate limit store command timed out".into()))?
        .map_err(|e| DomainError::Internal(format!("OTP rate limit store command failed: {e}")))?;
        Ok(count <= u64::from(max_requests))
    }
}
