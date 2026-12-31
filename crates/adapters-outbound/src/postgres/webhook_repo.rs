use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::webhook::{
    MAX_WEBHOOKS_PER_TENANT, WebhookDelivery, WebhookDeliveryFilter, WebhookDeliveryStatus,
    WebhookSubscription,
};
use rciam_domain::ports::repositories::WebhookRepository;
use rciam_domain::values::ids::TenantId;

use crate::secret_cipher::SecretCipher;

/// AAD binding encrypted webhook signing secrets to `webhook_subscriptions.signing_secret_enc`.
pub const AAD_WEBHOOK_SIGNING_SECRET: &[u8] = b"webhook_subscriptions.signing_secret_enc";

/// Background job type for asynchronous event webhook delivery.
pub const JOB_TYPE_DELIVER_WEBHOOK: &str = "deliver_webhook";

#[derive(Debug, FromRow)]
struct SubscriptionRow {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    url: String,
    signing_secret_enc: String,
    event_types: Vec<String>,
    enabled: bool,
    max_retries: i32,
    timeout_ms: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct DeliveryRow {
    id: Uuid,
    tenant_id: Uuid,
    subscription_id: Uuid,
    event_id: Uuid,
    event_type: String,
    payload: serde_json::Value,
    status: String,
    attempt_count: i32,
    max_retries: i32,
    next_retry_at: Option<DateTime<Utc>>,
    last_attempt_at: Option<DateTime<Utc>>,
    delivered_at: Option<DateTime<Utc>>,
    last_http_status: Option<i32>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

fn decode_subscription(
    row: SubscriptionRow,
    cipher: &SecretCipher,
) -> Result<WebhookSubscription, DomainError> {
    let secret = cipher.decrypt(AAD_WEBHOOK_SIGNING_SECRET, &row.signing_secret_enc)?;
    Ok(WebhookSubscription {
        id: row.id,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        name: row.name,
        url: row.url,
        signing_secret: SecretString::from(secret),
        event_types: row.event_types,
        enabled: row.enabled,
        max_retries: row.max_retries,
        timeout_ms: row.timeout_ms,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn decode_delivery(row: DeliveryRow) -> Result<WebhookDelivery, DomainError> {
    let status = WebhookDeliveryStatus::parse_str(&row.status).ok_or_else(|| {
        DomainError::Internal(format!(
            "unknown webhook_deliveries.status '{}'",
            row.status
        ))
    })?;
    Ok(WebhookDelivery {
        id: row.id,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        subscription_id: row.subscription_id,
        event_id: row.event_id,
        event_type: row.event_type,
        payload: row.payload,
        status,
        attempt_count: row.attempt_count,
        max_retries: row.max_retries,
        next_retry_at: row.next_retry_at,
        last_attempt_at: row.last_attempt_at,
        delivered_at: row.delivered_at,
        last_http_status: row.last_http_status,
        last_error: row.last_error,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

/// PostgreSQL persistence adapter for general-purpose event webhooks.
#[derive(Clone)]
pub struct PostgresWebhookRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresWebhookRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cipher: SecretCipher::noop(),
        }
    }

    #[must_use]
    pub fn with_cipher(mut self, cipher: SecretCipher) -> Self {
        self.cipher = cipher;
        self
    }
}

#[async_trait]
impl WebhookRepository for PostgresWebhookRepository {
    async fn list_subscriptions(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<WebhookSubscription>, DomainError> {
        let rows: Vec<SubscriptionRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                    max_retries, timeout_ms, created_at, updated_at \
             FROM webhook_subscriptions \
             WHERE tenant_id = $1 \
             ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|r| decode_subscription(r, &self.cipher))
            .collect()
    }

    async fn list_enabled_subscriptions(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<WebhookSubscription>, DomainError> {
        let rows: Vec<SubscriptionRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                    max_retries, timeout_ms, created_at, updated_at \
             FROM webhook_subscriptions \
             WHERE tenant_id = $1 AND enabled = TRUE \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|r| decode_subscription(r, &self.cipher))
            .collect()
    }

    async fn find_subscription(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<WebhookSubscription>, DomainError> {
        let row: Option<SubscriptionRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                    max_retries, timeout_ms, created_at, updated_at \
             FROM webhook_subscriptions \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| decode_subscription(r, &self.cipher))
            .transpose()
    }

    async fn create_subscription(
        &self,
        sub: &WebhookSubscription,
    ) -> Result<WebhookSubscription, DomainError> {
        let secret_enc = self.cipher.encrypt(
            AAD_WEBHOOK_SIGNING_SECRET,
            sub.signing_secret.expose_secret(),
        )?;

        let mut tx = self.pool.begin().await.map_err(db_err)?;

        // Serialize concurrent subscription creation per tenant without decrypting existing secrets.
        sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE")
            .bind(sub.tenant_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| DomainError::NotFound("tenant not found".into()))?;

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM webhook_subscriptions WHERE tenant_id = $1",
        )
        .bind(sub.tenant_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        if count >= MAX_WEBHOOKS_PER_TENANT as i64 {
            return Err(DomainError::Validation(format!(
                "maximum of {MAX_WEBHOOKS_PER_TENANT} webhook subscriptions per tenant reached"
            )));
        }

        let row: SubscriptionRow = sqlx::query_as(
            "INSERT INTO webhook_subscriptions \
                (id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                 max_retries, timeout_ms, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             RETURNING id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                       max_retries, timeout_ms, created_at, updated_at",
        )
        .bind(sub.id)
        .bind(sub.tenant_id.as_uuid())
        .bind(&sub.name)
        .bind(&sub.url)
        .bind(secret_enc)
        .bind(&sub.event_types)
        .bind(sub.enabled)
        .bind(sub.max_retries)
        .bind(sub.timeout_ms)
        .bind(sub.created_at)
        .bind(sub.updated_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        decode_subscription(row, &self.cipher)
    }

    async fn update_subscription(
        &self,
        sub: &WebhookSubscription,
    ) -> Result<Option<WebhookSubscription>, DomainError> {
        let secret_enc = self.cipher.encrypt(
            AAD_WEBHOOK_SIGNING_SECRET,
            sub.signing_secret.expose_secret(),
        )?;

        let row: Option<SubscriptionRow> = sqlx::query_as(
            "UPDATE webhook_subscriptions \
             SET name = $3, \
                 url = $4, \
                 signing_secret_enc = $5, \
                 event_types = $6, \
                 enabled = $7, \
                 max_retries = $8, \
                 timeout_ms = $9, \
                 updated_at = $10 \
             WHERE tenant_id = $1 AND id = $2 \
             RETURNING id, tenant_id, name, url, signing_secret_enc, event_types, enabled, \
                       max_retries, timeout_ms, created_at, updated_at",
        )
        .bind(sub.tenant_id.as_uuid())
        .bind(sub.id)
        .bind(&sub.name)
        .bind(&sub.url)
        .bind(secret_enc)
        .bind(&sub.event_types)
        .bind(sub.enabled)
        .bind(sub.max_retries)
        .bind(sub.timeout_ms)
        .bind(sub.updated_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| decode_subscription(r, &self.cipher))
            .transpose()
    }

    async fn delete_subscription(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<bool, DomainError> {
        let result =
            sqlx::query("DELETE FROM webhook_subscriptions WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id.as_uuid())
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;

        Ok(result.rows_affected() > 0)
    }

    async fn enqueue_delivery(&self, delivery: &WebhookDelivery) -> Result<bool, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO webhook_deliveries \
                (id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                 attempt_count, max_retries, next_retry_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, $7, NOW(), $8, $9) \
             ON CONFLICT (subscription_id, event_id) DO NOTHING \
             RETURNING id",
        )
        .bind(delivery.id)
        .bind(delivery.tenant_id.as_uuid())
        .bind(delivery.subscription_id)
        .bind(delivery.event_id)
        .bind(&delivery.event_type)
        .bind(&delivery.payload)
        .bind(delivery.max_retries)
        .bind(delivery.created_at)
        .bind(delivery.updated_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(delivery_id) = inserted else {
            tx.commit().await.map_err(db_err)?;
            return Ok(false);
        };

        let job_payload = serde_json::json!({
            "delivery_id": delivery_id,
            "subscription_id": delivery.subscription_id,
        });
        sqlx::query(
            "INSERT INTO background_jobs (id, job_type, tenant_id, payload, status, run_after) \
             VALUES ($1, $2, $3, $4, 'pending', NOW())",
        )
        .bind(Uuid::now_v7())
        .bind(JOB_TYPE_DELIVER_WEBHOOK)
        .bind(delivery.tenant_id.as_uuid())
        .bind(job_payload)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn record_completed_delivery(
        &self,
        delivery: &WebhookDelivery,
    ) -> Result<WebhookDelivery, DomainError> {
        let truncated_err = delivery
            .last_error
            .as_deref()
            .map(|e| e.chars().take(500).collect::<String>());
        let row: DeliveryRow = sqlx::query_as(
            "INSERT INTO webhook_deliveries \
                (id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                 attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                 last_http_status, last_error, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
             RETURNING id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                       attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                       last_http_status, last_error, created_at, updated_at",
        )
        .bind(delivery.id)
        .bind(delivery.tenant_id.as_uuid())
        .bind(delivery.subscription_id)
        .bind(delivery.event_id)
        .bind(&delivery.event_type)
        .bind(&delivery.payload)
        .bind(delivery.status.as_str())
        .bind(delivery.attempt_count)
        .bind(delivery.max_retries)
        .bind(delivery.next_retry_at)
        .bind(delivery.last_attempt_at)
        .bind(delivery.delivered_at)
        .bind(delivery.last_http_status)
        .bind(truncated_err)
        .bind(delivery.created_at)
        .bind(delivery.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        decode_delivery(row)
    }

    async fn find_delivery(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>, DomainError> {
        let row: Option<DeliveryRow> = sqlx::query_as(
            "SELECT id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                    attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                    last_http_status, last_error, created_at, updated_at \
             FROM webhook_deliveries \
             WHERE tenant_id = $1 AND subscription_id = $2 AND id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(subscription_id)
        .bind(delivery_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(decode_delivery).transpose()
    }

    async fn find_delivery_by_id(
        &self,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>, DomainError> {
        let row: Option<DeliveryRow> = sqlx::query_as(
            "SELECT id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                    attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                    last_http_status, last_error, created_at, updated_at \
             FROM webhook_deliveries \
             WHERE id = $1",
        )
        .bind(delivery_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(decode_delivery).transpose()
    }

    async fn list_deliveries(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        filter: &WebhookDeliveryFilter,
    ) -> Result<(Vec<WebhookDelivery>, i64), DomainError> {
        let status_param = filter.status.map(|s| s.as_str().to_owned());
        let event_type_param = filter
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let limit = filter.effective_limit();
        let offset = filter.effective_offset();

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT \
             FROM webhook_deliveries \
             WHERE tenant_id = $1 \
               AND subscription_id = $2 \
               AND ($3::TEXT IS NULL OR status = $3) \
               AND ($4::TEXT IS NULL OR event_type = $4)",
        )
        .bind(tenant_id.as_uuid())
        .bind(subscription_id)
        .bind(&status_param)
        .bind(&event_type_param)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        let rows: Vec<DeliveryRow> = sqlx::query_as(
            "SELECT id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                    attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                    last_http_status, last_error, created_at, updated_at \
             FROM webhook_deliveries \
             WHERE tenant_id = $1 \
               AND subscription_id = $2 \
               AND ($3::TEXT IS NULL OR status = $3) \
               AND ($4::TEXT IS NULL OR event_type = $4) \
             ORDER BY created_at DESC \
             LIMIT $5 OFFSET $6",
        )
        .bind(tenant_id.as_uuid())
        .bind(subscription_id)
        .bind(&status_param)
        .bind(&event_type_param)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let deliveries = rows
            .into_iter()
            .map(decode_delivery)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((deliveries, total))
    }

    async fn mark_delivery_succeeded(
        &self,
        delivery_id: Uuid,
        job_id: Uuid,
        http_status: i32,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        sqlx::query(
            "UPDATE webhook_deliveries \
             SET status = 'delivered', \
                 attempt_count = attempt_count + 1, \
                 last_http_status = $2, \
                 last_error = NULL, \
                 last_attempt_at = NOW(), \
                 delivered_at = NOW(), \
                 next_retry_at = NULL, \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(delivery_id)
        .bind(http_status)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "UPDATE background_jobs \
             SET status = 'done', locked_at = NULL \
             WHERE id = $1",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn complete_delivery_job(&self, job_id: Uuid) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE background_jobs \
             SET status = 'done', locked_at = NULL \
             WHERE id = $1",
        )
        .bind(job_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn mark_delivery_retry_or_dead_letter(
        &self,
        delivery_id: Uuid,
        job_id: Uuid,
        http_status: Option<i32>,
        error: &str,
        next_retry_at: Option<DateTime<Utc>>,
    ) -> Result<WebhookDeliveryStatus, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let truncated_err: String = error.chars().take(500).collect();
        let next_status = if next_retry_at.is_some() {
            WebhookDeliveryStatus::Retrying
        } else {
            WebhookDeliveryStatus::DeadLetter
        };

        sqlx::query(
            "UPDATE webhook_deliveries \
             SET status = $2, \
                 attempt_count = attempt_count + 1, \
                 last_http_status = $3, \
                 last_error = $4, \
                 last_attempt_at = NOW(), \
                 next_retry_at = $5, \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(delivery_id)
        .bind(next_status.as_str())
        .bind(http_status)
        .bind(&truncated_err)
        .bind(next_retry_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        if let Some(run_after) = next_retry_at {
            sqlx::query(
                "UPDATE background_jobs \
                 SET status = 'pending', locked_at = NULL, run_after = $2 \
                 WHERE id = $1",
            )
            .bind(job_id)
            .bind(run_after)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "UPDATE background_jobs \
                 SET status = 'failed', locked_at = NULL \
                 WHERE id = $1",
            )
            .bind(job_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        tx.commit().await.map_err(db_err)?;
        Ok(next_status)
    }

    async fn redrive_delivery(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<WebhookDelivery, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let existing: Option<DeliveryRow> = sqlx::query_as(
            "SELECT id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                    attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                    last_http_status, last_error, created_at, updated_at \
             FROM webhook_deliveries \
             WHERE tenant_id = $1 AND subscription_id = $2 AND id = $3 \
             FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(subscription_id)
        .bind(delivery_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(current) = existing else {
            return Err(DomainError::NotFound("webhook delivery not found".into()));
        };

        if current.status != WebhookDeliveryStatus::DeadLetter.as_str() {
            return Err(DomainError::Conflict(
                "only dead-letter deliveries can be redriven".into(),
            ));
        }

        let updated: DeliveryRow = sqlx::query_as(
            "UPDATE webhook_deliveries \
             SET status = 'pending', \
                 attempt_count = 0, \
                 next_retry_at = NOW(), \
                 last_http_status = NULL, \
                 last_error = NULL, \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING id, tenant_id, subscription_id, event_id, event_type, payload, status, \
                       attempt_count, max_retries, next_retry_at, last_attempt_at, delivered_at, \
                       last_http_status, last_error, created_at, updated_at",
        )
        .bind(delivery_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        let job_payload = serde_json::json!({
            "delivery_id": delivery_id,
            "subscription_id": subscription_id,
        });
        sqlx::query(
            "INSERT INTO background_jobs (id, job_type, tenant_id, payload, status, run_after) \
             VALUES ($1, $2, $3, $4, 'pending', NOW())",
        )
        .bind(Uuid::now_v7())
        .bind(JOB_TYPE_DELIVER_WEBHOOK)
        .bind(tenant_id.as_uuid())
        .bind(job_payload)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        decode_delivery(updated)
    }

    async fn resolve_tenant_id_by_slug(&self, slug: &str) -> Result<Option<TenantId>, DomainError> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(id.map(TenantId::from_uuid))
    }
}
