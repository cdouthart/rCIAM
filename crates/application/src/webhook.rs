use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEvent, AuditEventDraft, AuditEventType, AuditOutcome, TenantRef,
};
use rciam_domain::models::client::validate_webhook_url_with_options;
use rciam_domain::models::security::RequestContext;
use rciam_domain::models::webhook::{
    DEFAULT_WEBHOOK_MAX_RETRIES, DEFAULT_WEBHOOK_TIMEOUT_MS, WEBHOOK_TEST_EVENT_TYPE,
    WebhookDelivery, WebhookDeliveryFilter, WebhookDeliveryStatus, WebhookSubscription,
    matches_event_types, validate_event_type_patterns, validate_webhook_max_retries,
    validate_webhook_name, validate_webhook_signing_secret, validate_webhook_timeout_ms,
};
use rciam_domain::ports::audit::{AuditEventHandler, AuditPublisher, AuditTransportPublisher};
use rciam_domain::ports::repositories::WebhookRepository;
use rciam_domain::ports::webhook::EventWebhookDispatcher;
use rciam_domain::values::ids::TenantId;

/// Input for creating a tenant-scoped general-purpose event webhook subscription.
#[derive(Debug, Clone)]
pub struct CreateWebhookInput {
    pub name: String,
    pub url: String,
    pub event_types: Vec<String>,
    pub enabled: Option<bool>,
    pub max_retries: Option<i32>,
    pub timeout_ms: Option<i32>,
    pub signing_secret: Option<String>,
}

/// Input for updating an existing webhook subscription.
#[derive(Debug, Clone)]
pub struct UpdateWebhookInput {
    pub name: Option<String>,
    pub url: Option<String>,
    pub event_types: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub max_retries: Option<i32>,
    pub timeout_ms: Option<i32>,
    pub signing_secret: Option<String>,
    pub rotate_signing_secret: bool,
}

/// Generates a cryptographically random webhook signing secret (`whsec_<64 hex>`).
pub fn generate_signing_secret() -> Result<String, DomainError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)
        .map_err(|e| DomainError::Internal(format!("generate webhook secret failed: {e}")))?;
    let mut out = String::with_capacity(6 + 64);
    out.push_str("whsec_");
    for b in buf {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Computes bounded exponential retry backoff: `5 * 2^(next_attempt - 1)` seconds, capped at `3600`.
#[must_use]
pub fn compute_retry_backoff(next_attempt: i32) -> chrono::Duration {
    let exp = u32::try_from(next_attempt.saturating_sub(1).max(0))
        .unwrap_or(0)
        .min(12);
    let secs = 5_i64.saturating_mul(1_i64 << exp).min(3600);
    chrono::Duration::seconds(secs)
}

/// Builds the canonical JSON envelope delivered for an `AuditEvent`.
#[must_use]
pub fn build_event_payload(delivery_id: Uuid, event: &AuditEvent) -> serde_json::Value {
    serde_json::json!({
        "delivery_id": delivery_id,
        "event_id": event.event_id,
        "event_type": event.event_type.as_str(),
        "category": event.category.as_str(),
        "outcome": event.outcome.as_str(),
        "timestamp": event.timestamp.to_rfc3339(),
        "tenant": {
            "tenant_id": event.tenant.tenant_id.map(|id| id.as_uuid()),
            "tenant_slug": event.tenant.tenant_slug,
        },
        "actor": event.actor.as_ref().map(|a| serde_json::json!({
            "actor_type": a.actor_type.as_str(),
            "actor_id": a.actor_id,
        })),
        "correlation": {
            "request_id": event.correlation.request_id,
            "trace_id": event.correlation.trace_id,
            "flow_id": event.correlation.flow_id,
            "session_id": event.correlation.session_id.map(|id| id.as_uuid()),
            "client_id": event.correlation.client_id.as_ref().map(|c| c.as_str()),
        },
        "data": event.details,
    })
}

/// Builds the synthetic JSON envelope delivered by `POST .../admin/webhooks/{id}/test`.
#[must_use]
pub fn build_test_payload(
    delivery_id: Uuid,
    event_id: Uuid,
    tenant_id: TenantId,
    tenant_slug: &str,
    subscription_id: Uuid,
) -> serde_json::Value {
    serde_json::json!({
        "delivery_id": delivery_id,
        "event_id": event_id,
        "event_type": WEBHOOK_TEST_EVENT_TYPE,
        "category": "admin",
        "outcome": "success",
        "timestamp": Utc::now().to_rfc3339(),
        "tenant": {
            "tenant_id": tenant_id.as_uuid(),
            "tenant_slug": tenant_slug,
        },
        "data": {
            "type": "webhook_test",
            "data": {
                "subscription_id": subscription_id,
                "message": "rCIAM webhook connectivity test",
            }
        }
    })
}

/// Application service managing general-purpose event webhook subscriptions,
/// fan-out enqueueing, asynchronous retry/dead-letter delivery, and redrive.
#[derive(Clone)]
pub struct WebhookService {
    repo: Arc<dyn WebhookRepository>,
    dispatcher: Arc<dyn EventWebhookDispatcher>,
    audit: Arc<dyn AuditPublisher>,
    allow_localhost_outbound_http: bool,
}

impl WebhookService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn WebhookRepository>,
        dispatcher: Arc<dyn EventWebhookDispatcher>,
        audit: Arc<dyn AuditPublisher>,
        allow_localhost_outbound_http: bool,
    ) -> Self {
        Self {
            repo,
            dispatcher,
            audit,
            allow_localhost_outbound_http,
        }
    }

    /// Returns all canonical `AuditEventType` wire names and derived wildcard prefixes.
    #[must_use]
    pub fn list_event_types() -> (Vec<String>, Vec<String>) {
        let exact = AuditEventType::ALL
            .iter()
            .map(|ev| ev.as_str().to_owned())
            .collect();
        let wildcards = AuditEventType::wildcard_prefixes();
        (exact, wildcards)
    }

    pub async fn list_subscriptions(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<WebhookSubscription>, DomainError> {
        self.repo.list_subscriptions(ctx.tenant.id).await
    }

    pub async fn get_subscription(
        &self,
        ctx: &RequestContext,
        id: Uuid,
    ) -> Result<WebhookSubscription, DomainError> {
        self.repo
            .find_subscription(ctx.tenant.id, id)
            .await?
            .ok_or_else(|| DomainError::NotFound("webhook subscription not found".into()))
    }

    /// Creates a webhook subscription and returns `(subscription, plaintext_signing_secret)`.
    pub async fn create_subscription(
        &self,
        ctx: &RequestContext,
        input: CreateWebhookInput,
    ) -> Result<(WebhookSubscription, String), DomainError> {
        let name = validate_webhook_name(&input.name)?;
        let url = input.url.trim().to_owned();
        validate_webhook_url_with_options(&url, self.allow_localhost_outbound_http)
            .map_err(|msg| DomainError::Validation(format!("invalid webhook URL: {msg}")))?;
        let event_types = validate_event_type_patterns(&input.event_types)?;
        let max_retries =
            validate_webhook_max_retries(input.max_retries.unwrap_or(DEFAULT_WEBHOOK_MAX_RETRIES))?;
        let timeout_ms =
            validate_webhook_timeout_ms(input.timeout_ms.unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_MS))?;
        let secret_plain = match input
            .signing_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => validate_webhook_signing_secret(explicit)?,
            None => generate_signing_secret()?,
        };

        let now = Utc::now();
        let sub = WebhookSubscription {
            id: Uuid::now_v7(),
            tenant_id: ctx.tenant.id,
            name,
            url,
            signing_secret: SecretString::from(secret_plain.clone()),
            event_types,
            enabled: input.enabled.unwrap_or(true),
            max_retries,
            timeout_ms,
            created_at: now,
            updated_at: now,
        };

        let saved = self.repo.create_subscription(&sub).await?;
        self.emit_admin_audit(
            ctx,
            AuditDetails::WebhookCreated {
                webhook_id: saved.id,
            },
        );
        Ok((saved, secret_plain))
    }

    /// Updates a webhook subscription. Returns `Some(new_signing_secret)` only when the
    /// signing secret was explicitly replaced or rotated.
    pub async fn update_subscription(
        &self,
        ctx: &RequestContext,
        id: Uuid,
        input: UpdateWebhookInput,
    ) -> Result<(WebhookSubscription, Option<String>), DomainError> {
        let mut current = self.get_subscription(ctx, id).await?;

        if let Some(name) = input.name {
            current.name = validate_webhook_name(&name)?;
        }
        if let Some(url) = input.url {
            let trimmed = url.trim().to_owned();
            validate_webhook_url_with_options(&trimmed, self.allow_localhost_outbound_http)
                .map_err(|msg| DomainError::Validation(format!("invalid webhook URL: {msg}")))?;
            current.url = trimmed;
        }
        if let Some(event_types) = input.event_types {
            current.event_types = validate_event_type_patterns(&event_types)?;
        }
        if let Some(enabled) = input.enabled {
            current.enabled = enabled;
        }
        if let Some(max_retries) = input.max_retries {
            current.max_retries = validate_webhook_max_retries(max_retries)?;
        }
        if let Some(timeout_ms) = input.timeout_ms {
            current.timeout_ms = validate_webhook_timeout_ms(timeout_ms)?;
        }

        let has_explicit_secret = input
            .signing_secret
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if has_explicit_secret && input.rotate_signing_secret {
            return Err(DomainError::Validation(
                "cannot specify both signing_secret and rotate_signing_secret".into(),
            ));
        }

        let rotated_secret = if let Some(explicit) = input
            .signing_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let validated = validate_webhook_signing_secret(explicit)?;
            current.signing_secret = SecretString::from(validated.clone());
            Some(validated)
        } else if input.rotate_signing_secret {
            let generated = generate_signing_secret()?;
            current.signing_secret = SecretString::from(generated.clone());
            Some(generated)
        } else {
            None
        };

        current.updated_at = Utc::now();
        let saved = self
            .repo
            .update_subscription(&current)
            .await?
            .ok_or_else(|| DomainError::NotFound("webhook subscription not found".into()))?;
        self.emit_admin_audit(
            ctx,
            AuditDetails::WebhookUpdated {
                webhook_id: saved.id,
            },
        );
        Ok((saved, rotated_secret))
    }

    pub async fn delete_subscription(
        &self,
        ctx: &RequestContext,
        id: Uuid,
    ) -> Result<(), DomainError> {
        let deleted = self.repo.delete_subscription(ctx.tenant.id, id).await?;
        if !deleted {
            return Err(DomainError::NotFound(
                "webhook subscription not found".into(),
            ));
        }
        self.emit_admin_audit(ctx, AuditDetails::WebhookDeleted { webhook_id: id });
        Ok(())
    }

    /// Dispatches a synthetic `Webhook.Test` event synchronously and records the delivery row.
    pub async fn test_subscription(
        &self,
        ctx: &RequestContext,
        id: Uuid,
    ) -> Result<WebhookDelivery, DomainError> {
        let sub = self.get_subscription(ctx, id).await?;
        let now = Utc::now();
        let delivery_id = Uuid::now_v7();
        let event_id = Uuid::now_v7();
        let payload = build_test_payload(
            delivery_id,
            event_id,
            ctx.tenant.id,
            ctx.tenant.slug.as_str(),
            sub.id,
        );
        let timeout =
            Duration::from_millis(u64::try_from(sub.timeout_ms.max(1_000)).unwrap_or(10_000));
        let outcome = self
            .dispatcher
            .deliver(
                &sub.url,
                &sub.signing_secret,
                delivery_id,
                WEBHOOK_TEST_EVENT_TYPE,
                &payload,
                timeout,
            )
            .await;

        let succeeded = outcome.is_success();
        let delivery = WebhookDelivery {
            id: delivery_id,
            tenant_id: ctx.tenant.id,
            subscription_id: sub.id,
            event_id,
            event_type: WEBHOOK_TEST_EVENT_TYPE.to_owned(),
            payload,
            status: if succeeded {
                WebhookDeliveryStatus::Delivered
            } else {
                WebhookDeliveryStatus::DeadLetter
            },
            attempt_count: 1,
            max_retries: 0,
            next_retry_at: None,
            last_attempt_at: Some(now),
            delivered_at: succeeded.then_some(now),
            last_http_status: outcome.http_status.map(i32::from),
            last_error: outcome.error,
            created_at: now,
            updated_at: now,
        };
        let saved = self.repo.record_completed_delivery(&delivery).await?;
        emit_webhook_metric(if succeeded {
            "delivered"
        } else {
            "dead_letter"
        });
        self.emit_admin_audit(
            ctx,
            AuditDetails::WebhookTested {
                webhook_id: sub.id,
                delivery_id: saved.id,
            },
        );
        Ok(saved)
    }

    pub async fn list_deliveries(
        &self,
        ctx: &RequestContext,
        subscription_id: Uuid,
        filter: &WebhookDeliveryFilter,
    ) -> Result<(Vec<WebhookDelivery>, i64), DomainError> {
        let _ = self.get_subscription(ctx, subscription_id).await?;
        self.repo
            .list_deliveries(ctx.tenant.id, subscription_id, filter)
            .await
    }

    pub async fn redrive_delivery(
        &self,
        ctx: &RequestContext,
        subscription_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<WebhookDelivery, DomainError> {
        let _ = self.get_subscription(ctx, subscription_id).await?;
        let redriven = self
            .repo
            .redrive_delivery(ctx.tenant.id, subscription_id, delivery_id)
            .await?;
        emit_webhook_metric("enqueued");
        self.emit_admin_audit(
            ctx,
            AuditDetails::WebhookDeliveryRedriven {
                webhook_id: subscription_id,
                delivery_id: redriven.id,
            },
        );
        Ok(redriven)
    }

    /// Fans out an `AuditEvent` to all matching enabled webhook subscriptions in the event's tenant.
    pub async fn enqueue_deliveries_for_event(
        &self,
        event: &AuditEvent,
    ) -> Result<usize, DomainError> {
        let tenant_id = match event.tenant.tenant_id {
            Some(id) => id,
            None => match event.tenant.tenant_slug.as_deref() {
                Some(slug) if !slug.is_empty() => {
                    match self.repo.resolve_tenant_id_by_slug(slug).await? {
                        Some(id) => id,
                        None => return Ok(0),
                    }
                }
                _ => return Ok(0),
            },
        };

        let event_type = event.event_type.as_str();
        let subs = self.repo.list_enabled_subscriptions(tenant_id).await?;
        let mut enqueued = 0usize;
        for sub in subs {
            if !matches_event_types(&sub.event_types, event_type) {
                continue;
            }
            let now: DateTime<Utc> = Utc::now();
            let delivery_id = Uuid::now_v7();
            let payload = build_event_payload(delivery_id, event);
            let delivery = WebhookDelivery {
                id: delivery_id,
                tenant_id,
                subscription_id: sub.id,
                event_id: event.event_id,
                event_type: event_type.to_owned(),
                payload,
                status: WebhookDeliveryStatus::Pending,
                attempt_count: 0,
                max_retries: sub.max_retries,
                next_retry_at: Some(now),
                last_attempt_at: None,
                delivered_at: None,
                last_http_status: None,
                last_error: None,
                created_at: now,
                updated_at: now,
            };
            if self.repo.enqueue_delivery(&delivery).await? {
                enqueued += 1;
                emit_webhook_metric("enqueued");
            }
        }
        Ok(enqueued)
    }

    /// Executes a single claimed `deliver_webhook` background job.
    ///
    /// Note: intentionally does NOT emit audit events on async delivery success/failure
    /// to prevent infinite self-amplifying webhook loops.
    pub async fn process_delivery_job(
        &self,
        job_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<(), DomainError> {
        let Some(delivery) = self.repo.find_delivery_by_id(delivery_id).await? else {
            return Err(DomainError::NotFound("webhook delivery not found".into()));
        };

        if delivery.status == WebhookDeliveryStatus::Delivered {
            self.repo.complete_delivery_job(job_id).await?;
            return Ok(());
        }

        let Some(sub) = self
            .repo
            .find_subscription(delivery.tenant_id, delivery.subscription_id)
            .await?
            .filter(|s| s.enabled)
        else {
            self.repo
                .mark_delivery_retry_or_dead_letter(
                    delivery.id,
                    job_id,
                    None,
                    "webhook subscription deleted or disabled",
                    None,
                )
                .await?;
            emit_webhook_metric("dead_letter");
            return Ok(());
        };

        let timeout =
            Duration::from_millis(u64::try_from(sub.timeout_ms.max(1_000)).unwrap_or(10_000));
        let outcome = self
            .dispatcher
            .deliver(
                &sub.url,
                &sub.signing_secret,
                delivery.id,
                &delivery.event_type,
                &delivery.payload,
                timeout,
            )
            .await;

        if outcome.is_success() {
            let status = i32::from(outcome.http_status.unwrap_or(200));
            self.repo
                .mark_delivery_succeeded(delivery.id, job_id, status)
                .await?;
            emit_webhook_metric("delivered");
            return Ok(());
        }

        let completed_attempts = delivery.attempt_count.saturating_add(1);
        let next_retry_at = if completed_attempts > delivery.max_retries {
            None
        } else {
            Some(Utc::now() + compute_retry_backoff(completed_attempts))
        };
        let err_msg = outcome
            .error
            .unwrap_or_else(|| "webhook delivery failed".into());
        let next_status = self
            .repo
            .mark_delivery_retry_or_dead_letter(
                delivery.id,
                job_id,
                outcome.http_status.map(i32::from),
                &err_msg,
                next_retry_at,
            )
            .await?;
        emit_webhook_metric(match next_status {
            WebhookDeliveryStatus::Retrying => "retrying",
            WebhookDeliveryStatus::DeadLetter => "dead_letter",
            WebhookDeliveryStatus::Delivered => "delivered",
            WebhookDeliveryStatus::Pending => "enqueued",
        });
        Ok(())
    }

    fn emit_admin_audit(&self, ctx: &RequestContext, details: AuditDetails) {
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(
                Some(ctx.tenant.id),
                Some(ctx.tenant.slug.as_str().to_owned()),
            ),
            Some(ActorRef::admin(ctx.principal.subject.clone())),
            details,
        ));
    }
}

fn emit_webhook_metric(outcome: &'static str) {
    tracing::info!(
        target: "rciam::metrics",
        metric = "webhook.delivery",
        outcome = outcome,
        "webhook metric"
    );
}

/// `AuditEventHandler` consuming events from the `rciam-webhooks` Valkey Streams consumer group.
#[derive(Clone)]
pub struct WebhookAuditConsumer {
    service: WebhookService,
}

impl WebhookAuditConsumer {
    #[must_use]
    pub fn new(service: WebhookService) -> Self {
        Self { service }
    }
}

#[async_trait]
impl AuditEventHandler for WebhookAuditConsumer {
    async fn handle(&self, event: &AuditEvent) -> Result<(), DomainError> {
        let _ = self.service.enqueue_deliveries_for_event(event).await?;
        Ok(())
    }
}

/// Fallback `AuditTransportPublisher` tee used when Valkey Streams is disabled
/// (`AuditTransportKind::InMemory`): forwards events to `inner`, then directly enqueues
/// matching webhook deliveries into PostgreSQL `background_jobs`.
#[derive(Clone)]
pub struct WebhookDirectEnqueueTee {
    inner: Arc<dyn AuditTransportPublisher>,
    consumer: WebhookAuditConsumer,
}

impl WebhookDirectEnqueueTee {
    #[must_use]
    pub fn new(inner: Arc<dyn AuditTransportPublisher>, service: WebhookService) -> Self {
        Self {
            inner,
            consumer: WebhookAuditConsumer::new(service),
        }
    }
}

#[async_trait]
impl AuditTransportPublisher for WebhookDirectEnqueueTee {
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError> {
        self.inner.publish_batch(events).await?;
        for event in events {
            if let Err(err) = self.consumer.handle(event).await {
                tracing::warn!(
                    event_id = %event.event_id,
                    event_type = event.event_type.as_str(),
                    error = %err,
                    "direct webhook enqueue failed; continuing audit pipeline"
                );
            }
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        self.inner.health_check().await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use rciam_domain::models::audit::{CorrelationContext, UserCreationSource};
    use rciam_domain::models::security::PrincipalClaims;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::webhook::MAX_WEBHOOKS_PER_TENANT;
    use rciam_domain::ports::webhook::EventWebhookDeliveryOutcome;
    use rciam_domain::values::ids::UserId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;
    use crate::audit::NoopAuditPublisher;

    #[derive(Default)]
    struct MemWebhookRepo {
        subs: Mutex<HashMap<Uuid, WebhookSubscription>>,
        deliveries: Mutex<HashMap<Uuid, WebhookDelivery>>,
        slug_map: Mutex<HashMap<String, TenantId>>,
    }

    #[async_trait]
    impl WebhookRepository for MemWebhookRepo {
        async fn list_subscriptions(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<WebhookSubscription>, DomainError> {
            let guard = self.subs.lock().unwrap();
            Ok(guard
                .values()
                .filter(|s| s.tenant_id == tenant_id)
                .cloned()
                .collect())
        }

        async fn list_enabled_subscriptions(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<WebhookSubscription>, DomainError> {
            let guard = self.subs.lock().unwrap();
            Ok(guard
                .values()
                .filter(|s| s.tenant_id == tenant_id && s.enabled)
                .cloned()
                .collect())
        }

        async fn find_subscription(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<WebhookSubscription>, DomainError> {
            let guard = self.subs.lock().unwrap();
            Ok(guard.get(&id).filter(|s| s.tenant_id == tenant_id).cloned())
        }

        async fn create_subscription(
            &self,
            sub: &WebhookSubscription,
        ) -> Result<WebhookSubscription, DomainError> {
            let mut guard = self.subs.lock().unwrap();
            let count = guard
                .values()
                .filter(|s| s.tenant_id == sub.tenant_id)
                .count();
            if count >= MAX_WEBHOOKS_PER_TENANT {
                return Err(DomainError::Validation(format!(
                    "maximum of {MAX_WEBHOOKS_PER_TENANT} webhook subscriptions per tenant reached"
                )));
            }
            guard.insert(sub.id, sub.clone());
            Ok(sub.clone())
        }

        async fn update_subscription(
            &self,
            sub: &WebhookSubscription,
        ) -> Result<Option<WebhookSubscription>, DomainError> {
            let mut guard = self.subs.lock().unwrap();
            if guard
                .get(&sub.id)
                .is_some_and(|s| s.tenant_id == sub.tenant_id)
            {
                guard.insert(sub.id, sub.clone());
                Ok(Some(sub.clone()))
            } else {
                Ok(None)
            }
        }

        async fn delete_subscription(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<bool, DomainError> {
            let mut guard = self.subs.lock().unwrap();
            if guard.get(&id).is_some_and(|s| s.tenant_id == tenant_id) {
                guard.remove(&id);
                Ok(true)
            } else {
                Ok(false)
            }
        }

        async fn enqueue_delivery(&self, delivery: &WebhookDelivery) -> Result<bool, DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            if guard.values().any(|d| {
                d.subscription_id == delivery.subscription_id && d.event_id == delivery.event_id
            }) {
                return Ok(false);
            }
            guard.insert(delivery.id, delivery.clone());
            Ok(true)
        }

        async fn record_completed_delivery(
            &self,
            delivery: &WebhookDelivery,
        ) -> Result<WebhookDelivery, DomainError> {
            self.deliveries
                .lock()
                .unwrap()
                .insert(delivery.id, delivery.clone());
            Ok(delivery.clone())
        }

        async fn find_delivery(
            &self,
            tenant_id: TenantId,
            subscription_id: Uuid,
            delivery_id: Uuid,
        ) -> Result<Option<WebhookDelivery>, DomainError> {
            let guard = self.deliveries.lock().unwrap();
            Ok(guard
                .get(&delivery_id)
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .cloned())
        }

        async fn find_delivery_by_id(
            &self,
            delivery_id: Uuid,
        ) -> Result<Option<WebhookDelivery>, DomainError> {
            Ok(self.deliveries.lock().unwrap().get(&delivery_id).cloned())
        }

        async fn list_deliveries(
            &self,
            tenant_id: TenantId,
            subscription_id: Uuid,
            filter: &WebhookDeliveryFilter,
        ) -> Result<(Vec<WebhookDelivery>, i64), DomainError> {
            let guard = self.deliveries.lock().unwrap();
            let items: Vec<_> = guard
                .values()
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .filter(|d| filter.status.is_none_or(|st| d.status == st))
                .cloned()
                .collect();
            let total = items.len() as i64;
            Ok((items, total))
        }

        async fn mark_delivery_succeeded(
            &self,
            delivery_id: Uuid,
            _job_id: Uuid,
            http_status: i32,
        ) -> Result<(), DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            if let Some(d) = guard.get_mut(&delivery_id) {
                d.status = WebhookDeliveryStatus::Delivered;
                d.attempt_count += 1;
                d.last_http_status = Some(http_status);
                d.last_error = None;
                d.delivered_at = Some(Utc::now());
                d.next_retry_at = None;
            }
            Ok(())
        }

        async fn complete_delivery_job(&self, _job_id: Uuid) -> Result<(), DomainError> {
            Ok(())
        }

        async fn mark_delivery_retry_or_dead_letter(
            &self,
            delivery_id: Uuid,
            _job_id: Uuid,
            http_status: Option<i32>,
            error: &str,
            next_retry_at: Option<DateTime<Utc>>,
        ) -> Result<WebhookDeliveryStatus, DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            let next_status = if next_retry_at.is_some() {
                WebhookDeliveryStatus::Retrying
            } else {
                WebhookDeliveryStatus::DeadLetter
            };
            if let Some(d) = guard.get_mut(&delivery_id) {
                d.status = next_status;
                d.attempt_count += 1;
                d.last_http_status = http_status;
                d.last_error = Some(error.to_owned());
                d.next_retry_at = next_retry_at;
            }
            Ok(next_status)
        }

        async fn redrive_delivery(
            &self,
            tenant_id: TenantId,
            subscription_id: Uuid,
            delivery_id: Uuid,
        ) -> Result<WebhookDelivery, DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            let d = guard
                .get_mut(&delivery_id)
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .ok_or_else(|| DomainError::NotFound("not found".into()))?;
            if d.status != WebhookDeliveryStatus::DeadLetter {
                return Err(DomainError::Conflict(
                    "only dead-letter deliveries can be redriven".into(),
                ));
            }
            d.status = WebhookDeliveryStatus::Pending;
            d.attempt_count = 0;
            d.last_error = None;
            Ok(d.clone())
        }

        async fn resolve_tenant_id_by_slug(
            &self,
            slug: &str,
        ) -> Result<Option<TenantId>, DomainError> {
            Ok(self.slug_map.lock().unwrap().get(slug).copied())
        }
    }

    struct StubDispatcher {
        outcome: Mutex<EventWebhookDeliveryOutcome>,
        calls: Mutex<Vec<(Uuid, String)>>,
    }

    #[async_trait]
    impl EventWebhookDispatcher for StubDispatcher {
        async fn deliver(
            &self,
            _url: &str,
            _signing_secret: &SecretString,
            delivery_id: Uuid,
            event_type: &str,
            _payload: &serde_json::Value,
            _timeout: Duration,
        ) -> EventWebhookDeliveryOutcome {
            self.calls
                .lock()
                .unwrap()
                .push((delivery_id, event_type.to_owned()));
            self.outcome.lock().unwrap().clone()
        }
    }

    fn test_ctx(tenant_id: TenantId) -> RequestContext {
        let now = Utc::now();
        let tenant = Tenant {
            id: tenant_id,
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let principal = PrincipalClaims {
            issuer: "https://auth.example.com/t/acme".into(),
            subject: "admin-1".into(),
            tenant_id: Some(tenant_id.to_string()),
            tenant_slug: Some("acme".into()),
            scopes: std::collections::BTreeSet::from(["rciam:admin".into()]),
            roles: std::collections::BTreeSet::new(),
            permissions: std::collections::BTreeSet::new(),
            raw: serde_json::json!({}),
        };
        RequestContext::new(tenant, principal)
    }

    #[tokio::test]
    async fn webhook_lifecycle_fanout_retry_dead_letter_and_redrive() {
        let tenant_id = TenantId::from_uuid(Uuid::now_v7());
        let repo = Arc::new(MemWebhookRepo::default());
        repo.slug_map
            .lock()
            .unwrap()
            .insert("acme".into(), tenant_id);
        let dispatcher = Arc::new(StubDispatcher {
            outcome: Mutex::new(EventWebhookDeliveryOutcome {
                http_status: Some(500),
                error: Some("webhook endpoint returned HTTP 500".into()),
            }),
            calls: Mutex::new(Vec::new()),
        });
        let service = WebhookService::new(
            repo.clone(),
            dispatcher.clone(),
            Arc::new(NoopAuditPublisher),
            false,
        );
        let ctx = test_ctx(tenant_id);

        let (sub, secret) = service
            .create_subscription(
                &ctx,
                CreateWebhookInput {
                    name: "User events".into(),
                    url: "https://hooks.example.com/rciam".into(),
                    event_types: vec!["User.*".into()],
                    enabled: Some(true),
                    max_retries: Some(1),
                    timeout_ms: Some(5000),
                    signing_secret: None,
                },
            )
            .await
            .unwrap();
        assert!(secret.starts_with("whsec_"));

        // Fan-out matches User.Created and deduplicates repeated event_id.
        let event = AuditEvent::from_draft(
            AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(None, Some("acme".into())),
                Some(ActorRef::admin("admin-1")),
                AuditDetails::UserCreated {
                    user_id: UserId::from_uuid(Uuid::now_v7()),
                    source: UserCreationSource::Admin,
                    email_verified: true,
                },
            ),
            Uuid::now_v7(),
            1,
            Utc::now(),
            &CorrelationContext::default(),
        );
        assert_eq!(
            service.enqueue_deliveries_for_event(&event).await.unwrap(),
            1
        );
        assert_eq!(
            service.enqueue_deliveries_for_event(&event).await.unwrap(),
            0
        );

        let delivery_id = *repo.deliveries.lock().unwrap().keys().next().unwrap();

        // Attempt 1 fails -> retrying (max_retries = 1).
        service
            .process_delivery_job(Uuid::now_v7(), delivery_id)
            .await
            .unwrap();
        assert_eq!(
            repo.find_delivery_by_id(delivery_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            WebhookDeliveryStatus::Retrying
        );

        // Attempt 2 fails -> dead_letter.
        service
            .process_delivery_job(Uuid::now_v7(), delivery_id)
            .await
            .unwrap();
        assert_eq!(
            repo.find_delivery_by_id(delivery_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            WebhookDeliveryStatus::DeadLetter
        );

        // Redrive transitions back to pending keeping same delivery_id.
        let redriven = service
            .redrive_delivery(&ctx, sub.id, delivery_id)
            .await
            .unwrap();
        assert_eq!(redriven.id, delivery_id);
        assert_eq!(redriven.status, WebhookDeliveryStatus::Pending);

        // Now remote returns 200 -> delivered.
        *dispatcher.outcome.lock().unwrap() = EventWebhookDeliveryOutcome {
            http_status: Some(200),
            error: None,
        };
        service
            .process_delivery_job(Uuid::now_v7(), delivery_id)
            .await
            .unwrap();
        assert_eq!(
            repo.find_delivery_by_id(delivery_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            WebhookDeliveryStatus::Delivered
        );

        // Redriving a delivered record returns Conflict.
        let err = service
            .redrive_delivery(&ctx, sub.id, delivery_id)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Conflict(_)));

        // Replaying a job for an already-delivered row must not increment attempt_count.
        let before = repo
            .find_delivery_by_id(delivery_id)
            .await
            .unwrap()
            .unwrap();
        let before_attempts = before.attempt_count;
        service
            .process_delivery_job(Uuid::now_v7(), delivery_id)
            .await
            .unwrap();
        let after = repo
            .find_delivery_by_id(delivery_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.attempt_count, before_attempts);

        // Specifying both explicit signing_secret and rotate_signing_secret is rejected.
        let conflict_update = service
            .update_subscription(
                &ctx,
                sub.id,
                UpdateWebhookInput {
                    name: None,
                    url: None,
                    event_types: None,
                    enabled: None,
                    max_retries: None,
                    timeout_ms: None,
                    signing_secret: Some("whsec_0123456789abcdef".into()),
                    rotate_signing_secret: true,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(conflict_update, DomainError::Validation(_)));
    }

    #[tokio::test]
    async fn create_subscription_enforces_max_webhooks_per_tenant() {
        let tenant_id = TenantId::from_uuid(Uuid::now_v7());
        let repo = Arc::new(MemWebhookRepo::default());
        let service = WebhookService::new(
            repo,
            Arc::new(StubDispatcher {
                outcome: Mutex::new(EventWebhookDeliveryOutcome {
                    http_status: Some(200),
                    error: None,
                }),
                calls: Mutex::new(Vec::new()),
            }),
            Arc::new(NoopAuditPublisher),
            false,
        );
        let ctx = test_ctx(tenant_id);
        for i in 0..MAX_WEBHOOKS_PER_TENANT {
            service
                .create_subscription(
                    &ctx,
                    CreateWebhookInput {
                        name: format!("Hook {i}"),
                        url: "https://hooks.example.com/rciam".into(),
                        event_types: vec!["User.Created".into()],
                        enabled: Some(true),
                        max_retries: None,
                        timeout_ms: None,
                        signing_secret: None,
                    },
                )
                .await
                .unwrap();
        }
        let err = service
            .create_subscription(
                &ctx,
                CreateWebhookInput {
                    name: "Overflow".into(),
                    url: "https://hooks.example.com/rciam".into(),
                    event_types: vec!["User.Created".into()],
                    enabled: Some(true),
                    max_retries: None,
                    timeout_ms: None,
                    signing_secret: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }
}
