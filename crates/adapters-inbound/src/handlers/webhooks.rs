use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use rciam_application::{CreateWebhookInput, UpdateWebhookInput, WebhookService};
use rciam_domain::error::DomainError;
use rciam_domain::models::webhook::{
    WebhookDelivery, WebhookDeliveryFilter, WebhookDeliveryStatus, WebhookSubscription,
};

use crate::error::{AppError, ErrorResponseBody};
use crate::security::{Authorized, TenantAdmin};

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub webhook_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookDeliveryPathParams {
    #[allow(dead_code)]
    pub tenant_slug: Option<String>,
    pub webhook_id: Uuid,
    pub delivery_id: Uuid,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookSubscriptionDto {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub has_signing_secret: bool,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub max_retries: i32,
    pub timeout_ms: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<WebhookSubscription> for WebhookSubscriptionDto {
    fn from(s: WebhookSubscription) -> Self {
        Self {
            id: s.id,
            name: s.name,
            url: s.url,
            has_signing_secret: true,
            event_types: s.event_types,
            enabled: s.enabled,
            max_retries: s.max_retries,
            timeout_ms: s.timeout_ms,
            created_at: s.created_at,
            updated_at: s.updated_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateWebhookRequest {
    #[serde(default)]
    pub name: String,
    pub url: String,
    pub event_types: Vec<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub max_retries: Option<i32>,
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    /// Optional explicit HMAC signing secret (16–256 chars). Generated automatically if omitted.
    #[serde(default)]
    pub signing_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookSubscriptionCreatedDto {
    #[serde(flatten)]
    pub subscription: WebhookSubscriptionDto,
    /// Plaintext HMAC signing secret returned exactly once on creation.
    pub signing_secret: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateWebhookRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub max_retries: Option<i32>,
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    /// Replaces the HMAC signing secret with a caller-supplied value (16–256 chars).
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// When `true`, generates and stores a new HMAC signing secret and returns it once.
    #[serde(default)]
    pub rotate_signing_secret: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookSubscriptionUpdatedDto {
    #[serde(flatten)]
    pub subscription: WebhookSubscriptionDto,
    /// Returned only when `signing_secret` was replaced or `rotate_signing_secret` was `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookDeliveryDto {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempt_count: i32,
    pub max_retries: i32,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub last_http_status: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<WebhookDelivery> for WebhookDeliveryDto {
    fn from(d: WebhookDelivery) -> Self {
        Self {
            id: d.id,
            subscription_id: d.subscription_id,
            event_id: d.event_id,
            event_type: d.event_type,
            payload: d.payload,
            status: d.status.as_str().to_owned(),
            attempt_count: d.attempt_count,
            max_retries: d.max_retries,
            next_retry_at: d.next_retry_at,
            last_attempt_at: d.last_attempt_at,
            delivered_at: d.delivered_at,
            last_http_status: d.last_http_status,
            last_error: d.last_error,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookDeliveriesPageDto {
    pub deliveries: Vec<WebhookDeliveryDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct WebhookDeliveryQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WebhookEventTypesDto {
    pub event_types: Vec<String>,
    pub wildcard_prefixes: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/webhooks/event-types",
    tag = "Webhooks",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Available webhook event types and wildcard prefixes", body = WebhookEventTypesDto),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
    )
)]
pub async fn list_webhook_event_types(
    _auth: Authorized<TenantAdmin>,
) -> Json<WebhookEventTypesDto> {
    let (event_types, wildcard_prefixes) = WebhookService::list_event_types();
    Json(WebhookEventTypesDto {
        event_types,
        wildcard_prefixes,
    })
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/webhooks",
    tag = "Webhooks",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "List webhook subscriptions for tenant", body = Vec<WebhookSubscriptionDto>),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
    )
)]
pub async fn list_webhooks(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
) -> Result<Json<Vec<WebhookSubscriptionDto>>, AppError> {
    let subs = service.list_subscriptions(&auth.context()).await?;
    Ok(Json(
        subs.into_iter().map(WebhookSubscriptionDto::from).collect(),
    ))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/webhooks",
    tag = "Webhooks",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = CreateWebhookRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 201, description = "Webhook subscription created (signing_secret returned once)", body = WebhookSubscriptionCreatedDto),
        (status = 400, description = "Validation error", body = ErrorResponseBody),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
    )
)]
pub async fn create_webhook(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Json(body): Json<CreateWebhookRequest>,
) -> Result<impl IntoResponse, AppError> {
    let (sub, signing_secret) = service
        .create_subscription(
            &auth.context(),
            CreateWebhookInput {
                name: body.name,
                url: body.url,
                event_types: body.event_types,
                enabled: body.enabled,
                max_retries: body.max_retries,
                timeout_ms: body.timeout_ms,
                signing_secret: body.signing_secret,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(WebhookSubscriptionCreatedDto {
            subscription: WebhookSubscriptionDto::from(sub),
            signing_secret,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Webhook subscription details (signing secret never returned)", body = WebhookSubscriptionDto),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook not found", body = ErrorResponseBody),
    )
)]
pub async fn get_webhook(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookPathParams>,
) -> Result<Json<WebhookSubscriptionDto>, AppError> {
    let sub = service
        .get_subscription(&auth.context(), params.webhook_id)
        .await?;
    Ok(Json(WebhookSubscriptionDto::from(sub)))
}

#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
    ),
    request_body = UpdateWebhookRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Webhook subscription updated", body = WebhookSubscriptionUpdatedDto),
        (status = 400, description = "Validation error", body = ErrorResponseBody),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook not found", body = ErrorResponseBody),
    )
)]
pub async fn update_webhook(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookPathParams>,
    Json(body): Json<UpdateWebhookRequest>,
) -> Result<Json<WebhookSubscriptionUpdatedDto>, AppError> {
    let (sub, signing_secret) = service
        .update_subscription(
            &auth.context(),
            params.webhook_id,
            UpdateWebhookInput {
                name: body.name,
                url: body.url,
                event_types: body.event_types,
                enabled: body.enabled,
                max_retries: body.max_retries,
                timeout_ms: body.timeout_ms,
                signing_secret: body.signing_secret,
                rotate_signing_secret: body.rotate_signing_secret,
            },
        )
        .await?;
    Ok(Json(WebhookSubscriptionUpdatedDto {
        subscription: WebhookSubscriptionDto::from(sub),
        signing_secret,
    }))
}

#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Webhook subscription deleted"),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook not found", body = ErrorResponseBody),
    )
)]
pub async fn delete_webhook(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookPathParams>,
) -> Result<StatusCode, AppError> {
    service
        .delete_subscription(&auth.context(), params.webhook_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}/test",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Synthetic Webhook.Test delivery executed synchronously", body = WebhookDeliveryDto),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook not found", body = ErrorResponseBody),
    )
)]
pub async fn test_webhook(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookPathParams>,
) -> Result<Json<WebhookDeliveryDto>, AppError> {
    let delivery = service
        .test_subscription(&auth.context(), params.webhook_id)
        .await?;
    Ok(Json(WebhookDeliveryDto::from(delivery)))
}

#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
        WebhookDeliveryQuery,
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Paginated delivery history for webhook subscription", body = WebhookDeliveriesPageDto),
        (status = 400, description = "Invalid filter parameter", body = ErrorResponseBody),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook not found", body = ErrorResponseBody),
    )
)]
pub async fn list_webhook_deliveries(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookPathParams>,
    Query(query): Query<WebhookDeliveryQuery>,
) -> Result<Json<WebhookDeliveriesPageDto>, AppError> {
    let status = match query.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(WebhookDeliveryStatus::parse_str(raw).ok_or_else(|| {
            DomainError::Validation(format!(
                "invalid delivery status '{raw}': expected pending, delivered, retrying, or dead_letter"
            ))
        })?),
        None => None,
    };
    let filter = WebhookDeliveryFilter {
        status,
        event_type: query.event_type,
        limit: query.limit.unwrap_or(50),
        offset: query.offset.unwrap_or(0),
    };
    let limit = filter.effective_limit();
    let offset = filter.effective_offset();
    let (deliveries, total) = service
        .list_deliveries(&auth.context(), params.webhook_id, &filter)
        .await?;
    Ok(Json(WebhookDeliveriesPageDto {
        deliveries: deliveries
            .into_iter()
            .map(WebhookDeliveryDto::from)
            .collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/redrive",
    tag = "Webhooks",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("webhook_id" = Uuid, Path, description = "Webhook subscription UUID"),
        ("delivery_id" = Uuid, Path, description = "Dead-letter webhook delivery UUID"),
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 202, description = "Dead-letter delivery queued for redrive", body = WebhookDeliveryDto),
        (status = 401, description = "Unauthorized", body = ErrorResponseBody),
        (status = 403, description = "Forbidden", body = ErrorResponseBody),
        (status = 404, description = "Webhook or delivery not found", body = ErrorResponseBody),
        (status = 409, description = "Delivery is not in dead_letter status", body = ErrorResponseBody),
    )
)]
pub async fn redrive_webhook_delivery(
    auth: Authorized<TenantAdmin>,
    State(service): State<WebhookService>,
    Path(params): Path<WebhookDeliveryPathParams>,
) -> Result<impl IntoResponse, AppError> {
    let delivery = service
        .redrive_delivery(&auth.context(), params.webhook_id, params.delivery_id)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookDeliveryDto::from(delivery)),
    ))
}
