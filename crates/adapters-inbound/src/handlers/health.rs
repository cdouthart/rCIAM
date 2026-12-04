use axum::Json;
use axum::extract::State;

use rciam_application::TenantService;

use crate::dto::HealthResponse;
use crate::error::AppError;

/// Liveness probe.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "health",
    responses(
        (status = 200, description = "Service is alive", body = HealthResponse)
    )
)]
pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        database: "unchecked",
    })
}

/// Readiness probe checking PostgreSQL connectivity.
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "health",
    responses(
        (status = 200, description = "Service is ready", body = HealthResponse),
        (status = 500, description = "Dependency unavailable", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn readyz(
    State(tenants): State<TenantService>,
) -> Result<Json<HealthResponse>, AppError> {
    tenants.health_check().await?;
    Ok(Json(HealthResponse {
        status: "ok",
        database: "ok",
    }))
}
