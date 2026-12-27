use axum::Json;
use axum::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

use rciam_domain::error::{DomainError, OAuthErrorCode};

/// RFC 6749 Section 5.2 / general API error payload.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponseBody {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// Inbound HTTP error wrapper translating `DomainError` into RFC-compliant responses.
#[derive(Debug)]
pub struct AppError(pub DomainError);

impl From<DomainError> for AppError {
    fn from(value: DomainError) -> Self {
        Self(value)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, description) = match &self.0 {
            DomainError::Validation(msg) => (
                StatusCode::BAD_REQUEST,
                OAuthErrorCode::InvalidRequest.as_str().to_owned(),
                Some(msg.clone()),
            ),
            DomainError::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                "not_found".to_owned(),
                Some(msg.clone()),
            ),
            DomainError::Unauthorized {
                code,
                description,
                www_authenticate,
            } => {
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    Json(ErrorResponseBody {
                        error: code.clone(),
                        error_description: Some(description.clone()),
                    }),
                )
                    .into_response();
                if let Ok(hv) = HeaderValue::from_str(www_authenticate) {
                    resp.headers_mut().insert(WWW_AUTHENTICATE, hv);
                }
                return resp;
            }
            DomainError::TenantNotFound | DomainError::ClientNotFound => (
                StatusCode::NOT_FOUND,
                "not_found".to_owned(),
                Some(self.0.to_string()),
            ),
            DomainError::TenantDisabled => (
                StatusCode::FORBIDDEN,
                OAuthErrorCode::AccessDenied.as_str().to_owned(),
                Some("tenant is disabled".to_owned()),
            ),
            DomainError::OAuth { code, description } => {
                let status = match code {
                    OAuthErrorCode::InvalidClient => StatusCode::UNAUTHORIZED,
                    OAuthErrorCode::AccessDenied => StatusCode::FORBIDDEN,
                    OAuthErrorCode::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
                    _ => StatusCode::BAD_REQUEST,
                };
                (status, code.as_str().to_owned(), Some(description.clone()))
            }
            DomainError::TokenReplayDetected { .. } => (
                StatusCode::BAD_REQUEST,
                OAuthErrorCode::InvalidGrant.as_str().to_owned(),
                Some("refresh token reuse detected; token family revoked".to_owned()),
            ),
            DomainError::HookRejected(reason) => (
                StatusCode::FORBIDDEN,
                OAuthErrorCode::AccessDenied.as_str().to_owned(),
                Some(reason.clone()),
            ),
            DomainError::RateLimited { retry_after_secs } => {
                let retry_header = (*retry_after_secs).max(1).to_string();
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(RETRY_AFTER, retry_header)],
                    Json(ErrorResponseBody {
                        error: "too_many_requests".to_owned(),
                        error_description: Some("rate limit exceeded".to_owned()),
                    }),
                )
                    .into_response();
            }
            DomainError::Conflict(msg) => (
                StatusCode::CONFLICT,
                "conflict".to_owned(),
                Some(msg.clone()),
            ),
            DomainError::Internal(err) => {
                tracing::error!(error = %err, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    OAuthErrorCode::ServerError.as_str().to_owned(),
                    Some("internal server error".to_owned()),
                )
            }
        };

        (
            status,
            Json(ErrorResponseBody {
                error: code,
                error_description: description,
            }),
        )
            .into_response()
    }
}
