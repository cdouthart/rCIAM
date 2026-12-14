use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

use rciam_application::audit::with_correlation;
use rciam_domain::models::audit::CorrelationContext;

/// HTTP header carrying the per-request correlation identifier.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// W3C Trace Context header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Extracts `x-request-id` from `headers` if non-empty and valid as a header value,
/// or generates a fresh UUIDv7 string.
#[must_use]
pub fn extract_or_generate_request_id(headers: &HeaderMap) -> String {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && HeaderValue::from_str(s).is_ok())
        .map_or_else(|| Uuid::now_v7().to_string(), str::to_owned)
}

/// Extracts the 32-hex-character `trace_id` from a W3C `traceparent` header
/// (`<version>-<trace_id>-<parent_id>-<trace_flags>`), if present and well-formed.
#[must_use]
pub fn extract_trace_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(TRACEPARENT_HEADER)?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let valid_version = version.len() == 2 && version.bytes().all(|b| b.is_ascii_hexdigit());
    let valid_trace_id = trace_id.len() == 32
        && trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        && trace_id.bytes().any(|b| b != b'0');
    let valid_parent_id = parent_id.len() == 16
        && parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        && parent_id.bytes().any(|b| b != b'0');
    let valid_flags = flags.len() == 2 && flags.bytes().all(|b| b.is_ascii_hexdigit());

    if valid_version && valid_trace_id && valid_parent_id && valid_flags {
        Some(trace_id.to_ascii_lowercase())
    } else {
        None
    }
}

/// Axum middleware that populates task-local [`CorrelationContext`] for the request
/// and sets `x-request-id` on the HTTP response.
pub async fn correlation_middleware(req: Request, next: Next) -> Response {
    let request_id = extract_or_generate_request_id(req.headers());
    let trace_id = extract_trace_id(req.headers());
    let ctx = CorrelationContext {
        request_id: Some(request_id.clone()),
        trace_id,
        flow_id: None,
        session_id: None,
        client_id: None,
    };

    let mut response = with_correlation(ctx, next.run(req)).await;

    if let Ok(header_val) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), header_val);
    }

    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::Json;
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::middleware;
    use axum::routing::get;
    use rciam_application::audit::{current_correlation, enrich_correlation};
    use rciam_domain::values::ids::{ClientId, SessionId};
    use tower::ServiceExt;

    use super::*;

    async fn echo_correlation() -> Json<CorrelationContext> {
        let client_id = ClientId::parse("test-client").unwrap();
        let session_id = SessionId::new();
        let flow_id = Uuid::now_v7();
        enrich_correlation(|c| {
            c.flow_id = Some(flow_id);
            c.session_id = Some(session_id);
            c.client_id = Some(client_id);
        });
        Json(current_correlation())
    }

    fn test_app() -> Router {
        Router::new()
            .route("/corr", get(echo_correlation))
            .layer(middleware::from_fn(correlation_middleware))
    }

    #[tokio::test]
    async fn generates_uuidv7_request_id_when_missing_and_sets_response_header() {
        let app = test_app();
        let req = Request::builder().uri("/corr").body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let header_req_id = res
            .headers()
            .get(REQUEST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let parsed = Uuid::parse_str(&header_req_id).unwrap();
        assert_eq!(parsed.get_version(), Some(uuid::Version::SortRand));

        let body = axum::body::to_bytes(res.into_body(), 1024 * 16)
            .await
            .unwrap();
        let ctx: CorrelationContext = serde_json::from_slice(&body).unwrap();
        assert_eq!(ctx.request_id.as_deref(), Some(header_req_id.as_str()));
        assert_eq!(ctx.trace_id, None);
        assert!(ctx.flow_id.is_some());
        assert!(ctx.session_id.is_some());
        assert_eq!(
            ctx.client_id.as_ref().map(ClientId::as_str),
            Some("test-client")
        );
    }

    #[tokio::test]
    async fn propagates_existing_request_id_and_traceparent() {
        let app = test_app();
        let req = Request::builder()
            .uri("/corr")
            .header(REQUEST_ID_HEADER, "req-inbound-42")
            .header(
                TRACEPARENT_HEADER,
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(REQUEST_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            "req-inbound-42"
        );

        let body = axum::body::to_bytes(res.into_body(), 1024 * 16)
            .await
            .unwrap();
        let ctx: CorrelationContext = serde_json::from_slice(&body).unwrap();
        assert_eq!(ctx.request_id.as_deref(), Some("req-inbound-42"));
        assert_eq!(
            ctx.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
    }

    #[test]
    fn ignores_malformed_traceparent() {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT_HEADER, HeaderValue::from_static("not-a-trace"));
        assert_eq!(extract_trace_id(&headers), None);

        headers.insert(
            TRACEPARENT_HEADER,
            HeaderValue::from_static("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        );
        assert_eq!(extract_trace_id(&headers), None);
    }
}
