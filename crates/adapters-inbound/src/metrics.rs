use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;

struct InFlightGuard;

impl InFlightGuard {
    fn new() -> Self {
        metrics::gauge!("rciam_http_requests_in_flight").increment(1.0);
        Self
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        metrics::gauge!("rciam_http_requests_in_flight").decrement(1.0);
    }
}

fn status_class_label(status: u16) -> &'static str {
    match status / 100 {
        1 => "1xx",
        2 => "2xx",
        3 => "3xx",
        4 => "4xx",
        5 => "5xx",
        _ => "other",
    }
}

/// Axum route middleware recording low-cardinality HTTP request counts, latency histograms,
/// and in-flight request gauges using [`MatchedPath`] route templates.
pub async fn http_metrics_middleware(req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_owned();
    let method = req.method().as_str().to_owned();
    let _in_flight = InFlightGuard::new();
    let started = Instant::now();

    let response = next.run(req).await;

    let elapsed_secs = started.elapsed().as_secs_f64();
    let status = response.status().as_u16();
    let status_str = status.to_string();
    let status_class = status_class_label(status);

    metrics::counter!(
        "rciam_http_requests_total",
        "method" => method.clone(),
        "route" => route.clone(),
        "status" => status_str,
        "status_class" => status_class,
    )
    .increment(1);
    metrics::histogram!(
        "rciam_http_request_duration_seconds",
        "method" => method,
        "route" => route,
        "status_class" => status_class,
    )
    .record(elapsed_secs);

    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::middleware;
    use axum::routing::post;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn records_matched_route_template_instead_of_raw_uuid() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let app = Router::new()
            .route(
                "/t/{tenant_slug}/admin/users/{user_id}/unlock",
                post(|| async { StatusCode::OK }),
            )
            .route_layer(middleware::from_fn(http_metrics_middleware));

        let user_id = "01950000-0000-7000-8000-000000000042";
        let uri = format!("/t/acme/admin/users/{user_id}/unlock");
        let req = Request::builder()
            .method("POST")
            .uri(&uri)
            .body(Body::empty())
            .unwrap();

        let _guard = metrics::set_default_local_recorder(&recorder);
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let rendered = handle.render();
        assert!(
            rendered.contains(r#"route="/t/{tenant_slug}/admin/users/{user_id}/unlock""#),
            "expected templated route label, got:\n{rendered}"
        );
        assert!(
            !rendered.contains(user_id),
            "raw UUID leaked into metrics:\n{rendered}"
        );
        assert!(rendered.contains("rciam_http_requests_total"));
        assert!(rendered.contains("rciam_http_request_duration_seconds"));
        assert!(rendered.contains("rciam_http_requests_in_flight"));
    }
}
