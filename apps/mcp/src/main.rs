mod client;
mod config;
mod server;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rmcp::ServiceExt;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Serialize;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::client::RciamClient;
use crate::config::{McpConfig, TransportMode};
use crate::server::RciamMcpServer;

#[derive(Clone)]
struct HttpAuthState {
    resource_metadata_url: String,
}

#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes_supported: Vec<String>,
}

fn build_http_router(
    cfg: &McpConfig,
    client: RciamClient,
    default_tenant: Option<String>,
    allow_writes: bool,
) -> anyhow::Result<Router> {
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(RciamMcpServer::new(
                client.clone(),
                default_tenant.clone(),
                allow_writes,
            ))
        },
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default(),
    );

    let issuer = match &cfg.default_tenant {
        Some(slug) => format!("{}/t/{slug}", cfg.rciam_url),
        None => cfg.rciam_url.clone(),
    };
    let public_base = cfg.public_url.trim_end_matches('/');
    let resource_metadata_url = format!("{public_base}/.well-known/oauth-protected-resource/mcp");
    let resource_doc = ProtectedResourceMetadata {
        resource: format!("{public_base}/mcp"),
        authorization_servers: vec![issuer],
        bearer_methods_supported: vec!["header".to_owned()],
        scopes_supported: vec!["rciam:admin".to_owned(), "rciam:admin:global".to_owned()],
    };
    let doc_json = serde_json::to_value(resource_doc)?;
    let doc_json_mcp = doc_json.clone();
    let auth_state = HttpAuthState {
        resource_metadata_url,
    };

    let protected_mcp = Router::new().nest_service("/mcp", mcp_service).route_layer(
        middleware::from_fn_with_state(auth_state, require_auth_header),
    );

    Ok(Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let doc = doc_json.clone();
                async move { Json(doc) }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(move || {
                let doc = doc_json_mcp.clone();
                async move { Json(doc) }
            }),
        )
        .merge(protected_mcp)
        .layer(TraceLayer::new_for_http()))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = McpConfig::from_env_and_args()?;

    // In stdio mode, logs MUST go to stderr so stdout stays pure JSON-RPC.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Defense-in-depth: never attach a static fallback bearer token in Streamable HTTP mode.
    let fallback_bearer = match cfg.transport {
        TransportMode::Stdio => cfg.bearer_token.clone(),
        TransportMode::Http => None,
    };
    let client = RciamClient::new(cfg.rciam_url.clone(), fallback_bearer)?;
    let allow_writes = cfg.allow_writes;
    let default_tenant = cfg.default_tenant.clone();

    tracing::info!(
        transport = ?cfg.transport,
        rciam_url = %cfg.rciam_url,
        default_tenant = ?default_tenant,
        allow_writes,
        "starting rciam-mcp"
    );

    match cfg.transport {
        TransportMode::Stdio => {
            let service = RciamMcpServer::new(client, default_tenant, allow_writes);
            let running = service.serve(rmcp::transport::io::stdio()).await?;
            running.waiting().await?;
        }
        TransportMode::Http => {
            let app = build_http_router(&cfg, client, default_tenant, allow_writes)?;
            let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
            tracing::info!(addr = %cfg.bind_addr, "rciam-mcp listening for Streamable HTTP");
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

/// Rejects unauthenticated or non-Bearer `/mcp` requests with HTTP 401 and an RFC 9728
/// `WWW-Authenticate: Bearer resource_metadata="..."` challenge.
async fn require_auth_header(
    State(state): State<HttpAuthState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let (ok, desc) = match auth_header {
        Some(h) if h.starts_with("Bearer ") && h.len() > "Bearer ".len() => (true, ""),
        Some(h) if h.starts_with("DPoP ") => (
            false,
            "DPoP proofs cannot be forwarded verbatim; use a Bearer access token (or RFC 8693 Token Exchange)",
        ),
        _ => (false, "Missing Bearer Authorization header"),
    };

    if !ok {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "unauthorized",
                "error_description": desc,
            })),
        )
            .into_response();
        let challenge = format!(
            "Bearer resource_metadata=\"{}\"",
            state.resource_metadata_url
        );
        if let Ok(hv) = HeaderValue::from_str(&challenge) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, hv);
        }
        return resp;
    }
    next.run(req).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    fn test_cfg() -> McpConfig {
        McpConfig {
            transport: TransportMode::Http,
            bind_addr: "127.0.0.1:8090".parse().unwrap(),
            rciam_url: "http://127.0.0.1:8080".into(),
            public_url: "https://mcp.example.com".into(),
            default_tenant: Some("admin".into()),
            bearer_token: None,
            allow_writes: false,
        }
    }

    #[tokio::test]
    async fn protected_resource_metadata_served_at_root_and_mcp_path() {
        let cfg = test_cfg();
        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app = build_http_router(&cfg, client, cfg.default_tenant.clone(), false).unwrap();

        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "path {path}");
            let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["resource"], "https://mcp.example.com/mcp");
            assert_eq!(
                json["authorization_servers"],
                serde_json::json!(["http://127.0.0.1:8080/t/admin"])
            );
        }
    }

    #[tokio::test]
    async fn mcp_endpoint_rejects_missing_and_dpop_auth_with_rfc9728_challenge() {
        let cfg = test_cfg();
        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app = build_http_router(&cfg, client, cfg.default_tenant.clone(), false).unwrap();

        for auth in [None, Some("DPoP some-token")] {
            let mut builder = Request::builder().method("POST").uri("/mcp");
            if let Some(val) = auth {
                builder = builder.header(AUTHORIZATION, val);
            }
            let res = app
                .clone()
                .oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            let www_auth = res
                .headers()
                .get(WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                www_auth
                    .contains("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")
            );
        }
    }
}
