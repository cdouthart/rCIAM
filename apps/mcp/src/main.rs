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

    let client = RciamClient::new(cfg.rciam_url.clone(), cfg.bearer_token.clone())?;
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
            let mcp_client = client.clone();
            let mcp_tenant = default_tenant.clone();
            let mcp_service = StreamableHttpService::new(
                move || {
                    Ok(RciamMcpServer::new(
                        mcp_client.clone(),
                        mcp_tenant.clone(),
                        allow_writes,
                    ))
                },
                LocalSessionManager::default().into(),
                StreamableHttpServerConfig::default(),
            );

            let issuer = match &default_tenant {
                Some(slug) => format!("{}/t/{slug}", cfg.rciam_url),
                None => cfg.rciam_url.clone(),
            };
            let resource_metadata_url = format!(
                "{}/.well-known/oauth-protected-resource",
                cfg.public_url.trim_end_matches('/')
            );
            let resource_doc = ProtectedResourceMetadata {
                resource: format!("{}/mcp", cfg.public_url.trim_end_matches('/')),
                authorization_servers: vec![issuer],
                bearer_methods_supported: vec!["header".to_owned()],
                scopes_supported: vec!["rciam:admin".to_owned(), "rciam:admin:global".to_owned()],
            };
            let doc_json = serde_json::to_value(resource_doc)?;
            let auth_state = HttpAuthState {
                resource_metadata_url,
            };

            let protected_mcp = Router::new().nest_service("/mcp", mcp_service).route_layer(
                middleware::from_fn_with_state(auth_state, require_auth_header),
            );

            let app = Router::new()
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
                .merge(protected_mcp)
                .layer(TraceLayer::new_for_http());

            let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
            tracing::info!(addr = %cfg.bind_addr, "rciam-mcp listening for Streamable HTTP");
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

/// Rejects unauthenticated `/mcp` requests with HTTP 401 and an RFC 9728
/// `WWW-Authenticate: Bearer resource_metadata="..."` challenge.
async fn require_auth_header(
    State(state): State<HttpAuthState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let has_auth = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            let trimmed = s.trim();
            !trimmed.is_empty() && (trimmed.starts_with("Bearer ") || trimmed.starts_with("DPoP "))
        });
    if !has_auth {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "unauthorized",
                "error_description": "Missing Bearer or DPoP Authorization header"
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
