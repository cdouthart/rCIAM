mod config;
mod schemas;
mod server;

use anyhow::Context;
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
use url::Url;

use crate::config::{McpConfig, TransportMode};
use crate::server::RciamMcpServer;
use rciam_client::RciamClient;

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

fn push_unique_host(hosts: &mut Vec<String>, candidate: impl Into<String>) {
    let raw = candidate.into();
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && !hosts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
    {
        hosts.push(trimmed.to_owned());
    }
}

fn build_streamable_http_config(cfg: &McpConfig) -> anyhow::Result<StreamableHttpServerConfig> {
    let parsed = Url::parse(&cfg.public_url)
        .with_context(|| format!("invalid public_url '{}'", cfg.public_url))?;
    let mut allowed_hosts = Vec::new();
    if let Some(host_str) = parsed.host_str() {
        push_unique_host(&mut allowed_hosts, host_str);
        if let Some(port) = parsed.port() {
            push_unique_host(&mut allowed_hosts, format!("{host_str}:{port}"));
        }
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Domain(d)) => {
            d.eq_ignore_ascii_case("localhost") || d.to_ascii_lowercase().ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if is_loopback {
        for loopback_host in ["localhost", "127.0.0.1", "[::1]"] {
            push_unique_host(&mut allowed_hosts, loopback_host);
        }
    }
    for extra in &cfg.allowed_hosts {
        push_unique_host(&mut allowed_hosts, extra.as_str());
    }

    let mut server_cfg = StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts);
    if !cfg.allowed_origins.is_empty() {
        server_cfg.allowed_origins = cfg.allowed_origins.clone();
    } else {
        server_cfg = server_cfg.enforce_origin_validation();
    }
    Ok(server_cfg)
}

fn build_http_router(
    cfg: &McpConfig,
    client: RciamClient,
    default_tenant: Option<String>,
    allow_writes: bool,
) -> anyhow::Result<Router> {
    let streamable_cfg = build_streamable_http_config(cfg)?;
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(RciamMcpServer::new(
                client.clone(),
                default_tenant.clone(),
                allow_writes,
            ))
        },
        LocalSessionManager::default().into(),
        streamable_cfg,
    );

    let auth_server_base = cfg
        .rciam_public_url
        .as_deref()
        .unwrap_or(&cfg.rciam_url)
        .trim_end_matches('/');
    let issuer = match &cfg.default_tenant {
        Some(slug) => format!("{auth_server_base}/t/{slug}"),
        None => auth_server_base.to_owned(),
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

    let readyz_url = format!("{}/readyz", cfg.rciam_url.trim_end_matches('/'));
    let readyz_http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .context("failed to build MCP readiness HTTP client")?;

    Ok(Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .route(
            "/readyz",
            get(move || {
                let url = readyz_url.clone();
                let http = readyz_http.clone();
                async move {
                    match http.get(&url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
                        }
                        Ok(resp) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({
                                "status": "unavailable",
                                "upstream_status": resp.status().as_u16()
                            })),
                        ),
                        Err(_) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({
                                "status": "unavailable",
                                "error": "upstream_unreachable"
                            })),
                        ),
                    }
                }
            }),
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

fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let format = std::env::var("MCP_LOG_FORMAT")
        .or_else(|_| std::env::var("RCIAM_LOG_FORMAT"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    // In stdio mode, logs MUST go to stderr so stdout stays pure JSON-RPC.
    if format == "json" {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(env_filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(env_filter)
            .init();
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = McpConfig::from_env_and_args()?;

    init_tracing();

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
        rciam_public_url = ?cfg.rciam_public_url,
        public_url = %cfg.public_url,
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
        Some(h) => match h.split_once(char::is_whitespace) {
            Some((scheme, rest))
                if scheme.eq_ignore_ascii_case("bearer") && !rest.trim().is_empty() =>
            {
                (true, "")
            }
            Some((scheme, _)) if scheme.eq_ignore_ascii_case("dpop") => (
                false,
                "DPoP proofs cannot be forwarded verbatim; use a Bearer access token (or RFC 8693 Token Exchange)",
            ),
            None if h.eq_ignore_ascii_case("dpop") => (
                false,
                "DPoP proofs cannot be forwarded verbatim; use a Bearer access token (or RFC 8693 Token Exchange)",
            ),
            _ => (false, "Missing Bearer Authorization header"),
        },
        None => (false, "Missing Bearer Authorization header"),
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
    use axum::http::header::{ACCEPT, CONTENT_TYPE, HOST, ORIGIN};
    use tower::ServiceExt;

    fn test_cfg() -> McpConfig {
        McpConfig {
            transport: TransportMode::Http,
            bind_addr: "127.0.0.1:8090".parse().unwrap(),
            rciam_url: "http://127.0.0.1:8080".into(),
            rciam_public_url: None,
            public_url: "https://mcp.example.com".into(),
            default_tenant: Some("admin".into()),
            bearer_token: None,
            allow_writes: false,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
        }
    }

    fn mcp_initialize_body() -> String {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {
                    "name": "test-client",
                    "version": "1.0.0"
                }
            }
        })
        .to_string()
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
    async fn rciam_public_url_advertised_in_protected_resource_metadata() {
        let mut cfg = test_cfg();
        cfg.rciam_url = "http://rciam:8080".into();
        cfg.rciam_public_url = Some("https://id.example.com".into());
        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app = build_http_router(&cfg, client, cfg.default_tenant.clone(), false).unwrap();

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["authorization_servers"],
            serde_json::json!(["https://id.example.com/t/admin"])
        );
    }

    #[tokio::test]
    async fn mcp_endpoint_rejects_missing_and_dpop_auth_case_insensitively_with_rfc9728_challenge()
    {
        let cfg = test_cfg();
        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app = build_http_router(&cfg, client, cfg.default_tenant.clone(), false).unwrap();

        for (auth, expected_desc_substr) in [
            (None, "Missing Bearer"),
            (Some("Bearer   "), "Missing Bearer"),
            (Some("DPoP some-token"), "DPoP proofs cannot be forwarded"),
            (Some("dpop some-token"), "DPoP proofs cannot be forwarded"),
            (Some("DPOP\tsome-token"), "DPoP proofs cannot be forwarded"),
        ] {
            let mut builder = Request::builder().method("POST").uri("/mcp");
            if let Some(val) = auth {
                builder = builder.header(AUTHORIZATION, val);
            }
            let res = app
                .clone()
                .oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "auth={auth:?}");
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
            let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(
                json["error_description"]
                    .as_str()
                    .unwrap()
                    .contains(expected_desc_substr),
                "unexpected error_description for {auth:?}: {json}"
            );
        }
    }

    #[tokio::test]
    async fn case_insensitive_bearer_remote_host_and_origin_validation() {
        let mut cfg = test_cfg();
        cfg.public_url = "https://mcp.example.com:8443".into();
        cfg.allowed_hosts = vec!["internal-mcp:8090".into()];
        let streamable = build_streamable_http_config(&cfg).unwrap();
        assert_eq!(
            streamable.allowed_hosts,
            vec![
                "mcp.example.com",
                "mcp.example.com:8443",
                "internal-mcp:8090"
            ]
        );

        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app = build_http_router(&cfg, client, cfg.default_tenant.clone(), false).unwrap();

        // 1. Lowercase `bearer` + remote Host from `public_url` (no Origin) -> 200 OK
        let res_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "mcp.example.com:8443")
                    .header(AUTHORIZATION, "bearer valid-access-token")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(mcp_initialize_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);

        // 2. Uppercase `BEARER` + extra Host from `MCP_ALLOWED_HOSTS` -> 200 OK
        let res_extra_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "internal-mcp:8090")
                    .header(AUTHORIZATION, "BEARER valid-access-token")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(mcp_initialize_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_extra_host.status(), StatusCode::OK);

        // 3. Disallowed Host -> 403 Forbidden
        let res_bad_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "evil.example.com")
                    .header(AUTHORIZATION, "Bearer valid-access-token")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(mcp_initialize_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_bad_host.status(), StatusCode::FORBIDDEN);

        // 4. Untrusted browser Origin when `allowed_origins` is empty -> 403 Forbidden
        let res_bad_origin = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "mcp.example.com:8443")
                    .header(ORIGIN, "https://evil.example.com")
                    .header(AUTHORIZATION, "Bearer valid-access-token")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(mcp_initialize_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_bad_origin.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn loopback_public_url_includes_loopback_host_defaults_deduplicated() {
        let mut cfg = test_cfg();
        cfg.public_url = "http://localhost:8090".into();
        cfg.allowed_hosts = vec!["localhost".into(), "mcp:8090".into()];
        let streamable = build_streamable_http_config(&cfg).unwrap();
        assert_eq!(
            streamable.allowed_hosts,
            vec![
                "localhost",
                "localhost:8090",
                "127.0.0.1",
                "[::1]",
                "mcp:8090"
            ]
        );
    }

    #[tokio::test]
    async fn readyz_checks_upstream_readyz_and_reports_ok_or_503() {
        use axum::routing::get;

        let upstream_ok = Router::new().route(
            "/readyz",
            get(|| async { Json(serde_json::json!({ "status": "ok", "database": "ok" })) }),
        );
        let listener_ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener_ok, upstream_ok).await;
        });

        let mut cfg = test_cfg();
        cfg.rciam_url = format!("http://{addr_ok}");
        let client = RciamClient::new(cfg.rciam_url.clone(), None).unwrap();
        let app_ok = build_http_router(&cfg, client, Some("admin".into()), false).unwrap();
        let res_ok = app_ok
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_ok.status(), StatusCode::OK);

        let upstream_down = Router::new().route(
            "/readyz",
            get(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "db_down" })),
                )
            }),
        );
        let listener_down = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_down = listener_down.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener_down, upstream_down).await;
        });

        let mut cfg_down = test_cfg();
        cfg_down.rciam_url = format!("http://{addr_down}");
        let client_down = RciamClient::new(cfg_down.rciam_url.clone(), None).unwrap();
        let app_down =
            build_http_router(&cfg_down, client_down, Some("admin".into()), false).unwrap();
        let res_down = app_down
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_down.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
