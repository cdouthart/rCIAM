#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

struct MockState {
    base_url: String,
    device_polls: AtomicUsize,
    deleted_sessions: AtomicUsize,
}

fn rciam_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rciam"));
    cmd.env_remove("RCIAM_URL")
        .env_remove("RCIAM_TENANT")
        .env_remove("RCIAM_TOKEN")
        .env_remove("RCIAM_PROFILE")
        .env_remove("RCIAM_CONFIG");
    cmd
}

async fn run_cmd(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().expect("run rciam"))
        .await
        .expect("join blocking task")
}

async fn run_with_stdin(mut cmd: Command, stdin_bytes: Vec<u8>) -> Output {
    tokio::task::spawn_blocking(move || {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn rciam");
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(&stdin_bytes)
            .expect("write stdin");
        child.wait_with_output().expect("wait for rciam")
    })
    .await
    .expect("join blocking task")
}

fn temp_config_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rciam-cli-test-{label}-{}.json", Uuid::new_v4()))
}

async fn start_mock_server() -> (String, Arc<MockState>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let state = Arc::new(MockState {
        base_url: base_url.clone(),
        device_polls: AtomicUsize::new(0),
        deleted_sessions: AtomicUsize::new(0),
    });

    let app =
        Router::new()
            .route("/openapi.json", get(mock_openapi))
            .route(
                "/t/{tenant}/.well-known/openid-configuration",
                get(mock_discovery),
            )
            .route(
                "/t/{tenant}/.well-known/oauth-authorization-server",
                get(mock_discovery),
            )
            .route("/t/{tenant}/.well-known/jwks.json", get(mock_jwks))
            .route("/t/{tenant}/oauth/device/code", post(mock_device_auth))
            .route("/t/{tenant}/oauth/token", post(mock_token))
            .route("/t/{tenant}/admin/tenants", get(mock_tenants))
            .route(
                "/t/{tenant}/admin/tenant/settings",
                get(mock_get_tenant_settings).put(mock_put_tenant_settings),
            )
            .route("/t/{tenant}/admin/clients", get(mock_clients))
            .route("/t/{tenant}/admin/users", get(mock_users))
            .route(
                "/t/{tenant}/admin/users/{user_id}/unlock",
                post(
                    |axum::extract::Path((tenant, user_id)): axum::extract::Path<(
                        String,
                        String,
                    )>| async move {
                        axum::Json(serde_json::json!({
                            "tenant": tenant,
                            "id": user_id,
                            "locked": false,
                            "failed_login_attempts": 0
                        }))
                    },
                ),
            )
            .route(
                "/t/{tenant}/admin/contracts/{slug}/test",
                post(mock_contract_test),
            )
            .route(
                "/t/{tenant}/admin/global-contracts/{slug}",
                delete(mock_delete_global_contract),
            )
            .route(
                "/t/{tenant}/admin/sessions/{session_id}",
                delete(mock_delete_session),
            )
            .route(
                "/t/{tenant}/admin/sessions/{session_id}/extend",
                post(mock_extend_session),
            )
            .route(
                "/t/{tenant}/admin/idps/oidc/discover",
                post(mock_idp_discover),
            )
            .route(
                "/t/{tenant}/admin/idps/{slug}/dry-run",
                post(mock_idp_start_dry_run),
            )
            .route("/t/{tenant}/admin/settings", put(mock_put_global_settings))
            .route("/status/{code}", get(mock_status))
            .route("/echo", post(mock_echo))
            .route("/plain", get(mock_plain))
            .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve mock app");
    });

    (base_url, state)
}

async fn mock_openapi() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "paths": {
            "/t/{tenant_slug}/admin/clients": {
                "parameters": [{ "name": "tenant_slug", "in": "path" }],
                "summary": "Client administration",
                "get": { "summary": "List clients" },
                "post": { "summary": "Upsert client" }
            },
            "/t/{tenant_slug}/admin/contracts/{slug}/test": {
                "post": { "summary": "Dry-run test token contract" }
            }
        },
        "components": {
            "schemas": {
                "AuthContext": { "type": "object" },
                "ClientDto": { "type": "object" }
            }
        }
    }))
}

async fn mock_discovery(
    State(state): State<Arc<MockState>>,
    Path(tenant): Path<String>,
) -> Json<Value> {
    Json(json!({
        "issuer": format!("{}/t/{tenant}", state.base_url),
        "device_authorization_endpoint": format!("{}/t/{tenant}/oauth/device/code", state.base_url),
        "token_endpoint": format!("{}/t/{tenant}/oauth/token", state.base_url),
    }))
}

async fn mock_jwks() -> Json<Value> {
    Json(json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1" }] }))
}

async fn mock_device_auth() -> Json<Value> {
    Json(json!({
        "device_code": "dev-code-123",
        "user_code": "ABCD-EFGH",
        "verification_uri": "https://auth.example.com/device",
        "expires_in": 30,
        "interval": 1
    }))
}

async fn mock_token(State(state): State<Arc<MockState>>) -> impl IntoResponse {
    let poll = state.device_polls.fetch_add(1, Ordering::SeqCst);
    if poll == 0 {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "authorization_pending" })),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({
                "access_token": "device-access-token-xyz",
                "refresh_token": "device-refresh-token-abc",
                "token_type": "Bearer"
            })),
        )
    }
}

async fn mock_tenants(headers: HeaderMap) -> impl IntoResponse {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer good-token") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!([{ "slug": "admin", "display_name": "Admin" }])),
    )
}

async fn mock_clients(Path(tenant): Path<String>) -> Json<Value> {
    Json(json!([{ "id": "web-app", "tenant": tenant }]))
}

async fn mock_users(Query(query): Query<std::collections::HashMap<String, String>>) -> Json<Value> {
    Json(json!({
        "limit": query.get("limit"),
        "offset": query.get("offset"),
        "search": query.get("search"),
        "items": []
    }))
}

async fn mock_contract_test(
    Path((_tenant, slug)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    Json(json!({
        "contract": slug,
        "evaluated": true,
        "input": body
    }))
}

async fn mock_delete_session(
    State(state): State<Arc<MockState>>,
    Path((_tenant, session_id)): Path<(String, String)>,
) -> Json<Value> {
    state.deleted_sessions.fetch_add(1, Ordering::SeqCst);
    Json(json!({ "revoked": session_id }))
}

async fn mock_idp_discover(Json(body): Json<Value>) -> Json<Value> {
    Json(json!({
        "issuer": body.get("issuer_url"),
        "discovered": true
    }))
}

async fn mock_idp_start_dry_run(Path((_tenant, slug)): Path<(String, String)>) -> Json<Value> {
    Json(json!({
        "idp_slug": slug,
        "status": "pending"
    }))
}

async fn mock_get_tenant_settings(Path(tenant): Path<String>) -> Json<Value> {
    Json(json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "slug": tenant,
        "display_name": "Acme",
        "issuer": format!("http://127.0.0.1:8080/t/{tenant}"),
        "enabled": true,
        "settings": {
            "access_token_ttl_secs": 900,
            "id_token_ttl_secs": 900,
            "refresh_token_ttl_secs": 86400,
            "require_pkce_for_public_clients": true,
            "allowed_grants": ["authorization_code"],
            "branding": { "primary_color": "#c2410c" }
        }
    }))
}

async fn mock_put_tenant_settings(Json(body): Json<Value>) -> Json<Value> {
    Json(body)
}

async fn mock_put_global_settings(Json(body): Json<Value>) -> Json<Value> {
    Json(json!({
        "effective_server_base_url": body.get("server_base_url"),
        "source": "database"
    }))
}

async fn mock_extend_session(
    Path((_tenant, session_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let Some(secs) = body.get("extend_by_secs").and_then(Value::as_u64) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "missing extend_by_secs" })),
        );
    };
    (
        StatusCode::OK,
        Json(json!({ "id": session_id, "extended_by": secs })),
    )
}

async fn mock_delete_global_contract(Path((_tenant, slug)): Path<(String, String)>) -> StatusCode {
    assert!(!slug.is_empty());
    StatusCode::NO_CONTENT
}

async fn mock_status(Path(code): Path<u16>) -> impl IntoResponse {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({ "status": code })))
}

async fn mock_echo(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    let custom = headers
        .get("x-custom-agent")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    Json(json!({
        "authorization": auth,
        "x_custom_agent": custom,
        "body": body,
    }))
}

async fn mock_plain() -> &'static str {
    "plain-text-response"
}

#[tokio::test]
async fn auth_token_stdin_status_env_precedence_and_logout() {
    let cfg_path = temp_config_path("auth");
    let raw_token = "saved-secret-token-value";

    let mut login_cmd = rciam_bin();
    login_cmd.env("RCIAM_CONFIG", &cfg_path).args([
        "--url",
        "http://127.0.0.1:9000",
        "--tenant",
        "admin",
        "auth",
        "login",
        "--token-stdin",
    ]);
    let login_out = run_with_stdin(login_cmd, format!("{raw_token}\n").into_bytes()).await;
    assert_eq!(login_out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&login_out.stdout).contains(raw_token));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config file should be mode 0600");
    }

    // Status reads from profile and never exposes the raw token
    let mut status_cmd = rciam_bin();
    status_cmd
        .env("RCIAM_CONFIG", &cfg_path)
        .args(["auth", "status", "--compact"]);
    let status_out = run_cmd(status_cmd).await;
    assert_eq!(status_out.status.code(), Some(0));
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(!status_stdout.contains(raw_token));
    let status_json: Value = serde_json::from_str(&status_stdout).unwrap();
    assert_eq!(status_json["authenticated"], true);
    assert_eq!(status_json["token_source"], "profile");
    assert_eq!(status_json["tenant"], "admin");

    // Environment variable overrides profile token source
    let mut env_cmd = rciam_bin();
    env_cmd
        .env("RCIAM_CONFIG", &cfg_path)
        .env("RCIAM_TOKEN", "env-override-token")
        .args(["auth", "status", "--compact"]);
    let env_status = run_cmd(env_cmd).await;
    let env_json: Value = serde_json::from_slice(&env_status.stdout).unwrap();
    assert_eq!(env_json["token_source"], "env");

    // Logout removes the saved token
    let mut logout_cmd = rciam_bin();
    logout_cmd
        .env("RCIAM_CONFIG", &cfg_path)
        .args(["auth", "logout"]);
    let logout_out = run_cmd(logout_cmd).await;
    assert_eq!(logout_out.status.code(), Some(0));
    let logout_json: Value = serde_json::from_slice(&logout_out.stdout).unwrap();
    assert_eq!(logout_json["token_removed"], true);

    let mut after_cmd = rciam_bin();
    after_cmd
        .env("RCIAM_CONFIG", &cfg_path)
        .args(["auth", "status"]);
    let after_out = run_cmd(after_cmd).await;
    let after_json: Value = serde_json::from_slice(&after_out.stdout).unwrap();
    assert_eq!(after_json["authenticated"], false);
    assert_eq!(after_json["token_source"], "none");

    let _ = fs::remove_file(&cfg_path);
}

#[tokio::test]
async fn auth_device_flow_login_polls_until_token_received() {
    let (base_url, state) = start_mock_server().await;
    let cfg_path = temp_config_path("device");

    let mut login_cmd = rciam_bin();
    login_cmd.env("RCIAM_CONFIG", &cfg_path).args([
        "--url",
        &base_url,
        "--tenant",
        "dev",
        "auth",
        "login",
        "--client-id",
        "rciam-cli",
    ]);
    let out = run_cmd(login_cmd).await;

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["method"], "device_code");
    assert_eq!(body["tenant"], "dev");
    assert!(
        state.device_polls.load(Ordering::SeqCst) >= 2,
        "expected polling retry after authorization_pending"
    );

    let saved: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        saved["profiles"]["default"]["access_token"],
        "device-access-token-xyz"
    );

    let _ = fs::remove_file(&cfg_path);
}

#[tokio::test]
async fn schema_summary_filter_and_component_schemas() {
    let (base_url, _state) = start_mock_server().await;

    // --summary skips non-method OpenAPI PathItem fields ("parameters", "summary")
    let mut all_summary_cmd = rciam_bin();
    all_summary_cmd.args(["--url", &base_url, "schema", "--summary"]);
    let all_summary_out = run_cmd(all_summary_cmd).await;
    assert_eq!(all_summary_out.status.code(), Some(0));
    let all_summary_json: Value = serde_json::from_slice(&all_summary_out.stdout).unwrap();
    assert_eq!(all_summary_json["count"], 3);

    let mut summary_cmd = rciam_bin();
    summary_cmd.args(["--url", &base_url, "schema", "contracts", "--summary"]);
    let summary_out = run_cmd(summary_cmd).await;
    assert_eq!(summary_out.status.code(), Some(0));
    let summary_json: Value = serde_json::from_slice(&summary_out.stdout).unwrap();
    assert_eq!(summary_json["count"], 1);
    assert_eq!(
        summary_json["endpoints"][0]["path"],
        "/t/{tenant_slug}/admin/contracts/{slug}/test"
    );

    // --dry-run does not issue a network request
    let mut dry_schema_cmd = rciam_bin();
    dry_schema_cmd.args(["--url", "http://127.0.0.1:1", "--dry-run", "schema"]);
    let dry_schema_out = run_cmd(dry_schema_cmd).await;
    assert_eq!(dry_schema_out.status.code(), Some(0));
    let dry_schema_json: Value = serde_json::from_slice(&dry_schema_out.stdout).unwrap();
    assert_eq!(dry_schema_json["dry_run"], true);
    assert_eq!(dry_schema_json["method"], "GET");

    let mut schemas_cmd = rciam_bin();
    schemas_cmd.args(["--url", &base_url, "schema", "AuthContext", "--schemas"]);
    let schemas_out = run_cmd(schemas_cmd).await;
    assert_eq!(schemas_out.status.code(), Some(0));
    let schemas_json: Value = serde_json::from_slice(&schemas_out.stdout).unwrap();
    assert!(schemas_json.get("AuthContext").is_some());
    assert!(schemas_json.get("ClientDto").is_none());
}

#[tokio::test]
async fn api_escape_hatch_headers_stdin_raw_dry_run_and_origin_guard() {
    let (base_url, _state) = start_mock_server().await;

    // POST JSON from stdin with custom header + bearer token
    let mut echo_cmd = rciam_bin();
    echo_cmd.args([
        "--url",
        &base_url,
        "--token",
        "good-token",
        "--compact",
        "api",
        "POST",
        "/echo",
        "-H",
        "x-custom-agent: antigravity",
        "--input",
        "-",
    ]);
    let echo_out = run_with_stdin(echo_cmd, br#"{"hello":"world"}"#.to_vec()).await;
    assert_eq!(echo_out.status.code(), Some(0));
    let echo_stdout = String::from_utf8_lossy(&echo_out.stdout);
    assert_eq!(
        echo_stdout.lines().count(),
        1,
        "compact JSON must be 1 line"
    );
    let echo_json: Value = serde_json::from_str(&echo_stdout).unwrap();
    assert_eq!(echo_json["authorization"], "Bearer good-token");
    assert_eq!(echo_json["x_custom_agent"], "antigravity");
    assert_eq!(echo_json["body"]["hello"], "world");

    // Raw text output
    let mut plain_cmd = rciam_bin();
    plain_cmd.args(["--url", &base_url, "api", "GET", "/plain", "--raw"]);
    let plain_out = run_cmd(plain_cmd).await;
    assert_eq!(plain_out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&plain_out.stdout).trim(),
        "plain-text-response"
    );

    // Dry run prints request without hitting server
    let mut dry_cmd = rciam_bin();
    dry_cmd.args([
        "--url",
        "http://127.0.0.1:1",
        "--dry-run",
        "api",
        "DELETE",
        "/t/admin/admin/sessions/00000000-0000-0000-0000-000000000001",
    ]);
    let dry_out = run_cmd(dry_cmd).await;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["method"], "DELETE");

    // Rejects absolute URL targeting another origin
    let mut bad_url_cmd = rciam_bin();
    bad_url_cmd.args([
        "--url",
        &base_url,
        "api",
        "GET",
        "https://evil.example.com/steal",
    ]);
    let bad_url_out = run_cmd(bad_url_cmd).await;
    assert_eq!(bad_url_out.status.code(), Some(2));
}

#[tokio::test]
async fn resource_commands_route_and_serialize_correctly() {
    let (base_url, _state) = start_mock_server().await;

    let mut clients_cmd = rciam_bin();
    clients_cmd.args(["--url", &base_url, "--tenant", "acme", "client", "list"]);
    let clients_out = run_cmd(clients_cmd).await;
    assert_eq!(clients_out.status.code(), Some(0));
    let clients_json: Value = serde_json::from_slice(&clients_out.stdout).unwrap();
    assert_eq!(clients_json[0]["tenant"], "acme");

    let mut users_cmd = rciam_bin();
    users_cmd.args([
        "--url", &base_url, "--tenant", "acme", "user", "list", "--limit", "10", "--offset", "20",
        "--search", "alice",
    ]);
    let users_out = run_cmd(users_cmd).await;
    assert_eq!(users_out.status.code(), Some(0));
    let users_json: Value = serde_json::from_slice(&users_out.stdout).unwrap();
    assert_eq!(users_json["limit"], "10");
    assert_eq!(users_json["offset"], "20");
    assert_eq!(users_json["search"], "alice");

    let mut test_cmd = rciam_bin();
    test_cmd.args([
        "--url", &base_url, "--tenant", "acme", "contract", "test", "default", "--global",
        "--input", "-",
    ]);
    let sample_ctx = br#"{"stage":"pre_token_issue","tenant_id":"t1","tenant_slug":"acme","request":{"client_id":"web-app"}}"#;
    let test_out = run_with_stdin(test_cmd, sample_ctx.to_vec()).await;
    assert_eq!(test_out.status.code(), Some(0));
    let test_json: Value = serde_json::from_slice(&test_out.stdout).unwrap();
    assert_eq!(test_json["contract"], "default");
    assert_eq!(test_json["input"]["global"], true);
    assert_eq!(
        test_json["input"]["context"]["request"]["client_id"],
        "web-app"
    );

    // Session extend via --seconds (and missing flags rejected with exit code 2)
    let sid = "00000000-0000-0000-0000-000000000099";
    let mut missing_extend_cmd = rciam_bin();
    missing_extend_cmd.args([
        "--url", &base_url, "--tenant", "acme", "session", "extend", sid,
    ]);
    assert_eq!(run_cmd(missing_extend_cmd).await.status.code(), Some(2));

    let mut extend_cmd = rciam_bin();
    extend_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "session",
        "extend",
        sid,
        "--seconds",
        "3600",
    ]);
    let extend_out = run_cmd(extend_cmd).await;
    assert_eq!(extend_out.status.code(), Some(0));
    let extend_json: Value = serde_json::from_slice(&extend_out.stdout).unwrap();
    assert_eq!(extend_json["extended_by"], 3600);

    // Tenant update-settings merges partial updates onto current settings by default
    let mut merge_cmd = rciam_bin();
    merge_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "tenant",
        "update-settings",
        "--input",
        "-",
    ]);
    let merge_out = run_with_stdin(merge_cmd, br#"{"access_token_ttl_secs":1800}"#.to_vec()).await;
    assert_eq!(merge_out.status.code(), Some(0));
    let merge_json: Value = serde_json::from_slice(&merge_out.stdout).unwrap();
    assert_eq!(merge_json["access_token_ttl_secs"], 1800);
    assert_eq!(merge_json["id_token_ttl_secs"], 900);
    assert_eq!(merge_json["branding"]["primary_color"], "#c2410c");

    // Symmetric discovery, global settings, global contract delete, and IdP start-dry-run
    let mut oas_cmd = rciam_bin();
    oas_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "discovery",
        "oauth-authorization-server",
    ]);
    assert_eq!(run_cmd(oas_cmd).await.status.code(), Some(0));

    let mut start_dry_cmd = rciam_bin();
    start_dry_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "idp",
        "start-dry-run",
        "okta-prod",
    ]);
    let start_dry_out = run_cmd(start_dry_cmd).await;
    assert_eq!(start_dry_out.status.code(), Some(0));
    let start_dry_json: Value = serde_json::from_slice(&start_dry_out.stdout).unwrap();
    assert_eq!(start_dry_json["idp_slug"], "okta-prod");

    let mut del_global_cmd = rciam_bin();
    del_global_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "contract",
        "delete-global",
        "base-claims",
        "--yes",
    ]);
    assert_eq!(run_cmd(del_global_cmd).await.status.code(), Some(0));

    let mut jwks_cmd = rciam_bin();
    jwks_cmd.args(["--url", &base_url, "--tenant", "acme", "key", "jwks"]);
    let jwks_out = run_cmd(jwks_cmd).await;
    assert_eq!(jwks_out.status.code(), Some(0));
    let jwks_json: Value = serde_json::from_slice(&jwks_out.stdout).unwrap();
    assert_eq!(jwks_json["keys"][0]["kid"], "k1");

    let mut idp_cmd = rciam_bin();
    idp_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "acme",
        "idp",
        "discover",
        "https://accounts.example.com",
    ]);
    let idp_out = run_cmd(idp_cmd).await;
    assert_eq!(idp_out.status.code(), Some(0));
    let idp_json: Value = serde_json::from_slice(&idp_out.stdout).unwrap();
    assert_eq!(idp_json["discovered"], true);
}

#[tokio::test]
async fn exit_codes_destructive_guards_and_validation() {
    let (base_url, state) = start_mock_server().await;
    let session_id = "00000000-0000-0000-0000-000000000042";

    // Destructive command without --yes is refused with exit code 2
    let mut refused_cmd = rciam_bin();
    refused_cmd.args([
        "--url", &base_url, "--tenant", "admin", "session", "revoke", session_id,
    ]);
    let refused = run_cmd(refused_cmd).await;
    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(state.deleted_sessions.load(Ordering::SeqCst), 0);

    // Destructive command with --dry-run succeeds without executing
    let mut dry_cmd = rciam_bin();
    dry_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--dry-run",
        "session",
        "revoke",
        session_id,
    ]);
    let dry = run_cmd(dry_cmd).await;
    assert_eq!(dry.status.code(), Some(0));
    assert_eq!(state.deleted_sessions.load(Ordering::SeqCst), 0);

    // Destructive command with --yes executes
    let mut revoked_cmd = rciam_bin();
    revoked_cmd.args([
        "--url", &base_url, "--tenant", "admin", "session", "revoke", session_id, "--yes",
    ]);
    let revoked = run_cmd(revoked_cmd).await;
    assert_eq!(revoked.status.code(), Some(0));
    assert_eq!(state.deleted_sessions.load(Ordering::SeqCst), 1);

    // HTTP status -> deterministic exit codes
    for (http_status, expected_exit) in [(401, 3), (403, 3), (404, 4), (500, 1)] {
        let mut status_cmd = rciam_bin();
        status_cmd.args([
            "--url",
            &base_url,
            "api",
            "GET",
            &format!("/status/{http_status}"),
        ]);
        let out = run_cmd(status_cmd).await;
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "HTTP {http_status} should exit {expected_exit}"
        );
    }

    // Invalid tenant auth fails with 3; valid token succeeds with 0
    let mut unauth_cmd = rciam_bin();
    unauth_cmd.args([
        "--url", &base_url, "--tenant", "admin", "--token", "wrong", "tenant", "list",
    ]);
    let unauth = run_cmd(unauth_cmd).await;
    assert_eq!(unauth.status.code(), Some(3));

    let mut auth_ok_cmd = rciam_bin();
    auth_ok_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "good-token",
        "tenant",
        "list",
    ]);
    let auth_ok = run_cmd(auth_ok_cmd).await;
    assert_eq!(auth_ok.status.code(), Some(0));

    // Invalid UUID rejected with exit code 2
    let mut bad_uuid_cmd = rciam_bin();
    bad_uuid_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "user",
        "get",
        "not-a-uuid",
    ]);
    let bad_uuid = run_cmd(bad_uuid_cmd).await;
    assert_eq!(bad_uuid.status.code(), Some(2));

    // --dry-run on auth login is rejected with usage exit code 2
    let mut dry_login_cmd = rciam_bin();
    dry_login_cmd.args(["--dry-run", "auth", "login", "--token-stdin"]);
    assert_eq!(run_cmd(dry_login_cmd).await.status.code(), Some(2));
}

#[tokio::test]
async fn user_unlock_supports_dry_run_validates_uuid_and_posts_unlock() {
    let (base_url, _state) = start_mock_server().await;
    let uid = "11111111-2222-3333-4444-555555555555";

    let mut bad_cmd = rciam_bin();
    bad_cmd.args([
        "--url", &base_url, "--tenant", "admin", "user", "unlock", "bad-id",
    ]);
    assert_eq!(run_cmd(bad_cmd).await.status.code(), Some(2));

    let mut dry_cmd = rciam_bin();
    dry_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--dry-run",
        "user",
        "unlock",
        uid,
    ]);
    let dry_out = run_cmd(dry_cmd).await;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["method"], "POST");
    assert!(
        dry_json["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/t/admin/admin/users/{uid}/unlock"))
    );

    let mut ok_cmd = rciam_bin();
    ok_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "good-token",
        "user",
        "unlock",
        uid,
    ]);
    let ok_out = run_cmd(ok_cmd).await;
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["locked"], false);
    assert_eq!(ok_json["id"], uid);
}

#[tokio::test]
async fn webhook_commands_support_dry_run_yes_guard_and_deliveries() {
    use axum::extract::Query;
    use std::collections::HashMap;

    let wid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let did = "11111111-2222-3333-4444-555555555555";
    let app = Router::new()
        .route(
            "/t/{tenant}/admin/webhooks/event-types",
            get(|| async { Json(json!({ "event_types": ["User.Created"], "wildcard_prefixes": ["User.*"] })) }),
        )
        .route(
            "/t/{tenant}/admin/webhooks",
            get(|| async { Json(json!([{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "has_signing_secret": true }])) })
                .post(|| async { Json(json!({ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "signing_secret": "whsec_test" })) }),
        )
        .route(
            "/t/{tenant}/admin/webhooks/{webhook_id}",
            get(|Path((_t, id)): Path<(String, String)>| async move { Json(json!({ "id": id })) })
                .delete(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/t/{tenant}/admin/webhooks/{webhook_id}/deliveries",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                Json(json!({ "deliveries": [], "status": q.get("status"), "limit": q.get("limit") }))
            }),
        )
        .route(
            "/t/{tenant}/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/redrive",
            post(|Path((_t, _w, d)): Path<(String, String, String)>| async move {
                (StatusCode::ACCEPTED, Json(json!({ "id": d, "status": "pending" })))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Delete without --yes fails with exit code 2.
    let mut no_yes = rciam_bin();
    no_yes.args([
        "--url", &base_url, "--tenant", "admin", "--token", "t", "webhook", "delete", wid,
    ]);
    assert_eq!(run_cmd(no_yes).await.status.code(), Some(2));

    // Delete --dry-run succeeds without --yes.
    let mut dry_del = rciam_bin();
    dry_del.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "--dry-run",
        "webhook",
        "delete",
        wid,
    ]);
    let dry_out = run_cmd(dry_del).await;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["method"], "DELETE");

    // Event types.
    let mut types_cmd = rciam_bin();
    types_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "webhook",
        "event-types",
    ]);
    let types_out = run_cmd(types_cmd).await;
    assert_eq!(types_out.status.code(), Some(0));
    let types_json: Value = serde_json::from_slice(&types_out.stdout).unwrap();
    assert_eq!(types_json["wildcard_prefixes"][0], "User.*");

    // Deliveries with filters.
    let mut deliv_cmd = rciam_bin();
    deliv_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "webhook",
        "deliveries",
        wid,
        "--status",
        "dead_letter",
        "--limit",
        "10",
    ]);
    let deliv_out = run_cmd(deliv_cmd).await;
    assert_eq!(deliv_out.status.code(), Some(0));
    let deliv_json: Value = serde_json::from_slice(&deliv_out.stdout).unwrap();
    assert_eq!(deliv_json["status"], "dead_letter");
    assert_eq!(deliv_json["limit"], "10");

    // Redrive returns pending.
    let mut redrive_cmd = rciam_bin();
    redrive_cmd.args([
        "--url", &base_url, "--tenant", "admin", "--token", "t", "webhook", "redrive", wid, did,
    ]);
    let redrive_out = run_cmd(redrive_cmd).await;
    assert_eq!(redrive_out.status.code(), Some(0));
    let redrive_json: Value = serde_json::from_slice(&redrive_out.stdout).unwrap();
    assert_eq!(redrive_json["status"], "pending");
}

#[tokio::test]
async fn org_commands_support_dry_run_yes_guard_and_subresources() {
    use axum::extract::Query;
    use std::collections::HashMap;

    let uid = "11111111-2222-3333-4444-555555555555";
    let idp_id = "22222222-3333-4444-5555-666666666666";
    let inv_id = "33333333-4444-5555-6666-777777777777";
    let app = Router::new()
        .route(
            "/t/{tenant}/admin/organizations",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                Json(json!([{ "slug": "acme-b2b", "query": q.get("q") }]))
            })
            .post(|Json(body): Json<Value>| async move { (StatusCode::CREATED, Json(body)) }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}",
            get(|Path((_t, id)): Path<(String, String)>| async move { Json(json!({ "slug": id })) })
                .delete(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/members",
            get(|| async { Json(json!({ "items": [], "total": 0, "limit": 50, "offset": 0 })) })
                .post(|Json(body): Json<Value>| async move { (StatusCode::CREATED, Json(body)) }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/members/{user_id}",
            axum::routing::delete(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/idps",
            get(|| async { Json(json!([])) })
                .post(|Json(body): Json<Value>| async move { (StatusCode::CREATED, Json(body)) }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/idps/{idp_id}",
            axum::routing::delete(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/invitations",
            get(|| async { Json(json!([])) })
                .post(|Json(body): Json<Value>| async move {
                    (StatusCode::CREATED, Json(json!({ "id": "33333333-4444-5555-6666-777777777777", "email": body["email"], "token": "orginv_test" })))
                }),
        )
        .route(
            "/t/{tenant}/admin/organizations/{org_id}/invitations/{invitation_id}",
            axum::routing::delete(|| async { StatusCode::NO_CONTENT }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Destructive actions without --yes fail with exit code 2.
    for args in [
        vec!["org", "delete", "acme-b2b"],
        vec!["org", "remove-member", "acme-b2b", uid],
        vec!["org", "unbind-idp", "acme-b2b", idp_id],
        vec!["org", "revoke-invitation", "acme-b2b", inv_id],
    ] {
        let mut cmd = rciam_bin();
        cmd.args(["--url", &base_url, "--tenant", "admin", "--token", "t"]);
        cmd.args(args);
        assert_eq!(run_cmd(cmd).await.status.code(), Some(2));
    }

    // --dry-run skips --yes guard.
    let mut dry = rciam_bin();
    dry.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "--dry-run",
        "org",
        "delete",
        "acme-b2b",
    ]);
    let dry_out = run_cmd(dry).await;
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["method"], "DELETE");

    // List with search query.
    let mut list_cmd = rciam_bin();
    list_cmd.args([
        "--url", &base_url, "--tenant", "admin", "--token", "t", "org", "list", "--q", "acme",
    ]);
    let list_out = run_cmd(list_cmd).await;
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["query"], "acme");

    // Add member with repeatable --role.
    let mut add_cmd = rciam_bin();
    add_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "org",
        "add-member",
        "acme-b2b",
        "--user-id",
        uid,
        "--role",
        "org_admin",
        "--role",
        "billing",
    ]);
    let add_out = run_cmd(add_cmd).await;
    assert_eq!(add_out.status.code(), Some(0));
    let add_json: Value = serde_json::from_slice(&add_out.stdout).unwrap();
    assert_eq!(add_json["roles"], json!(["org_admin", "billing"]));

    // Bind IdP with --auto-redirect.
    let mut bind_cmd = rciam_bin();
    bind_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "org",
        "bind-idp",
        "acme-b2b",
        "--idp-id",
        idp_id,
        "--auto-redirect",
    ]);
    let bind_out = run_cmd(bind_cmd).await;
    assert_eq!(bind_out.status.code(), Some(0));
    let bind_json: Value = serde_json::from_slice(&bind_out.stdout).unwrap();
    assert_eq!(bind_json["auto_redirect"], true);

    // Create & revoke invitation.
    let mut inv_cmd = rciam_bin();
    inv_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "org",
        "invite",
        "acme-b2b",
        "--email",
        "alice@acme.test",
        "--role",
        "member",
        "--ttl-secs",
        "3600",
    ]);
    let inv_out = run_cmd(inv_cmd).await;
    assert_eq!(inv_out.status.code(), Some(0));
    let inv_json: Value = serde_json::from_slice(&inv_out.stdout).unwrap();
    assert_eq!(inv_json["email"], "alice@acme.test");

    let mut rev_cmd = rciam_bin();
    rev_cmd.args([
        "--url",
        &base_url,
        "--tenant",
        "admin",
        "--token",
        "t",
        "org",
        "revoke-invitation",
        "acme-b2b",
        inv_id,
        "--yes",
    ]);
    assert_eq!(run_cmd(rev_cmd).await.status.code(), Some(0));
}

#[tokio::test]
async fn rbac_commands_support_dry_run_and_yes_guards() {
    let role_id = "01950f4b-0000-7000-8000-000000000010";
    let perm_id = "01950f4b-0000-7000-8000-000000000020";
    let user_id = "01950f4b-0000-7000-8000-000000000030";
    let group_id = "01950f4b-0000-7000-8000-000000000040";

    // `role delete` requires `--yes` when not dry-run.
    let mut del_no_yes = rciam_bin();
    del_no_yes.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "role",
        "delete",
        role_id,
    ]);
    let out = run_cmd(del_no_yes).await;
    assert_ne!(out.status.code(), Some(0));

    // Dry-run outputs request preview for role create, set-permissions, and effective-access.
    let mut create_cmd = rciam_bin();
    create_cmd.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "role",
        "create",
        "--name",
        "billing_manager",
        "--client-id",
        "spa-1",
    ]);
    let create_out = run_cmd(create_cmd).await;
    assert_eq!(create_out.status.code(), Some(0));
    let create_stdout = String::from_utf8_lossy(&create_out.stdout);
    assert!(
        create_stdout.contains("/t/dev/admin/roles"),
        "got {create_stdout}"
    );
    assert!(
        create_stdout.contains("billing_manager"),
        "got {create_stdout}"
    );

    let mut set_perms = rciam_bin();
    set_perms.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "role",
        "set-permissions",
        role_id,
        "--permission-id",
        perm_id,
    ]);
    assert_eq!(run_cmd(set_perms).await.status.code(), Some(0));

    let mut eff = rciam_bin();
    eff.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "user",
        "effective-access",
        user_id,
        "--client-id",
        "spa-1",
        "--organization",
        "acme",
        "--resource",
        "https://api.example/orders",
        "--scope",
        "openid orders:read",
    ]);
    let eff_out = run_cmd(eff).await;
    assert_eq!(eff_out.status.code(), Some(0));
    let eff_stdout = String::from_utf8_lossy(&eff_out.stdout);
    assert!(eff_stdout.contains("effective-access"), "got {eff_stdout}");

    let mut id_list = rciam_bin();
    id_list.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "user",
        "identities",
        user_id,
    ]);
    let id_list_out = run_cmd(id_list).await;
    assert_eq!(id_list_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&id_list_out.stdout).contains("identities"),
        "expected identities URL in dry-run"
    );

    let mut id_unlink_no_yes = rciam_bin();
    id_unlink_no_yes.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "user",
        "unlink-identity",
        user_id,
        role_id,
    ]);
    assert_ne!(run_cmd(id_unlink_no_yes).await.status.code(), Some(0));

    let mut id_unlink = rciam_bin();
    id_unlink.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "user",
        "unlink-identity",
        user_id,
        role_id,
        "--yes",
    ]);
    let id_unlink_out = run_cmd(id_unlink).await;
    assert_eq!(id_unlink_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&id_unlink_out.stdout).contains("DELETE"),
        "expected DELETE in dry-run"
    );

    let mut grp = rciam_bin();
    grp.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "group",
        "set-roles",
        group_id,
        "--role-id",
        role_id,
    ]);
    assert_eq!(run_cmd(grp).await.status.code(), Some(0));

    let mut cli_roles = rciam_bin();
    cli_roles.args([
        "--url",
        "http://127.0.0.1:9",
        "--tenant",
        "dev",
        "--token",
        "t",
        "--dry-run",
        "client",
        "set-roles",
        "svc-m2m",
        "--role-id",
        role_id,
    ]);
    assert_eq!(run_cmd(cli_roles).await.status.code(), Some(0));
}
