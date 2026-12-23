use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const BFF_SID_COOKIE: &str = "rciam_bff_sid";
const BFF_TX_COOKIE: &str = "rciam_bff_tx";
const RCIAM_SID_COOKIE: &str = "rciam_sid";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConsoleMode {
    Global,
    Tenant,
}

#[derive(Clone)]
struct BffConfig {
    bind_addr: SocketAddr,
    rciam_internal_url: String,
    public_url: String,
    client_id: String,
    client_secret: String,
    global_tenant: String,
    scope: String,
    ui_dir: String,
}

impl BffConfig {
    fn from_env() -> Result<Self, String> {
        let bind_raw = std::env::var("BFF_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".into());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("invalid BFF_BIND_ADDR: {e}"))?;
        Ok(Self {
            bind_addr,
            rciam_internal_url: std::env::var("BFF_RCIAM_INTERNAL_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
            public_url: std::env::var("BFF_PUBLIC_URL")
                .unwrap_or_else(|_| "http://localhost:3000".into()),
            client_id: std::env::var("BFF_CLIENT_ID").unwrap_or_else(|_| "rciam-admin-bff".into()),
            client_secret: std::env::var("BFF_CLIENT_SECRET")
                .unwrap_or_else(|_| "bff-dev-secret".into()),
            global_tenant: std::env::var("BFF_GLOBAL_TENANT").unwrap_or_else(|_| "dev".into()),
            scope: std::env::var("BFF_SCOPE").unwrap_or_else(|_| {
                "openid profile email offline_access rciam:admin rciam:admin:global".into()
            }),
            ui_dir: std::env::var("BFF_UI_DIR").unwrap_or_else(|_| "ui".into()),
        })
    }
}

#[derive(Clone)]
struct BffSession {
    mode: ConsoleMode,
    tenant: String,
    scopes: Vec<String>,
    access_token: String,
    refresh_token: Option<String>,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone)]
struct BffState {
    cfg: BffConfig,
    http: reqwest::Client,
    sessions: Arc<RwLock<HashMap<Uuid, BffSession>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PkceTx {
    state: String,
    verifier: String,
    tenant: String,
    mode: ConsoleMode,
    return_to: String,
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
    mode: Option<ConsoleMode>,
    tenant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
}

fn generate_pkce_pair() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn build_router(state: BffState) -> Router {
    let ui_dir = state.cfg.ui_dir.clone();
    let index_html = format!("{}/index.html", ui_dir.trim_end_matches('/'));
    Router::new()
        .route("/", get(|| async { Redirect::temporary("/console") }))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route_service("/console", ServeFile::new(&index_html))
        .route_service("/console/", ServeFile::new(&index_html))
        .route("/bff/login", get(bff_login))
        .route("/bff/callback", get(bff_callback))
        .route("/bff/me", get(bff_me))
        .route("/bff/logout", post(bff_logout))
        .route("/bff/api/{*path}", any(bff_api_proxy))
        .route("/t/{*rest}", any(rciam_proxy))
        .route("/rapidoc", get(rciam_proxy))
        .route("/openapi.yaml", get(rciam_proxy))
        .route("/openapi.json", get(rciam_proxy))
        .fallback_service(ServeDir::new(ui_dir))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

async fn bff_login(
    State(st): State<BffState>,
    jar: CookieJar,
    Query(q): Query<LoginQuery>,
) -> Result<(CookieJar, Redirect), (StatusCode, String)> {
    let mode = q.mode.unwrap_or(ConsoleMode::Global);
    let (tenant, scope, return_to) = match mode {
        ConsoleMode::Global => (
            st.cfg.global_tenant.clone(),
            st.cfg.scope.clone(),
            "/console".to_owned(),
        ),
        ConsoleMode::Tenant => {
            let slug = q
                .tenant
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "tenant query parameter is required for tenant mode".into(),
                ))?;
            let ret = format!("/t/{slug}/console");
            (
                slug,
                "openid profile email offline_access rciam:admin".to_owned(),
                ret,
            )
        }
    };
    let (verifier, challenge) = generate_pkce_pair();
    let state_val = Uuid::new_v4().simple().to_string();

    let tx = PkceTx {
        state: state_val.clone(),
        verifier,
        tenant: tenant.clone(),
        mode,
        return_to,
    };
    let tx_json = serde_json::to_string(&tx)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let tx_b64 = URL_SAFE_NO_PAD.encode(tx_json.as_bytes());

    let tx_cookie = Cookie::build((BFF_TX_COOKIE, tx_b64))
        .path("/bff")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();

    let redirect_uri = format!("{}/bff/callback", st.cfg.public_url.trim_end_matches('/'));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &st.cfg.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &scope)
        .append_pair("state", &state_val)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();

    let auth_url = format!("/t/{tenant}/oauth/authorize?{query}");
    Ok((jar.add(tx_cookie), Redirect::to(&auth_url)))
}

async fn bff_callback(
    State(st): State<BffState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Result<(CookieJar, Redirect), (StatusCode, String)> {
    let tx_cookie = jar.get(BFF_TX_COOKIE).ok_or((
        StatusCode::BAD_REQUEST,
        "missing PKCE transaction cookie".into(),
    ))?;
    let tx_bytes = URL_SAFE_NO_PAD.decode(tx_cookie.value()).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid PKCE transaction cookie".into(),
        )
    })?;
    let tx: PkceTx = serde_json::from_slice(&tx_bytes).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "corrupt PKCE transaction cookie".into(),
        )
    })?;

    if tx.state != q.state {
        return Err((StatusCode::BAD_REQUEST, "OIDC state mismatch".into()));
    }

    let redirect_uri = format!("{}/bff/callback", st.cfg.public_url.trim_end_matches('/'));
    let token_url = format!(
        "{}/t/{}/oauth/token",
        st.cfg.rciam_internal_url.trim_end_matches('/'),
        tx.tenant
    );
    let basic = STANDARD.encode(format!("{}:{}", st.cfg.client_id, st.cfg.client_secret));

    let res = st
        .http
        .post(&token_url)
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", q.code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", tx.verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("token exchange failed: {e}"),
            )
        })?;

    if !res.status().is_success() {
        let txt = res.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("token endpoint error: {txt}"),
        ));
    }

    let tok: TokenResponse = res
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid token JSON: {e}")))?;

    let scopes = verify_admin_access_token(&st, &tx.tenant, &tok.access_token, tx.mode).await?;

    let sid = Uuid::new_v4();
    st.sessions.write().await.insert(
        sid,
        BffSession {
            mode: tx.mode,
            tenant: tx.tenant,
            scopes,
            access_token: tok.access_token,
            refresh_token: tok.refresh_token,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
        },
    );

    let sid_cookie = Cookie::build((BFF_SID_COOKIE, sid.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    let clear_tx = Cookie::build((BFF_TX_COOKIE, ""))
        .path("/bff")
        .http_only(true)
        .build();

    Ok((
        jar.remove(clear_tx).add(sid_cookie),
        Redirect::to(&tx.return_to),
    ))
}

async fn bff_me(State(st): State<BffState>, jar: CookieJar) -> Response {
    let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    else {
        return Json(serde_json::json!({ "authenticated": false })).into_response();
    };
    let guard = st.sessions.read().await;
    match guard.get(&sid) {
        Some(sess) => Json(serde_json::json!({
            "authenticated": true,
            "mode": sess.mode,
            "tenant": sess.tenant,
            "scopes": sess.scopes,
        }))
        .into_response(),
        None => Json(serde_json::json!({ "authenticated": false })).into_response(),
    }
}

async fn bff_logout(State(st): State<BffState>, jar: CookieJar) -> (CookieJar, StatusCode) {
    let sess = if let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    {
        st.sessions.write().await.remove(&sid)
    } else {
        None
    };

    let tenant = sess
        .as_ref()
        .map_or(st.cfg.global_tenant.as_str(), |s| s.tenant.as_str());
    let base = st.cfg.rciam_internal_url.trim_end_matches('/');

    if let Some(rt) = sess.as_ref().and_then(|s| s.refresh_token.as_ref()) {
        let revoke_url = format!("{base}/t/{tenant}/oauth/revoke");
        let _ = st.http.post(revoke_url).form(&[("token", rt)]).send().await;
    }

    if let Some(rciam_sid) = jar.get(RCIAM_SID_COOKIE) {
        let logout_url = format!("{base}/t/{tenant}/auth/logout");
        let _ = st
            .http
            .post(logout_url)
            .header(COOKIE, format!("{RCIAM_SID_COOKIE}={}", rciam_sid.value()))
            .send()
            .await;
    }

    let clear_bff = Cookie::build((BFF_SID_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    let clear_rciam = Cookie::build((RCIAM_SID_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    (
        jar.remove(clear_bff).remove(clear_rciam),
        StatusCode::NO_CONTENT,
    )
}

fn is_expired_access_token_response(status: StatusCode, body: &[u8]) -> bool {
    if status == StatusCode::UNAUTHORIZED {
        return true;
    }
    if status == StatusCode::FORBIDDEN
        && let Ok(json) = serde_json::from_slice::<serde_json::Value>(body)
    {
        let is_access_denied = json.get("error").and_then(|v| v.as_str()) == Some("access_denied");
        let desc_requires_refresh = json
            .get("error_description")
            .and_then(|v| v.as_str())
            .is_some_and(|d| {
                let lower = d.to_ascii_lowercase();
                lower.contains("expired") || lower.contains("unknown token issuer")
            });
        return is_access_denied && desc_requires_refresh;
    }
    false
}

fn reauth_error_response(
    jar: CookieJar,
    error: &str,
    description: impl Into<String>,
    tenant: Option<&str>,
) -> Response {
    let clear = Cookie::build((BFF_SID_COOKIE, ""))
        .path("/")
        .http_only(true)
        .build();
    let body = serde_json::json!({
        "error": error,
        "error_description": description.into(),
        "reauth_required": true,
        "tenant": tenant,
    });
    (StatusCode::UNAUTHORIZED, jar.remove(clear), Json(body)).into_response()
}

async fn refresh_session_token(
    st: &BffState,
    sid: Uuid,
    failed_access_token: &str,
) -> Result<String, (String, Option<String>)> {
    let Some(sess_for_lock) = st.sessions.read().await.get(&sid).cloned() else {
        return Err((
            "Your BFF session has expired. Please sign in again.".into(),
            None,
        ));
    };

    let _guard = sess_for_lock.refresh_lock.lock().await;

    let Some(current) = st.sessions.read().await.get(&sid).cloned() else {
        return Err((
            "Your BFF session has expired. Please sign in again.".into(),
            None,
        ));
    };

    // Another concurrent request already refreshed the token while we waited on the lock.
    if current.access_token != failed_access_token {
        return Ok(current.access_token);
    }

    let Some(rt) = current.refresh_token.clone() else {
        st.sessions.write().await.remove(&sid);
        return Err((
            "Your access token has expired and no refresh token is available. Please sign in again."
                .into(),
            Some(current.tenant),
        ));
    };

    let token_url = format!(
        "{}/t/{}/oauth/token",
        st.cfg.rciam_internal_url.trim_end_matches('/'),
        current.tenant
    );
    let basic = STANDARD.encode(format!("{}:{}", st.cfg.client_id, st.cfg.client_secret));

    let res = match st
        .http
        .post(&token_url)
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", rt.as_str()),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, tenant = %current.tenant, "BFF refresh token request failed");
            return Err((
                format!("Failed to reach token endpoint to refresh session: {e}"),
                Some(current.tenant),
            ));
        }
    };

    if !res.status().is_success() {
        let status = res.status();
        let txt = res.text().await.unwrap_or_default();
        let detail = serde_json::from_str::<serde_json::Value>(&txt)
            .ok()
            .and_then(|j| {
                j.get("error_description")
                    .or_else(|| j.get("error"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| {
                if txt.is_empty() {
                    format!("HTTP {status}")
                } else {
                    txt
                }
            });
        tracing::warn!(status = %status, detail = %detail, tenant = %current.tenant, "BFF refresh token rejected");
        st.sessions.write().await.remove(&sid);
        return Err((
            format!(
                "Your session has expired and could not be refreshed ({detail}). Please sign in again."
            ),
            Some(current.tenant),
        ));
    }

    let tok: TokenResponse = match res.json().await {
        Ok(t) => t,
        Err(e) => {
            st.sessions.write().await.remove(&sid);
            return Err((
                format!("Invalid refresh token response from server: {e}"),
                Some(current.tenant),
            ));
        }
    };

    let new_access = tok.access_token.clone();
    let new_refresh = tok.refresh_token.or(Some(rt));
    if let Some(entry) = st.sessions.write().await.get_mut(&sid) {
        entry.access_token = tok.access_token;
        entry.refresh_token = new_refresh;
    }

    Ok(new_access)
}

async fn send_admin_request(
    st: &BffState,
    method: axum::http::Method,
    target: &str,
    access_token: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body_bytes: axum::body::Bytes,
) -> Result<(StatusCode, Option<HeaderValue>, axum::body::Bytes), (StatusCode, String)> {
    let mut builder = st
        .http
        .request(method, target)
        .header(AUTHORIZATION, format!("Bearer {access_token}"));
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    if let Some(acc) = accept {
        builder = builder.header(axum::http::header::ACCEPT, acc);
    }
    let upstream = builder
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("upstream error: {e}")))?;

    let status = upstream.status();
    let resp_ct = upstream.headers().get(CONTENT_TYPE).cloned();
    let bytes = upstream
        .bytes()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok((status, resp_ct, bytes))
}

fn is_global_only_admin_subpath(subpath: &str) -> bool {
    let clean = subpath.trim_start_matches('/');
    clean == "tenants"
        || clean.starts_with("tenants/")
        || clean == "scopes/global"
        || clean.starts_with("scopes/global/")
        || clean == "global-contracts"
        || clean.starts_with("global-contracts/")
        || clean == "token-contracts"
        || clean.starts_with("token-contracts/")
        || clean == "config/import"
        || clean == "config/export"
        || clean == "settings"
        || clean.starts_with("settings/")
}

fn resolve_proxy_target(
    base_url: &str,
    sess: &BffSession,
    raw_path: &str,
) -> Result<String, (StatusCode, String)> {
    let base = base_url.trim_end_matches('/');
    let trimmed = raw_path.trim_start_matches('/');

    if let Some(after_t) = trimmed.strip_prefix("t/") {
        let mut parts = after_t.splitn(2, '/');
        let target_tenant = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        if sess.mode == ConsoleMode::Tenant {
            if target_tenant != sess.tenant {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("tenant session cannot access tenant '{target_tenant}'"),
                ));
            }
            let admin_sub = rest.strip_prefix("admin/").unwrap_or(rest);
            if is_global_only_admin_subpath(admin_sub) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "tenant session cannot access global admin endpoints".into(),
                ));
            }
        }
        return Ok(format!("{base}/{trimmed}"));
    }

    if sess.mode == ConsoleMode::Tenant && is_global_only_admin_subpath(trimmed) {
        return Err((
            StatusCode::FORBIDDEN,
            "tenant session cannot access global admin endpoints".into(),
        ));
    }
    Ok(format!("{base}/t/{}/admin/{trimmed}", sess.tenant))
}

async fn bff_api_proxy(
    State(st): State<BffState>,
    jar: CookieJar,
    Path(path): Path<String>,
    req: Request,
) -> Result<Response, (StatusCode, String)> {
    let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    else {
        return Ok(reauth_error_response(
            jar,
            "not_authenticated",
            "You are not signed in. Please sign in to continue.",
            None,
        ));
    };

    let Some(sess) = st.sessions.read().await.get(&sid).cloned() else {
        return Ok(reauth_error_response(
            jar,
            "session_expired",
            "Your BFF session has expired. Please sign in again.",
            None,
        ));
    };

    let mut target = resolve_proxy_target(&st.cfg.rciam_internal_url, &sess, &path)?;
    if let Some(query) = req.uri().query()
        && !query.is_empty()
    {
        target.push('?');
        target.push_str(query);
    }

    let method = req.method().clone();
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let accept = req
        .headers()
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_bytes = axum::body::to_bytes(req.into_body(), 1_048_576)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let (mut status, mut resp_ct, mut bytes) = send_admin_request(
        &st,
        method.clone(),
        &target,
        &sess.access_token,
        content_type.as_deref(),
        accept.as_deref(),
        body_bytes.clone(),
    )
    .await?;

    if is_expired_access_token_response(status, &bytes) {
        match refresh_session_token(&st, sid, &sess.access_token).await {
            Ok(new_access_token) => {
                (status, resp_ct, bytes) = send_admin_request(
                    &st,
                    method,
                    &target,
                    &new_access_token,
                    content_type.as_deref(),
                    accept.as_deref(),
                    body_bytes,
                )
                .await?;
            }
            Err((msg, tenant)) => {
                return Ok(reauth_error_response(
                    jar,
                    "access_token_expired",
                    msg,
                    tenant.as_deref(),
                ));
            }
        }
    }

    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    if let Some(ct) = resp_ct {
        out.headers_mut().insert(CONTENT_TYPE, ct);
    }
    Ok(out)
}

async fn rciam_proxy(
    State(st): State<BffState>,
    req: Request,
) -> Result<Response, (StatusCode, String)> {
    let req_path = req.uri().path().trim_end_matches('/');
    if let Some(after_t) = req_path.strip_prefix("/t/")
        && let Some((_slug, rest)) = after_t.split_once('/')
        && rest == "console"
    {
        let index_path = format!("{}/index.html", st.cfg.ui_dir.trim_end_matches('/'));
        let bytes = tokio::fs::read(&index_path).await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to read {index_path}: {e}"),
            )
        })?;
        return Ok((
            [(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            )],
            bytes,
        )
            .into_response());
    }

    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path().to_owned(), |v| v.as_str().to_owned());
    let target = format!("{}{}", st.cfg.rciam_internal_url.trim_end_matches('/'), pq);

    let mut builder = st.http.request(method, target);
    for name in [COOKIE, CONTENT_TYPE, AUTHORIZATION] {
        if let Some(val) = req.headers().get(&name) {
            builder = builder.header(&name, val.clone());
        }
    }
    if let Some(accept) = req.headers().get(axum::http::header::ACCEPT) {
        builder = builder.header(axum::http::header::ACCEPT, accept.clone());
    }

    let body_bytes = axum::body::to_bytes(req.into_body(), 1_048_576)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let upstream = builder
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("upstream error: {e}")))?;

    let status = upstream.status();
    let headers = upstream.headers().clone();
    let bytes = upstream
        .bytes()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    for name in [CONTENT_TYPE, LOCATION] {
        if let Some(val) = headers.get(&name) {
            out.headers_mut().insert(name, val.clone());
        }
    }
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(v) = HeaderValue::from_bytes(val.as_bytes()) {
            out.headers_mut().append(SET_COOKIE, v);
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = BffConfig::from_env()?;
    let bind_addr = cfg.bind_addr;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let state = BffState {
        cfg,
        http,
        sessions: Arc::new(RwLock::new(HashMap::new())),
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!(addr = %bind_addr, "rCIAM BFF listening");
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    issuer: String,
}

fn extract_token_scopes(claims: &serde_json::Value) -> Vec<String> {
    let mut scopes = Vec::new();
    if let Some(s) = claims.get("scope").and_then(|v| v.as_str()) {
        for part in s.split_whitespace() {
            let owned = part.to_owned();
            if !scopes.contains(&owned) {
                scopes.push(owned);
            }
        }
    }
    if let Some(arr) = claims.get("scp").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(part) = v.as_str() {
                let owned = part.to_owned();
                if !scopes.contains(&owned) {
                    scopes.push(owned);
                }
            }
        }
    }
    scopes
}

fn verify_mode_scopes(scopes: &[String], mode: ConsoleMode) -> Result<(), (StatusCode, String)> {
    let required = match mode {
        ConsoleMode::Global => "rciam:admin:global",
        ConsoleMode::Tenant => "rciam:admin",
    };
    if !scopes.iter().any(|s| s == required) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("access token is missing required scope '{required}'"),
        ));
    }
    Ok(())
}

async fn verify_admin_access_token(
    st: &BffState,
    tenant: &str,
    access_token: &str,
    mode: ConsoleMode,
) -> Result<Vec<String>, (StatusCode, String)> {
    let base = st.cfg.rciam_internal_url.trim_end_matches('/');
    let disc_url = format!("{base}/t/{tenant}/.well-known/openid-configuration");
    let disc: OidcDiscoveryDoc = st
        .http
        .get(&disc_url)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("discovery fetch failed: {e}"),
            )
        })?
        .json()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("invalid discovery JSON: {e}"),
            )
        })?;

    let jwks_url = format!("{base}/t/{tenant}/.well-known/jwks.json");
    let jwks: serde_json::Value = st
        .http
        .get(&jwks_url)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("JWKS fetch failed: {e}")))?
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid JWKS JSON: {e}")))?;

    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or((StatusCode::BAD_GATEWAY, "JWKS missing keys array".into()))?;

    let header =
        rciam_adapters_outbound::crypto::jwt::decode_header(access_token).map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                format!("invalid admin access token header: {e}"),
            )
        })?;
    let jwk = rciam_adapters_outbound::crypto::jwt::find_jwk_in_list(keys, header.kid.as_deref())
        .ok_or((
        StatusCode::FORBIDDEN,
        "admin access token signing key not found in instance JWKS".into(),
    ))?;

    let decoding_key = rciam_adapters_outbound::crypto::jwt::ParsedDecodingKey::from_jwk(jwk)
        .map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                format!("unsupported JWK for admin token: {e}"),
            )
        })?;

    let mut validation = rciam_adapters_outbound::crypto::jwt::JwtValidation::new(header.alg);
    validation.expected_issuers = vec![disc.issuer.clone()];
    validation.expected_audiences = vec![disc.issuer];
    validation.required_spec_claims = vec!["exp".into(), "iss".into(), "sub".into()];

    let claims =
        rciam_adapters_outbound::crypto::jwt::decode_jws(access_token, &decoding_key, &validation)
            .map_err(|e| {
                (
                    StatusCode::FORBIDDEN,
                    format!("admin access token verification failed: {e}"),
                )
            })?;

    let scopes = extract_token_scopes(&claims);
    verify_mode_scopes(&scopes, mode)?;

    Ok(scopes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn verify_mode_scopes_enforces_global_vs_tenant() {
        let tenant_only = extract_token_scopes(&serde_json::json!({
            "scope": "openid profile rciam:admin"
        }));
        assert!(verify_mode_scopes(&tenant_only, ConsoleMode::Tenant).is_ok());
        assert!(verify_mode_scopes(&tenant_only, ConsoleMode::Global).is_err());

        let global_scopes = extract_token_scopes(&serde_json::json!({
            "scp": ["openid", "rciam:admin", "rciam:admin:global"]
        }));
        assert!(verify_mode_scopes(&global_scopes, ConsoleMode::Global).is_ok());
        assert!(verify_mode_scopes(&global_scopes, ConsoleMode::Tenant).is_ok());

        let no_admin = extract_token_scopes(&serde_json::json!({
            "scope": "openid profile read:users"
        }));
        assert!(verify_mode_scopes(&no_admin, ConsoleMode::Tenant).is_err());
        assert!(verify_mode_scopes(&no_admin, ConsoleMode::Global).is_err());
    }

    #[test]
    fn pkce_pair_generates_valid_s256_challenge() {
        let (verifier, challenge) = generate_pkce_pair();
        assert_eq!(verifier.len(), 64);
        assert_eq!(challenge.len(), 43);
    }

    #[tokio::test]
    async fn healthz_reports_process_liveness() {
        let app = build_router(test_bff_state("http://127.0.0.1:8080".into()));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bff_me_returns_unauthenticated_json_without_cookie() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let app = build_router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["authenticated"], false);
    }

    #[test]
    fn detects_expired_access_token_responses() {
        assert!(is_expired_access_token_response(
            StatusCode::UNAUTHORIZED,
            b""
        ));
        assert!(is_expired_access_token_response(
            StatusCode::FORBIDDEN,
            br#"{"error":"access_denied","error_description":"invalid or expired bearer token: ExpiredSignature"}"#
        ));
        assert!(!is_expired_access_token_response(
            StatusCode::FORBIDDEN,
            br#"{"error":"access_denied","error_description":"missing required scope"}"#
        ));
        assert!(!is_expired_access_token_response(
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_request","error_description":"expired"}"#
        ));
    }

    async fn spawn_mock_upstream(
        refresh_succeeds: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let refresh_calls_clone = Arc::clone(&refresh_calls);

        let app = Router::new()
            .route(
                "/t/dev/admin/tenants",
                get(|headers: axum::http::HeaderMap| async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer fresh-token" {
                        (StatusCode::OK, Json(serde_json::json!([{"slug": "dev"}]))).into_response()
                    } else {
                        (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "access_denied",
                                "error_description": "invalid or expired bearer token: ExpiredSignature"
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/t/dev/oauth/token",
                post(move |body: String| {
                    let calls = Arc::clone(&refresh_calls_clone);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if refresh_succeeds && body.contains("grant_type=refresh_token") {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "access_token": "fresh-token",
                                    "refresh_token": "rt-2"
                                })),
                            )
                                .into_response()
                        } else {
                            (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({
                                    "error": "invalid_grant",
                                    "error_description": "refresh_token is expired or revoked"
                                })),
                            )
                                .into_response()
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), refresh_calls)
    }

    fn test_bff_state(upstream_url: String) -> BffState {
        BffState {
            cfg: BffConfig {
                bind_addr: "127.0.0.1:3000".parse().unwrap(),
                rciam_internal_url: upstream_url,
                public_url: "http://localhost:3000".into(),
                client_id: "rciam-admin-bff".into(),
                client_secret: "secret".into(),
                global_tenant: "dev".into(),
                scope: "openid profile email offline_access rciam:admin rciam:admin:global".into(),
                ui_dir: "ui".into(),
            },
            http: reqwest::Client::new(),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[tokio::test]
    async fn bff_api_proxy_refreshes_expired_token_once_for_concurrent_requests() {
        use std::sync::atomic::Ordering;

        let (upstream_url, refresh_calls) = spawn_mock_upstream(true).await;
        let state = test_bff_state(upstream_url);
        let sid = Uuid::new_v4();
        state.sessions.write().await.insert(
            sid,
            BffSession {
                mode: ConsoleMode::Global,
                tenant: "dev".into(),
                scopes: vec!["rciam:admin".into(), "rciam:admin:global".into()],
                access_token: "expired-token".into(),
                refresh_token: Some("rt-1".into()),
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let app = build_router(state.clone());

        let mut handles = Vec::new();
        for _ in 0..5 {
            let router = app.clone();
            handles.push(tokio::spawn(async move {
                router
                    .oneshot(
                        Request::builder()
                            .uri("/bff/api/tenants")
                            .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }));
        }

        for h in handles {
            let res = h.await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
        let updated = state.sessions.read().await.get(&sid).cloned().unwrap();
        assert_eq!(updated.access_token, "fresh-token");
        assert_eq!(updated.refresh_token.as_deref(), Some("rt-2"));
    }

    #[tokio::test]
    async fn bff_api_proxy_returns_reauth_required_when_refresh_fails() {
        let (upstream_url, _) = spawn_mock_upstream(false).await;
        let state = test_bff_state(upstream_url);
        let sid = Uuid::new_v4();
        state.sessions.write().await.insert(
            sid,
            BffSession {
                mode: ConsoleMode::Global,
                tenant: "dev".into(),
                scopes: vec!["rciam:admin".into(), "rciam:admin:global".into()],
                access_token: "expired-token".into(),
                refresh_token: Some("rt-expired".into()),
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let app = build_router(state.clone());

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/tenants")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body_bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["error"], "access_token_expired");
        assert_eq!(json["reauth_required"], true);
        assert_eq!(json["tenant"], "dev");
        assert!(state.sessions.read().await.get(&sid).is_none());
    }

    #[tokio::test]
    async fn bff_login_requests_distinct_scopes_for_global_and_tenant_modes() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let app = build_router(state);

        let global_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=global")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(global_res.status(), StatusCode::SEE_OTHER);
        let global_loc = global_res
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(global_loc.starts_with("/t/dev/oauth/authorize?"));
        assert!(global_loc.contains("rciam%3Aadmin%3Aglobal"));

        let tenant_res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=tenant&tenant=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenant_res.status(), StatusCode::SEE_OTHER);
        let tenant_loc = tenant_res
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(tenant_loc.starts_with("/t/acme/oauth/authorize?"));
        assert!(tenant_loc.contains("rciam%3Aadmin"));
        assert!(!tenant_loc.contains("rciam%3Aadmin%3Aglobal"));
    }

    #[tokio::test]
    async fn tenant_mode_proxy_blocks_global_paths_and_other_tenants() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let sid = Uuid::new_v4();
        state.sessions.write().await.insert(
            sid,
            BffSession {
                mode: ConsoleMode::Tenant,
                tenant: "acme".into(),
                scopes: vec!["rciam:admin".into()],
                access_token: "tok".into(),
                refresh_token: None,
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let app = build_router(state);

        for forbidden_uri in [
            "/bff/api/tenants",
            "/bff/api/scopes/global",
            "/bff/api/global-contracts",
            "/bff/api/settings",
            "/bff/api/t/other/admin/clients",
            "/bff/api/t/acme/admin/tenants",
            "/bff/api/t/acme/admin/settings",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(forbidden_uri)
                        .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "uri={forbidden_uri}");
        }
    }

    #[tokio::test]
    async fn bff_logout_revokes_rciam_session_and_clears_both_cookies() {
        use std::sync::Mutex;

        let captured_logout_cookie: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_revoke = Arc::new(Mutex::new(false));
        let cookie_ref = Arc::clone(&captured_logout_cookie);
        let revoke_ref = Arc::clone(&captured_revoke);

        let mock_app = Router::new()
            .route(
                "/t/dev/oauth/revoke",
                post(move || {
                    let revoke_ref = Arc::clone(&revoke_ref);
                    async move {
                        *revoke_ref.lock().unwrap() = true;
                        StatusCode::OK
                    }
                }),
            )
            .route(
                "/t/dev/auth/logout",
                post(move |req: Request| {
                    let cookie_ref = Arc::clone(&cookie_ref);
                    async move {
                        let cookie_hdr = req
                            .headers()
                            .get(COOKIE)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        *cookie_ref.lock().unwrap() = cookie_hdr;
                        StatusCode::NO_CONTENT
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let state = test_bff_state(format!("http://{addr}"));
        let sid = Uuid::new_v4();
        state.sessions.write().await.insert(
            sid,
            BffSession {
                mode: ConsoleMode::Global,
                tenant: "dev".into(),
                scopes: vec!["rciam:admin".into(), "rciam:admin:global".into()],
                access_token: "tok".into(),
                refresh_token: Some("rt-1".into()),
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let app = build_router(state.clone());

        let res = app
            .oneshot(
                Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/bff/logout")
                    .header(
                        COOKIE,
                        format!("{BFF_SID_COOKIE}={sid}; {RCIAM_SID_COOKIE}=sso-session-123"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert!(state.sessions.read().await.get(&sid).is_none());
        assert!(*captured_revoke.lock().unwrap());
        assert_eq!(
            captured_logout_cookie.lock().unwrap().as_deref(),
            Some("rciam_sid=sso-session-123")
        );

        let set_cookies: Vec<String> = res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert!(
            set_cookies
                .iter()
                .any(|c| c.starts_with("rciam_bff_sid=;") && c.contains("Max-Age=0"))
        );
        assert!(
            set_cookies
                .iter()
                .any(|c| c.starts_with("rciam_sid=;") && c.contains("Max-Age=0"))
        );
    }

    #[tokio::test]
    async fn bff_api_proxy_forwards_query_string_and_accept_header() {
        use std::sync::Mutex;

        let captured_query: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_accept: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let query_ref = Arc::clone(&captured_query);
        let accept_ref = Arc::clone(&captured_accept);

        let mock_app = Router::new().route(
            "/t/dev/admin/config/export",
            get(move |req: Request| {
                let query_ref = Arc::clone(&query_ref);
                let accept_ref = Arc::clone(&accept_ref);
                async move {
                    *query_ref.lock().unwrap() = req.uri().query().map(ToOwned::to_owned);
                    *accept_ref.lock().unwrap() = req
                        .headers()
                        .get(axum::http::header::ACCEPT)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/yaml")],
                        "tenants: []\n",
                    )
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let state = test_bff_state(format!("http://{addr}"));
        let sid = Uuid::new_v4();
        state.sessions.write().await.insert(
            sid,
            BffSession {
                mode: ConsoleMode::Global,
                tenant: "dev".into(),
                scopes: vec!["rciam:admin".into(), "rciam:admin:global".into()],
                access_token: "tok".into(),
                refresh_token: None,
                refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        let app = build_router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/t/dev/admin/config/export?format=yaml&tenant=acme")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .header(axum::http::header::ACCEPT, "application/yaml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/yaml")
        );
        assert_eq!(
            captured_query.lock().unwrap().as_deref(),
            Some("format=yaml&tenant=acme")
        );
        assert_eq!(
            captured_accept.lock().unwrap().as_deref(),
            Some("application/yaml")
        );
    }

    #[test]
    fn expired_or_unknown_issuer_triggers_bff_token_refresh() {
        assert!(is_expired_access_token_response(
            StatusCode::UNAUTHORIZED,
            b""
        ));
        assert!(is_expired_access_token_response(
            StatusCode::FORBIDDEN,
            br#"{"error":"access_denied","error_description":"invalid or expired bearer token"}"#
        ));
        assert!(is_expired_access_token_response(
            StatusCode::FORBIDDEN,
            br#"{"error":"access_denied","error_description":"unknown token issuer"}"#
        ));
        assert!(!is_expired_access_token_response(
            StatusCode::FORBIDDEN,
            br#"{"error":"access_denied","error_description":"missing required scope"}"#
        ));
    }
}
