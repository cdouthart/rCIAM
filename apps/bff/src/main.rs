mod session_store;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION,
    ORIGIN, REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, USER_AGENT, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use session_store::{
    BffPkceStore, BffSession, BffSessionStore, DEFAULT_BFF_MAX_SESSIONS,
    DEFAULT_BFF_SESSION_TTL_SECS, DEFAULT_MAX_PKCE_TRANSACTIONS, InMemoryBffPkceStore,
    InMemoryBffSessionStore, StoredPkceTx, ValkeyBffPkceStore, ValkeyBffSessionStore,
    now_epoch_secs,
};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const BFF_SID_COOKIE: &str = "rciam_bff_sid";
const BFF_TX_COOKIE: &str = "rciam_bff_tx";
const RCIAM_SID_COOKIE: &str = "rciam_sid";

const PKCE_TX_TTL: Duration = Duration::from_secs(600);
const BFF_SID_COOKIE_MAX_AGE: Duration = Duration::from_secs(12 * 60 * 60);
const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const CSRF_HEADER_EXPECTED_VALUE: &str = "rciam-console";
const BFF_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'; object-src 'none'";

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");
const X_TOTAL_COUNT: HeaderName = HeaderName::from_static("x-total-count");
const X_REQUESTED_WITH: HeaderName = HeaderName::from_static("x-requested-with");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const DPOP: HeaderName = HeaderName::from_static("dpop");

const DEV_CLIENT_SECRET: &str = "bff-dev-secret";

fn validate_tenant_slug(raw: &str) -> Result<String, String> {
    let valid_len = (2..=63).contains(&raw.len());
    let valid_chars = raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let valid_edges = !raw.starts_with('-') && !raw.ends_with('-');
    if !valid_len || !valid_chars || !valid_edges {
        return Err(format!(
            "invalid tenant slug '{raw}': must be 2..=63 lowercase alphanumeric or '-' chars"
        ));
    }
    Ok(raw.to_owned())
}

fn validate_bff_client_secret(
    public_url: &str,
    raw_secret: Option<&str>,
    allow_dev_secret: bool,
) -> Result<SecretString, String> {
    let parsed = url::Url::parse(public_url.trim())
        .map_err(|e| format!("invalid BFF_PUBLIC_URL '{public_url}': {e}"))?;
    let is_loopback = matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
    );
    let trimmed = raw_secret.map(str::trim).filter(|s| !s.is_empty());

    if !is_loopback && !allow_dev_secret {
        return match trimmed {
            Some(s) if s != DEV_CLIENT_SECRET => Ok(SecretString::from(s.to_owned())),
            _ => Err(
                "BFF_CLIENT_SECRET must be set to a non-default secret for non-localhost BFF_PUBLIC_URL (set BFF_ALLOW_DEV_SECRET=true only for isolated testing)".into(),
            ),
        };
    }

    Ok(SecretString::from(
        trimmed.unwrap_or(DEV_CLIENT_SECRET).to_owned(),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ConsoleMode {
    Global,
    Tenant,
}

#[derive(Clone)]
struct BffConfig {
    bind_addr: SocketAddr,
    rciam_internal_url: String,
    public_url: String,
    client_id: String,
    client_secret: SecretString,
    global_tenant: String,
    scope: String,
    ui_dir: String,
    max_body_bytes: usize,
    session_ttl_secs: u64,
    max_sessions: usize,
    valkey_url: Option<String>,
    valkey_cluster: bool,
}

impl fmt::Debug for BffConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffConfig")
            .field("bind_addr", &self.bind_addr)
            .field("rciam_internal_url", &self.rciam_internal_url)
            .field("public_url", &self.public_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("global_tenant", &self.global_tenant)
            .field("scope", &self.scope)
            .field("ui_dir", &self.ui_dir)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("max_sessions", &self.max_sessions)
            .field(
                "valkey_url",
                &self.valkey_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("valkey_cluster", &self.valkey_cluster)
            .finish()
    }
}

impl BffConfig {
    fn from_env() -> Result<Self, String> {
        let bind_raw = std::env::var("BFF_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".into());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("invalid BFF_BIND_ADDR: {e}"))?;
        let max_body_bytes = match std::env::var("BFF_MAX_BODY_BYTES") {
            Ok(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("invalid BFF_MAX_BODY_BYTES: {raw}"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_MAX_BODY_BYTES,
            Err(e) => return Err(format!("invalid BFF_MAX_BODY_BYTES: {e}")),
        };
        let session_ttl_secs = match std::env::var("BFF_SESSION_TTL_SECS") {
            Ok(raw) => raw
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("invalid BFF_SESSION_TTL_SECS: {raw}"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BFF_SESSION_TTL_SECS,
            Err(e) => return Err(format!("invalid BFF_SESSION_TTL_SECS: {e}")),
        };
        let max_sessions = match std::env::var("BFF_MAX_SESSIONS") {
            Ok(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("invalid BFF_MAX_SESSIONS: {raw}"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BFF_MAX_SESSIONS,
            Err(e) => return Err(format!("invalid BFF_MAX_SESSIONS: {e}")),
        };
        let public_url =
            std::env::var("BFF_PUBLIC_URL").unwrap_or_else(|_| "http://localhost:3000".into());
        let raw_secret = std::env::var("BFF_CLIENT_SECRET").ok();
        let allow_dev_secret = std::env::var("BFF_ALLOW_DEV_SECRET")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let client_secret =
            validate_bff_client_secret(&public_url, raw_secret.as_deref(), allow_dev_secret)?;
        let valkey_url = std::env::var("BFF_VALKEY_URL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let valkey_cluster = std::env::var("BFF_VALKEY_CLUSTER")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
        Ok(Self {
            bind_addr,
            rciam_internal_url: std::env::var("BFF_RCIAM_INTERNAL_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
            public_url,
            client_id: std::env::var("BFF_CLIENT_ID").unwrap_or_else(|_| "rciam-admin-bff".into()),
            client_secret,
            global_tenant: std::env::var("BFF_GLOBAL_TENANT").unwrap_or_else(|_| "dev".into()),
            scope: std::env::var("BFF_SCOPE").unwrap_or_else(|_| {
                "openid profile email offline_access rciam:admin rciam:admin:global".into()
            }),
            ui_dir: std::env::var("BFF_UI_DIR").unwrap_or_else(|_| "ui".into()),
            max_body_bytes,
            session_ttl_secs,
            max_sessions,
            valkey_url,
            valkey_cluster,
        })
    }

    fn is_secure(&self) -> bool {
        url::Url::parse(self.public_url.trim()).is_ok_and(|u| u.scheme() == "https")
    }

    fn expected_origin(&self) -> Option<String> {
        parse_origin(&self.public_url)
    }
}

#[derive(Clone)]
struct BffState {
    cfg: BffConfig,
    http: reqwest::Client,
    sessions: Arc<dyn BffSessionStore>,
    refresh_locks: Arc<RwLock<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>>,
    pkce_store: Arc<dyn BffPkceStore>,
}

impl BffState {
    async fn refresh_lock_for(&self, sid: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        if let Some(lock) = self.refresh_locks.read().await.get(&sid).cloned() {
            return lock;
        }
        let mut guard = self.refresh_locks.write().await;
        if guard.len() >= self.cfg.max_sessions {
            guard.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            guard
                .entry(sid)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn remove_refresh_lock(&self, sid: Uuid) {
        self.refresh_locks.write().await.remove(&sid);
    }
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
    mode: Option<ConsoleMode>,
    tenant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
}

fn build_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        .build()
}

fn parse_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    let origin = parsed.origin();
    if !origin.is_tuple() {
        return None;
    }
    Some(origin.ascii_serialization())
}

fn build_tx_cookie(tx_id: Uuid, secure: bool) -> Cookie<'static> {
    let mut builder = Cookie::build((BFF_TX_COOKIE, tx_id.to_string()))
        .path("/bff")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure);
    if let Ok(max_age) = PKCE_TX_TTL.try_into() {
        builder = builder.max_age(max_age);
    }
    builder.build()
}

fn clear_tx_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((BFF_TX_COOKIE, ""))
        .path("/bff")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

fn build_sid_cookie(sid: Uuid, secure: bool) -> Cookie<'static> {
    let mut builder = Cookie::build((BFF_SID_COOKIE, sid.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure);
    if let Ok(max_age) = BFF_SID_COOKIE_MAX_AGE.try_into() {
        builder = builder.max_age(max_age);
    }
    builder.build()
}

fn clear_root_cookie(name: &'static str, secure: bool) -> Cookie<'static> {
    Cookie::build((name, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build()
}

fn allowed_return_to(mode: ConsoleMode, tenant: &str) -> String {
    match mode {
        ConsoleMode::Global => "/console".to_owned(),
        ConsoleMode::Tenant => format!("/t/{tenant}/console"),
    }
}

fn validate_return_to(
    mode: ConsoleMode,
    tenant: &str,
    return_to: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = allowed_return_to(mode, tenant);
    if return_to != expected {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid return_to path for console mode".into(),
        ));
    }
    Ok(())
}

fn generate_pkce_pair() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn is_bff_route(path: &str) -> bool {
    path == "/bff" || path.starts_with("/bff/")
}

/// CSRF protection middleware for state-changing `/bff/*` endpoints (`/bff/logout`, `/bff/api/*`).
///
/// Enforces two independent checks on every non-`GET`/`HEAD`/`OPTIONS` request under `/bff/*`:
/// 1. `X-Requested-With: rciam-console` (exact case-insensitive value), which triggers a CORS
///    preflight and cannot be sent by plain HTML forms.
/// 2. Same-origin verification: when `Origin` is present, its normalized `scheme://host[:port]`
///    must exactly match `BFF_PUBLIC_URL`'s origin; when `Origin` is absent, `Sec-Fetch-Site`
///    must be `same-origin`. Requests with neither header are rejected.
async fn csrf_middleware(State(st): State<BffState>, req: Request, next: Next) -> Response {
    let is_safe_method = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !is_bff_route(req.uri().path()) || is_safe_method {
        return next.run(req).await;
    }

    let xrw_ok = req
        .headers()
        .get(&X_REQUESTED_WITH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(CSRF_HEADER_EXPECTED_VALUE));
    if !xrw_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "csrf_failed",
                "error_description": "missing or invalid X-Requested-With header"
            })),
        )
            .into_response();
    }

    if let Some(origin_hdr) = req.headers().get(ORIGIN) {
        let origin_ok = origin_hdr
            .to_str()
            .ok()
            .and_then(parse_origin)
            .is_some_and(|req_origin| {
                st.cfg.expected_origin().as_deref() == Some(req_origin.as_str())
            });
        if !origin_ok {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "csrf_failed",
                    "error_description": "Origin header does not match BFF public origin"
                })),
            )
                .into_response();
        }
    } else {
        let sfs_ok = req
            .headers()
            .get(&SEC_FETCH_SITE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("same-origin"));
        if !sfs_ok {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "csrf_failed",
                    "error_description": "missing Origin header and Sec-Fetch-Site is not same-origin"
                })),
            )
                .into_response();
        }
    }

    next.run(req).await
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_bff = is_bff_route(req.uri().path());
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(BFF_CSP_HEADER),
    );
    if is_bff {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

fn build_router(state: BffState) -> Router {
    let ui_dir = state.cfg.ui_dir.clone();
    let index_html = format!("{}/index.html", ui_dir.trim_end_matches('/'));
    let csrf_state = state.clone();
    Router::new()
        .route("/", get(|| async { Redirect::temporary("/console") }))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(bff_readyz))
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
        .layer(middleware::from_fn_with_state(csrf_state, csrf_middleware))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http())
}

async fn bff_readyz(State(st): State<BffState>) -> Response {
    match st.sessions.health_check().await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "BFF readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "status": "unavailable", "error": "valkey_unavailable" })),
            )
                .into_response()
        }
    }
}

async fn bff_login(
    State(st): State<BffState>,
    jar: CookieJar,
    Query(q): Query<LoginQuery>,
) -> Result<(CookieJar, Redirect), (StatusCode, String)> {
    let mode = q.mode.unwrap_or(ConsoleMode::Global);
    let (tenant, scope, return_to) = match mode {
        ConsoleMode::Global => {
            let slug = validate_tenant_slug(&st.cfg.global_tenant)
                .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            let ret = allowed_return_to(ConsoleMode::Global, &slug);
            (slug, st.cfg.scope.clone(), ret)
        }
        ConsoleMode::Tenant => {
            let raw_slug = q
                .tenant
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "tenant query parameter is required for tenant mode".into(),
                ))?;
            let slug = validate_tenant_slug(&raw_slug).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            let ret = allowed_return_to(ConsoleMode::Tenant, &slug);
            (
                slug,
                "openid profile email offline_access rciam:admin".to_owned(),
                ret,
            )
        }
    };
    validate_return_to(mode, &tenant, &return_to)?;

    let (verifier, challenge) = generate_pkce_pair();
    let state_val = Uuid::new_v4().simple().to_string();
    let tx_id = Uuid::new_v4();
    let now_epoch = now_epoch_secs();

    let tx = StoredPkceTx {
        state: state_val.clone(),
        verifier,
        tenant: tenant.as_str().to_owned(),
        mode,
        return_to,
        expires_at_epoch_secs: now_epoch.saturating_add(PKCE_TX_TTL.as_secs()),
    };
    if let Err(err) = st.pkce_store.insert(tx_id, tx).await {
        tracing::error!(error = %err, tx_id = %tx_id, "failed to persist BFF PKCE transaction");
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication store temporarily unavailable. Please try again.".into(),
        ));
    }

    let tx_cookie = build_tx_cookie(tx_id, st.cfg.is_secure());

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

    let auth_url = format!("/t/{}/oauth/authorize?{query}", tenant.as_str());
    Ok((jar.add(tx_cookie), Redirect::to(&auth_url)))
}

async fn bff_callback(
    State(st): State<BffState>,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let secure = st.cfg.is_secure();
    let clear_tx = clear_tx_cookie(secure);
    let now_epoch = now_epoch_secs();

    let stored_tx = if let Some(tx_id) = jar
        .get(BFF_TX_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    {
        st.pkce_store.take(tx_id).await
    } else {
        None
    };

    if let Some(err_code) = q.error.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let desc = q
            .error_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(err_code);
        let return_to = stored_tx
            .as_ref()
            .filter(|tx| !tx.is_expired(now_epoch))
            .filter(|tx| q.state.as_deref().is_none_or(|s| s == tx.state))
            .and_then(|tx| {
                let slug = validate_tenant_slug(&tx.tenant).ok()?;
                validate_return_to(tx.mode, &slug, &tx.return_to).ok()?;
                Some(tx.return_to.clone())
            })
            .unwrap_or_else(|| "/console".to_owned());
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("auth_error", desc)
            .finish();
        let target = format!("{return_to}?{qs}");
        return (jar.remove(clear_tx), Redirect::to(&target)).into_response();
    }

    let Some(tx) = stored_tx else {
        return (
            StatusCode::BAD_REQUEST,
            jar.remove(clear_tx),
            "missing, unknown, or already used PKCE transaction",
        )
            .into_response();
    };

    if tx.is_expired(now_epoch) {
        return (
            StatusCode::BAD_REQUEST,
            jar.remove(clear_tx),
            "expired PKCE transaction",
        )
            .into_response();
    }

    let validated_tenant = match validate_tenant_slug(&tx.tenant) {
        Ok(slug) => slug,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, jar.remove(clear_tx), e).into_response();
        }
    };
    if let Err((status, msg)) = validate_return_to(tx.mode, &validated_tenant, &tx.return_to) {
        return (status, jar.remove(clear_tx), msg).into_response();
    }

    let Some(code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            jar.remove(clear_tx),
            "missing authorization code",
        )
            .into_response();
    };
    let Some(state) = q.state.as_deref().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            jar.remove(clear_tx),
            "missing OIDC state",
        )
            .into_response();
    };

    if tx.state != state {
        return (
            StatusCode::BAD_REQUEST,
            jar.remove(clear_tx),
            "OIDC state mismatch",
        )
            .into_response();
    }

    let redirect_uri = format!("{}/bff/callback", st.cfg.public_url.trim_end_matches('/'));
    let token_url = format!(
        "{}/t/{}/oauth/token",
        st.cfg.rciam_internal_url.trim_end_matches('/'),
        validated_tenant.as_str()
    );
    let basic = STANDARD.encode(format!(
        "{}:{}",
        st.cfg.client_id,
        st.cfg.client_secret.expose_secret()
    ));

    let res = match st
        .http
        .post(&token_url)
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", tx.verifier.as_str()),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                jar.remove(clear_tx),
                format!("token exchange failed: {e}"),
            )
                .into_response();
        }
    };

    if !res.status().is_success() {
        let txt = res.text().await.unwrap_or_default();
        return (
            StatusCode::BAD_GATEWAY,
            jar.remove(clear_tx),
            format!("token endpoint error: {txt}"),
        )
            .into_response();
    }

    let tok: TokenResponse = match res.json().await {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                jar.remove(clear_tx),
                format!("invalid token JSON: {e}"),
            )
                .into_response();
        }
    };

    let scopes =
        match verify_admin_access_token(&st, validated_tenant.as_str(), &tok.access_token, tx.mode)
            .await
        {
            Ok(s) => s,
            Err((status, msg)) => return (status, jar.remove(clear_tx), msg).into_response(),
        };

    let sid = Uuid::new_v4();
    if let Err(err) = st
        .sessions
        .insert(
            sid,
            BffSession::new(
                tx.mode,
                validated_tenant,
                scopes,
                tok.access_token,
                tok.refresh_token,
                st.cfg.session_ttl_secs,
            ),
        )
        .await
    {
        tracing::error!(error = %err, sid = %sid, "failed to persist BFF session");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            jar.remove(clear_tx),
            "Session store temporarily unavailable. Please try again.",
        )
            .into_response();
    }

    let sid_cookie = build_sid_cookie(sid, secure);

    (
        jar.remove(clear_tx).add(sid_cookie),
        Redirect::to(&tx.return_to),
    )
        .into_response()
}

async fn bff_me(State(st): State<BffState>, jar: CookieJar) -> Response {
    let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    else {
        return Json(serde_json::json!({ "authenticated": false })).into_response();
    };
    match st.sessions.get(sid).await {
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
        let lock = st.refresh_lock_for(sid).await;
        let _guard = lock.lock().await;
        let removed = st.sessions.remove(sid).await;
        drop(_guard);
        st.remove_refresh_lock(sid).await;
        removed
    } else {
        None
    };

    let tenant = sess
        .as_ref()
        .map_or(st.cfg.global_tenant.as_str(), |s| s.tenant.as_str());
    let base = st.cfg.rciam_internal_url.trim_end_matches('/');

    if let Some(rt) = sess.as_ref().and_then(|s| s.refresh_token.as_ref()) {
        let revoke_url = format!("{base}/t/{tenant}/oauth/revoke");
        let basic = STANDARD.encode(format!(
            "{}:{}",
            st.cfg.client_id,
            st.cfg.client_secret.expose_secret()
        ));
        let _ = st
            .http
            .post(revoke_url)
            .header(AUTHORIZATION, format!("Basic {basic}"))
            .form(&[("token", rt.as_str()), ("token_type_hint", "refresh_token")])
            .send()
            .await;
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

    let secure = st.cfg.is_secure();
    let clear_bff = clear_root_cookie(BFF_SID_COOKIE, secure);
    let clear_rciam = clear_root_cookie(RCIAM_SID_COOKIE, secure);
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
                !lower.contains("step-up")
                    && (lower.contains("expired") || lower.contains("unknown token issuer"))
            });
        return is_access_denied && desc_requires_refresh;
    }
    false
}

fn reauth_error_response(
    jar: CookieJar,
    secure: bool,
    error: &str,
    description: impl Into<String>,
    tenant: Option<&str>,
) -> Response {
    let clear = clear_root_cookie(BFF_SID_COOKIE, secure);
    let body = serde_json::json!({
        "error": error,
        "error_description": description.into(),
        "reauth_required": true,
        "tenant": tenant,
    });
    (StatusCode::UNAUTHORIZED, jar.remove(clear), Json(body)).into_response()
}

fn extract_scopes_from_jwt_payload(access_token: &str) -> Option<Vec<String>> {
    let mut parts = access_token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    if claims.get("scope").is_none() && claims.get("scp").is_none() {
        return None;
    }
    Some(extract_token_scopes(&claims))
}

async fn refresh_session_token(
    st: &BffState,
    sid: Uuid,
    failed_access_token: &str,
) -> Result<String, (String, Option<String>)> {
    if st.sessions.get(sid).await.is_none() {
        return Err((
            "Your BFF session has expired. Please sign in again.".into(),
            None,
        ));
    }

    let refresh_lock = st.refresh_lock_for(sid).await;
    let _guard = refresh_lock.lock().await;

    // Coordinate across BFF replicas via Valkey so concurrent requests straddling
    // access-token expiry do not replay a rotated refresh token and revoke the family.
    let lock_owner = Uuid::new_v4().to_string();
    let mut dist_lock_acquired = false;
    for _ in 0..30 {
        let Some(current) = st.sessions.get(sid).await else {
            drop(_guard);
            if Arc::strong_count(&refresh_lock) == 2 {
                st.remove_refresh_lock(sid).await;
            }
            return Err((
                "Your BFF session has expired. Please sign in again.".into(),
                None,
            ));
        };
        if current.access_token != failed_access_token {
            drop(_guard);
            if Arc::strong_count(&refresh_lock) == 2 {
                st.remove_refresh_lock(sid).await;
            }
            return Ok(current.access_token);
        }
        match st.sessions.try_acquire_refresh_lock(sid, &lock_owner).await {
            Ok(true) => {
                dist_lock_acquired = true;
                break;
            }
            Ok(false) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, sid = %sid, "BFF distributed refresh lock unavailable; proceeding with local lock");
                break;
            }
        }
    }

    let result = async {
        let Some(current) = st.sessions.get(sid).await else {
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
            st.sessions.remove(sid).await;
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
        let basic = STANDARD.encode(format!(
            "{}:{}",
            st.cfg.client_id,
            st.cfg.client_secret.expose_secret()
        ));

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
            st.sessions.remove(sid).await;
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
                st.sessions.remove(sid).await;
                return Err((
                    format!("Invalid refresh token response from server: {e}"),
                    Some(current.tenant),
                ));
            }
        };

        let refreshed_scopes = extract_scopes_from_jwt_payload(&tok.access_token);
        let new_access = tok.access_token.clone();
        let new_refresh = tok.refresh_token.or(Some(rt));
        st.sessions
            .update_tokens(sid, tok.access_token, new_refresh, refreshed_scopes)
            .await;

        Ok(new_access)
    }
    .await;

    if dist_lock_acquired {
        st.sessions.release_refresh_lock(sid, &lock_owner).await;
    }
    drop(_guard);
    if Arc::strong_count(&refresh_lock) == 2 {
        st.remove_refresh_lock(sid).await;
    }
    result
}

#[derive(Clone, Default)]
struct AdminForwardHeaders {
    content_type: Option<HeaderValue>,
    accept: Option<HeaderValue>,
    request_id: Option<HeaderValue>,
    traceparent: Option<HeaderValue>,
}

struct AdminResponseMeta {
    status: StatusCode,
    content_type: Option<HeaderValue>,
    request_id: Option<HeaderValue>,
    traceparent: Option<HeaderValue>,
    retry_after: Option<HeaderValue>,
    total_count: Option<HeaderValue>,
    bytes: axum::body::Bytes,
}

async fn send_admin_request(
    st: &BffState,
    method: Method,
    target: &str,
    access_token: &str,
    fwd: &AdminForwardHeaders,
    body_bytes: axum::body::Bytes,
) -> Result<AdminResponseMeta, (StatusCode, String)> {
    let mut builder = st
        .http
        .request(method, target)
        .header(AUTHORIZATION, format!("Bearer {access_token}"));
    if let Some(ct) = &fwd.content_type {
        builder = builder.header(CONTENT_TYPE, ct.clone());
    }
    if let Some(acc) = &fwd.accept {
        builder = builder.header(ACCEPT, acc.clone());
    }
    if let Some(rid) = &fwd.request_id {
        builder = builder.header(&X_REQUEST_ID, rid.clone());
    }
    if let Some(tp) = &fwd.traceparent {
        builder = builder.header(&TRACEPARENT, tp.clone());
    }
    let upstream = builder
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("upstream error: {e}")))?;

    let status = upstream.status();
    let headers = upstream.headers();
    let content_type = headers.get(CONTENT_TYPE).cloned();
    let request_id = headers.get(&X_REQUEST_ID).cloned();
    let traceparent = headers.get(&TRACEPARENT).cloned();
    let retry_after = headers.get(RETRY_AFTER).cloned();
    let total_count = headers.get(&X_TOTAL_COUNT).cloned();
    let bytes = upstream
        .bytes()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(AdminResponseMeta {
        status,
        content_type,
        request_id,
        traceparent,
        retry_after,
        total_count,
        bytes,
    })
}

fn is_global_only_admin_request(method: &Method, subpath: &str) -> bool {
    let clean = subpath.trim_matches('/');
    if clean == "global-contracts" {
        return *method != Method::GET;
    }
    clean == "tenants"
        || clean.starts_with("tenants/")
        || clean == "scopes/global"
        || clean.starts_with("scopes/global/")
        || clean.starts_with("global-contracts/")
        || clean == "config"
        || clean.starts_with("config/")
        || clean == "settings"
        || clean.starts_with("settings/")
}

fn resolve_proxy_target(
    base_url: &str,
    sess: &BffSession,
    method: &Method,
    raw_path: &str,
) -> Result<String, (StatusCode, String)> {
    if raw_path.contains('\\')
        || raw_path.contains('?')
        || raw_path.contains('#')
        || raw_path.bytes().any(|b| b.is_ascii_control())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid characters in proxy path".into(),
        ));
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err((
            StatusCode::BAD_REQUEST,
            "encoded traversal sequences are not permitted in proxy path".into(),
        ));
    }

    let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty proxy path".into()));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err((StatusCode::BAD_REQUEST, "invalid proxy path segment".into()));
        }
    }

    let base = base_url.trim_end_matches('/');

    if let Some(after_t) = trimmed.strip_prefix("t/") {
        let Some((target_tenant, rest)) = after_t.split_once('/') else {
            return Err((StatusCode::BAD_REQUEST, "invalid tenant proxy path".into()));
        };
        let validated_tenant =
            validate_tenant_slug(target_tenant).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let Some(admin_sub) = rest.strip_prefix("admin/") else {
            return Err((
                StatusCode::FORBIDDEN,
                "BFF API proxy only permits tenant admin endpoints".into(),
            ));
        };
        if admin_sub.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "missing admin endpoint path".into(),
            ));
        }
        if sess.mode == ConsoleMode::Tenant {
            if validated_tenant.as_str() != sess.tenant {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "tenant session cannot access tenant '{}'",
                        validated_tenant.as_str()
                    ),
                ));
            }
            if is_global_only_admin_request(method, admin_sub) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "tenant session cannot access global admin endpoints".into(),
                ));
            }
        }
        return Ok(format!(
            "{base}/t/{}/admin/{admin_sub}",
            validated_tenant.as_str()
        ));
    }

    let sess_tenant =
        validate_tenant_slug(&sess.tenant).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if sess.mode == ConsoleMode::Tenant && is_global_only_admin_request(method, trimmed) {
        return Err((
            StatusCode::FORBIDDEN,
            "tenant session cannot access global admin endpoints".into(),
        ));
    }
    Ok(format!("{base}/t/{}/admin/{trimmed}", sess_tenant.as_str()))
}

async fn read_bounded_body(
    body: Body,
    max_body_bytes: usize,
) -> Result<axum::body::Bytes, (StatusCode, String)> {
    axum::body::to_bytes(body, max_body_bytes)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            let status = if msg.contains("length limit exceeded") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, msg)
        })
}

async fn bff_api_proxy(
    State(st): State<BffState>,
    jar: CookieJar,
    Path(path): Path<String>,
    req: Request,
) -> Result<Response, (StatusCode, String)> {
    let secure = st.cfg.is_secure();
    let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    else {
        return Ok(reauth_error_response(
            jar,
            secure,
            "not_authenticated",
            "You are not signed in. Please sign in to continue.",
            None,
        ));
    };

    let Some(sess) = st.sessions.get(sid).await else {
        return Ok(reauth_error_response(
            jar,
            secure,
            "session_expired",
            "Your BFF session has expired. Please sign in again.",
            None,
        ));
    };

    let method = req.method().clone();
    // Inspect raw URI path before Axum's Path<String> percent-decoding so `%2e`/`%2f`/`%5c`
    // traversal attempts cannot evade validation.
    let raw_subpath = req.uri().path().strip_prefix("/bff/api/").unwrap_or(&path);
    let mut target = resolve_proxy_target(&st.cfg.rciam_internal_url, &sess, &method, raw_subpath)?;
    if let Some(query) = req.uri().query()
        && !query.is_empty()
    {
        target.push('?');
        target.push_str(query);
    }

    let fwd = AdminForwardHeaders {
        content_type: req.headers().get(CONTENT_TYPE).cloned(),
        accept: req.headers().get(ACCEPT).cloned(),
        request_id: req.headers().get(&X_REQUEST_ID).cloned(),
        traceparent: req.headers().get(&TRACEPARENT).cloned(),
    };
    let body_bytes = read_bounded_body(req.into_body(), st.cfg.max_body_bytes).await?;

    let mut resp = send_admin_request(
        &st,
        method.clone(),
        &target,
        &sess.access_token,
        &fwd,
        body_bytes.clone(),
    )
    .await?;

    if is_expired_access_token_response(resp.status, &resp.bytes) {
        match refresh_session_token(&st, sid, &sess.access_token).await {
            Ok(new_access_token) => {
                resp =
                    send_admin_request(&st, method, &target, &new_access_token, &fwd, body_bytes)
                        .await?;
            }
            Err((msg, tenant)) => {
                return Ok(reauth_error_response(
                    jar,
                    secure,
                    "access_token_expired",
                    msg,
                    tenant.as_deref(),
                ));
            }
        }
    }

    let mut out = Response::new(Body::from(resp.bytes));
    *out.status_mut() = resp.status;
    if let Some(ct) = resp.content_type {
        out.headers_mut().insert(CONTENT_TYPE, ct);
    }
    if let Some(rid) = resp.request_id {
        out.headers_mut().insert(X_REQUEST_ID, rid);
    }
    if let Some(tp) = resp.traceparent {
        out.headers_mut().insert(TRACEPARENT, tp);
    }
    if let Some(ra) = resp.retry_after {
        out.headers_mut().insert(RETRY_AFTER, ra);
    }
    if let Some(tc) = resp.total_count {
        out.headers_mut().insert(X_TOTAL_COUNT, tc);
    }
    Ok(out)
}

async fn rciam_proxy(
    State(st): State<BffState>,
    req: Request,
) -> Result<Response, (StatusCode, String)> {
    let req_path = req.uri().path().trim_end_matches('/');
    if let Some(after_t) = req_path.strip_prefix("/t/")
        && let Some((slug, rest)) = after_t.split_once('/')
        && rest == "console"
    {
        validate_tenant_slug(slug).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
    for name in [
        COOKIE,
        CONTENT_TYPE,
        AUTHORIZATION,
        ACCEPT,
        X_REQUEST_ID,
        TRACEPARENT,
        X_FORWARDED_FOR,
        X_FORWARDED_PROTO,
        USER_AGENT,
        ORIGIN,
        DPOP,
    ] {
        if let Some(val) = req.headers().get(&name) {
            builder = builder.header(&name, val.clone());
        }
    }

    let body_bytes = read_bounded_body(req.into_body(), st.cfg.max_body_bytes).await?;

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
    for name in [
        CONTENT_TYPE,
        LOCATION,
        X_REQUEST_ID,
        TRACEPARENT,
        RETRY_AFTER,
    ] {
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

fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let format = std::env::var("BFF_LOG_FORMAT")
        .or_else(|_| std::env::var("RCIAM_LOG_FORMAT"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if format == "json" {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let cfg = BffConfig::from_env()?;
    let bind_addr = cfg.bind_addr;
    let http = build_http_client()?;
    let (sessions, pkce_store): (Arc<dyn BffSessionStore>, Arc<dyn BffPkceStore>) =
        if let Some(ref valkey_url) = cfg.valkey_url {
            tracing::info!(
                cluster = cfg.valkey_cluster,
                ttl_secs = cfg.session_ttl_secs,
                "connecting BFF session and PKCE stores to Valkey"
            );
            let valkey_sessions =
                ValkeyBffSessionStore::connect(valkey_url, cfg.valkey_cluster).await?;
            let valkey_pkce = ValkeyBffPkceStore::from_session_store(&valkey_sessions);
            (Arc::new(valkey_sessions), Arc::new(valkey_pkce))
        } else {
            tracing::warn!(
                max_sessions = cfg.max_sessions,
                ttl_secs = cfg.session_ttl_secs,
                "BFF_VALKEY_URL not configured; using bounded in-memory session and PKCE stores"
            );
            (
                Arc::new(InMemoryBffSessionStore::new(cfg.max_sessions)),
                Arc::new(InMemoryBffPkceStore::new(DEFAULT_MAX_PKCE_TRANSACTIONS)),
            )
        };

    let state = BffState {
        cfg,
        http,
        sessions,
        refresh_locks: Arc::new(RwLock::new(HashMap::new())),
        pkce_store,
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
    let disc_res = st.http.get(&disc_url).send().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("discovery fetch failed: {e}"),
        )
    })?;
    if !disc_res.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("discovery endpoint returned HTTP {}", disc_res.status()),
        ));
    }
    let disc: OidcDiscoveryDoc = disc_res.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("invalid discovery JSON: {e}"),
        )
    })?;

    let jwks_url = format!("{base}/t/{tenant}/.well-known/jwks.json");
    let jwks_res = st
        .http
        .get(&jwks_url)
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("JWKS fetch failed: {e}")))?;
    if !jwks_res.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("JWKS endpoint returned HTTP {}", jwks_res.status()),
        ));
    }
    let jwks: serde_json::Value = jwks_res
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid JWKS JSON: {e}")))?;

    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or((StatusCode::BAD_GATEWAY, "JWKS missing keys array".into()))?;

    let header = rciam_jwt::decode_header(access_token).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            format!("invalid admin access token header: {e}"),
        )
    })?;
    let jwk = rciam_jwt::find_jwk_in_list(keys, header.kid.as_deref()).ok_or((
        StatusCode::FORBIDDEN,
        "admin access token signing key not found in instance JWKS".into(),
    ))?;

    let decoding_key = rciam_jwt::ParsedDecodingKey::from_jwk(jwk).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            format!("unsupported JWK for admin token: {e}"),
        )
    })?;

    let mut validation = rciam_jwt::JwtValidation::new(header.alg);
    validation.expected_issuers = vec![disc.issuer.clone()];
    validation.expected_audiences = vec![disc.issuer];
    validation.required_spec_claims = vec!["exp".into(), "iss".into(), "sub".into()];

    let claims = rciam_jwt::decode_jws(access_token, &decoding_key, &validation).map_err(|e| {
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
    async fn readyz_reports_ok_for_in_memory_store() {
        let app = build_router(test_bff_state("http://127.0.0.1:8080".into()));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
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

    fn test_session(
        mode: ConsoleMode,
        tenant: &str,
        scopes: &[&str],
        access_token: &str,
        refresh_token: Option<&str>,
    ) -> BffSession {
        BffSession::new(
            mode,
            tenant.into(),
            scopes.iter().map(|s| (*s).to_owned()).collect(),
            access_token.into(),
            refresh_token.map(str::to_owned),
            DEFAULT_BFF_SESSION_TTL_SECS,
        )
    }

    fn test_bff_state_with_public_url(upstream_url: String, public_url: String) -> BffState {
        BffState {
            cfg: BffConfig {
                bind_addr: "127.0.0.1:3000".parse().unwrap(),
                rciam_internal_url: upstream_url,
                public_url,
                client_id: "rciam-admin-bff".into(),
                client_secret: SecretString::from("secret".to_owned()),
                global_tenant: "dev".into(),
                scope: "openid profile email offline_access rciam:admin rciam:admin:global".into(),
                ui_dir: "ui".into(),
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                session_ttl_secs: DEFAULT_BFF_SESSION_TTL_SECS,
                max_sessions: DEFAULT_BFF_MAX_SESSIONS,
                valkey_url: None,
                valkey_cluster: false,
            },
            http: build_http_client().unwrap(),
            sessions: Arc::new(InMemoryBffSessionStore::new(DEFAULT_BFF_MAX_SESSIONS)),
            refresh_locks: Arc::new(RwLock::new(HashMap::new())),
            pkce_store: Arc::new(InMemoryBffPkceStore::new(DEFAULT_MAX_PKCE_TRANSACTIONS)),
        }
    }

    #[test]
    fn validate_bff_client_secret_rejects_default_on_non_localhost() {
        for prod_url in [
            "https://console.acme.example",
            "https://admin.example.com:8443/app",
            "http://console.internal:3000",
        ] {
            assert!(
                validate_bff_client_secret(prod_url, None, false).is_err(),
                "expected error for unset secret on {prod_url}"
            );
            assert!(
                validate_bff_client_secret(prod_url, Some("   "), false).is_err(),
                "expected error for whitespace secret on {prod_url}"
            );
            assert!(
                validate_bff_client_secret(prod_url, Some("bff-dev-secret"), false).is_err(),
                "expected error for dev secret on {prod_url}"
            );
            let ok =
                validate_bff_client_secret(prod_url, Some("super-strong-secret"), false).unwrap();
            assert_eq!(ok.expose_secret(), "super-strong-secret");
            let allowed = validate_bff_client_secret(prod_url, None, true).unwrap();
            assert_eq!(allowed.expose_secret(), "bff-dev-secret");
        }

        for local_url in [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://[::1]:3000",
        ] {
            let defaulted = validate_bff_client_secret(local_url, None, false).unwrap();
            assert_eq!(defaulted.expose_secret(), "bff-dev-secret");
            let custom =
                validate_bff_client_secret(local_url, Some("local-secret"), false).unwrap();
            assert_eq!(custom.expose_secret(), "local-secret");
        }

        assert!(validate_bff_client_secret("not a url", Some("strong"), false).is_err());
    }

    #[test]
    fn bff_config_debug_redacts_secret_and_valkey_url() {
        let cfg = BffConfig {
            bind_addr: "127.0.0.1:3000".parse().unwrap(),
            rciam_internal_url: "http://127.0.0.1:8080".into(),
            public_url: "https://console.acme.example".into(),
            client_id: "rciam-admin-bff".into(),
            client_secret: SecretString::from("my-top-secret-client-credential".to_owned()),
            global_tenant: "admin".into(),
            scope: "openid".into(),
            ui_dir: "ui".into(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            session_ttl_secs: DEFAULT_BFF_SESSION_TTL_SECS,
            max_sessions: DEFAULT_BFF_MAX_SESSIONS,
            valkey_url: Some("redis://:valkey-pass@valkey.internal:6379".into()),
            valkey_cluster: false,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("my-top-secret-client-credential"));
        assert!(!rendered.contains("valkey-pass"));
        assert!(!rendered.contains("valkey.internal"));
        assert!(rendered.contains("client_secret: \"[REDACTED]\""));
        assert!(rendered.contains("valkey_url: Some(\"[REDACTED]\")"));
    }

    fn test_bff_state(upstream_url: String) -> BffState {
        test_bff_state_with_public_url(upstream_url, "http://localhost:3000".into())
    }

    #[tokio::test]
    async fn bff_api_proxy_refreshes_expired_token_once_for_concurrent_requests() {
        use std::sync::atomic::Ordering;

        let (upstream_url, refresh_calls) = spawn_mock_upstream(true).await;
        let state = test_bff_state(upstream_url);
        let sid = Uuid::new_v4();
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "expired-token",
                    Some("rt-1"),
                ),
            )
            .await
            .unwrap();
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
        let updated = state.sessions.get(sid).await.unwrap();
        assert_eq!(updated.access_token, "fresh-token");
        assert_eq!(updated.refresh_token.as_deref(), Some("rt-2"));
    }

    #[tokio::test]
    async fn bff_api_proxy_returns_reauth_required_when_refresh_fails() {
        let (upstream_url, _) = spawn_mock_upstream(false).await;
        let state = test_bff_state(upstream_url);
        let sid = Uuid::new_v4();
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "expired-token",
                    Some("rt-expired"),
                ),
            )
            .await
            .unwrap();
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
        assert!(state.sessions.get(sid).await.is_none());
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
        state
            .sessions
            .insert(
                sid,
                test_session(ConsoleMode::Tenant, "acme", &["rciam:admin"], "tok", None),
            )
            .await
            .unwrap();
        let app = build_router(state);

        for (method, forbidden_uri) in [
            (Method::GET, "/bff/api/tenants"),
            (Method::GET, "/bff/api/scopes/global"),
            (Method::PUT, "/bff/api/global-contracts/base"),
            (Method::DELETE, "/bff/api/global-contracts/base"),
            (Method::POST, "/bff/api/global-contracts"),
            (Method::GET, "/bff/api/settings"),
            (Method::GET, "/bff/api/t/other/admin/clients"),
            (Method::GET, "/bff/api/t/acme/admin/tenants"),
            (Method::GET, "/bff/api/t/acme/admin/settings"),
            (Method::PUT, "/bff/api/t/acme/admin/global-contracts/base"),
            (
                Method::DELETE,
                "/bff/api/t/acme/admin/global-contracts/base",
            ),
        ] {
            let mut builder = Request::builder()
                .method(method.clone())
                .uri(forbidden_uri)
                .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"));
            if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
                builder = builder
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(ORIGIN, "http://localhost:3000");
            }
            let res = app
                .clone()
                .oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "method={method} uri={forbidden_uri}"
            );
        }
    }

    #[tokio::test]
    async fn bff_logout_revokes_rciam_session_and_clears_both_cookies() {
        use std::sync::Mutex;

        let captured_logout_cookie: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_revoke_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let cookie_ref = Arc::clone(&captured_logout_cookie);
        let revoke_ref = Arc::clone(&captured_revoke_auth);

        let mock_app = Router::new()
            .route(
                "/t/dev/oauth/revoke",
                post(move |req: Request| {
                    let revoke_ref = Arc::clone(&revoke_ref);
                    async move {
                        let auth_hdr = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        *revoke_ref.lock().unwrap() = auth_hdr;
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
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "tok",
                    Some("rt-1"),
                ),
            )
            .await
            .unwrap();
        let app = build_router(state.clone());

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(ORIGIN, "http://localhost:3000")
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
        assert!(state.sessions.get(sid).await.is_none());
        let expected_basic = format!("Basic {}", STANDARD.encode("rciam-admin-bff:secret"));
        assert_eq!(
            captured_revoke_auth.lock().unwrap().as_deref(),
            Some(expected_basic.as_str())
        );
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
        assert!(set_cookies.iter().any(|c| {
            c.starts_with("rciam_bff_sid=;")
                && c.contains("Max-Age=0")
                && c.contains("SameSite=Lax")
        }));
        assert!(set_cookies.iter().any(|c| {
            c.starts_with("rciam_sid=;") && c.contains("Max-Age=0") && c.contains("SameSite=Lax")
        }));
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
                        .get(ACCEPT)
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
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "tok",
                    None,
                ),
            )
            .await
            .unwrap();
        let app = build_router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/t/dev/admin/config/export?format=yaml&tenant=acme")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .header(ACCEPT, "application/yaml")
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

    #[test]
    fn resolve_proxy_target_blocks_traversal_and_non_admin_paths() {
        let global_sess = test_session(
            ConsoleMode::Global,
            "dev",
            &["rciam:admin", "rciam:admin:global"],
            "tok",
            None,
        );
        let tenant_sess = test_session(ConsoleMode::Tenant, "acme", &["rciam:admin"], "tok", None);

        for bad_path in [
            "..",
            ".",
            "users/../tenants",
            "t/acme/../../t/other/admin/users",
            "t/acme/admin/%2e%2e/oauth/userinfo",
            "t/acme/admin/%2E%2E/oauth/userinfo",
            "t/acme/admin/users%2f..%2fsecrets",
            "t/acme/admin/users%2F..%2Fsecrets",
            r"t\acme\admin\users",
            "t/acme/admin/users%5cfoo",
            "t/acme/admin/users%5Cfoo",
            "t/acme/admin/users?foo=bar",
            "t/acme/admin/users#frag",
            "t/acme//admin/users",
            "//tenants",
            "tenants//",
            "",
            "/",
            "t/BAD_SLUG/admin/users",
            "t/a/admin/users",
        ] {
            let err = resolve_proxy_target(
                "http://127.0.0.1:8080",
                &global_sess,
                &Method::GET,
                bad_path,
            )
            .unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "path={bad_path}");
        }

        for non_admin_path in [
            "t/acme/oauth/userinfo",
            "t/acme/oauth/token",
            "t/acme/readyz",
            "t/acme/admin",
            "t/acme/admin/",
        ] {
            let err = resolve_proxy_target(
                "http://127.0.0.1:8080",
                &global_sess,
                &Method::GET,
                non_admin_path,
            )
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "path={non_admin_path}");
        }

        // Trailing slash normalization and config/ global-only blocking for tenant sessions.
        for global_only in [
            "tenants/",
            "config",
            "config/",
            "config/import",
            "config/export/",
            "config/diff",
            "settings/",
            "t/acme/admin/tenants/",
            "t/acme/admin/config/export/",
        ] {
            let err = resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::GET,
                global_only,
            )
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "path={global_only}");
        }

        // Tenant session may GET global-contracts (read-only) but not mutate them.
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::GET,
                "global-contracts"
            )
            .unwrap(),
            "http://127.0.0.1:8080/t/acme/admin/global-contracts"
        );
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::GET,
                "t/acme/admin/global-contracts/"
            )
            .unwrap(),
            "http://127.0.0.1:8080/t/acme/admin/global-contracts"
        );
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::PUT,
                "global-contracts/base"
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::DELETE,
                "global-contracts/base"
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );

        // Valid admin paths still resolve cleanly.
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &tenant_sess,
                &Method::GET,
                "t/acme/admin/users"
            )
            .unwrap(),
            "http://127.0.0.1:8080/t/acme/admin/users"
        );
        assert_eq!(
            resolve_proxy_target(
                "http://127.0.0.1:8080",
                &global_sess,
                &Method::GET,
                "config/export/"
            )
            .unwrap(),
            "http://127.0.0.1:8080/t/dev/admin/config/export"
        );
    }

    #[tokio::test]
    async fn bff_api_proxy_rejects_traversal_and_non_admin_routes_over_http() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let sid = Uuid::new_v4();
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "tok",
                    None,
                ),
            )
            .await
            .unwrap();
        let app = build_router(state);

        for (uri, expected) in [
            ("/bff/api/t/acme/oauth/userinfo", StatusCode::FORBIDDEN),
            ("/bff/api/t/acme/readyz", StatusCode::FORBIDDEN),
            (
                "/bff/api/t/acme/../../t/other/admin/users",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/bff/api/t/acme/%2e%2e/other/admin/users",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/bff/api/t/acme/admin/users%2f..%2fsettings",
                StatusCode::BAD_REQUEST,
            ),
            ("/bff/api/t/acme/admin/users%5cfoo", StatusCode::BAD_REQUEST),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), expected, "uri={uri}");
        }
    }

    #[tokio::test]
    async fn bff_login_rejects_invalid_tenant_slugs() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let app = build_router(state);

        for bad_tenant in [
            "../evil",
            "UPPER",
            "a",
            "-leading",
            "trailing-",
            "acme/admin",
            "acme?x=1",
        ] {
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("mode", "tenant")
                .append_pair("tenant", bad_tenant)
                .finish();
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/bff/login?{encoded}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "tenant={bad_tenant}");
        }
    }

    #[tokio::test]
    async fn bff_callback_rejects_forged_unknown_expired_and_reused_tx_cookies() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let app = build_router(state.clone());

        // 1. Forged base64 JSON cookie (old format) is rejected.
        let forged_b64 = URL_SAFE_NO_PAD.encode(
            br#"{"state":"s1","verifier":"v1","tenant":"dev","mode":"global","return_to":"/console"}"#,
        );
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?code=abc&state=s1")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={forged_b64}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 2. Unknown random UUID is rejected.
        let unknown_id = Uuid::new_v4();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?code=abc&state=s1")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={unknown_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 3. Expired server-side transaction is rejected and pruned.
        let expired_id = Uuid::new_v4();
        state
            .pkce_store
            .insert(
                expired_id,
                StoredPkceTx {
                    state: "expired-state".into(),
                    verifier: "v".into(),
                    tenant: "dev".into(),
                    mode: ConsoleMode::Global,
                    return_to: "/console".into(),
                    expires_at_epoch_secs: now_epoch_secs().saturating_sub(1),
                },
            )
            .await
            .unwrap();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?code=abc&state=expired-state")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={expired_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(!state.pkce_store.contains(expired_id).await);

        // 4. Login issues an opaque UUID cookie (not JSON) and callback consumes it single-use.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=tenant&tenant=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
        let set_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(set_cookie.contains("Max-Age=600"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        let tx_val = set_cookie
            .strip_prefix("rciam_bff_tx=")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let tx_uuid = Uuid::parse_str(&tx_val).unwrap();
        assert!(state.pkce_store.contains(tx_uuid).await);

        // First callback with wrong state consumes the transaction (single-use).
        let first_cb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?code=abc&state=wrong-state")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={tx_uuid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first_cb.status(), StatusCode::BAD_REQUEST);
        assert!(!state.pkce_store.contains(tx_uuid).await);

        // Second attempt reusing the same tx cookie is rejected even if state were valid.
        let reuse_cb = app
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?code=abc&state=wrong-state")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={tx_uuid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reuse_cb.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn bff_callback_oauth_error_redirects_with_auth_error_and_clears_tx_cookie() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let tx_id = Uuid::new_v4();
        state
            .pkce_store
            .insert(
                tx_id,
                StoredPkceTx {
                    state: "st-123".into(),
                    verifier: "ver-123".into(),
                    tenant: "acme".into(),
                    mode: ConsoleMode::Tenant,
                    return_to: "/t/acme/console".into(),
                    expires_at_epoch_secs: now_epoch_secs().saturating_add(PKCE_TX_TTL.as_secs()),
                },
            )
            .await
            .unwrap();
        let app = build_router(state.clone());

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?error=access_denied&error_description=User+denied+consent&state=st-123")
                    .header(COOKIE, format!("{BFF_TX_COOKIE}={tx_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            res.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "/t/acme/console?auth_error=User+denied+consent"
        );
        assert!(!state.pkce_store.contains(tx_id).await);
        let set_cookie = res.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
        assert!(set_cookie.starts_with("rciam_bff_tx=;"));
        assert!(set_cookie.contains("Max-Age=0"));
        assert!(set_cookie.contains("SameSite=Lax"));

        // Without a tx cookie, OAuth error still safely redirects to global /console.
        let fallback_res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/callback?error=login_required")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fallback_res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            fallback_res
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/console?auth_error=login_required"
        );
    }

    #[tokio::test]
    async fn csrf_middleware_protects_state_changing_bff_routes() {
        let state = test_bff_state("http://127.0.0.1:8080".into());
        let app = build_router(state);

        // 1. Missing X-Requested-With -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(ORIGIN, "http://localhost:3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 2. Wrong X-Requested-With -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "XMLHttpRequest")
                    .header(ORIGIN, "http://localhost:3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. Mismatched Origin -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/api/users")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(ORIGIN, "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 4. Missing both Origin and Sec-Fetch-Site -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 5. Cross-site Sec-Fetch-Site without Origin -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/bff/api/users/123")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(&SEC_FETCH_SITE, "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 6. Valid X-Requested-With + Sec-Fetch-Site: same-origin (no Origin) -> allowed
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(&SEC_FETCH_SITE, "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // 7. Valid X-Requested-With (case-insensitive) + matching Origin -> allowed
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "RCIAM-Console")
                    .header(ORIGIN, "http://localhost:3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn cookies_set_secure_attribute_when_public_url_is_https() {
        let https_state = test_bff_state_with_public_url(
            "http://127.0.0.1:8080".into(),
            "https://admin.example.com".into(),
        );
        let https_app = build_router(https_state);

        // Login tx cookie has Secure + Max-Age=600
        let login_res = https_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=global")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tx_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(tx_cookie.contains("Secure"), "cookie={tx_cookie}");
        assert!(tx_cookie.contains("Max-Age=600"), "cookie={tx_cookie}");

        // Logout clear cookies have Secure + SameSite=Lax + Max-Age=0
        let stale_sid = Uuid::new_v4();
        let logout_res = https_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/logout")
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(ORIGIN, "https://admin.example.com")
                    .header(
                        COOKIE,
                        format!("{BFF_SID_COOKIE}={stale_sid}; {RCIAM_SID_COOKIE}=sso-1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::NO_CONTENT);
        let logout_cookies: Vec<String> = logout_res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|h| h.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(logout_cookies.len(), 2, "cookies={logout_cookies:?}");
        for s in &logout_cookies {
            assert!(s.contains("Secure"), "cookie={s}");
            assert!(s.contains("SameSite=Lax"), "cookie={s}");
            assert!(s.contains("Max-Age=0"), "cookie={s}");
        }

        // Expired session API reauth response clears cookie with Secure + SameSite=Lax + Max-Age=0
        let reauth_res = https_app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/users")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={stale_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reauth_res.status(), StatusCode::UNAUTHORIZED);
        let reauth_cookie = reauth_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(reauth_cookie.contains("Secure"), "cookie={reauth_cookie}");
        assert!(
            reauth_cookie.contains("SameSite=Lax"),
            "cookie={reauth_cookie}"
        );
        assert!(
            reauth_cookie.contains("Max-Age=0"),
            "cookie={reauth_cookie}"
        );

        // Session cookie builder sets Secure + Max-Age + HttpOnly + SameSite=Lax for https
        let sid_cookie_str = build_sid_cookie(stale_sid, true).to_string();
        assert!(sid_cookie_str.contains("Secure"), "cookie={sid_cookie_str}");
        assert!(
            sid_cookie_str.contains("Max-Age=43200"),
            "cookie={sid_cookie_str}"
        );
        assert!(
            sid_cookie_str.contains("HttpOnly"),
            "cookie={sid_cookie_str}"
        );
        assert!(
            sid_cookie_str.contains("SameSite=Lax"),
            "cookie={sid_cookie_str}"
        );

        // HTTP public_url omits Secure attribute
        let http_app = build_router(test_bff_state("http://127.0.0.1:8080".into()));
        let http_login = http_app
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=global")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let http_tx = http_login
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!http_tx.contains("Secure"), "cookie={http_tx}");
    }

    #[tokio::test]
    async fn security_headers_and_bff_cache_control_are_enforced() {
        let app = build_router(test_bff_state("http://127.0.0.1:8080".into()));

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);
        assert_eq!(health_res.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            health_res.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            health_res.headers().get(REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            health_res.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
            BFF_CSP_HEADER
        );
        assert!(BFF_CSP_HEADER.contains("script-src 'self';"));
        assert!(!BFF_CSP_HEADER.contains("script-src 'self' 'unsafe-inline'"));
        assert!(health_res.headers().get(CACHE_CONTROL).is_none());

        let me_res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_res.status(), StatusCode::OK);
        assert_eq!(me_res.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            me_res.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            me_res.headers().get(REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            me_res.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
            BFF_CSP_HEADER
        );
        assert_eq!(me_res.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn bff_api_proxy_forwards_correlation_headers_and_retry_after_bidirectionally() {
        use std::sync::Mutex;

        let captured_rid: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_tp: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let rid_ref = Arc::clone(&captured_rid);
        let tp_ref = Arc::clone(&captured_tp);

        let mock_app = Router::new().route(
            "/t/dev/admin/users",
            get(move |req: Request| {
                let rid_ref = Arc::clone(&rid_ref);
                let tp_ref = Arc::clone(&tp_ref);
                async move {
                    *rid_ref.lock().unwrap() = req
                        .headers()
                        .get(&X_REQUEST_ID)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    *tp_ref.lock().unwrap() = req
                        .headers()
                        .get(&TRACEPARENT)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [
                            (X_REQUEST_ID, HeaderValue::from_static("req-resp-456")),
                            (
                                TRACEPARENT,
                                HeaderValue::from_static(
                                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                                ),
                            ),
                            (RETRY_AFTER, HeaderValue::from_static("42")),
                            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                        ],
                        r#"{"error":"rate_limited"}"#,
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
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "tok",
                    None,
                ),
            )
            .await
            .unwrap();
        let app = build_router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/users")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .header(&X_REQUEST_ID, "req-in-123")
                    .header(
                        &TRACEPARENT,
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(captured_rid.lock().unwrap().as_deref(), Some("req-in-123"));
        assert_eq!(
            captured_tp.lock().unwrap().as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(res.headers().get(&X_REQUEST_ID).unwrap(), "req-resp-456");
        assert_eq!(
            res.headers().get(&TRACEPARENT).unwrap(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
        assert_eq!(res.headers().get(RETRY_AFTER).unwrap(), "42");
    }

    #[tokio::test]
    async fn rciam_proxy_forwards_client_context_dpop_and_correlation_headers() {
        use std::sync::Mutex;

        let captured: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let captured_ref = Arc::clone(&captured);

        let mock_app = Router::new().route(
            "/t/dev/oauth/token",
            post(move |req: Request| {
                let captured_ref = Arc::clone(&captured_ref);
                async move {
                    let mut map = captured_ref.lock().unwrap();
                    for name in [
                        "x-forwarded-for",
                        "x-forwarded-proto",
                        "user-agent",
                        "origin",
                        "dpop",
                        "x-request-id",
                        "traceparent",
                    ] {
                        if let Some(val) = req.headers().get(name).and_then(|v| v.to_str().ok()) {
                            map.insert(name.to_owned(), val.to_owned());
                        }
                    }
                    (
                        StatusCode::OK,
                        [
                            (X_REQUEST_ID, HeaderValue::from_static("upstream-req-9")),
                            (
                                TRACEPARENT,
                                HeaderValue::from_static(
                                    "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
                                ),
                            ),
                            (RETRY_AFTER, HeaderValue::from_static("5")),
                            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                        ],
                        r#"{"ok":true}"#,
                    )
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let app = build_router(test_bff_state(format!("http://{addr}")));

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/t/dev/oauth/token")
                    .header(&X_FORWARDED_FOR, "203.0.113.10")
                    .header(&X_FORWARDED_PROTO, "https")
                    .header(USER_AGENT, "rCIAM-Test-Agent/1.0")
                    .header(ORIGIN, "https://app.example.com")
                    .header(&DPOP, "eyJ0eXAiOiJkcG9wK2p3dCJ9.payload.sig")
                    .header(&X_REQUEST_ID, "client-req-7")
                    .header(
                        &TRACEPARENT,
                        "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let map = captured.lock().unwrap();
        assert_eq!(
            map.get("x-forwarded-for").map(String::as_str),
            Some("203.0.113.10")
        );
        assert_eq!(
            map.get("x-forwarded-proto").map(String::as_str),
            Some("https")
        );
        assert_eq!(
            map.get("user-agent").map(String::as_str),
            Some("rCIAM-Test-Agent/1.0")
        );
        assert_eq!(
            map.get("origin").map(String::as_str),
            Some("https://app.example.com")
        );
        assert_eq!(
            map.get("dpop").map(String::as_str),
            Some("eyJ0eXAiOiJkcG9wK2p3dCJ9.payload.sig")
        );
        assert_eq!(
            map.get("x-request-id").map(String::as_str),
            Some("client-req-7")
        );
        assert_eq!(
            map.get("traceparent").map(String::as_str),
            Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01")
        );
        assert_eq!(res.headers().get(&X_REQUEST_ID).unwrap(), "upstream-req-9");
        assert_eq!(
            res.headers().get(&TRACEPARENT).unwrap(),
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
        );
        assert_eq!(res.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn refresh_session_token_updates_scopes_from_refreshed_jwt() {
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload_b64 =
            URL_SAFE_NO_PAD.encode(br#"{"sub":"u1","scope":"openid profile rciam:admin"}"#);
        let refreshed_jwt = format!("{header_b64}.{payload_b64}.sig");
        let refreshed_jwt_clone = refreshed_jwt.clone();

        let mock_app = Router::new().route(
            "/t/dev/oauth/token",
            post(move || {
                let jwt = refreshed_jwt_clone.clone();
                async move {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": jwt,
                            "refresh_token": "rt-new"
                        })),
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
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "old-token",
                    Some("rt-old"),
                ),
            )
            .await
            .unwrap();

        let new_tok = refresh_session_token(&state, sid, "old-token")
            .await
            .unwrap();
        assert_eq!(new_tok, refreshed_jwt);
        let sess = state.sessions.get(sid).await.unwrap();
        assert_eq!(sess.scopes, vec!["openid", "profile", "rciam:admin"]);
    }

    #[tokio::test]
    async fn verify_admin_access_token_checks_http_status_before_parsing_json() {
        let mock_app = Router::new().route(
            "/t/dev/.well-known/openid-configuration",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "upstream unavailable") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let state = test_bff_state(format!("http://{addr}"));
        let err = verify_admin_access_token(&state, "dev", "tok", ConsoleMode::Global)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        assert!(err.1.contains("503"));
    }

    #[tokio::test]
    async fn proxy_enforces_configured_max_body_bytes() {
        let mut state = test_bff_state("http://127.0.0.1:8080".into());
        state.cfg.max_body_bytes = 16;
        let sid = Uuid::new_v4();
        state
            .sessions
            .insert(
                sid,
                test_session(
                    ConsoleMode::Global,
                    "dev",
                    &["rciam:admin", "rciam:admin:global"],
                    "tok",
                    None,
                ),
            )
            .await
            .unwrap();
        let app = build_router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/bff/api/users")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .header(&X_REQUESTED_WITH, "rciam-console")
                    .header(ORIGIN, "http://localhost:3000")
                    .body(Body::from("0123456789abcdef_oversized"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn bff_api_proxy_forwards_x_total_count_and_allows_tenant_get_global_contracts() {
        let mock_app = Router::new()
            .route(
                "/t/acme/admin/users",
                get(|| async {
                    (
                        StatusCode::OK,
                        [
                            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                            (X_TOTAL_COUNT, HeaderValue::from_static("137")),
                        ],
                        "[]",
                    )
                }),
            )
            .route(
                "/t/acme/admin/global-contracts",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                        r#"[{"slug":"base"}]"#,
                    )
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let state = test_bff_state(format!("http://{addr}"));
        let sid = Uuid::new_v4();
        state
            .sessions
            .insert(
                sid,
                test_session(ConsoleMode::Tenant, "acme", &["rciam:admin"], "tok", None),
            )
            .await
            .unwrap();
        let app = build_router(state);

        let users_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/bff/api/users?limit=10&offset=0&search=ali")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(users_res.status(), StatusCode::OK);
        assert_eq!(users_res.headers().get(&X_TOTAL_COUNT).unwrap(), "137");

        let gc_res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/api/global-contracts")
                    .header(COOKIE, format!("{BFF_SID_COOKIE}={sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gc_res.status(), StatusCode::OK);
    }

    struct FailingPkceStore;

    #[async_trait::async_trait]
    impl BffPkceStore for FailingPkceStore {
        async fn insert(&self, _tx_id: Uuid, _tx: StoredPkceTx) -> Result<(), String> {
            Err("valkey down".into())
        }
        async fn take(&self, _tx_id: Uuid) -> Option<StoredPkceTx> {
            None
        }
        #[cfg(test)]
        async fn contains(&self, _tx_id: Uuid) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn bff_login_returns_503_when_pkce_store_insert_fails() {
        let mut state = test_bff_state("http://127.0.0.1:8080".into());
        state.pkce_store = Arc::new(FailingPkceStore);
        let app = build_router(state);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/bff/login?mode=global")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(res.headers().get(SET_COOKIE).is_none());
    }
}
