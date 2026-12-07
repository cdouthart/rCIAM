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
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const BFF_SID_COOKIE: &str = "rciam_bff_sid";
const BFF_TX_COOKIE: &str = "rciam_bff_tx";

#[derive(Clone)]
struct BffConfig {
    bind_addr: SocketAddr,
    rciam_internal_url: String,
    public_url: String,
    client_id: String,
    client_secret: String,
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
            scope: std::env::var("BFF_SCOPE").unwrap_or_else(|_| {
                "openid profile email offline_access rciam:admin rciam:admin:global".into()
            }),
            ui_dir: std::env::var("BFF_UI_DIR").unwrap_or_else(|_| "ui".into()),
        })
    }
}

#[derive(Clone)]
struct BffSession {
    tenant: String,
    access_token: String,
    refresh_token: Option<String>,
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
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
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
    Router::new()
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
    let tenant = q.tenant.unwrap_or_else(|| "dev".into());
    let (verifier, challenge) = generate_pkce_pair();
    let state_val = Uuid::new_v4().simple().to_string();

    let tx = PkceTx {
        state: state_val.clone(),
        verifier,
        tenant: tenant.clone(),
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
        .append_pair("scope", &st.cfg.scope)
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

    verify_admin_access_token(&st, &tx.tenant, &tok.access_token).await?;

    let sid = Uuid::new_v4();
    st.sessions.write().await.insert(
        sid,
        BffSession {
            tenant: tx.tenant,
            access_token: tok.access_token,
            refresh_token: tok.refresh_token,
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

    Ok((jar.remove(clear_tx).add(sid_cookie), Redirect::to("/")))
}

async fn bff_me(State(st): State<BffState>, jar: CookieJar) -> Response {
    let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let guard = st.sessions.read().await;
    match guard.get(&sid) {
        Some(sess) => Json(serde_json::json!({
            "authenticated": true,
            "tenant": sess.tenant,
        }))
        .into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn bff_logout(State(st): State<BffState>, jar: CookieJar) -> (CookieJar, StatusCode) {
    if let Some(sid) = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
        && let Some(sess) = st.sessions.write().await.remove(&sid)
        && let Some(rt) = sess.refresh_token
    {
        let revoke_url = format!(
            "{}/t/{}/oauth/revoke",
            st.cfg.rciam_internal_url.trim_end_matches('/'),
            sess.tenant
        );
        let _ = st.http.post(revoke_url).form(&[("token", rt)]).send().await;
    }

    let clear = Cookie::build((BFF_SID_COOKIE, ""))
        .path("/")
        .http_only(true)
        .build();
    (jar.remove(clear), StatusCode::NO_CONTENT)
}

async fn bff_api_proxy(
    State(st): State<BffState>,
    jar: CookieJar,
    Path(path): Path<String>,
    req: Request,
) -> Result<Response, (StatusCode, String)> {
    let sid = jar
        .get(BFF_SID_COOKIE)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
        .ok_or((StatusCode::UNAUTHORIZED, "not authenticated".into()))?;

    let sess = st
        .sessions
        .read()
        .await
        .get(&sid)
        .cloned()
        .ok_or((StatusCode::UNAUTHORIZED, "session expired".into()))?;

    let method = req.method().clone();
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_bytes = axum::body::to_bytes(req.into_body(), 1_048_576)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let target = format!(
        "{}/t/{}/admin/{}",
        st.cfg.rciam_internal_url.trim_end_matches('/'),
        sess.tenant,
        path.trim_start_matches('/')
    );

    let mut builder = st
        .http
        .request(method, target)
        .header(AUTHORIZATION, format!("Bearer {}", sess.access_token));
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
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

fn has_rciam_admin_scope(claims: &serde_json::Value) -> bool {
    let has_in_scope = claims
        .get("scope")
        .and_then(|v| v.as_str())
        .is_some_and(|s| {
            s.split_whitespace()
                .any(|sc| sc == "rciam:admin" || sc == "rciam:admin:global")
        });
    let has_in_scp = claims
        .get("scp")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|v| matches!(v.as_str(), Some("rciam:admin" | "rciam:admin:global")))
        });
    has_in_scope || has_in_scp
}

async fn verify_admin_access_token(
    st: &BffState,
    tenant: &str,
    access_token: &str,
) -> Result<(), (StatusCode, String)> {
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

    if !has_rciam_admin_scope(&claims) {
        return Err((
            StatusCode::FORBIDDEN,
            "access token is missing required scope 'rciam:admin'".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn has_rciam_admin_scope_checks_scope_claim() {
        assert!(has_rciam_admin_scope(&serde_json::json!({
            "scope": "openid profile rciam:admin"
        })));
        assert!(has_rciam_admin_scope(&serde_json::json!({
            "scp": ["openid", "rciam:admin"]
        })));
        assert!(!has_rciam_admin_scope(&serde_json::json!({
            "scope": "openid profile read:users"
        })));
        assert!(!has_rciam_admin_scope(&serde_json::json!({})));
    }

    #[test]
    fn pkce_pair_generates_valid_s256_challenge() {
        let (verifier, challenge) = generate_pkce_pair();
        assert_eq!(verifier.len(), 64);
        assert_eq!(challenge.len(), 43);
    }

    #[tokio::test]
    async fn bff_me_returns_unauthorized_without_cookie() {
        let state = BffState {
            cfg: BffConfig {
                bind_addr: "127.0.0.1:3000".parse().unwrap(),
                rciam_internal_url: "http://127.0.0.1:8080".into(),
                public_url: "http://localhost:3000".into(),
                client_id: "rciam-admin-bff".into(),
                client_secret: "secret".into(),
                scope: "openid profile email offline_access rciam:admin rciam:admin:global".into(),
                ui_dir: "ui".into(),
            },
            http: reqwest::Client::new(),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        };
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
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}
