use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rciam_application::audit::HmacPiiHasher;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    ActorRef, ActorType, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::tenant::ip_matches_cidr;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::repositories::{RateLimitDecision, RateLimitStore};

use crate::error::ErrorResponseBody;

const DEFAULT_MAX_KEYS: usize = 10_000;

/// Shared reverse-proxy CIDR allowlist injected into request extensions by the router.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(pub Arc<[String]>);

/// Infallible Axum extractor resolving the client IP via [`extract_trusted_client_ip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedClientIp(pub Option<IpAddr>);

impl<S> FromRequestParts<S> for TrustedClientIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer_addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        let trusted = parts
            .extensions
            .get::<TrustedProxies>()
            .map_or(&[][..], |tp| &tp.0);
        Ok(Self(extract_trusted_client_ip(
            &parts.headers,
            peer_addr,
            trusted,
        )))
    }
}

fn is_trusted_proxy_ip(ip: IpAddr, trusted_proxies: &[String]) -> bool {
    let canonical = ip.to_canonical();
    trusted_proxies.iter().any(|cidr| {
        ip_matches_cidr(ip, cidr).unwrap_or(false)
            || (canonical != ip && ip_matches_cidr(canonical, cidr).unwrap_or(false))
    })
}

fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip6) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(ip6).to_canonical());
    }
    trimmed
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| sa.ip().to_canonical())
}

fn extract_forwarded_for_ip(headers: &HeaderMap, trusted_proxies: &[String]) -> Option<IpAddr> {
    let mut entries = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let Ok(raw_header) = val.to_str() else {
            return None;
        };
        for part in raw_header.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                entries.push(trimmed);
            }
        }
    }
    if entries.is_empty() {
        return None;
    }

    let mut leftmost_trusted: Option<IpAddr> = None;
    for raw in entries.into_iter().rev() {
        let Some(ip) = parse_forwarded_ip(raw) else {
            // Stop walking further left past an invalid hop so client-controlled
            // leftward entries can never be selected.
            break;
        };
        if is_trusted_proxy_ip(ip, trusted_proxies) {
            leftmost_trusted = Some(ip);
        } else {
            return Some(ip);
        }
    }
    leftmost_trusted
}

fn extract_real_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_forwarded_ip)
}

/// Extracts the effective client IP address while defending against spoofed forwarding headers.
///
/// - `X-Forwarded-For` (walked right-to-left past trusted proxy hops) and `X-Real-Ip` are
///   consulted **only** when `peer_addr` is `Some(peer)` matching `trusted_proxies`, or when
///   `peer_addr` is `None` and `trusted_proxies` explicitly trusts `"0.0.0.0/0"` / `"::/0"`.
/// - When `peer_addr` is `Some(peer)` and not in `trusted_proxies`, forwarding headers are
///   ignored and `Some(peer.ip())` is returned.
/// - When `peer_addr` is `None` and `trusted_proxies` does not contain `"0.0.0.0/0"` / `"::/0"`,
///   returns `None`.
#[must_use]
pub fn extract_trusted_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[String],
) -> Option<IpAddr> {
    let trust_forwarded = match peer_addr {
        Some(peer) => is_trusted_proxy_ip(peer.ip(), trusted_proxies),
        None => trusted_proxies
            .iter()
            .any(|cidr| matches!(cidr.trim(), "0.0.0.0/0" | "::/0")),
    };

    if trust_forwarded {
        if let Some(ip) = extract_forwarded_for_ip(headers, trusted_proxies) {
            return Some(ip);
        }
        if let Some(ip) = extract_real_ip(headers) {
            return Some(ip);
        }
    }

    peer_addr.map(|peer| peer.ip().to_canonical())
}

/// Bounded in-memory fixed-window [`RateLimitStore`] used for single-node dev and as a
/// transient fallback when a distributed store (e.g., Valkey) errors.
#[derive(Clone)]
pub struct InMemoryRateLimitStore {
    buckets: Arc<RwLock<HashMap<String, (u32, Instant)>>>,
    max_keys: usize,
}

impl InMemoryRateLimitStore {
    #[must_use]
    pub fn new(max_keys: usize) -> Self {
        Self {
            buckets: Arc::new(RwLock::new(HashMap::new())),
            max_keys: max_keys.max(1),
        }
    }

    fn check_key(&self, key: &str, max_requests: u32, window: Duration) -> Result<u32, Duration> {
        let now = Instant::now();
        let mut map = self.buckets.write().unwrap_or_else(|e| e.into_inner());

        if let Some((count, window_start)) = map.get_mut(key) {
            let elapsed = now.saturating_duration_since(*window_start);
            if elapsed >= window {
                if max_requests == 0 {
                    return Err(window);
                }
                *count = 1;
                *window_start = now;
                return Ok(max_requests.saturating_sub(1));
            }
            if *count < max_requests {
                *count += 1;
                return Ok(max_requests.saturating_sub(*count));
            }
            return Err(window.saturating_sub(elapsed));
        }

        if max_requests == 0 {
            return Err(window);
        }

        if map.len() >= self.max_keys {
            map.retain(|_, (_, start)| now.saturating_duration_since(*start) < window);
            if map.len() >= self.max_keys
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        map.insert(key.to_owned(), (1, now));
        Ok(max_requests.saturating_sub(1))
    }
}

#[async_trait]
impl RateLimitStore for InMemoryRateLimitStore {
    async fn check_and_record(
        &self,
        tenant_scope: &str,
        bucket: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<RateLimitDecision, DomainError> {
        let composite = format!("{tenant_scope}:{bucket}:{key}");
        let window = Duration::from_secs(window_secs.max(1));
        match self.check_key(&composite, max_requests, window) {
            Ok(remaining) => Ok(RateLimitDecision {
                allowed: true,
                retry_after_secs: 0,
                remaining,
            }),
            Err(retry_after) => {
                let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
                Ok(RateLimitDecision {
                    allowed: false,
                    retry_after_secs: secs.max(1),
                    remaining: 0,
                })
            }
        }
    }
}

/// HTTP rate limiter backed by a pluggable distributed [`RateLimitStore`] with a bounded
/// in-memory fallback when the distributed backend encounters a transient error.
#[derive(Clone)]
pub struct RateLimiter {
    fallback: Arc<InMemoryRateLimitStore>,
    store: Arc<dyn RateLimitStore>,
    max_requests: u32,
    window: Duration,
    max_keys: usize,
    trusted_proxies: Arc<[String]>,
    audit: Option<Arc<dyn AuditPublisher>>,
    pii_hasher: Option<Arc<dyn PiiHasher>>,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("max_requests", &self.max_requests)
            .field("window", &self.window)
            .field("max_keys", &self.max_keys)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("has_audit", &self.audit.is_some())
            .field("has_pii_hasher", &self.pii_hasher.is_some())
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Creates a new fixed-window rate limiter bounded to 10,000 keys.
    #[must_use]
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self::with_max_keys(max_requests, window, DEFAULT_MAX_KEYS)
    }

    /// Creates a new fixed-window rate limiter with a custom key capacity.
    #[must_use]
    pub fn with_max_keys(max_requests: u32, window: Duration, max_keys: usize) -> Self {
        let bounded = max_keys.max(1);
        let fallback = Arc::new(InMemoryRateLimitStore::new(bounded));
        let store: Arc<dyn RateLimitStore> = fallback.clone();
        Self {
            fallback,
            store,
            max_requests,
            window,
            max_keys: bounded,
            trusted_proxies: Arc::from([]),
            audit: None,
            pii_hasher: None,
        }
    }

    /// Replaces the backing store with a distributed [`RateLimitStore`] (e.g., Valkey),
    /// keeping the bounded in-memory store as a transient error fallback.
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.store = store;
        self
    }

    /// Configures the allowlist of reverse-proxy CIDRs trusted to set `X-Forwarded-For` / `X-Real-Ip`.
    #[must_use]
    pub fn with_trusted_proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.trusted_proxies = proxies
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>()
            .into();
        self
    }

    /// Attaches an [`AuditPublisher`] and [`PiiHasher`] so blocked requests emit
    /// `RateLimit.Exceeded` audit events with an HMAC-hashed client IP.
    #[must_use]
    pub fn with_audit(
        mut self,
        audit: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
    ) -> Self {
        self.audit = Some(audit);
        self.pii_hasher = Some(pii_hasher);
        self
    }

    /// Checks and increments the counter for `key` using the local in-memory limiter.
    ///
    /// Returns `Ok(())` if the request is permitted, or `Err(retry_after)` with
    /// the remaining duration until the current window resets.
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        self.fallback
            .check_key(key, self.max_requests, self.window)
            .map(|_| ())
    }

    /// Checks and records a rate-limit hit against the configured [`RateLimitStore`],
    /// falling back to the local bounded in-memory store on transient store errors.
    pub async fn check_async(
        &self,
        tenant_scope: &str,
        bucket: &str,
        key: &str,
    ) -> Result<(), Duration> {
        let window_secs = self.window.as_secs().max(1);
        match self
            .store
            .check_and_record(tenant_scope, bucket, key, self.max_requests, window_secs)
            .await
        {
            Ok(decision) if decision.allowed => {
                metrics::counter!("rciam_rate_limit_decisions_total", "outcome" => "allowed")
                    .increment(1);
                Ok(())
            }
            Ok(decision) => {
                metrics::counter!("rciam_rate_limit_decisions_total", "outcome" => "limited")
                    .increment(1);
                Err(Duration::from_secs(decision.retry_after_secs.max(1)))
            }
            Err(err) => {
                metrics::counter!("rciam_rate_limit_decisions_total", "outcome" => "fallback")
                    .increment(1);
                if should_log_fallback() {
                    tracing::warn!(
                        error = %err,
                        "distributed rate limit store failed; falling back to per-node in-memory limiter (limits are now per-node and not shared across the cluster); further occurrences are suppressed for {}s",
                        FALLBACK_LOG_INTERVAL_SECS
                    );
                }
                let composite = format!("{tenant_scope}:{bucket}:{key}");
                self.fallback
                    .check_key(&composite, self.max_requests, self.window)
                    .map(|_| ())
            }
        }
    }
}

const FALLBACK_LOG_INTERVAL_SECS: u64 = 30;

/// Returns `true` at most once per [`FALLBACK_LOG_INTERVAL_SECS`] so a Valkey outage cannot
/// flood logs with one warning per request.
fn should_log_fallback() -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST.load(Ordering::Relaxed);
    now.saturating_sub(last) >= FALLBACK_LOG_INTERVAL_SECS
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Upper bounds keeping attacker-chosen paths from creating unbounded/oversized limiter keys.
const MAX_BUCKET_SEGMENTS: usize = 6;
const MAX_BUCKET_SEGMENT_LEN: usize = 32;
const MAX_BUCKET_LEN: usize = MAX_BUCKET_SEGMENTS * (MAX_BUCKET_SEGMENT_LEN + 1);

/// Normalizes a request path into a low-cardinality rate-limit bucket by stripping any
/// `/t/{tenant_slug}` prefix and collapsing UUID path segments to `:id`.
#[must_use]
pub fn normalize_rate_limit_bucket(path: &str) -> String {
    let without_tenant = match path.strip_prefix("/t/") {
        Some(rest) => match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        },
        None => path,
    };
    let mut normalized = String::with_capacity(without_tenant.len().min(MAX_BUCKET_LEN));
    for seg in without_tenant
        .split('/')
        .filter(|s| !s.is_empty())
        .take(MAX_BUCKET_SEGMENTS)
    {
        normalized.push('/');
        if uuid::Uuid::parse_str(seg).is_ok() {
            normalized.push_str(":id");
        } else {
            normalized.extend(seg.chars().take(MAX_BUCKET_SEGMENT_LEN));
        }
    }
    if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized
    }
}

fn extract_client_ip(req: &Request, trusted_proxies: &[String]) -> String {
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    extract_trusted_client_ip(req.headers(), peer_addr, trusted_proxies)
        .map_or_else(|| "local".to_owned(), |ip| ip.to_string())
}

fn extract_tenant_slug_from_path(path: &str) -> Option<String> {
    path.strip_prefix("/t/")
        .and_then(|rest| rest.split('/').next())
        .filter(|s| rciam_domain::values::web::TenantSlug::parse(*s).is_ok())
        .map(str::to_owned)
}

/// Axum middleware enforcing fixed-window rate limits per client IP and path prefix.
pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    let client_ip = extract_client_ip(&req, &limiter.trusted_proxies);
    let path_prefix = req.uri().path().to_owned();
    let tenant_slug = extract_tenant_slug_from_path(&path_prefix);
    let tenant_scope = tenant_slug.as_deref().unwrap_or("default");
    let bucket = normalize_rate_limit_bucket(&path_prefix);

    match limiter.check_async(tenant_scope, &bucket, &client_ip).await {
        Ok(()) => next.run(req).await,
        Err(retry_after) => {
            let audit = limiter
                .audit
                .as_ref()
                .or_else(|| req.extensions().get::<Arc<dyn AuditPublisher>>());
            if let Some(audit) = audit {
                let principal_hash = limiter
                    .pii_hasher
                    .as_ref()
                    .or_else(|| req.extensions().get::<Arc<dyn PiiHasher>>())
                    .map_or_else(
                        || HmacPiiHasher::ephemeral().hash_principal(&client_ip),
                        |hasher| hasher.hash_principal(&client_ip),
                    );
                let tenant = TenantRef::new(None, tenant_slug);
                audit.publish(AuditEventDraft::new(
                    AuditOutcome::Denied,
                    tenant,
                    Some(ActorRef::new(ActorType::System, principal_hash.clone())),
                    AuditDetails::RateLimitExceeded {
                        route_group: path_prefix,
                        principal_hash,
                    },
                ));
            }

            let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
            let retry_header = secs.max(1).to_string();
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(RETRY_AFTER, retry_header)],
                Json(ErrorResponseBody {
                    error: "too_many_requests".to_owned(),
                    error_description: Some("rate limit exceeded".to_owned()),
                }),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use axum::Router;
    use axum::body::Body;
    use axum::middleware;
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;

    fn test_app(limiter: RateLimiter) -> Router {
        Router::new()
            .route("/oauth/token", get(|| async { StatusCode::OK }))
            .route("/oauth/authorize", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                limiter,
                rate_limit_middleware,
            ))
    }

    #[test]
    fn extract_trusted_client_ip_ignores_spoofed_headers_when_peer_is_untrusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.2".parse().unwrap(),
        );
        headers.insert("x-real-ip", "198.51.100.1".parse().unwrap());

        // Untrusted peer -> spoofed X-Forwarded-For and X-Real-Ip are completely ignored.
        let untrusted_peer = SocketAddr::from(([192, 0, 2, 55], 44321));
        assert_eq!(
            extract_trusted_client_ip(&headers, Some(untrusted_peer), &["10.0.0.0/8".into()]),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)))
        );

        // No peer (in-process oneshot without ConnectInfo) and default empty trusted_proxies -> None.
        assert_eq!(extract_trusted_client_ip(&headers, None, &[]), None);
    }

    #[test]
    fn extract_trusted_client_ip_walks_right_to_left_when_peer_matches_trusted_proxies() {
        let mut headers = HeaderMap::new();
        // Client spoofed `1.2.3.4`, real client is `203.0.113.10`, hopped via trusted `10.0.0.1` -> `10.0.0.2`.
        headers.insert(
            "x-forwarded-for",
            "1.2.3.4, 203.0.113.10, 10.0.0.1".parse().unwrap(),
        );

        let trusted_peer = SocketAddr::from(([10, 0, 0, 2], 8080));
        let trusted = vec!["10.0.0.0/8".to_owned(), "fd00::/8".to_owned()];
        assert_eq!(
            extract_trusted_client_ip(&headers, Some(trusted_peer), &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
        );

        // When all hops are trusted, returns the leftmost valid IP.
        let mut all_trusted = HeaderMap::new();
        all_trusted.insert("x-forwarded-for", "10.1.2.3, 10.0.0.1".parse().unwrap());
        assert_eq!(
            extract_trusted_client_ip(&all_trusted, Some(trusted_peer), &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
        );

        // Falls back to X-Real-Ip when X-Forwarded-For is absent and peer is trusted.
        let mut real_ip_only = HeaderMap::new();
        real_ip_only.insert("x-real-ip", "198.51.100.88".parse().unwrap());
        assert_eq!(
            extract_trusted_client_ip(&real_ip_only, Some(trusted_peer), &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)))
        );
    }

    #[tokio::test]
    async fn rate_limit_ignores_spoofed_xff_rotation_from_untrusted_peer() {
        let limiter =
            RateLimiter::new(1, Duration::from_secs(30)).with_trusted_proxies(["10.0.0.0/8"]);
        let app = test_app(limiter);
        let attacker_peer = ConnectInfo(SocketAddr::from(([198, 51, 100, 42], 50000)));

        let req1 = Request::builder()
            .uri("/oauth/token")
            .header("x-forwarded-for", "203.0.113.1")
            .extension(attacker_peer)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req1).await.unwrap().status(),
            StatusCode::OK
        );

        // Rotating X-Forwarded-For from the same untrusted TCP peer must still hit 429!
        let req2 = Request::builder()
            .uri("/oauth/token")
            .header("x-forwarded-for", "203.0.113.2")
            .extension(attacker_peer)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(req2).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn rate_limit_returns_429_with_retry_after_when_exceeded() {
        let limiter =
            RateLimiter::new(2, Duration::from_secs(30)).with_trusted_proxies(["10.0.0.0/8"]);
        let app = test_app(limiter);
        let proxy_peer = ConnectInfo(SocketAddr::from(([10, 0, 0, 2], 443)));

        for _ in 0..2 {
            let req = Request::builder()
                .uri("/oauth/token")
                .header("x-forwarded-for", "203.0.113.10, 10.0.0.1")
                .extension(proxy_peer)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        // Third request from same real client IP + path should be rate-limited.
        let blocked_req = Request::builder()
            .uri("/oauth/token")
            .header("x-forwarded-for", "1.1.1.1, 203.0.113.10, 10.0.0.1")
            .extension(proxy_peer)
            .body(Body::empty())
            .unwrap();
        let blocked_res = app.clone().oneshot(blocked_req).await.unwrap();
        assert_eq!(blocked_res.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after = blocked_res
            .headers()
            .get(RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((1..=30).contains(&retry_after));

        // Different path prefix should still be allowed.
        let other_path_req = Request::builder()
            .uri("/oauth/authorize")
            .header("x-forwarded-for", "203.0.113.10")
            .extension(proxy_peer)
            .body(Body::empty())
            .unwrap();
        let other_path_res = app.oneshot(other_path_req).await.unwrap();
        assert_eq!(other_path_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rate_limit_falls_back_to_connect_info_and_local() {
        let limiter = RateLimiter::new(1, Duration::from_secs(30));
        let app = test_app(limiter);

        // Request with ConnectInfo extension.
        let mut req_ci = Request::builder()
            .uri("/oauth/token")
            .body(Body::empty())
            .unwrap();
        req_ci.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            12345,
        )));
        assert_eq!(
            app.clone().oneshot(req_ci).await.unwrap().status(),
            StatusCode::OK
        );

        // Second request with same ConnectInfo IP should be blocked.
        let mut req_ci2 = Request::builder()
            .uri("/oauth/token")
            .body(Body::empty())
            .unwrap();
        req_ci2.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            54321,
        )));
        assert_eq!(
            app.clone().oneshot(req_ci2).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // Request without ConnectInfo buckets under "local" (ignoring untrusted XFF).
        let req_local = Request::builder()
            .uri("/oauth/token")
            .header("x-forwarded-for", "198.51.100.42")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(req_local).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[test]
    fn rate_limiter_resets_after_window_and_bounds_keys() {
        let limiter = RateLimiter::with_max_keys(1, Duration::from_millis(20), 3);

        assert!(limiter.check("k1").is_ok());
        assert!(limiter.check("k1").is_err());

        std::thread::sleep(Duration::from_millis(25));
        assert!(limiter.check("k1").is_ok());

        // Fill up to max_keys = 3 and insert a 4th key; map length must stay <= 3.
        assert!(limiter.check("k2").is_ok());
        assert!(limiter.check("k3").is_ok());
        assert!(limiter.check("k4").is_ok());

        let len = limiter.fallback.buckets.read().unwrap().len();
        assert!(len <= 3);
    }

    #[test]
    fn rate_limiter_default_max_keys_is_10000() {
        let limiter = RateLimiter::new(5, Duration::from_secs(60));
        for i in 0..10_050 {
            assert!(limiter.check(&format!("ip-{i}:/oauth/token")).is_ok());
        }
        let len = limiter.fallback.buckets.read().unwrap().len();
        assert_eq!(len, 10_000);
    }

    #[tokio::test]
    async fn rate_limit_emits_audit_event_with_hashed_ip_when_configured() {
        use rciam_application::audit::AsyncAuditPublisher;

        let hasher: Arc<dyn PiiHasher> = Arc::new(HmacPiiHasher::new(b"test-rate-limit-key"));
        let (publisher, mut rx) = AsyncAuditPublisher::new(16, hasher.clone());
        let publisher: Arc<dyn AuditPublisher> = Arc::new(publisher);

        let limiter = RateLimiter::new(1, Duration::from_secs(30)).with_audit(publisher, hasher);
        let app = Router::new()
            .route("/t/acme/oauth/token", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                limiter,
                rate_limit_middleware,
            ));

        let peer = ConnectInfo(SocketAddr::from(([198, 51, 100, 77], 54321)));
        let req1 = Request::builder()
            .uri("/t/acme/oauth/token")
            .extension(peer)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req1).await.unwrap().status(),
            StatusCode::OK
        );
        assert!(rx.try_recv().is_err());

        let req2 = Request::builder()
            .uri("/t/acme/oauth/token")
            .extension(peer)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(req2).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        let event = rx.recv().await.unwrap();
        assert_eq!(
            event.event_type,
            rciam_domain::models::audit::AuditEventType::RateLimitExceeded
        );
        assert_eq!(event.outcome, AuditOutcome::Denied);
        assert_eq!(event.tenant.tenant_slug.as_deref(), Some("acme"));
        let json = serde_json::to_string(&event).unwrap();
        assert!(!json.contains("198.51.100.77"));
        assert!(matches!(
            &event.details,
            AuditDetails::RateLimitExceeded {
                route_group,
                principal_hash,
            } if route_group == "/t/acme/oauth/token" && principal_hash.starts_with("hmac-sha256:")
        ));
    }

    #[test]
    fn extract_tenant_slug_rejects_invalid_slugs() {
        assert_eq!(
            extract_tenant_slug_from_path("/t/acme/oauth/token").as_deref(),
            Some("acme")
        );
        assert_eq!(extract_tenant_slug_from_path("/t/ACME/oauth/token"), None);
        assert_eq!(extract_tenant_slug_from_path("/t/a_b/x"), None);
        let long = format!("/t/{}/x", "a".repeat(200));
        assert_eq!(extract_tenant_slug_from_path(&long), None);
    }

    #[test]
    fn normalize_rate_limit_bucket_bounds_segments_and_length() {
        let path = format!("/{}", vec!["x".repeat(500); 20].join("/"));
        let bucket = normalize_rate_limit_bucket(&path);
        assert!(bucket.len() <= MAX_BUCKET_LEN);
        assert_eq!(bucket.matches('/').count(), MAX_BUCKET_SEGMENTS);
    }

    #[test]
    fn normalize_rate_limit_bucket_strips_tenant_and_collapses_uuids() {
        assert_eq!(
            normalize_rate_limit_bucket(
                "/t/acme/auth/flow/550e8400-e29b-41d4-a716-446655440000/step"
            ),
            "/auth/flow/:id/step"
        );
        assert_eq!(normalize_rate_limit_bucket("/oauth/token"), "/oauth/token");
        assert_eq!(normalize_rate_limit_bucket("/t/dev"), "/");
    }

    #[tokio::test]
    async fn rate_limiter_delegates_to_custom_store_and_falls_back_on_error() {
        struct CountingStore {
            fail: bool,
            calls: std::sync::atomic::AtomicUsize,
        }

        #[async_trait]
        impl RateLimitStore for CountingStore {
            async fn check_and_record(
                &self,
                _tenant_scope: &str,
                _bucket: &str,
                _key: &str,
                _max_requests: u32,
                _window_secs: u64,
            ) -> Result<RateLimitDecision, DomainError> {
                let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if self.fail {
                    return Err(DomainError::Internal("valkey down".into()));
                }
                Ok(RateLimitDecision {
                    allowed: n == 1,
                    retry_after_secs: if n == 1 { 0 } else { 42 },
                    remaining: 0,
                })
            }
        }

        let store = Arc::new(CountingStore {
            fail: false,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let limiter = RateLimiter::new(10, Duration::from_secs(60)).with_store(store.clone());
        assert!(
            limiter
                .check_async("acme", "/oauth/token", "1.2.3.4")
                .await
                .is_ok()
        );
        assert_eq!(
            limiter.check_async("acme", "/oauth/token", "1.2.3.4").await,
            Err(Duration::from_secs(42))
        );
        assert_eq!(store.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // When the distributed store errors, falls back cleanly to local in-memory limiting.
        let failing = Arc::new(CountingStore {
            fail: true,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let fb_limiter = RateLimiter::new(1, Duration::from_secs(30)).with_store(failing);
        assert!(
            fb_limiter
                .check_async("acme", "/auth/login", "5.6.7.8")
                .await
                .is_ok()
        );
        assert!(
            fb_limiter
                .check_async("acme", "/auth/login", "5.6.7.8")
                .await
                .is_err()
        );
    }
}
