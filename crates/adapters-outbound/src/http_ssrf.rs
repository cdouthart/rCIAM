//! Shared SSRF-safe outbound HTTP client with DNS IP validation, per-request IP pinning,
//! redirect rejection, and bounded streaming response reads (`SEC-02`).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use reqwest::{Certificate, Client, Method, StatusCode};
use url::{Host, Url};

use rciam_domain::error::DomainError;

/// Default maximum outbound HTTP response body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default outbound HTTP request timeout (10 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// SSRF validation and transport policy for an outbound HTTP request.
#[derive(Debug, Clone)]
pub struct SsrfPolicy {
    /// Allow `http://` for any permitted host (`false` in production; `https://` required).
    pub allow_http: bool,
    /// Allow loopback targets (`127.0.0.0/8`, `::1`, `localhost`).
    /// When `true` and `allow_http` is `false`, `http://` is permitted ONLY for loopback targets.
    pub allow_localhost: bool,
    /// Reject HTTP `3xx` redirect responses (`Policy::none()` is always enforced at the transport).
    pub reject_redirects: bool,
    /// End-to-end request timeout.
    pub timeout: Duration,
    /// Maximum response body size in bytes (enforced both via `Content-Length` and streaming chunks).
    pub max_body_bytes: usize,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl SsrfPolicy {
    /// Strict production policy: HTTPS-only, public IPs only, no redirects, 10s timeout, 1 MiB cap.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_http: false,
            allow_localhost: false,
            reject_redirects: true,
            timeout: DEFAULT_TIMEOUT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    #[must_use]
    pub const fn with_allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    #[must_use]
    pub const fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    #[must_use]
    pub const fn with_reject_redirects(mut self, reject: bool) -> Self {
        self.reject_redirects = reject;
        self
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }
}

/// Errors produced by SSRF validation or bounded outbound HTTP execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfHttpError {
    InvalidUrl(String),
    DisallowedScheme(String),
    BlockedHost(String),
    DnsResolutionFailed(String),
    RedirectRejected(u16),
    BodyTooLarge { limit: usize, actual: Option<usize> },
    RequestFailed(String),
    ClientBuildFailed(String),
}

impl fmt::Display for SsrfHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid outbound URL: {msg}"),
            Self::DisallowedScheme(scheme) => {
                write!(f, "disallowed URL scheme '{scheme}' (https required)")
            }
            Self::BlockedHost(msg) => write!(f, "outbound target blocked by SSRF policy: {msg}"),
            Self::DnsResolutionFailed(msg) => write!(f, "DNS resolution failed: {msg}"),
            Self::RedirectRejected(status) => {
                write!(f, "outbound HTTP redirect (status {status}) rejected")
            }
            Self::BodyTooLarge { limit, actual } => match actual {
                Some(n) => write!(
                    f,
                    "response body size {n} bytes exceeds maximum of {limit} bytes"
                ),
                None => write!(f, "response body exceeds maximum of {limit} bytes"),
            },
            Self::RequestFailed(msg) => write!(f, "outbound HTTP request failed: {msg}"),
            Self::ClientBuildFailed(msg) => write!(f, "failed building HTTP client: {msg}"),
        }
    }
}

impl std::error::Error for SsrfHttpError {}

impl From<SsrfHttpError> for DomainError {
    fn from(err: SsrfHttpError) -> Self {
        match err {
            SsrfHttpError::InvalidUrl(_)
            | SsrfHttpError::DisallowedScheme(_)
            | SsrfHttpError::BlockedHost(_) => Self::Validation(err.to_string()),
            _ => Self::Internal(err.to_string()),
        }
    }
}

/// Request body payload for [`SsrfHttpRequest`].
#[derive(Debug, Clone, Default)]
pub enum SsrfRequestBody {
    #[default]
    Empty,
    Bytes(Vec<u8>),
    Json(serde_json::Value),
    Form(Vec<(String, String)>),
}

/// Outbound HTTP request specification executed through [`SsrfHttpClient`].
#[derive(Debug, Clone)]
pub struct SsrfHttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: SsrfRequestBody,
}

impl SsrfHttpRequest {
    #[must_use]
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: SsrfRequestBody::Empty,
        }
    }

    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    #[must_use]
    pub fn post_bytes(url: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self::new(Method::POST, url).body(SsrfRequestBody::Bytes(bytes))
    }

    #[must_use]
    pub fn post_json(url: impl Into<String>, json: serde_json::Value) -> Self {
        Self::new(Method::POST, url).body(SsrfRequestBody::Json(json))
    }

    #[must_use]
    pub fn post_form(url: impl Into<String>, form: Vec<(String, String)>) -> Self {
        Self::new(Method::POST, url).body(SsrfRequestBody::Form(form))
    }

    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    #[must_use]
    pub fn basic_auth(self, username: &str, password: Option<&str>) -> Self {
        let credentials = match password {
            Some(p) => format!("{username}:{p}"),
            None => format!("{username}:"),
        };
        let encoded = STANDARD.encode(credentials.as_bytes());
        self.header("Authorization", format!("Basic {encoded}"))
    }

    #[must_use]
    pub fn bearer_auth(self, token: &str) -> Self {
        self.header("Authorization", format!("Bearer {token}"))
    }

    #[must_use]
    pub fn body(mut self, body: SsrfRequestBody) -> Self {
        self.body = body;
        self
    }
}

/// Bounded response returned by [`SsrfHttpClient::send`].
#[derive(Debug, Clone)]
pub struct SsrfHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Returns `true` if `ip` belongs to any non-public / special-purpose range:
/// loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), RFC 1918 private,
/// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`),
/// documentation/benchmark (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `198.18.0.0/15`,
/// `2001:db8::/32`), multicast, broadcast/reserved (`240.0.0.0/4`), unique-local (`fc00::/7`),
/// or IPv4-mapped/IPv4-compatible IPv6 wrapping any non-public IPv4.
#[must_use]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _d] = v4.octets();
            v4.is_loopback()
                || a == 0 // 0.0.0.0/8 ("this network" / unspecified)
                || v4.is_private() // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local() // 169.254.0.0/16 (cloud metadata)
                || (a == 100 && (b & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
                || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
                || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
                || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
                || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
                || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking
                || v4.is_multicast() // 224.0.0.0/4
                || v4.is_broadcast() // 255.255.255.255
                || a >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local() // fc00::/7
                || v6.is_unicast_link_local() // fe80::/10
                || v6.is_multicast()
            {
                return true;
            }
            let seg = v6.segments();
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                // 2001:db8::/32 documentation
                return true;
            }
            // IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96; :: and ::1 already checked)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && (seg[5] == 0xffff || seg[5] == 0)
            {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_non_public_ip(IpAddr::V4(v4));
            }
            false
        }
    }
}

/// Returns `true` when `ip` is permitted under `allow_localhost`.
#[must_use]
pub fn is_ip_allowed(ip: IpAddr, allow_localhost: bool) -> bool {
    if allow_localhost && ip.is_loopback() {
        return true;
    }
    !is_non_public_ip(ip)
}

fn is_disallowed_internal_hostname(domain: &str, allow_localhost: bool) -> bool {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if !allow_localhost && (lower == "localhost" || lower.ends_with(".localhost")) {
        return true;
    }
    lower.ends_with(".local") || lower.ends_with(".internal")
}

/// Parses and validates a target URL, returning either an IP literal or DNS-pinned socket addresses.
#[derive(Debug, Clone)]
pub enum ValidatedTarget {
    LiteralIp(SocketAddr),
    PinnedDomain {
        host: String,
        addrs: Vec<SocketAddr>,
    },
}

/// Parses `raw_url`, checks scheme and userinfo, resolves hostnames via Tokio DNS,
/// and validates every resolved IP against `policy`.
pub async fn validate_and_resolve_url(
    raw_url: &str,
    policy: &SsrfPolicy,
) -> Result<(Url, ValidatedTarget), SsrfHttpError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| SsrfHttpError::InvalidUrl(format!("failed to parse URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SsrfHttpError::InvalidUrl(
            "URL must not contain userinfo credentials".into(),
        ));
    }

    let is_http = match parsed.scheme() {
        "https" => false,
        "http" => {
            if !policy.allow_http && !policy.allow_localhost {
                return Err(SsrfHttpError::DisallowedScheme("http".into()));
            }
            true
        }
        other => return Err(SsrfHttpError::DisallowedScheme(other.to_owned())),
    };

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| SsrfHttpError::InvalidUrl("URL has no default port for scheme".into()))?;

    let host = parsed
        .host()
        .ok_or_else(|| SsrfHttpError::InvalidUrl("URL is missing a host".into()))?;

    match host {
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            if !is_ip_allowed(ip, policy.allow_localhost) {
                return Err(SsrfHttpError::BlockedHost(format!("non-public IP {ip}")));
            }
            if is_http && !policy.allow_http && !ip.is_loopback() {
                return Err(SsrfHttpError::DisallowedScheme("http".into()));
            }
            Ok((
                parsed,
                ValidatedTarget::LiteralIp(SocketAddr::new(ip, port)),
            ))
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            if !is_ip_allowed(ip, policy.allow_localhost) {
                return Err(SsrfHttpError::BlockedHost(format!("non-public IP {ip}")));
            }
            if is_http && !policy.allow_http && !ip.is_loopback() {
                return Err(SsrfHttpError::DisallowedScheme("http".into()));
            }
            Ok((
                parsed,
                ValidatedTarget::LiteralIp(SocketAddr::new(ip, port)),
            ))
        }
        Host::Domain(domain) => {
            if is_disallowed_internal_hostname(domain, policy.allow_localhost) {
                return Err(SsrfHttpError::BlockedHost(format!(
                    "internal hostname '{domain}'"
                )));
            }
            let domain_owned = domain.to_owned();
            if let Ok(ip) = domain_owned.trim_end_matches('.').parse::<IpAddr>() {
                if !is_ip_allowed(ip, policy.allow_localhost) {
                    return Err(SsrfHttpError::BlockedHost(format!("non-public IP {ip}")));
                }
                if is_http && !policy.allow_http && !ip.is_loopback() {
                    return Err(SsrfHttpError::DisallowedScheme("http".into()));
                }
                return Ok((
                    parsed,
                    ValidatedTarget::LiteralIp(SocketAddr::new(ip, port)),
                ));
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((domain_owned.as_str(), port))
                .await
                .map_err(|e| {
                    SsrfHttpError::DnsResolutionFailed(format!(
                        "failed resolving '{domain_owned}': {e}"
                    ))
                })?
                .collect();

            if resolved.is_empty() {
                return Err(SsrfHttpError::DnsResolutionFailed(format!(
                    "hostname '{domain_owned}' resolved to no addresses"
                )));
            }

            for addr in &resolved {
                let ip = addr.ip();
                if !is_ip_allowed(ip, policy.allow_localhost) {
                    return Err(SsrfHttpError::BlockedHost(format!(
                        "host '{domain_owned}' resolved to non-public IP {ip}"
                    )));
                }
                if is_http && !policy.allow_http && !ip.is_loopback() {
                    return Err(SsrfHttpError::DisallowedScheme("http".into()));
                }
            }

            Ok((
                parsed,
                ValidatedTarget::PinnedDomain {
                    host: domain_owned,
                    addrs: resolved,
                },
            ))
        }
    }
}

/// Streams a `reqwest::Response` chunk-by-chunk, aborting immediately if `Content-Length`
/// or accumulated bytes exceed `max_body_bytes`.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_body_bytes: usize,
) -> Result<Vec<u8>, SsrfHttpError> {
    if let Some(len) = resp.content_length()
        && len > max_body_bytes as u64
    {
        return Err(SsrfHttpError::BodyTooLarge {
            limit: max_body_bytes,
            actual: usize::try_from(len).ok(),
        });
    }

    let initial_cap = resp
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(0)
        .min(max_body_bytes)
        .min(65_536);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SsrfHttpError::RequestFailed(format!("failed reading response chunk: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_body_bytes {
            return Err(SsrfHttpError::BodyTooLarge {
                limit: max_body_bytes,
                actual: None,
            });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(source) = current {
        parts.push(source.to_string());
        current = source.source();
    }
    parts.join(": ")
}

/// Reusable SSRF-safe outbound HTTP executor.
#[derive(Clone)]
pub struct SsrfHttpClient {
    literal_client: Client,
    extra_root_certs: Vec<Certificate>,
}

impl Default for SsrfHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Environment variable naming a PEM bundle of *additional* trusted root CAs for outbound
/// SSRF-guarded traffic (federation, HIBP, webhooks). Intended only for private PKI and the
/// OIDF conformance harness; unset in normal deployments. The generic `SSL_CERT_FILE` variable
/// is intentionally **not** honored so ambient host configuration cannot widen trust.
pub const EXTRA_CA_FILE_ENV: &str = "RCIAM_HTTP_EXTRA_CA_FILE";

/// Validates `RCIAM_HTTP_EXTRA_CA_FILE` (when set) so startup can abort on a bad bundle.
///
/// # Errors
/// Returns a description when the file is unreadable, unparsable, or contains no certificates.
pub fn validate_extra_ca_config() -> Result<(), String> {
    load_extra_ca_certs().map(|_| ())
}

fn load_extra_ca_certs() -> Result<Vec<Certificate>, String> {
    let Ok(path) = std::env::var(EXTRA_CA_FILE_ENV) else {
        return Ok(Vec::new());
    };
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = std::fs::read(trimmed)
        .map_err(|e| format!("cannot read {EXTRA_CA_FILE_ENV}={trimmed}: {e}"))?;
    let certs = Certificate::from_pem_bundle(&bytes)
        .map_err(|e| format!("cannot parse PEM bundle {EXTRA_CA_FILE_ENV}={trimmed}: {e}"))?;
    if certs.is_empty() {
        return Err(format!(
            "{EXTRA_CA_FILE_ENV}={trimmed} contains no certificates"
        ));
    }
    tracing::warn!(
        path = trimmed,
        count = certs.len(),
        "SsrfHttpClient trusting additional root CAs from {EXTRA_CA_FILE_ENV}"
    );
    Ok(certs)
}

impl SsrfHttpClient {
    #[must_use]
    pub fn new() -> Self {
        // `new()` is infallible; an unusable bundle falls back to the default root store (strictly
        // less trust) and is logged. Binaries should call [`validate_extra_ca_config`] at
        // startup to fail fast instead.
        match load_extra_ca_certs() {
            Ok(certs) => Self::with_extra_root_certs(certs),
            Err(msg) => {
                tracing::error!(error = %msg, "invalid outbound HTTP CA configuration; using default roots only");
                Self::with_extra_root_certs(Vec::new())
            }
        }
    }

    /// Creates an [`SsrfHttpClient`] trusting the supplied additional PEM/DER root certificates
    /// on top of the default system/WebPKI root store.
    #[must_use]
    pub fn with_extra_root_certs(extra_root_certs: Vec<Certificate>) -> Self {
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .pool_max_idle_per_host(32);
        for cert in &extra_root_certs {
            builder = builder.add_root_certificate(cert.clone());
        }
        let literal_client = builder.build().unwrap_or_else(|_| Client::new());
        Self {
            literal_client,
            extra_root_certs,
        }
    }

    /// Executes `req` under `policy`, validating URLs, pinning resolved IPs on a per-request
    /// `Policy::none()` client (eliminating DNS rebinding TOCTOU), rejecting redirects, and
    /// enforcing a streaming response body byte cap.
    pub async fn send(
        &self,
        req: SsrfHttpRequest,
        policy: &SsrfPolicy,
    ) -> Result<SsrfHttpResponse, SsrfHttpError> {
        let (parsed_url, target) = validate_and_resolve_url(&req.url, policy).await?;

        let client = match target {
            ValidatedTarget::LiteralIp(_) => self.literal_client.clone(),
            ValidatedTarget::PinnedDomain { host, addrs } => {
                let mut builder = Client::builder()
                    .redirect(Policy::none())
                    .connect_timeout(Duration::from_secs(2).min(policy.timeout))
                    .timeout(policy.timeout)
                    .resolve_to_addrs(&host, &addrs);
                for cert in &self.extra_root_certs {
                    builder = builder.add_root_certificate(cert.clone());
                }
                builder
                    .build()
                    .map_err(|e| SsrfHttpError::ClientBuildFailed(e.to_string()))?
            }
        };

        let mut builder = client
            .request(req.method, parsed_url)
            .timeout(policy.timeout);
        for (name, value) in req.headers {
            builder = builder.header(name, value);
        }
        match req.body {
            SsrfRequestBody::Empty => {}
            SsrfRequestBody::Bytes(bytes) => {
                builder = builder.body(bytes);
            }
            SsrfRequestBody::Json(json) => {
                builder = builder.json(&json);
            }
            SsrfRequestBody::Form(form) => {
                builder = builder.form(&form);
            }
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| SsrfHttpError::RequestFailed(format_reqwest_error(&e)))?;

        let status = resp.status();
        if policy.reject_redirects && status.is_redirection() {
            return Err(SsrfHttpError::RedirectRejected(status.as_u16()));
        }

        let headers = resp.headers().clone();
        let body = read_bounded_body(resp, policy.max_body_bytes).await?;

        Ok(SsrfHttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn rejects_non_public_ipv4_ipv6_and_ipv4_mapped_addresses() {
        let non_public = [
            "0.0.0.0",
            "0.10.20.30",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.0.1.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.10",
            "203.0.113.42",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "::10.0.0.1",
        ];

        for addr_str in non_public {
            let ip: IpAddr = addr_str.parse().unwrap();
            assert!(is_non_public_ip(ip), "expected {ip} to be non-public");
            assert!(
                !is_ip_allowed(ip, false),
                "expected {ip} to be disallowed when allow_localhost=false"
            );
        }

        // Loopback is allowed only when allow_localhost=true; metadata/RFC1918 stay blocked.
        assert!(is_ip_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), true));
        assert!(is_ip_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST), true));
        assert!(!is_ip_allowed("169.254.169.254".parse().unwrap(), true));
        assert!(!is_ip_allowed("10.0.0.1".parse().unwrap(), true));
        assert!(!is_ip_allowed("100.64.0.1".parse().unwrap(), true));
        assert!(!is_ip_allowed(
            "::ffff:169.254.169.254".parse().unwrap(),
            true
        ));

        // Public IPv4 and IPv6 addresses are allowed.
        assert!(!is_non_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_non_public_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_non_public_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_non_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn validate_url_rejects_schemes_userinfo_and_non_public_targets() {
        let strict = SsrfPolicy::strict();

        for bad in [
            "http://93.184.216.34/path",
            "ftp://93.184.216.34/path",
            "https://user:pass@93.184.216.34/path",
            "https://127.0.0.1/meta",
            "https://localhost/meta",
            "https://[::1]/meta",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:169.254.169.254]/latest/meta-data",
            "https://10.0.0.5/internal",
            "https://100.64.1.1/cgnat",
            "https://service.internal/hook",
            "https://printer.local/api",
        ] {
            assert!(
                validate_and_resolve_url(bad, &strict).await.is_err(),
                "expected strict SSRF policy to reject {bad}"
            );
        }

        // Localhost policy permits http://127.0.0.1 and http://[::1], still blocks http://93.184.216.34 and metadata.
        let local_only = SsrfPolicy::strict().with_allow_localhost(true);
        assert!(
            validate_and_resolve_url("http://127.0.0.1:8080/hook", &local_only)
                .await
                .is_ok()
        );
        assert!(
            validate_and_resolve_url("http://[::1]:8080/hook", &local_only)
                .await
                .is_ok()
        );
        assert!(
            validate_and_resolve_url("http://93.184.216.34/hook", &local_only)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://169.254.169.254/latest/meta-data", &local_only)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_http_302_redirect_without_following() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = target_listener.accept().await {
                let _ = hit_tx.send(()).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirect_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = SsrfHttpClient::new();
        let policy = SsrfPolicy::strict().with_allow_localhost(true);
        let err = client
            .send(
                SsrfHttpRequest::get(format!("http://{redirect_addr}/start")),
                &policy,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SsrfHttpError::RedirectRejected(302)));
        assert!(hit_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn enforces_streaming_body_byte_cap_on_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                // Send two 64-byte chunks (total 128 bytes > 100 byte limit) without Content-Length.
                let chunk = "a".repeat(64);
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                let _ = sock.write_all(frame.as_bytes()).await;
                let _ = sock.write_all(frame.as_bytes()).await;
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });

        let client = SsrfHttpClient::new();
        let policy = SsrfPolicy::strict()
            .with_allow_localhost(true)
            .with_max_body_bytes(100);
        let err = client
            .send(
                SsrfHttpRequest::get(format!("http://{addr}/stream")),
                &policy,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SsrfHttpError::BodyTooLarge { limit: 100, .. }
        ));
    }

    #[test]
    fn loads_extra_root_certificates_from_pem_bundle() {
        let signer = crate::federation::xmldsig::test_support::TestSamlSigner::generate_p256();
        let certs = Certificate::from_pem_bundle(signer.cert_pem().as_bytes()).unwrap();
        assert_eq!(certs.len(), 1);
        let client = SsrfHttpClient::with_extra_root_certs(certs);
        assert_eq!(client.extra_root_certs.len(), 1);
    }
}
