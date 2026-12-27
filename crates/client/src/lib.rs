use std::fmt;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Client, Method};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

/// Structured error returned by [`RciamClient`] raw requests.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("rCIAM returned HTTP {status}: {body}")]
    Http { status: u16, body: String },

    #[error("request to rCIAM failed: {0}")]
    Transport(String),

    #[error("{0}")]
    Validation(String),

    #[error("failed to parse rCIAM JSON response: {0}")]
    Parse(String),
}

/// Raw HTTP response returned by [`RciamClient::request_raw`].
#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub status_text: String,
    pub content_type: Option<String>,
    pub body: String,
}

/// Per-request auth credentials forwarded verbatim to rCIAM.
///
/// Only `Authorization: Bearer <token>` is forwarded; DPoP proofs are intentionally
/// not passed through verbatim because RFC 9449 binds `htm`/`htu` to the downstream URL.
#[derive(Debug, Clone, Default)]
pub struct ForwardedAuth {
    /// Full `Authorization` header value (e.g. `Bearer <jwt>`).
    pub authorization: Option<String>,
}

/// Validates a path slug (`tenant_slug`, contract `slug`, auth-flow `slug`).
///
/// Rejects path traversal (`..`), separators (`/`, `\`), query/fragment delimiters
/// (`?`, `#`), percent-encoding (`%`), and whitespace.
pub fn validate_slug<'a>(label: &str, value: &'a str) -> Result<&'a str, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("invalid {label}: must not be empty"));
    }
    if trimmed.len() > 128 {
        return Err(format!("invalid {label}: exceeds 128 characters"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid {label} '{trimmed}': only ASCII alphanumeric, '-', and '_' are allowed"
        ));
    }
    Ok(trimmed)
}

/// Validates a `client_id` path parameter.
///
/// Rejects empty or overly long values, `.` / `..` segments, `..` substrings, path separators
/// (`/`, `\`), query/fragment delimiters (`?`, `#`), percent-encoding (`%`), whitespace, and
/// control characters. Allows ASCII alphanumeric characters plus `-`, `_`, `.`, `:`, `@`, and `+`.
pub fn validate_client_id<'a>(label: &str, value: &'a str) -> Result<&'a str, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("invalid {label}: must not be empty"));
    }
    if trimmed.len() > 2048 {
        return Err(format!("invalid {label}: exceeds 2048 characters"));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(format!(
            "invalid {label} '{trimmed}': must not contain '..'"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@' | b'+'))
    {
        return Err(format!(
            "invalid {label} '{trimmed}': only ASCII alphanumeric, '-', '_', '.', ':', '@', and '+' are allowed"
        ));
    }
    Ok(trimmed)
}

/// Validates that an rCIAM base URL uses `http://` or `https://`, includes a host,
/// and does not embed credentials, a query string, or a fragment.
pub fn validate_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid rCIAM URL '{raw}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid rCIAM URL '{raw}': scheme must be http or https"
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid rCIAM URL '{raw}': host is required"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "invalid rCIAM URL '{raw}': userinfo credentials are not allowed in URL"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "invalid rCIAM URL '{raw}': query string and fragment are not allowed in base URL"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a UUID path parameter and returns its canonical hyphenated representation.
pub fn validate_uuid(label: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    Uuid::parse_str(trimmed)
        .map(|u| u.to_string())
        .map_err(|_| format!("invalid {label} '{trimmed}': expected a valid UUID"))
}

/// Thin HTTP client for invoking rCIAM's REST API with pass-through auth and correlation IDs.
#[derive(Clone)]
pub struct RciamClient {
    http: Client,
    base_url: String,
    fallback_bearer: Option<SecretString>,
}

impl fmt::Debug for RciamClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RciamClient")
            .field("base_url", &self.base_url)
            .field(
                "fallback_bearer",
                &self.fallback_bearer.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl RciamClient {
    pub fn new(base_url: String, fallback_bearer: Option<SecretString>) -> anyhow::Result<Self> {
        let normalized_base = validate_base_url(&base_url).map_err(anyhow::Error::msg)?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            http,
            base_url: normalized_base,
            fallback_bearer,
        })
    }

    /// Returns the normalized base URL (without a trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns a reference to the underlying [`reqwest::Client`] for protocol flows
    /// such as OAuth 2.0 Device Authorization form posts.
    pub fn http(&self) -> &Client {
        &self.http
    }

    /// Resolves a relative API path (e.g. `/openapi.json` or `/t/admin/admin/clients?limit=10`)
    /// against the configured base URL. Rejects full/protocol-relative URLs, path traversal (`..`),
    /// and paths resolving outside the configured base URL origin or path prefix.
    pub fn build_url(&self, path: &str) -> Result<String, String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err("invalid path: must not be empty".to_owned());
        }
        if trimmed.starts_with("//") || trimmed.contains('\\') {
            return Err(
                "expected a relative API path (e.g. /t/admin/admin/clients), not an external URL"
                    .to_owned(),
            );
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Err(
                "expected a relative API path (e.g. /t/admin/admin/clients), not a full URL"
                    .to_owned(),
            );
        }
        if !trimmed.starts_with('/') {
            let first_delim = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
            if trimmed[..first_delim].contains(':') {
                return Err(
                    "expected a relative API path (e.g. /t/admin/admin/clients), not a URI with scheme"
                        .to_owned(),
                );
            }
        }
        let path_part = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        if path_part.split('/').any(|seg| seg == ".." || seg == ".") {
            return Err(format!(
                "invalid API path '{trimmed}': dot path segments ('.' or '..') are not allowed"
            ));
        }

        let base =
            Url::parse(&self.base_url).map_err(|e| format!("invalid rCIAM base URL: {e}"))?;
        let joined = if trimmed.starts_with('/') {
            format!("{}{}", self.base_url, trimmed)
        } else {
            format!("{}/{}", self.base_url, trimmed)
        };
        let parsed =
            Url::parse(&joined).map_err(|e| format!("invalid API path '{trimmed}': {e}"))?;
        if parsed.origin() != base.origin() {
            return Err(format!(
                "API path '{trimmed}' resolves outside configured base URL origin"
            ));
        }
        let base_path = base.path().trim_end_matches('/');
        if !base_path.is_empty()
            && parsed.path() != base_path
            && !parsed.path().starts_with(&format!("{base_path}/"))
        {
            return Err(format!(
                "API path '{trimmed}' resolves outside configured base URL path prefix"
            ));
        }
        Ok(parsed.into())
    }

    /// Builds a tenant-scoped URL (`/t/{tenant_slug}/{segments...}`) using safe path-segment
    /// insertion so traversal (`..`), query (`?`), and fragment (`#`) injection are impossible.
    pub fn build_tenant_url(&self, tenant_slug: &str, segments: &[&str]) -> Result<String, String> {
        self.build_tenant_url_with_query(tenant_slug, segments, &[])
    }

    /// Builds a tenant-scoped URL with properly encoded query parameters.
    pub fn build_tenant_url_with_query(
        &self,
        tenant_slug: &str,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<String, String> {
        let tenant = validate_slug("tenant_slug", tenant_slug)?;
        let mut url =
            Url::parse(&self.base_url).map_err(|e| format!("invalid rCIAM base URL: {e}"))?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| "rCIAM base URL cannot be a base".to_owned())?;
            path.pop_if_empty();
            path.push("t");
            path.push(tenant);
            for seg in segments {
                if seg.is_empty()
                    || *seg == "."
                    || *seg == ".."
                    || seg.contains(['/', '\\', '?', '#'])
                {
                    return Err(format!("invalid URL path segment '{seg}'"));
                }
                path.push(seg);
            }
        }
        if !query.is_empty() {
            let mut qp = url.query_pairs_mut();
            for (k, v) in query {
                qp.append_pair(k, v);
            }
        }
        Ok(url.into())
    }

    /// Builds a [`HeaderMap`] containing `x-request-id` and `Authorization` (if present).
    pub fn build_headers(&self, auth: &ForwardedAuth) -> Result<HeaderMap, ClientError> {
        let mut headers = HeaderMap::new();
        let req_id = Uuid::new_v4().to_string();
        if let Ok(val) = HeaderValue::from_str(&req_id) {
            headers.insert("x-request-id", val);
        }

        if let Some(auth_header) = auth
            .authorization
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let hv = HeaderValue::from_str(auth_header).map_err(|_| {
                ClientError::Validation("invalid Authorization header value".to_owned())
            })?;
            headers.insert(AUTHORIZATION, hv);
        } else if let Some(token) = &self.fallback_bearer {
            let exposed = token.expose_secret().trim();
            let formatted = if let Some((scheme, rest)) = exposed.split_once(char::is_whitespace)
                && scheme.eq_ignore_ascii_case("bearer")
            {
                format!("Bearer {}", rest.trim())
            } else if exposed.contains(' ') {
                exposed.to_owned()
            } else {
                format!("Bearer {exposed}")
            };
            let hv = HeaderValue::from_str(&formatted).map_err(|_| {
                ClientError::Validation("invalid configured bearer token".to_owned())
            })?;
            headers.insert(AUTHORIZATION, hv);
        }

        Ok(headers)
    }

    /// Sends a GET request returning parsed JSON (or a formatted error string).
    pub async fn get_json(&self, url: &str, auth: &ForwardedAuth) -> Result<Value, String> {
        self.request_json(Method::GET, url, auth, Option::<&Value>::None)
            .await
    }

    /// Sends a POST request with a JSON body.
    pub async fn post_json<B: Serialize + Sync>(
        &self,
        url: &str,
        auth: &ForwardedAuth,
        body: &B,
    ) -> Result<Value, String> {
        self.request_json(Method::POST, url, auth, Some(body)).await
    }

    /// Sends a PUT request with a JSON body.
    pub async fn put_json<B: Serialize + Sync>(
        &self,
        url: &str,
        auth: &ForwardedAuth,
        body: &B,
    ) -> Result<Value, String> {
        self.request_json(Method::PUT, url, auth, Some(body)).await
    }

    /// Sends a PATCH request with a JSON body.
    pub async fn patch_json<B: Serialize + Sync>(
        &self,
        url: &str,
        auth: &ForwardedAuth,
        body: &B,
    ) -> Result<Value, String> {
        self.request_json(Method::PATCH, url, auth, Some(body))
            .await
    }

    /// Sends a DELETE request returning parsed JSON, or `{ "ok": true, "status": <u16> }` for empty bodies.
    pub async fn delete_json(&self, url: &str, auth: &ForwardedAuth) -> Result<Value, String> {
        self.request_json(Method::DELETE, url, auth, Option::<&Value>::None)
            .await
    }

    /// Sends an HTTP request with optional raw body bytes and extra headers, returning a
    /// [`RawResponse`] for callers that need status codes, headers, or non-JSON bodies.
    pub async fn request_raw(
        &self,
        method: Method,
        url: &str,
        auth: &ForwardedAuth,
        extra_headers: &HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<RawResponse, ClientError> {
        let mut headers = self.build_headers(auth)?;
        for (name, value) in extra_headers {
            headers.insert(name.clone(), value.clone());
        }

        let mut req = self.http.request(method, url).headers(headers);
        if let Some(bytes) = body {
            req = req.body(bytes);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let body = resp
            .text()
            .await
            .map_err(|e| ClientError::Transport(format!("failed to read response body: {e}")))?;

        Ok(RawResponse {
            status: status.as_u16(),
            status_text: status.to_string(),
            content_type,
            body,
        })
    }

    /// Sends a typed JSON request and returns a structured [`ClientError`] on failure.
    pub async fn request_json_typed<B: Serialize + Sync>(
        &self,
        method: Method,
        url: &str,
        auth: &ForwardedAuth,
        body: Option<&B>,
    ) -> Result<Value, ClientError> {
        let mut extra = HeaderMap::new();
        let payload = match body {
            Some(b) => {
                extra.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Some(serde_json::to_vec(b).map_err(|e| ClientError::Parse(e.to_string()))?)
            }
            None => None,
        };

        let raw = self.request_raw(method, url, auth, &extra, payload).await?;
        if !(200..300).contains(&raw.status) {
            return Err(ClientError::Http {
                status: raw.status,
                body: raw.body,
            });
        }

        if raw.body.trim().is_empty() {
            return Ok(serde_json::json!({ "ok": true, "status": raw.status }));
        }

        serde_json::from_str(&raw.body).map_err(|e| ClientError::Parse(e.to_string()))
    }

    async fn request_json<B: Serialize + Sync>(
        &self,
        method: Method,
        url: &str,
        auth: &ForwardedAuth,
        body: Option<&B>,
    ) -> Result<Value, String> {
        self.request_json_typed(method, url, auth, body)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_slug_rejects_traversal_and_special_chars() {
        assert_eq!(validate_slug("slug", "my-flow_1").unwrap(), "my-flow_1");
        for bad in [
            "",
            "   ",
            "../../keys/rotate#",
            "../clients",
            "foo/bar",
            "foo\\bar",
            "foo?bar=1",
            "foo#bar",
            "foo%2fbar",
            "has space",
            "dot.slug",
        ] {
            assert!(
                validate_slug("slug", bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn build_url_resolves_relative_and_rejects_absolute() {
        let client = RciamClient::new("http://127.0.0.1:8080/".to_owned(), None).unwrap();
        assert_eq!(
            client.build_url("/openapi.json").unwrap(),
            "http://127.0.0.1:8080/openapi.json"
        );
        assert_eq!(
            client.build_url("t/admin/admin/clients?limit=5").unwrap(),
            "http://127.0.0.1:8080/t/admin/admin/clients?limit=5"
        );
        assert!(client.build_url("https://evil.example/steal").is_err());
        assert!(client.build_url("HTTP://evil.example/steal").is_err());
        assert!(client.build_url("//evil.example/steal").is_err());
        assert!(client.build_url("ftp://evil.example/steal").is_err());
        assert!(client.build_url("/t/admin/../../secret").is_err());
        assert!(client.build_url("/t/admin\\secret").is_err());
        assert!(client.build_url("").is_err());

        assert!(validate_base_url("https://auth.example.com?foo=bar").is_err());
        assert!(validate_base_url("https://auth.example.com#frag").is_err());
        assert!(validate_base_url("https://user:pass@auth.example.com").is_err());
    }

    #[test]
    fn build_tenant_url_constructs_safe_urls_and_blocks_injection() {
        let client = RciamClient::new("http://127.0.0.1:8080/".to_owned(), None).unwrap();
        let url = client
            .build_tenant_url("admin", &["admin", "contracts", "default", "test"])
            .unwrap();
        assert_eq!(
            url,
            "http://127.0.0.1:8080/t/admin/admin/contracts/default/test"
        );
        assert!(
            client
                .build_tenant_url(
                    "admin",
                    &["admin", "contracts", "../../keys/rotate#", "test"]
                )
                .is_err()
        );
        assert!(
            client
                .build_tenant_url("../../admin", &["admin", "clients"])
                .is_err()
        );
        assert!(validate_uuid("user_id", "not-a-uuid").is_err());
        assert!(validate_uuid("user_id", "00000000-0000-0000-0000-000000000001").is_ok());
    }

    #[test]
    fn validate_client_id_accepts_standard_ids_and_rejects_injection() {
        for ok in ["my-app", "com.example.web", "urn:rciam:svc_1", "app@prod+1"] {
            assert_eq!(validate_client_id("client_id", ok).unwrap(), ok);
        }
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "a..b",
            "../keys",
            "foo/bar",
            "foo\\bar",
            "foo?a=1",
            "foo#frag",
            "foo%2fbar",
            "has space",
        ] {
            assert!(
                validate_client_id("client_id", bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn build_tenant_url_with_query_encodes_query_params() {
        let client = RciamClient::new("http://127.0.0.1:8080/".to_owned(), None).unwrap();
        let url = client
            .build_tenant_url_with_query(
                "dev",
                &["admin", "users"],
                &[("limit", "25".to_owned()), ("offset", "50".to_owned())],
            )
            .unwrap();
        assert_eq!(
            url,
            "http://127.0.0.1:8080/t/dev/admin/users?limit=25&offset=50"
        );

        let no_query = client
            .build_tenant_url_with_query("dev", &["admin", "users"], &[])
            .unwrap();
        assert_eq!(no_query, "http://127.0.0.1:8080/t/dev/admin/users");
    }

    #[test]
    fn client_debug_redacts_fallback_bearer() {
        let raw_secret = "ultra-secret-stdio-token";
        let client = RciamClient::new(
            "http://127.0.0.1:8080".to_owned(),
            Some(SecretString::from(raw_secret.to_owned())),
        )
        .unwrap();
        let dbg = format!("{client:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(raw_secret));
    }
}
