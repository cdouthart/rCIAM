use std::fmt;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Method};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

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
        let http = Client::builder().timeout(Duration::from_secs(30)).build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            fallback_bearer,
        })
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

    /// Sends a DELETE request returning parsed JSON, or `{ "ok": true, "status": <u16> }` for empty bodies.
    pub async fn delete_json(&self, url: &str, auth: &ForwardedAuth) -> Result<Value, String> {
        self.request_json(Method::DELETE, url, auth, Option::<&Value>::None)
            .await
    }

    async fn request_json<B: Serialize + Sync>(
        &self,
        method: Method,
        url: &str,
        auth: &ForwardedAuth,
        body: Option<&B>,
    ) -> Result<Value, String> {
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
            let hv = HeaderValue::from_str(auth_header)
                .map_err(|_| "invalid Authorization header value".to_owned())?;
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
            let hv = HeaderValue::from_str(&formatted)
                .map_err(|_| "invalid configured bearer token".to_owned())?;
            headers.insert(AUTHORIZATION, hv);
        }

        let mut req = self.http.request(method, url).headers(headers);
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("request to rCIAM failed: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("failed to read rCIAM response body: {e}"))?;

        if !status.is_success() {
            return Err(format!("rCIAM returned HTTP {status}: {text}"));
        }

        if text.trim().is_empty() {
            return Ok(serde_json::json!({ "ok": true, "status": status.as_u16() }));
        }

        serde_json::from_str(&text).map_err(|e| format!("failed to parse rCIAM JSON response: {e}"))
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
