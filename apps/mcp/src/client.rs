use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Method};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

/// Per-request auth credentials forwarded verbatim to rCIAM.
#[derive(Debug, Clone, Default)]
pub struct ForwardedAuth {
    /// Full `Authorization` header value (e.g. `Bearer <jwt>` or `DPoP <jwt>`).
    pub authorization: Option<String>,
    /// Optional `DPoP` proof header value for sender-constrained tokens.
    pub dpop: Option<String>,
}

/// Thin HTTP client for invoking rCIAM's REST API with pass-through auth and correlation IDs.
#[derive(Clone)]
pub struct RciamClient {
    http: Client,
    base_url: String,
    fallback_bearer: Option<String>,
}

impl RciamClient {
    pub fn new(base_url: String, fallback_bearer: Option<String>) -> anyhow::Result<Self> {
        let http = Client::builder().timeout(Duration::from_secs(30)).build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            fallback_bearer,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Builds a tenant-scoped URL (`/t/{tenant_slug}/{path}`).
    pub fn tenant_url(&self, tenant_slug: &str, path: &str) -> String {
        let path = path.trim_start_matches('/');
        format!("{}/t/{tenant_slug}/{path}", self.base_url)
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

    /// Sends a DELETE request returning parsed JSON or `{ "deleted": true }`.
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
            let formatted = if token.contains(' ') {
                token.clone()
            } else {
                format!("Bearer {token}")
            };
            let hv = HeaderValue::from_str(&formatted)
                .map_err(|_| "invalid configured bearer token".to_owned())?;
            headers.insert(AUTHORIZATION, hv);
        }

        if let Some(dpop) = auth.dpop.as_deref().filter(|s| !s.trim().is_empty()) {
            let hv =
                HeaderValue::from_str(dpop).map_err(|_| "invalid DPoP header value".to_owned())?;
            headers.insert("DPoP", hv);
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
