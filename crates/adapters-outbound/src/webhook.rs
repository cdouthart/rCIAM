use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client as HttpClient;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use url::Url;

use rciam_domain::error::DomainError;
use rciam_domain::models::client::{is_non_public_ip, validate_webhook_url_with_options};
use rciam_domain::ports::webhook::{ClientSecretWebhookDispatcher, ClientSecretWebhookPayload};

type HmacSha256 = Hmac<Sha256>;

/// Computes the `X-rCIAM-Signature-256` header value (`sha256=<hex>`) over `"{timestamp}.{body}"`.
///
/// Binding the `X-rCIAM-Timestamp` header into the HMAC lets webhook receivers reject replayed deliveries.
#[must_use]
pub fn compute_webhook_signature(secret: &str, timestamp: &str, body: &[u8]) -> Option<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let hex = tag.iter().fold(String::with_capacity(64), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    Some(format!("sha256={hex}"))
}

/// Resolves the webhook target host and rejects any private, loopback, link-local,
/// unspecified, broadcast, or multicast IP address (prevents DNS-based SSRF).
async fn verify_resolved_host(url: &Url, allow_localhost: bool) -> Result<(), DomainError> {
    let host = url
        .host_str()
        .ok_or_else(|| DomainError::Validation("invalid webhook URL: missing host".into()))?;
    let port = url.port_or_known_default().unwrap_or(443);

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| DomainError::Internal(format!("webhook host resolution failed: {e}")))?;

    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        let ip = addr.ip();
        if allow_localhost && ip.is_loopback() {
            continue;
        }
        if is_non_public_ip(ip) {
            return Err(DomainError::Validation(format!(
                "webhook URL host '{host}' resolved to disallowed non-public IP {ip}"
            )));
        }
    }
    if !saw_any {
        return Err(DomainError::Internal(format!(
            "webhook host '{host}' resolved to no addresses"
        )));
    }
    Ok(())
}

/// Outbound HTTP adapter for delivering `client_secret` rotation webhooks.
#[derive(Clone)]
pub struct HttpWebhookDispatcher {
    http: HttpClient,
    allow_localhost: bool,
}

impl Default for HttpWebhookDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpWebhookDispatcher {
    #[must_use]
    pub fn new() -> Self {
        let http = HttpClient::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| HttpClient::new());
        Self {
            http,
            allow_localhost: false,
        }
    }

    /// Opt-in flag allowing loopback webhook targets (`localhost` / `127.0.0.1`) for local dev/tests.
    #[must_use]
    pub fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }
}

#[async_trait]
impl ClientSecretWebhookDispatcher for HttpWebhookDispatcher {
    async fn dispatch(
        &self,
        webhook_url: &str,
        signing_secret: Option<&SecretString>,
        payload: &ClientSecretWebhookPayload,
    ) -> Result<(), DomainError> {
        validate_webhook_url_with_options(webhook_url, self.allow_localhost)
            .map_err(|msg| DomainError::Validation(format!("invalid webhook URL: {msg}")))?;

        let parsed = Url::parse(webhook_url)
            .map_err(|e| DomainError::Validation(format!("invalid webhook URL: {e}")))?;
        verify_resolved_host(&parsed, self.allow_localhost).await?;

        let body = serde_json::to_vec(payload)
            .map_err(|e| DomainError::Internal(format!("serialize webhook payload: {e}")))?;

        let timestamp: DateTime<Utc> = Utc::now();
        let timestamp_str = timestamp.to_rfc3339();
        let mut req = self
            .http
            .post(webhook_url)
            .header("Content-Type", "application/json")
            .header("X-rCIAM-Event", &payload.event)
            .header("X-rCIAM-Timestamp", &timestamp_str);

        if let Some(secret) = signing_secret
            && !secret.expose_secret().is_empty()
            && let Some(sig) =
                compute_webhook_signature(secret.expose_secret(), &timestamp_str, &body)
        {
            req = req.header("X-rCIAM-Signature-256", sig);
        }

        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("webhook delivery failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(DomainError::Internal(format!(
                "webhook endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        tracing::info!(
            webhook_url = webhook_url,
            client_id = %payload.client_id,
            tenant = %payload.tenant_slug,
            status = resp.status().as_u16(),
            "dispatched client_secret rotation webhook"
        );
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::client::validate_webhook_url;

    fn random_test_key() -> String {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).unwrap();
        buf.iter().fold(String::with_capacity(64), |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02x}");
            acc
        })
    }

    #[test]
    fn webhook_signature_binds_timestamp_and_body() {
        let key_a = random_test_key();
        let key_b = random_test_key();
        let body = br#"{"event":"client.secret_rotated","client_id":"app-1"}"#;
        let ts1 = "2026-12-23T00:00:00+00:00";
        let ts2 = "2026-12-23T00:05:00+00:00";

        let sig1 = compute_webhook_signature(&key_a, ts1, body).unwrap();
        let sig1_repeat = compute_webhook_signature(&key_a, ts1, body).unwrap();
        let sig_other_key = compute_webhook_signature(&key_b, ts1, body).unwrap();
        let sig_other_ts = compute_webhook_signature(&key_a, ts2, body).unwrap();

        assert!(sig1.starts_with("sha256="));
        assert_eq!(sig1.len(), 7 + 64);
        assert_eq!(sig1, sig1_repeat);
        assert_ne!(sig1, sig_other_key);
        assert_ne!(sig1, sig_other_ts);
    }

    #[test]
    fn webhook_url_validation_blocks_ssrf_targets_by_default() {
        for bad in [
            "http://127.0.0.1:8080/hook",
            "http://localhost/hook",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/hook",
            "https://192.168.1.10/hook",
            "https://172.16.0.5/hook",
            "https://[::1]/hook",
            "https://service.internal/hook",
            "ftp://hooks.example.com/hook",
        ] {
            assert!(
                validate_webhook_url(bad).is_err(),
                "expected SSRF rejection for {bad}"
            );
        }

        assert!(validate_webhook_url("https://hooks.example.com/secret-rotated").is_ok());
        assert!(validate_webhook_url_with_options("http://127.0.0.1:9000/hook", true).is_ok());
        assert!(validate_webhook_url_with_options("http://localhost:9000/hook", true).is_ok());
        assert!(validate_webhook_url_with_options("http://169.254.169.254/hook", true).is_err());
    }
}
