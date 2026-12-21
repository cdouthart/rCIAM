use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client as HttpClient;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;

use rciam_domain::error::DomainError;
use rciam_domain::models::client::validate_webhook_url;
use rciam_domain::ports::webhook::{ClientSecretWebhookDispatcher, ClientSecretWebhookPayload};

type HmacSha256 = Hmac<Sha256>;

/// Computes the `X-rCIAM-Signature-256` header value (`sha256=<hex>`) for a webhook body.
#[must_use]
pub fn compute_webhook_signature(secret: &str, body: &[u8]) -> Option<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let hex = tag.iter().fold(String::with_capacity(64), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    Some(format!("sha256={hex}"))
}

/// Outbound HTTP adapter for delivering `client_secret` rotation webhooks.
#[derive(Clone)]
pub struct HttpWebhookDispatcher {
    http: HttpClient,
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
        Self { http }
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
        validate_webhook_url(webhook_url)
            .map_err(|msg| DomainError::Validation(format!("invalid webhook URL: {msg}")))?;

        let body = serde_json::to_vec(payload)
            .map_err(|e| DomainError::Internal(format!("serialize webhook payload: {e}")))?;

        let timestamp: DateTime<Utc> = Utc::now();
        let mut req = self
            .http
            .post(webhook_url)
            .header("Content-Type", "application/json")
            .header("X-rCIAM-Event", &payload.event)
            .header("X-rCIAM-Timestamp", timestamp.to_rfc3339());

        if let Some(secret) = signing_secret
            && !secret.expose_secret().is_empty()
            && let Some(sig) = compute_webhook_signature(secret.expose_secret(), &body)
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

    #[test]
    fn webhook_signature_is_deterministic_sha256_hmac() {
        let body = br#"{"event":"client.secret_rotated","client_id":"app-1"}"#;
        let sig1 = compute_webhook_signature("my-secret", body).unwrap();
        let sig2 = compute_webhook_signature("my-secret", body).unwrap();
        let sig_other = compute_webhook_signature("other-secret", body).unwrap();

        assert!(sig1.starts_with("sha256="));
        assert_eq!(sig1.len(), 7 + 64);
        assert_eq!(sig1, sig2);
        assert_ne!(sig1, sig_other);
    }
}
