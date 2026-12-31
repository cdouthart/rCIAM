use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;

use rciam_domain::error::DomainError;
use rciam_domain::models::client::validate_logout_uri;
use rciam_domain::models::client::validate_webhook_url_with_options;
use rciam_domain::ports::webhook::{
    BackchannelLogoutDispatcher, ClientSecretWebhookDispatcher, ClientSecretWebhookPayload,
    EventWebhookDeliveryOutcome, EventWebhookDispatcher,
};
use uuid::Uuid;

use crate::http_ssrf::{SsrfHttpClient, SsrfHttpRequest, SsrfPolicy};

type HmacSha256 = Hmac<Sha256>;
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;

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

/// Outbound HTTP adapter for delivering `client_secret` rotation webhooks.
#[derive(Clone)]
pub struct HttpWebhookDispatcher {
    http: SsrfHttpClient,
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
        Self {
            http: SsrfHttpClient::new(),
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

        let body = serde_json::to_vec(payload)
            .map_err(|e| DomainError::Internal(format!("serialize webhook payload: {e}")))?;

        let timestamp: DateTime<Utc> = Utc::now();
        let timestamp_str = timestamp.to_rfc3339();
        let mut req = SsrfHttpRequest::post_bytes(webhook_url, body.clone())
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

        let policy = SsrfPolicy::strict()
            .with_allow_localhost(self.allow_localhost)
            .with_timeout(Duration::from_secs(10))
            .with_max_body_bytes(MAX_WEBHOOK_RESPONSE_BYTES);

        let resp = self
            .http
            .send(req, &policy)
            .await
            .map_err(DomainError::from)?;

        if !resp.status.is_success() {
            return Err(DomainError::Internal(format!(
                "webhook endpoint returned HTTP {}",
                resp.status.as_u16()
            )));
        }

        tracing::info!(
            webhook_url = webhook_url,
            client_id = %payload.client_id,
            tenant = %payload.tenant_slug,
            status = resp.status.as_u16(),
            "dispatched client_secret rotation webhook"
        );
        Ok(())
    }
}

/// Outbound HTTP adapter for delivering OIDC Back-Channel Logout 1.0 `logout_token` JWTs.
#[derive(Clone)]
pub struct HttpBackchannelLogoutDispatcher {
    http: SsrfHttpClient,
    allow_localhost: bool,
}

impl Default for HttpBackchannelLogoutDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpBackchannelLogoutDispatcher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            http: SsrfHttpClient::new(),
            allow_localhost: false,
        }
    }

    /// Opt-in flag allowing loopback targets (`localhost` / `127.0.0.1`) for local dev/tests.
    #[must_use]
    pub fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }
}

#[async_trait]
impl BackchannelLogoutDispatcher for HttpBackchannelLogoutDispatcher {
    async fn dispatch_logout_token(
        &self,
        backchannel_logout_uri: &str,
        logout_token: &str,
    ) -> Result<(), DomainError> {
        let validated = validate_logout_uri("backchannel_logout_uri", backchannel_logout_uri)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", logout_token)
            .finish();

        let req = SsrfHttpRequest::post_bytes(&validated, body.into_bytes())
            .header("Content-Type", "application/x-www-form-urlencoded");

        let policy = SsrfPolicy::strict()
            .with_allow_localhost(self.allow_localhost)
            .with_timeout(Duration::from_secs(5))
            .with_max_body_bytes(16 * 1024);

        let resp = self
            .http
            .send(req, &policy)
            .await
            .map_err(DomainError::from)?;

        if !resp.status.is_success() {
            return Err(DomainError::Internal(format!(
                "backchannel logout endpoint returned HTTP {}",
                resp.status.as_u16()
            )));
        }
        Ok(())
    }
}

/// Outbound HTTP adapter for delivering signed general-purpose event webhooks.
#[derive(Clone)]
pub struct HttpEventWebhookDispatcher {
    http: SsrfHttpClient,
    allow_localhost: bool,
}

impl Default for HttpEventWebhookDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpEventWebhookDispatcher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            http: SsrfHttpClient::new(),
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
impl EventWebhookDispatcher for HttpEventWebhookDispatcher {
    async fn deliver(
        &self,
        url: &str,
        signing_secret: &SecretString,
        delivery_id: Uuid,
        event_type: &str,
        payload: &serde_json::Value,
        timeout: Duration,
    ) -> EventWebhookDeliveryOutcome {
        if let Err(msg) = validate_webhook_url_with_options(url, self.allow_localhost) {
            return EventWebhookDeliveryOutcome {
                http_status: None,
                error: Some(format!("invalid webhook URL: {msg}")),
            };
        }

        let body = match serde_json::to_vec(payload) {
            Ok(bytes) => bytes,
            Err(e) => {
                return EventWebhookDeliveryOutcome {
                    http_status: None,
                    error: Some(format!("serialize webhook payload: {e}")),
                };
            }
        };

        let timestamp_str = Utc::now().to_rfc3339();
        let delivery_id_str = delivery_id.to_string();
        let mut req = SsrfHttpRequest::post_bytes(url, body.clone())
            .header("Content-Type", "application/json")
            .header("User-Agent", "rCIAM-Webhook/1.0")
            .header("X-rCIAM-Event", event_type)
            .header("X-rCIAM-Delivery-Id", &delivery_id_str)
            .header("X-rCIAM-Timestamp", &timestamp_str);

        if !signing_secret.expose_secret().is_empty()
            && let Some(sig) =
                compute_webhook_signature(signing_secret.expose_secret(), &timestamp_str, &body)
        {
            req = req.header("X-rCIAM-Signature-256", sig);
        }

        let policy = SsrfPolicy::strict()
            .with_allow_localhost(self.allow_localhost)
            .with_timeout(timeout)
            .with_max_body_bytes(MAX_WEBHOOK_RESPONSE_BYTES);

        match self.http.send(req, &policy).await {
            Ok(resp) if resp.status.is_success() => EventWebhookDeliveryOutcome {
                http_status: Some(resp.status.as_u16()),
                error: None,
            },
            Ok(resp) => EventWebhookDeliveryOutcome {
                http_status: Some(resp.status.as_u16()),
                error: Some(format!(
                    "webhook endpoint returned HTTP {}",
                    resp.status.as_u16()
                )),
            },
            Err(err) => {
                let msg: String = err.to_string().chars().take(500).collect();
                EventWebhookDeliveryOutcome {
                    http_status: None,
                    error: Some(msg),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::client::validate_webhook_url;

    #[tokio::test]
    async fn backchannel_failure_does_not_expose_response_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            let body = "sensitive remote response";
            let response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let error = HttpBackchannelLogoutDispatcher::new()
            .with_allow_localhost(true)
            .dispatch_logout_token(&format!("http://{address}/logout"), "test-token")
            .await
            .unwrap_err()
            .to_string();
        server.await.unwrap();
        assert!(error.contains("HTTP 400"));
        assert!(!error.contains("sensitive remote response"));
    }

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

    #[tokio::test]
    async fn webhook_dispatcher_delivers_to_localhost_opt_in_and_rejects_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let payload = ClientSecretWebhookPayload {
            event: "client.secret_rotated".into(),
            tenant_id: "t-1".into(),
            tenant_slug: "dev".into(),
            client_id: "app-1".into(),
            client_name: "App".into(),
            client_secret: "sec-123".into(),
            policy: "30_days".into(),
            trigger: "manual".into(),
            rotated_at: Utc::now(),
            previous_secret_expires_at: None,
            next_rotation_at: None,
        };

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = ok_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        // Default dispatcher rejects localhost.
        let prod_dispatcher = HttpWebhookDispatcher::new();
        assert!(
            prod_dispatcher
                .dispatch(&format!("http://{ok_addr}/hook"), None, &payload)
                .await
                .is_err()
        );

        // Localhost opt-in delivers signed webhook.
        let test_dispatcher = HttpWebhookDispatcher::new().with_allow_localhost(true);
        let secret = SecretString::from("whsec_test".to_owned());
        test_dispatcher
            .dispatch(&format!("http://{ok_addr}/hook"), Some(&secret), &payload)
            .await
            .unwrap();
        let req_str = rx.await.unwrap();
        assert!(req_str.contains("POST /hook HTTP/1.1"));
        assert!(
            req_str
                .to_lowercase()
                .contains("x-rciam-signature-256: sha256=")
        );

        // Redirect response is rejected without following.
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redir_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/meta\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        assert!(
            test_dispatcher
                .dispatch(&format!("http://{redir_addr}/hook"), None, &payload)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn event_webhook_dispatcher_sends_signed_headers_and_redacts_error_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });

        let secret = SecretString::from("whsec_event_webhook_test_key_0123456".to_owned());
        let delivery_id = Uuid::now_v7();
        let payload = serde_json::json!({
            "delivery_id": delivery_id,
            "event_type": "User.Created",
            "data": { "ok": true }
        });

        let prod_dispatcher = HttpEventWebhookDispatcher::new();
        let blocked = prod_dispatcher
            .deliver(
                &format!("http://{addr}/hook"),
                &secret,
                delivery_id,
                "User.Created",
                &payload,
                Duration::from_secs(5),
            )
            .await;
        assert!(!blocked.is_success());
        assert_eq!(blocked.http_status, None);

        let dispatcher = HttpEventWebhookDispatcher::new().with_allow_localhost(true);
        let outcome = dispatcher
            .deliver(
                &format!("http://{addr}/hook"),
                &secret,
                delivery_id,
                "User.Created",
                &payload,
                Duration::from_secs(5),
            )
            .await;
        server.await.unwrap();
        assert!(outcome.is_success());
        assert_eq!(outcome.http_status, Some(200));

        let raw_req = rx.await.unwrap();
        let (head, body) = raw_req.split_once("\r\n\r\n").unwrap();
        let lower_head = head.to_ascii_lowercase();
        assert!(lower_head.contains("x-rciam-event: user.created"));
        assert!(lower_head.contains(&format!("x-rciam-delivery-id: {delivery_id}")));
        let mut ts = None;
        let mut sig = None;
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                if key == "x-rciam-timestamp" {
                    ts = Some(v.trim().to_owned());
                } else if key == "x-rciam-signature-256" {
                    sig = Some(v.trim().to_owned());
                }
            }
        }
        let expected_sig =
            compute_webhook_signature(secret.expose_secret(), &ts.unwrap(), body.as_bytes())
                .unwrap();
        assert_eq!(sig.unwrap(), expected_sig);

        // Non-2xx response must NOT leak response body.
        let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = err_listener.local_addr().unwrap();
        let err_server = tokio::spawn(async move {
            let (mut sock, _) = err_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = "super-sensitive-remote-error-body";
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let err_outcome = dispatcher
            .deliver(
                &format!("http://{err_addr}/hook"),
                &secret,
                delivery_id,
                "User.Created",
                &payload,
                Duration::from_secs(5),
            )
            .await;
        err_server.await.unwrap();
        assert!(!err_outcome.is_success());
        assert_eq!(err_outcome.http_status, Some(502));
        let err_msg = err_outcome.error.unwrap();
        assert!(err_msg.contains("HTTP 502"));
        assert!(!err_msg.contains("super-sensitive-remote-error-body"));
    }
}
