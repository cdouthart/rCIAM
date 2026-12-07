use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::{CaptchaPolicy, CaptchaProvider};
use rciam_domain::ports::mfa::CaptchaVerifier;

#[derive(Debug, Deserialize)]
struct SiteVerifyResponse {
    success: bool,
}

/// Outbound CAPTCHA verifier supporting Cloudflare Turnstile, hCaptcha, and Google reCAPTCHA.
///
/// Built-in challenge verification is handled statelessly via HMAC-signed challenge tokens
/// in the registration service.
#[derive(Clone)]
pub struct HttpCaptchaVerifier {
    http: reqwest::Client,
}

impl HttpCaptchaVerifier {
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }
}

impl Default for HttpCaptchaVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CaptchaVerifier for HttpCaptchaVerifier {
    async fn verify(
        &self,
        policy: &CaptchaPolicy,
        response_token: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<bool, DomainError> {
        if !policy.enabled {
            return Ok(true);
        }

        let endpoint = match policy.provider {
            CaptchaProvider::Builtin => return Ok(false),
            CaptchaProvider::Turnstile => {
                "https://challenges.cloudflare.com/turnstile/v0/siteverify"
            }
            CaptchaProvider::Hcaptcha => "https://api.hcaptcha.com/siteverify",
            CaptchaProvider::Recaptcha => "https://www.google.com/recaptcha/api/siteverify",
        };

        let secret = policy.secret_key.as_deref().unwrap_or_default().trim();
        if secret.is_empty() || response_token.trim().is_empty() {
            return Ok(false);
        }

        let mut form: Vec<(&str, String)> = vec![
            ("secret", secret.to_owned()),
            ("response", response_token.trim().to_owned()),
        ];
        if let Some(ip) = remote_ip {
            form.push(("remoteip", ip.to_string()));
        }

        let res = self
            .http
            .post(endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("captcha verification failed: {e}")))?;

        if !res.status().is_success() {
            return Ok(false);
        }

        let body: SiteVerifyResponse = res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("captcha response parse error: {e}")))?;
        Ok(body.success)
    }
}
