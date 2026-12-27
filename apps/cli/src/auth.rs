use std::io::{self, Read};
use std::time::Duration;

use rciam_client::{ForwardedAuth, RciamClient};
use serde::Deserialize;
use serde_json::json;
use tokio::time::sleep;

use crate::config::{
    ResolvedConfig, clear_profile_credentials, config_status_json, require_config_path,
    require_tenant, save_profile_credentials,
};
use crate::io::{CliError, print_json};

#[derive(Deserialize)]
struct DeviceAuthResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Runs `rciam auth status`.
pub fn cmd_status(cfg: &ResolvedConfig, compact: bool) -> Result<(), CliError> {
    print_json(&config_status_json(cfg), compact)
}

/// Runs `rciam auth logout`.
pub fn cmd_logout(cfg: &ResolvedConfig, compact: bool) -> Result<(), CliError> {
    let path = require_config_path(cfg).map_err(|e| CliError::usage(e.to_string()))?;
    let removed = clear_profile_credentials(path, &cfg.profile_name)
        .map_err(|e| CliError::api(e.to_string()))?;
    print_json(
        &json!({
            "profile": cfg.profile_name,
            "logged_out": true,
            "token_removed": removed,
        }),
        compact,
    )
}

/// Runs `rciam auth login` via direct token (`--token-stdin`) or OAuth 2.0 Device Flow.
pub async fn cmd_login(
    cfg: &ResolvedConfig,
    client: &RciamClient,
    token_stdin: bool,
    client_id: Option<String>,
    scope: String,
    compact: bool,
) -> Result<(), CliError> {
    let path = require_config_path(cfg).map_err(|e| CliError::usage(e.to_string()))?;

    if token_stdin {
        let mut raw = String::new();
        io::stdin()
            .read_to_string(&mut raw)
            .map_err(|e| CliError::usage(format!("failed to read token from stdin: {e}")))?;
        let token = raw.trim().to_owned();
        if token.is_empty() {
            return Err(CliError::usage("no token provided on stdin"));
        }
        save_profile_credentials(
            path,
            &cfg.profile_name,
            &cfg.base_url,
            cfg.tenant.as_deref(),
            token,
            None,
            client_id,
        )
        .map_err(|e| CliError::api(e.to_string()))?;

        return print_json(
            &json!({
                "authenticated": true,
                "profile": cfg.profile_name,
                "url": cfg.base_url,
                "tenant": cfg.tenant,
                "method": "token_stdin",
            }),
            compact,
        );
    }

    let cid = client_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CliError::usage(
                "pass --client-id <id> for OAuth 2.0 Device Flow login, or --token-stdin to save a bearer token",
            )
        })?;
    let tenant = require_tenant(cfg).map_err(CliError::usage)?;

    let discovery_url = client
        .build_tenant_url(tenant, &[".well-known", "openid-configuration"])
        .map_err(CliError::usage)?;
    let discovery = client
        .request_json_typed(
            reqwest::Method::GET,
            &discovery_url,
            &ForwardedAuth::default(),
            Option::<&serde_json::Value>::None,
        )
        .await?;

    let device_endpoint = discovery
        .get("device_authorization_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            CliError::api("OIDC discovery document missing device_authorization_endpoint")
        })?;
    let token_endpoint = discovery
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::api("OIDC discovery document missing token_endpoint"))?;

    let device_resp = client
        .http()
        .post(device_endpoint)
        .form(&[("client_id", cid.as_str()), ("scope", scope.as_str())])
        .send()
        .await
        .map_err(|e| CliError::api(format!("device authorization request failed: {e}")))?;

    let status = device_resp.status();
    let device_body = device_resp
        .text()
        .await
        .map_err(|e| CliError::api(format!("failed to read device authorization response: {e}")))?;
    if !status.is_success() {
        return Err(CliError::api(format!(
            "device authorization endpoint returned HTTP {status}: {device_body}"
        )));
    }

    let device: DeviceAuthResponse = serde_json::from_str(&device_body)
        .map_err(|e| CliError::api(format!("invalid device authorization response: {e}")))?;

    let verify_url = device
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&device.verification_uri);
    eprintln!("To sign in, open: {verify_url}");
    eprintln!("Enter code: {}", device.user_code);

    let mut interval_secs = device.interval.unwrap_or(5).max(1);
    let max_wait = Duration::from_secs(device.expires_in.unwrap_or(600));
    let start = tokio::time::Instant::now();

    loop {
        if start.elapsed() >= max_wait {
            return Err(CliError::auth("device authorization code expired"));
        }
        sleep(Duration::from_secs(interval_secs)).await;

        let poll_resp = client
            .http()
            .post(token_endpoint)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device.device_code.as_str()),
                ("client_id", cid.as_str()),
            ])
            .send()
            .await
            .map_err(|e| CliError::api(format!("token polling request failed: {e}")))?;

        let poll_status = poll_resp.status();
        let poll_body = poll_resp
            .text()
            .await
            .map_err(|e| CliError::api(format!("failed to read token polling response: {e}")))?;

        if poll_status.is_success() {
            let tok: TokenResponse = serde_json::from_str(&poll_body)
                .map_err(|e| CliError::api(format!("invalid token response: {e}")))?;
            save_profile_credentials(
                path,
                &cfg.profile_name,
                &cfg.base_url,
                Some(tenant),
                tok.access_token,
                tok.refresh_token,
                Some(cid),
            )
            .map_err(|e| CliError::api(e.to_string()))?;

            return print_json(
                &json!({
                    "authenticated": true,
                    "profile": cfg.profile_name,
                    "url": cfg.base_url,
                    "tenant": tenant,
                    "method": "device_code",
                }),
                compact,
            );
        }

        if let Ok(err_body) = serde_json::from_str::<TokenErrorResponse>(&poll_body) {
            match err_body.error.as_str() {
                "authorization_pending" => continue,
                "slow_down" => {
                    interval_secs += 5;
                    continue;
                }
                other => {
                    let detail = err_body.error_description.unwrap_or_default();
                    return Err(CliError::auth(format!(
                        "device authorization failed ({other}): {detail}"
                    )));
                }
            }
        }

        return Err(CliError::auth(format!(
            "token endpoint returned HTTP {poll_status}: {poll_body}"
        )));
    }
}
