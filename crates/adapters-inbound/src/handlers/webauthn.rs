use axum::Json;
use axum::extract::State;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{WebAuthnService, hash_browser_binding};

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{build_session_cookie, is_https_issuer};

const WEBAUTHN_TX_COOKIE: &str = "rciam_webauthn_tx";

fn build_tx_cookie(value: String) -> Cookie<'static> {
    Cookie::build((WEBAUTHN_TX_COOKIE, value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .path("/")
        .build()
}

fn clear_tx_cookie() -> Cookie<'static> {
    let mut c = Cookie::build((WEBAUTHN_TX_COOKIE, String::new()))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(true)
        .path("/")
        .build();
    c.make_removal();
    c
}

/// Response body for `POST /t/{tenant_slug}/auth/webauthn/authenticate/options`.
#[derive(Serialize, ToSchema)]
pub struct WebAuthnAuthOptionsResponse {
    pub challenge_id: Uuid,
    pub options: serde_json::Value,
}

impl std::fmt::Debug for WebAuthnAuthOptionsResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAuthnAuthOptionsResponse")
            .field("challenge_id", &self.challenge_id)
            .field("options", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `POST /t/{tenant_slug}/auth/webauthn/authenticate/verify`.
#[derive(Deserialize, ToSchema)]
pub struct WebAuthnAuthVerifyRequest {
    pub challenge_id: Uuid,
    pub response: serde_json::Value,
}

impl std::fmt::Debug for WebAuthnAuthVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAuthnAuthVerifyRequest")
            .field("challenge_id", &self.challenge_id)
            .field("response", &"[REDACTED]")
            .finish()
    }
}

/// Response body for `POST /t/{tenant_slug}/auth/webauthn/authenticate/verify`.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebAuthnAuthVerifyResponse {
    pub authenticated: bool,
    pub session_id: Uuid,
    pub amr: Vec<String>,
    pub acr: Option<String>,
}

/// Starts a discoverable (passwordless / conditional UI autofill) WebAuthn L3 authentication ceremony.
///
/// Binds the ceremony to the originating browser via an `HttpOnly`, `SameSite=Lax` transaction cookie.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/webauthn/authenticate/options",
    tag = "Authentication",
    responses(
        (status = 200, description = "WebAuthn assertion options", body = WebAuthnAuthOptionsResponse),
        (status = 403, description = "Passkeys disabled for tenant", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn authenticate_options(
    TenantContext(tenant): TenantContext,
    State(webauthn): State<WebAuthnService>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<WebAuthnAuthOptionsResponse>), AppError> {
    let tx_token = Uuid::new_v4().to_string();
    let binding_hash = hash_browser_binding(&tx_token);
    let (challenge_id, options) = webauthn
        .start_discoverable_authentication(&tenant, Some(binding_hash))
        .await?;
    let jar = jar.add(build_tx_cookie(tx_token));
    Ok((
        jar,
        Json(WebAuthnAuthOptionsResponse {
            challenge_id,
            options,
        }),
    ))
}

/// Verifies a discoverable WebAuthn L3 assertion, updates backup state & sign counter,
/// checks counter regression risk signals, and issues a rotated authenticated session.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/webauthn/authenticate/verify",
    tag = "Authentication",
    request_body = WebAuthnAuthVerifyRequest,
    responses(
        (status = 200, description = "Passkey verified and session issued", body = WebAuthnAuthVerifyResponse),
        (status = 403, description = "Invalid, expired, replayed, or revoked passkey", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn authenticate_verify(
    TenantContext(tenant): TenantContext,
    State(webauthn): State<WebAuthnService>,
    jar: CookieJar,
    Json(body): Json<WebAuthnAuthVerifyRequest>,
) -> Result<(CookieJar, Json<WebAuthnAuthVerifyResponse>), AppError> {
    let binding_hash = jar
        .get(WEBAUTHN_TX_COOKIE)
        .map(|c| hash_browser_binding(c.value()));
    let session = webauthn
        .finish_discoverable_authentication(
            &tenant,
            body.challenge_id,
            binding_hash.as_deref(),
            body.response,
        )
        .await?;

    let https = is_https_issuer(&tenant);
    let jar = jar
        .add(clear_tx_cookie())
        .add(build_session_cookie(session.id, https));
    Ok((
        jar,
        Json(WebAuthnAuthVerifyResponse {
            authenticated: true,
            session_id: session.id.as_uuid(),
            amr: session.amr,
            acr: session.acr,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webauthn_dtos_redact_challenges_in_debug() {
        let opts = WebAuthnAuthOptionsResponse {
            challenge_id: Uuid::nil(),
            options: serde_json::json!({ "challenge": "super-secret-challenge-value" }),
        };
        let opts_dbg = format!("{opts:?}");
        assert!(opts_dbg.contains("[REDACTED]"));
        assert!(!opts_dbg.contains("super-secret-challenge-value"));

        let req = WebAuthnAuthVerifyRequest {
            challenge_id: Uuid::nil(),
            response: serde_json::json!({ "signature": "super-secret-assertion-sig" }),
        };
        let req_dbg = format!("{req:?}");
        assert!(req_dbg.contains("[REDACTED]"));
        assert!(!req_dbg.contains("super-secret-assertion-sig"));
    }

    #[test]
    fn tx_cookies_always_set_secure_http_only_and_same_site_lax() {
        for cookie in [build_tx_cookie("tx-token".into()), clear_tx_cookie()] {
            assert_eq!(cookie.secure(), Some(true));
            assert_eq!(cookie.http_only(), Some(true));
            assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        }
    }
}
