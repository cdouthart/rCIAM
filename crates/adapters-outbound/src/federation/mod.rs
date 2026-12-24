use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::federation::{
    DecodedAccessTokenInspection, DecodedJwtInspection, DecodedSamlAssertion, DryRunErrorDetail,
    FederatedIdentity, OAuthTokenMetadata, OidcClientAuthMethod, OidcDiscoveryMetadata,
    OidcDryRunResponseDetails, OidcIdpConfig, OidcLogoutClaims, SamlDryRunResponseDetails,
    SamlIdpConfig, SamlLogoutData,
};
use rciam_domain::models::key::EncryptionKey;
use rciam_domain::ports::federation::{
    OidcCodeExchangeReport, OidcFederationClient, SamlAssertionVerifier, SamlAuthnRequestInfo,
    SamlFederationClient, SamlInspectionReport, SamlResponseValidationContext,
    TrustedSamlCertificate, VerifiedSamlBearerAssertion,
};
use rciam_domain::values::web::EmailAddress;

use crate::crypto::jwt::{
    JwtHeader, JwtValidation, ParsedDecodingKey, ParsedEncodingKey, decode_header, decode_jws,
    decrypt_jwe_ml_kem, encode_jws, find_jwk_in_list, is_jwe_compact,
};
use crate::http_ssrf::{SsrfHttpClient, SsrfHttpRequest, SsrfPolicy};

/// Upstream OIDC Relying Party HTTP client.
#[derive(Clone)]
pub struct HttpOidcFederationClient {
    http: SsrfHttpClient,
    allow_localhost: bool,
    jwks_cache: Arc<Mutex<HashMap<(String, String), CachedJwksSlot>>>,
}

#[derive(Default)]
struct JwksSlot {
    state: tokio::sync::RwLock<JwksState>,
    refresh: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct JwksState {
    value: Option<(Instant, serde_json::Value)>,
    generation: u64,
    last_kid: Option<Option<String>>,
    retry_after: Option<Instant>,
    last_error: Option<String>,
}

fn jwks_contains(value: &serde_json::Value, kid: Option<&str>) -> bool {
    value
        .get("keys")
        .and_then(|keys| keys.as_array())
        .and_then(|keys| find_jwk_in_list(keys, kid))
        .is_some()
}

type SharedJwksSlot = Arc<JwksSlot>;
type CachedJwksSlot = (Instant, SharedJwksSlot);

impl Default for HttpOidcFederationClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpOidcFederationClient {
    #[must_use]
    pub fn new() -> Self {
        Self {
            http: SsrfHttpClient::new(),
            allow_localhost: false,
            jwks_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Opt-in flag allowing loopback upstream OIDC targets (`localhost` / `127.0.0.1` / `::1`)
    /// for local development and tests while still blocking RFC1918/link-local/metadata IPs.
    #[must_use]
    pub const fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    const fn ssrf_policy(&self) -> SsrfPolicy {
        SsrfPolicy::strict().with_allow_localhost(self.allow_localhost)
    }

    async fn upstream_jwks(
        &self,
        issuer: &str,
        uri: &str,
        kid: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let key = (issuer.to_owned(), uri.to_owned());
        let slot = {
            let mut cache = self.jwks_cache.lock().unwrap_or_else(|e| e.into_inner());
            if !cache.contains_key(&key)
                && cache.len() >= 256
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, (accessed, _))| *accessed)
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
            let (accessed, slot) = cache
                .entry(key)
                .or_insert_with(|| (Instant::now(), Arc::new(JwksSlot::default())));
            *accessed = Instant::now();
            Arc::clone(slot)
        };
        let generation = {
            let state = slot.state.read().await;
            if let Some((expires, value)) = &state.value
                && *expires > Instant::now()
                && jwks_contains(value, kid)
            {
                return Ok(value.clone());
            }
            state.generation
        };
        let _refresh = tokio::time::timeout(Duration::from_secs(10), slot.refresh.lock())
            .await
            .map_err(|_| "upstream JWKS refresh wait timed out".to_owned())?;
        {
            let state = slot.state.read().await;
            if let Some((expires, value)) = &state.value
                && *expires > Instant::now()
                && jwks_contains(value, kid)
            {
                return Ok(value.clone());
            }
            if state
                .retry_after
                .is_some_and(|until| until > Instant::now())
                && !(state.generation == generation.wrapping_add(1)
                    && state.last_error.is_none()
                    && state
                        .last_kid
                        .as_ref()
                        .is_some_and(|last| last.as_deref() != kid))
            {
                if let Some(error) = &state.last_error {
                    return Err(error.clone());
                }
                if let Some((expires, value)) = &state.value
                    && *expires > Instant::now()
                {
                    return Ok(value.clone());
                }
                return Err("upstream JWKS refresh temporarily throttled".into());
            }
        }

        let fetch = async {
            let response = self
                .http
                .send(SsrfHttpRequest::get(uri), &self.ssrf_policy())
                .await
                .map_err(|e| format!("upstream JWKS fetch failed: {e}"))?;
            if !response.status.is_success() {
                return Err(format!(
                    "upstream JWKS request failed: HTTP {}",
                    response.status
                ));
            }
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|e| format!("invalid upstream JWKS JSON: {e}"))?;
            if !value.get("keys").is_some_and(serde_json::Value::is_array) {
                return Err("upstream JWKS missing keys array".into());
            }
            Ok(value)
        };
        let result: Result<serde_json::Value, String> =
            tokio::time::timeout(Duration::from_secs(10), fetch)
                .await
                .unwrap_or_else(|_| Err("upstream JWKS fetch timed out".into()));
        let mut state = slot.state.write().await;
        state.generation = state.generation.wrapping_add(1);
        state.last_kid = Some(kid.map(str::to_owned));
        match &result {
            Ok(value) => {
                state.value = Some((Instant::now() + Duration::from_secs(30), value.clone()));
                state.last_error = None;
                state.retry_after =
                    (!jwks_contains(value, kid)).then(|| Instant::now() + Duration::from_secs(1));
            }
            Err(error) => {
                state.last_error = Some(error.clone());
                state.retry_after = Some(Instant::now() + Duration::from_secs(1));
            }
        }
        result
    }

    async fn verify_id_token_signature_only(
        &self,
        cfg: &OidcIdpConfig,
        h_b64: &str,
        p_b64: &str,
        s_b64: &str,
        full_jws: &str,
    ) -> Result<(), String> {
        let header = decode_header(full_jws)
            .map_err(|e| format!("invalid id_token protected header: {e}"))?;
        let jwk_set = self
            .upstream_jwks(&cfg.issuer_url, &cfg.jwks_uri, header.kid.as_deref())
            .await?;
        let jwks_keys = jwk_set
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "upstream JWKS response missing 'keys' array".to_owned())?;
        let jwk = find_jwk_in_list(jwks_keys, header.kid.as_deref()).ok_or_else(|| {
            match header.kid.as_deref() {
                Some(kid) => format!("no matching JWK found in JWKS for kid '{kid}'"),
                None => "no matching JWK found in JWKS (id_token header has no 'kid' and JWKS does not contain a single key)".into(),
            }
        })?;
        let decoding_key = ParsedDecodingKey::from_jwk(jwk)
            .map_err(|e| format!("unsupported upstream JWK: {e}"))?;
        if header.alg != decoding_key.algorithm().as_str() {
            return Err(format!(
                "id_token alg '{}' does not match JWK algorithm '{}'",
                header.alg,
                decoding_key.algorithm().as_str()
            ));
        }
        let sig_bytes = decode_b64url_bytes(s_b64)
            .ok_or_else(|| "invalid base64url encoding in id_token signature".to_owned())?;
        let signing_input = format!("{h_b64}.{p_b64}");
        decoding_key.verify(signing_input.as_bytes(), &sig_bytes)
    }
}

#[derive(Debug, Deserialize)]
struct UpstreamTokenResponse {
    id_token: Option<String>,
}

#[async_trait]
impl OidcFederationClient for HttpOidcFederationClient {
    async fn exchange_code(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> Result<FederatedIdentity, DomainError> {
        self.exchange_code_with_keys(cfg, code, redirect_uri, code_verifier, &[])
            .await
    }

    async fn exchange_code_with_keys(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        decrypt_keys: &[EncryptionKey],
    ) -> Result<FederatedIdentity, DomainError> {
        self.exchange_code_with_nonce(cfg, code, redirect_uri, code_verifier, None, decrypt_keys)
            .await
    }

    async fn exchange_code_with_nonce(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        expected_nonce: Option<&str>,
        decrypt_keys: &[EncryptionKey],
    ) -> Result<FederatedIdentity, DomainError> {
        let mut form: Vec<(String, String)> = vec![
            ("grant_type".into(), "authorization_code".into()),
            ("code".into(), code.to_owned()),
            ("redirect_uri".into(), redirect_uri.to_owned()),
            ("client_id".into(), cfg.client_id.clone()),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier".into(), verifier.to_owned()));
        }

        let mut basic_header: Option<String> = None;
        match cfg.auth_method {
            OidcClientAuthMethod::ClientSecretBasic => {
                let secret = cfg
                    .client_secret
                    .as_ref()
                    .map(ExposeSecret::expose_secret)
                    .unwrap_or("");
                let basic = STANDARD.encode(format!("{}:{secret}", cfg.client_id));
                basic_header = Some(format!("Basic {basic}"));
            }
            OidcClientAuthMethod::ClientSecretPost => {
                if let Some(secret) = &cfg.client_secret {
                    form.push(("client_secret".into(), secret.expose_secret().to_owned()));
                }
            }
            OidcClientAuthMethod::PrivateKeyJwt => {
                let pem = cfg
                    .private_key_pem
                    .as_ref()
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "OIDC IdP missing private_key_pem for private_key_jwt".into(),
                    })?;
                let assertion = build_client_assertion_jwt(
                    &cfg.client_id,
                    &cfg.token_endpoint,
                    pem.expose_secret(),
                    cfg.private_key_kid.as_deref(),
                )?;
                form.push((
                    "client_assertion_type".into(),
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ));
                form.push(("client_assertion".into(), assertion));
            }
        }

        let mut req = SsrfHttpRequest::post_form(&cfg.token_endpoint, form);
        if let Some(auth_val) = basic_header {
            req = req.header("Authorization", auth_val);
        }

        let token_res = self
            .http
            .send(req, &self.ssrf_policy())
            .await
            .map_err(DomainError::from)?;

        if !token_res.status.is_success() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("upstream OIDC token HTTP {}", token_res.status),
            });
        }

        let body: UpstreamTokenResponse = serde_json::from_slice(&token_res.body)
            .map_err(|e| DomainError::Internal(format!("invalid upstream token JSON: {e}")))?;

        let raw_id_token = body.id_token.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "upstream OIDC response missing id_token".into(),
        })?;

        let id_token = if is_jwe_compact(&raw_id_token) {
            let bytes = decrypt_jwe_ml_kem(decrypt_keys, &raw_id_token)?;
            String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "decrypted upstream id_token is not valid UTF-8".into(),
            })?
        } else {
            raw_id_token
        };

        let header = decode_header(&id_token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("invalid upstream id_token header: {e}"),
        })?;
        let jwk_set = self
            .upstream_jwks(&cfg.issuer_url, &cfg.jwks_uri, header.kid.as_deref())
            .await
            .map_err(DomainError::Internal)?;
        let jwks_keys = jwk_set
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DomainError::Internal("upstream JWKS missing keys array".into()))?;

        let jwk = find_jwk_in_list(jwks_keys, header.kid.as_deref()).ok_or_else(|| {
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "upstream JWK not found".into(),
            }
        })?;

        let decoding_key = ParsedDecodingKey::from_jwk(jwk)
            .map_err(|e| DomainError::Internal(format!("unsupported upstream JWK: {e}")))?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![cfg.issuer_url.clone()];
        validation.expected_audiences = vec![cfg.client_id.clone()];
        validation.required_spec_claims =
            vec!["exp".into(), "iss".into(), "sub".into(), "aud".into()];

        let claims_val =
            decode_jws(&id_token, &decoding_key, &validation).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("upstream id_token verification failed: {e}"),
            })?;
        let claims = claims_val
            .as_object()
            .cloned()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "upstream id_token claims must be a JSON object".into(),
            })?;

        if let Some(expected) = expected_nonce {
            let actual = claims.get("nonce").and_then(|v| v.as_str());
            if actual != Some(expected) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "upstream id_token missing or mismatched nonce".into(),
                });
            }
        }

        let multi_aud = claims
            .get("aud")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.len() > 1);
        if multi_aud || claims.contains_key("azp") {
            let azp =
                claims
                    .get("azp")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "upstream id_token missing or invalid azp claim".into(),
                    })?;
            if azp != cfg.client_id {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "upstream id_token azp does not match client_id".into(),
                });
            }
        }

        let subject = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "upstream id_token missing sub".into(),
            })?
            .to_owned();

        let email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .and_then(|s| EmailAddress::parse(s).ok());
        let email_verified = claims
            .get("email_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let display_name = claims
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let session_index = claims
            .get("sid")
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        Ok(FederatedIdentity {
            subject,
            email,
            email_verified,
            display_name,
            session_index,
            raw_id_token: Some(id_token),
            raw_claims: claims,
        })
    }

    async fn exchange_code_dry_run(
        &self,
        cfg: &OidcIdpConfig,
        code: &str,
        redirect_uri: &str,
        expected_nonce: Option<&str>,
        code_verifier: Option<&str>,
        decrypt_keys: &[EncryptionKey],
    ) -> OidcCodeExchangeReport {
        let mut details = OidcDryRunResponseDetails {
            code_received: true,
            ..OidcDryRunResponseDetails::default()
        };
        let mut warnings = Vec::new();

        let mut form: Vec<(String, String)> = vec![
            ("grant_type".into(), "authorization_code".into()),
            ("code".into(), code.to_owned()),
            ("redirect_uri".into(), redirect_uri.to_owned()),
            ("client_id".into(), cfg.client_id.clone()),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier".into(), verifier.to_owned()));
        }

        let mut basic_header: Option<String> = None;
        match cfg.auth_method {
            OidcClientAuthMethod::ClientSecretBasic => {
                let secret = cfg
                    .client_secret
                    .as_ref()
                    .map(ExposeSecret::expose_secret)
                    .unwrap_or("");
                if secret.is_empty() {
                    warnings.push(
                        "OIDC client_secret is empty while auth_method is client_secret_basic."
                            .into(),
                    );
                }
                let basic = STANDARD.encode(format!("{}:{secret}", cfg.client_id));
                basic_header = Some(format!("Basic {basic}"));
            }
            OidcClientAuthMethod::ClientSecretPost => {
                if let Some(secret) = &cfg.client_secret {
                    form.push(("client_secret".into(), secret.expose_secret().to_owned()));
                } else {
                    warnings.push(
                        "OIDC client_secret is not configured for client_secret_post (public client assumed)."
                            .into(),
                    );
                }
            }
            OidcClientAuthMethod::PrivateKeyJwt => {
                let Some(pem) = cfg.private_key_pem.as_ref() else {
                    return OidcCodeExchangeReport {
                        identity: None,
                        details,
                        error_stage: Some("token_exchange".into()),
                        error: Some(DryRunErrorDetail {
                            code: "invalid_client".into(),
                            description:
                                "OIDC IdP missing private_key_pem for private_key_jwt authentication"
                                    .into(),
                            error_uri: None,
                            http_status: None,
                            raw_response: None,
                        }),
                        warnings,
                    };
                };
                match build_client_assertion_jwt(
                    &cfg.client_id,
                    &cfg.token_endpoint,
                    pem.expose_secret(),
                    cfg.private_key_kid.as_deref(),
                ) {
                    Ok(assertion) => {
                        form.push((
                            "client_assertion_type".into(),
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                        ));
                        form.push(("client_assertion".into(), assertion));
                    }
                    Err(e) => {
                        return OidcCodeExchangeReport {
                            identity: None,
                            details,
                            error_stage: Some("token_exchange".into()),
                            error: Some(DryRunErrorDetail {
                                code: "invalid_client".into(),
                                description: format!(
                                    "Failed to sign private_key_jwt client_assertion: {e}"
                                ),
                                error_uri: None,
                                http_status: None,
                                raw_response: None,
                            }),
                            warnings,
                        };
                    }
                }
            }
        }

        let mut req = SsrfHttpRequest::post_form(&cfg.token_endpoint, form);
        if let Some(auth_val) = basic_header {
            req = req.header("Authorization", auth_val);
        }

        let token_res = match self.http.send(req, &self.ssrf_policy()).await {
            Ok(res) => res,
            Err(e) => {
                return OidcCodeExchangeReport {
                    identity: None,
                    details,
                    error_stage: Some("token_exchange".into()),
                    error: Some(DryRunErrorDetail {
                        code: "token_endpoint_unreachable".into(),
                        description: format!("Upstream OIDC token endpoint request failed: {e}"),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        let status = token_res.status;
        let http_status = status.as_u16();
        details.token_endpoint_http_status = Some(http_status);

        let raw_text = match String::from_utf8(token_res.body) {
            Ok(t) => t,
            Err(e) => {
                return OidcCodeExchangeReport {
                    identity: None,
                    details,
                    error_stage: Some("token_exchange".into()),
                    error: Some(DryRunErrorDetail {
                        code: "token_response_read_error".into(),
                        description: format!("Failed reading upstream OIDC token response: {e}"),
                        error_uri: None,
                        http_status: Some(http_status),
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        if !status.is_success() {
            let err_detail = parse_oauth_error_response(http_status, &raw_text);
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("token_exchange".into()),
                error: Some(err_detail),
                warnings,
            };
        }

        let body_val: serde_json::Value = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(e) => {
                return OidcCodeExchangeReport {
                    identity: None,
                    details,
                    error_stage: Some("token_exchange".into()),
                    error: Some(DryRunErrorDetail {
                        code: "invalid_token_json".into(),
                        description: format!("Upstream token endpoint returned non-JSON body: {e}"),
                        error_uri: None,
                        http_status: Some(http_status),
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        let Some(obj) = body_val.as_object() else {
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("token_exchange".into()),
                error: Some(DryRunErrorDetail {
                    code: "invalid_token_json".into(),
                    description: "Upstream token endpoint JSON response must be an object".into(),
                    error_uri: None,
                    http_status: Some(http_status),
                    raw_response: None,
                }),
                warnings,
            };
        };

        if obj.get("error").and_then(|v| v.as_str()).is_some()
            && obj.get("id_token").is_none()
            && obj.get("access_token").is_none()
        {
            let err_detail = parse_oauth_error_response(http_status, &raw_text);
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("token_exchange".into()),
                error: Some(err_detail),
                warnings,
            };
        }

        let raw_id_token = obj
            .get("id_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let raw_access_token = obj
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let raw_refresh_token = obj
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());

        let mut additional_fields = serde_json::Map::new();
        if let Some(value) = obj.get("ext_expires_in").and_then(|v| v.as_u64()) {
            additional_fields.insert("ext_expires_in".into(), value.into());
        }

        let expires_in = obj.get("expires_in").and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        });

        details.oauth_token_response = Some(OAuthTokenMetadata {
            token_type: obj
                .get("token_type")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            expires_in,
            scope: obj.get("scope").and_then(|v| v.as_str()).map(str::to_owned),
            id_token_present: raw_id_token.is_some(),
            access_token_present: raw_access_token.is_some(),
            refresh_token_present: raw_refresh_token.is_some(),
            additional_fields,
        });

        if let Some(at) = raw_access_token {
            details.access_token = Some(inspect_access_token_unverified(at));
        }

        let Some(raw_id_token_str) = raw_id_token else {
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("token_exchange".into()),
                error: Some(DryRunErrorDetail {
                    code: "missing_id_token".into(),
                    description:
                        "Upstream token response omitted 'id_token' (ensure the 'openid' scope is configured)."
                            .into(),
                    error_uri: None,
                    http_status: Some(http_status),
                    raw_response: None,
                }),
                warnings,
            };
        };

        let was_encrypted = is_jwe_compact(raw_id_token_str);
        let id_token = if was_encrypted {
            let jwe_header = raw_id_token_str
                .split('.')
                .next()
                .and_then(decode_b64url_json_value);
            match decrypt_jwe_ml_kem(decrypt_keys, raw_id_token_str) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        let msg = "Decrypted upstream JWE id_token is not valid UTF-8".to_owned();
                        details.id_token = Some(DecodedJwtInspection {
                            was_encrypted: true,
                            header: jwe_header,
                            payload: None,
                            signature_verified: false,
                            issuer_matched: false,
                            audience_matched: false,
                            nonce_matched: false,
                            not_expired: false,
                            verification_error: Some(msg.clone()),
                        });
                        return OidcCodeExchangeReport {
                            identity: None,
                            details,
                            error_stage: Some("id_token_verification".into()),
                            error: Some(DryRunErrorDetail {
                                code: "jwe_decryption_failed".into(),
                                description: msg,
                                error_uri: None,
                                http_status: Some(http_status),
                                raw_response: None,
                            }),
                            warnings,
                        };
                    }
                },
                Err(e) => {
                    let msg = format!("Failed to decrypt JWE id_token: {e}");
                    details.id_token = Some(DecodedJwtInspection {
                        was_encrypted: true,
                        header: jwe_header,
                        payload: None,
                        signature_verified: false,
                        issuer_matched: false,
                        audience_matched: false,
                        nonce_matched: false,
                        not_expired: false,
                        verification_error: Some(msg.clone()),
                    });
                    return OidcCodeExchangeReport {
                        identity: None,
                        details,
                        error_stage: Some("id_token_verification".into()),
                        error: Some(DryRunErrorDetail {
                            code: "jwe_decryption_failed".into(),
                            description: msg,
                            error_uri: None,
                            http_status: Some(http_status),
                            raw_response: None,
                        }),
                        warnings,
                    };
                }
            }
        } else {
            raw_id_token_str.to_owned()
        };

        // Unverified-decode header & payload BEFORE JWKS fetch and signature verification
        // so admins can inspect claims even if signature, iss, aud, nonce, or exp fails.
        let segments: Vec<&str> = id_token.split('.').collect();
        if segments.len() != 3 {
            let msg = format!(
                "Expected 3-segment compact JWS id_token, got {} segments",
                segments.len()
            );
            details.id_token = Some(DecodedJwtInspection {
                was_encrypted,
                header: segments.first().copied().and_then(decode_b64url_json_value),
                payload: None,
                signature_verified: false,
                issuer_matched: false,
                audience_matched: false,
                nonce_matched: false,
                not_expired: false,
                verification_error: Some(msg.clone()),
            });
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("id_token_verification".into()),
                error: Some(DryRunErrorDetail {
                    code: "malformed_id_token".into(),
                    description: msg,
                    error_uri: None,
                    http_status: Some(http_status),
                    raw_response: None,
                }),
                warnings,
            };
        }

        let (h_b64, p_b64, s_b64) = (segments[0], segments[1], segments[2]);
        let header_json = decode_b64url_json_value(h_b64);
        let payload_map = decode_b64url_json_value(p_b64).and_then(|v| v.as_object().cloned());

        let Some(claims) = payload_map else {
            let msg = "Failed to decode id_token payload as a JSON object".to_owned();
            details.id_token = Some(DecodedJwtInspection {
                was_encrypted,
                header: header_json,
                payload: None,
                signature_verified: false,
                issuer_matched: false,
                audience_matched: false,
                nonce_matched: false,
                not_expired: false,
                verification_error: Some(msg.clone()),
            });
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("id_token_verification".into()),
                error: Some(DryRunErrorDetail {
                    code: "malformed_id_token".into(),
                    description: msg,
                    error_uri: None,
                    http_status: Some(http_status),
                    raw_response: None,
                }),
                warnings,
            };
        };

        let actual_iss = claims.get("iss").and_then(|v| v.as_str());
        let issuer_matched = actual_iss.is_some_and(|iss| iss == cfg.issuer_url);

        let audience_matched = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => s == &cfg.client_id,
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .any(|item| item.as_str() == Some(cfg.client_id.as_str())),
            _ => false,
        };

        let nonce_matched = match expected_nonce {
            Some(expected) => claims.get("nonce").and_then(|v| v.as_str()) == Some(expected),
            None => true,
        };

        let now_ts = Utc::now().timestamp();
        let leeway_secs: i64 = 60;
        let exp_valid = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .is_some_and(|exp| now_ts <= exp.saturating_add(leeway_secs));
        let nbf_valid = claims
            .get("nbf")
            .and_then(serde_json::Value::as_i64)
            .is_none_or(|nbf| now_ts.saturating_add(leeway_secs) >= nbf);
        let not_expired = exp_valid && nbf_valid;

        let sig_check = self
            .verify_id_token_signature_only(cfg, h_b64, p_b64, s_b64, &id_token)
            .await;
        let signature_verified = sig_check.is_ok();

        let mut verification_errors = Vec::new();
        if let Err(sig_err) = sig_check {
            verification_errors.push(sig_err);
        }
        if !issuer_matched {
            verification_errors.push(format!(
                "id_token 'iss' ({}) did not match configured issuer_url ('{}')",
                actual_iss.unwrap_or("<missing>"),
                cfg.issuer_url
            ));
        }
        if !audience_matched {
            let actual_aud = claims
                .get("aud")
                .map(std::string::ToString::to_string)
                .unwrap_or_else(|| "<missing>".into());
            verification_errors.push(format!(
                "id_token 'aud' ({actual_aud}) did not match configured client_id ('{}')",
                cfg.client_id
            ));
        }
        if !nonce_matched {
            verification_errors.push(
                "id_token 'nonce' claim is missing or did not match the authorization request nonce"
                    .into(),
            );
        }
        if !not_expired {
            verification_errors.push(
                "id_token is expired, missing numeric 'exp', or not yet valid ('nbf')".into(),
            );
        }

        let subject_opt = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if subject_opt.is_none() {
            verification_errors.push("id_token is missing required non-empty 'sub' claim".into());
        }

        let verification_error =
            (!verification_errors.is_empty()).then(|| verification_errors.join("; "));

        details.id_token = Some(DecodedJwtInspection {
            was_encrypted,
            header: header_json,
            payload: Some(claims.clone()),
            signature_verified,
            issuer_matched,
            audience_matched,
            nonce_matched,
            not_expired,
            verification_error: verification_error.clone(),
        });

        if let Some(err_msg) = verification_error {
            let code = if !signature_verified {
                "invalid_id_token_signature"
            } else if !issuer_matched {
                "issuer_mismatch"
            } else if !audience_matched {
                "audience_mismatch"
            } else if !nonce_matched {
                "nonce_mismatch"
            } else if !not_expired {
                "expired_id_token"
            } else {
                "invalid_id_token"
            };
            return OidcCodeExchangeReport {
                identity: None,
                details,
                error_stage: Some("id_token_verification".into()),
                error: Some(DryRunErrorDetail {
                    code: code.into(),
                    description: err_msg,
                    error_uri: None,
                    http_status: Some(http_status),
                    raw_response: None,
                }),
                warnings,
            };
        }

        let subject = subject_opt.unwrap_or_default();
        let email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .and_then(|s| EmailAddress::parse(s).ok());
        let email_verified = claims
            .get("email_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let display_name = claims
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let session_index = claims
            .get("sid")
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        OidcCodeExchangeReport {
            identity: Some(FederatedIdentity {
                subject,
                email,
                email_verified,
                display_name,
                session_index,
                raw_id_token: Some(id_token),
                raw_claims: claims,
            }),
            details,
            error_stage: None,
            error: None,
            warnings,
        }
    }

    async fn verify_logout_token(
        &self,
        cfg: &OidcIdpConfig,
        logout_token: &str,
    ) -> Result<OidcLogoutClaims, DomainError> {
        let header = decode_header(logout_token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid logout_token header: {e}"),
        })?;
        let jwk_set = self
            .upstream_jwks(&cfg.issuer_url, &cfg.jwks_uri, header.kid.as_deref())
            .await
            .map_err(DomainError::Internal)?;
        let jwks_keys = jwk_set
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DomainError::Internal("upstream JWKS missing keys array".into()))?;

        let jwk = find_jwk_in_list(jwks_keys, header.kid.as_deref()).ok_or_else(|| {
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "upstream JWK not found for logout_token".into(),
            }
        })?;
        let decoding_key = ParsedDecodingKey::from_jwk(jwk)
            .map_err(|e| DomainError::Internal(format!("unsupported upstream JWK: {e}")))?;

        let mut validation = JwtValidation::new(header.alg);
        validation.expected_issuers = vec![cfg.issuer_url.clone()];
        validation.expected_audiences = vec![cfg.client_id.clone()];
        validation.required_spec_claims = vec!["iss".into(), "aud".into(), "iat".into()];

        let claims_val = decode_jws(logout_token, &decoding_key, &validation).map_err(|e| {
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!("logout_token verification failed: {e}"),
            }
        })?;
        let claims = claims_val.as_object().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "logout_token claims must be a JSON object".into(),
        })?;

        if claims.contains_key("nonce") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token must not contain nonce claim".into(),
            });
        }
        let iat = claims
            .get("iat")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token missing integer iat claim".into(),
            })?;
        let now = Utc::now().timestamp();
        if iat < now.saturating_sub(300) || iat > now.saturating_add(60) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token iat is outside acceptable window".into(),
            });
        }
        let jti = claims
            .get("jti")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token missing non-empty jti claim".into(),
            })?
            .to_owned();
        let has_bcl_event = claims
            .get("events")
            .and_then(|v| v.as_object())
            .is_some_and(|ev| {
                ev.contains_key("http://schemas.openid.net/event/backchannel-logout")
            });
        if !has_bcl_event {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token missing backchannel-logout event".into(),
            });
        }

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let sid = claims
            .get("sid")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if sub.is_none() && sid.is_none() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "logout_token must contain sub or sid".into(),
            });
        }

        Ok(OidcLogoutClaims {
            sub,
            sid,
            jti: Some(jti),
        })
    }

    async fn discover_metadata(
        &self,
        issuer_url: &str,
    ) -> Result<OidcDiscoveryMetadata, DomainError> {
        let trimmed = issuer_url.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed)
            .map_err(|e| DomainError::Validation(format!("invalid issuer_url: {e}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(DomainError::Validation(
                "issuer_url must use http or https".into(),
            ));
        }

        let mut candidates = vec![format!("{trimmed}/.well-known/openid-configuration")];
        let path = parsed.path().trim_end_matches('/');
        if path.is_empty() {
            candidates.push(format!("{trimmed}/.well-known/oauth-authorization-server"));
        } else if let Some(host) = parsed.host_str() {
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            candidates.push(format!(
                "{}://{}{}/.well-known/oauth-authorization-server{}",
                parsed.scheme(),
                host,
                port_part,
                path
            ));
            candidates.push(format!("{trimmed}/.well-known/oauth-authorization-server"));
        }

        let mut last_err: Option<DomainError> = None;
        for url in candidates {
            let resp = match self
                .http
                .send(SsrfHttpRequest::get(&url), &self.ssrf_policy())
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let mapped = DomainError::from(e);
                    if matches!(mapped, DomainError::Validation(_)) {
                        return Err(mapped);
                    }
                    last_err = Some(DomainError::Internal(format!("GET {url} failed: {mapped}")));
                    continue;
                }
            };
            if !resp.status.is_success() {
                last_err = Some(DomainError::Internal(format!(
                    "GET {url} returned HTTP {}",
                    resp.status
                )));
                continue;
            }
            let doc: serde_json::Value = match serde_json::from_slice(&resp.body) {
                Ok(v) => v,
                Err(e) => {
                    last_err = Some(DomainError::Internal(format!(
                        "invalid JSON from {url}: {e}"
                    )));
                    continue;
                }
            };
            let Some(obj) = doc.as_object() else {
                last_err = Some(DomainError::Internal(format!(
                    "metadata from {url} is not a JSON object"
                )));
                continue;
            };

            let scopes_supported: Vec<String> = obj
                .get("scopes_supported")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let auth_methods: Vec<String> = obj
                .get("token_endpoint_auth_methods_supported")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            let recommended_auth_method = if auth_methods.iter().any(|m| m == "client_secret_post")
            {
                Some(OidcClientAuthMethod::ClientSecretPost)
            } else if auth_methods.iter().any(|m| m == "client_secret_basic") {
                Some(OidcClientAuthMethod::ClientSecretBasic)
            } else if auth_methods.iter().any(|m| m == "private_key_jwt") {
                Some(OidcClientAuthMethod::PrivateKeyJwt)
            } else {
                None
            };

            return Ok(OidcDiscoveryMetadata {
                issuer: obj
                    .get("issuer")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                authorization_endpoint: obj
                    .get("authorization_endpoint")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                token_endpoint: obj
                    .get("token_endpoint")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                jwks_uri: obj
                    .get("jwks_uri")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                end_session_endpoint: obj
                    .get("end_session_endpoint")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                frontchannel_logout_supported: obj
                    .get("frontchannel_logout_supported")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                backchannel_logout_supported: obj
                    .get("backchannel_logout_supported")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                scopes_supported,
                token_endpoint_auth_methods_supported: auth_methods,
                recommended_auth_method,
            });
        }

        let last_err = last_err.map_or_else(
            || "no metadata endpoint responded".to_owned(),
            |e| e.to_string(),
        );
        Err(DomainError::Validation(format!(
            "failed to retrieve OIDC/OAuth metadata for '{issuer_url}': {last_err}"
        )))
    }
}

/// SAML 2.0 Service Provider adapter with pure-Rust XML-DSig verification and
/// bounded in-memory assertion-ID replay protection.
#[derive(Clone)]
pub struct Saml2SpClient {
    replay_cache: Arc<xmldsig::SamlAssertionReplayCache>,
}

impl Default for Saml2SpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl Saml2SpClient {
    #[must_use]
    pub fn new() -> Self {
        Self {
            replay_cache: Arc::new(xmldsig::SamlAssertionReplayCache::new()),
        }
    }
}

#[async_trait]
impl SamlFederationClient for Saml2SpClient {
    fn build_authn_request_url(
        &self,
        sp_entity_id: &str,
        acs_url: &str,
        idp: &SamlIdpConfig,
        relay_state: &str,
    ) -> Result<String, DomainError> {
        self.build_authn_request_with_xml(sp_entity_id, acs_url, idp, relay_state)
            .map(|info| info.redirect_url)
    }

    fn build_authn_request_with_xml(
        &self,
        sp_entity_id: &str,
        acs_url: &str,
        idp: &SamlIdpConfig,
        relay_state: &str,
    ) -> Result<SamlAuthnRequestInfo, DomainError> {
        let id = format!("_rciam_{}", Uuid::new_v4().simple());
        let instant = Utc::now().to_rfc3339();
        let xml = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{instant}" Destination="{}" AssertionConsumerServiceURL="{acs_url}"><saml:Issuer>{sp_entity_id}</saml:Issuer></samlp:AuthnRequest>"#,
            idp.sso_url
        );
        let encoded = STANDARD.encode(xml.as_bytes());
        let mut url = Url::parse(&idp.sso_url)
            .map_err(|e| DomainError::Validation(format!("invalid SAML sso_url: {e}")))?;
        url.query_pairs_mut()
            .append_pair("SAMLRequest", &encoded)
            .append_pair("RelayState", relay_state);
        Ok(SamlAuthnRequestInfo {
            redirect_url: url.into(),
            authn_request_xml: Some(xml),
            request_id: Some(id),
        })
    }

    async fn parse_saml_response(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
    ) -> Result<FederatedIdentity, DomainError> {
        self.parse_saml_response_with_context(
            saml_response_b64,
            idp,
            &SamlResponseValidationContext::default(),
        )
        .await
    }

    async fn parse_saml_response_with_context(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
        ctx: &SamlResponseValidationContext<'_>,
    ) -> Result<FederatedIdentity, DomainError> {
        let cleaned_b64: String = saml_response_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = STANDARD
            .decode(&cleaned_b64)
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid base64 SAMLResponse".into(),
            })?;
        let xml = String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "SAMLResponse is not valid UTF-8".into(),
        })?;

        let doc = xmldsig::parse_xml(&xml).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("SAMLResponse XML validation failed: {e}"),
        })?;

        let verified =
            xmldsig::verify_saml_response(&doc, &idp.idp_certificate_pem).map_err(|e| {
                DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!("SAMLResponse XML-DSig verification failed: {e}"),
                }
            })?;

        // 1. Require StatusCode == Success on the verified/parsed Response.
        let status_code = verified
            .response
            .first_child_named(xmldsig::SAMLP_NS, "Status")
            .and_then(|s| s.first_child_named(xmldsig::SAMLP_NS, "StatusCode"))
            .and_then(|sc| sc.attr("Value"))
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAMLResponse missing StatusCode".into(),
            })?;
        if !is_saml_status_success(status_code) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("SAML IdP returned non-Success status '{status_code}'"),
            });
        }

        // 2. Extract claims STRICTLY from the verified <saml:Assertion> DOM subtree.
        let assertion = verified.assertion;
        let assertion_id = assertion
            .attr("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAML assertion missing ID attribute".into(),
            })?;

        let assertion_issuer = assertion
            .first_child_named(xmldsig::SAML_NS, "Issuer")
            .and_then(xmldsig::XmlElement::trimmed_text);
        let response_issuer = verified
            .response
            .first_child_named(xmldsig::SAML_NS, "Issuer")
            .and_then(xmldsig::XmlElement::trimmed_text);

        let expected_idp_entity = idp.entity_id.trim();
        if !expected_idp_entity.is_empty() {
            if let Some(ref iss) = assertion_issuer
                && iss != expected_idp_entity
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML Assertion Issuer ('{iss}') does not match configured IdP Entity ID ('{expected_idp_entity}')"
                    ),
                });
            }
            if let Some(ref iss) = response_issuer
                && iss != expected_idp_entity
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML Response Issuer ('{iss}') does not match configured IdP Entity ID ('{expected_idp_entity}')"
                    ),
                });
            }
            if assertion_issuer.is_none() && response_issuer.is_none() {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML response/assertion missing Issuer".into(),
                });
            }
        }

        let subject_el = assertion
            .first_child_named(xmldsig::SAML_NS, "Subject")
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAML assertion missing Subject".into(),
            })?;
        let subject_conf_data = extract_subject_confirmation_data(subject_el);

        // 3. Validate Destination / SubjectConfirmationData/@Recipient when expected_acs_url is provided.
        if let Some(expected_acs) = ctx.expected_acs_url.filter(|s| !s.is_empty()) {
            let resp_dest = verified.response.attr("Destination");
            let recipient = subject_conf_data.and_then(|scd| scd.attr("Recipient"));
            if let Some(dest) = resp_dest
                && dest != expected_acs
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML Response Destination ('{dest}') does not match expected ACS URL ('{expected_acs}')"
                    ),
                });
            }
            if let Some(rec) = recipient
                && rec != expected_acs
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML SubjectConfirmationData Recipient ('{rec}') does not match expected ACS URL ('{expected_acs}')"
                    ),
                });
            }
            if resp_dest.is_none() && recipient.is_none() {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML response missing Destination / Recipient matching ACS URL"
                        .into(),
                });
            }
        }

        // 4. Validate InResponseTo when expected_in_response_to is provided.
        if let Some(expected_irt) = ctx.expected_in_response_to.filter(|s| !s.is_empty()) {
            let resp_irt = verified.response.attr("InResponseTo");
            let scd_irt = subject_conf_data.and_then(|scd| scd.attr("InResponseTo"));
            if let Some(irt) = resp_irt
                && irt != expected_irt
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML Response InResponseTo ('{irt}') does not match expected request ID"
                    ),
                });
            }
            if let Some(irt) = scd_irt
                && irt != expected_irt
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML SubjectConfirmationData InResponseTo ('{irt}') does not match expected request ID"
                    ),
                });
            }
            if resp_irt.is_none() && scd_irt.is_none() {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML response missing expected InResponseTo".into(),
                });
            }
        }

        // 5. Validate Conditions: NotBefore (60s skew), REQUIRED NotOnOrAfter, and Audience.
        let now = Utc::now();
        let conditions = assertion
            .first_child_named(xmldsig::SAML_NS, "Conditions")
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAML assertion missing Conditions".into(),
            })?;

        if let Some(nbf_str) = conditions.attr("NotBefore") {
            let nbf = DateTime::parse_from_rfc3339(nbf_str).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid SAML NotBefore timestamp".into(),
            })?;
            if now + chrono::Duration::seconds(60) < nbf.with_timezone(&Utc) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML assertion NotBefore is in the future".into(),
                });
            }
        }

        let not_on_or_after_str =
            conditions
                .attr("NotOnOrAfter")
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML assertion missing required NotOnOrAfter".into(),
                })?;
        let not_on_or_after = DateTime::parse_from_rfc3339(not_on_or_after_str)
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid SAML NotOnOrAfter timestamp".into(),
            })?
            .with_timezone(&Utc);
        if not_on_or_after <= now {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAML assertion expired".into(),
            });
        }

        if let Some(expected_sp) = ctx.expected_sp_entity_id.filter(|s| !s.is_empty()) {
            let audiences = extract_audiences_from_conditions(conditions);
            if !audiences.iter().any(|a| a == expected_sp) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: format!(
                        "SAML AudienceRestriction does not include expected SP Entity ID ('{expected_sp}')"
                    ),
                });
            }
        }

        // 6. Extract NameID, SessionIndex, and Attributes strictly from verified Assertion.
        let subject = subject_el
            .first_child_named(xmldsig::SAML_NS, "NameID")
            .and_then(xmldsig::XmlElement::trimmed_text)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAML assertion missing NameID".into(),
            })?;

        let raw_claims = xmldsig::extract_saml_attributes_from_assertion(assertion);
        let session_index = assertion
            .first_child_named(xmldsig::SAML_NS, "AuthnStatement")
            .and_then(|a| a.attr("SessionIndex"))
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        // 7. Assertion-ID replay protection (scoped by IdP issuer).
        let replay_scope = assertion_issuer
            .as_deref()
            .or(response_issuer.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(expected_idp_entity);
        self.replay_cache
            .check_and_record(replay_scope, assertion_id, not_on_or_after, now)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: e.to_string(),
            })?;

        Ok(build_saml_federated_identity(
            subject,
            session_index,
            raw_claims,
        ))
    }

    async fn inspect_saml_response(
        &self,
        saml_response_b64: &str,
        idp: &SamlIdpConfig,
        expected_sp_entity_id: &str,
        expected_acs_url: &str,
    ) -> SamlInspectionReport {
        let mut details = SamlDryRunResponseDetails::default();
        let mut warnings = Vec::new();

        let cleaned_b64: String = saml_response_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = match STANDARD.decode(&cleaned_b64) {
            Ok(b) => b,
            Err(e) => {
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_decode".into()),
                    error: Some(DryRunErrorDetail {
                        code: "invalid_base64".into(),
                        description: format!("SAMLResponse is not valid base64: {e}"),
                        error_uri: None,
                        http_status: None,
                        raw_response: non_empty_truncated(saml_response_b64, 2048),
                    }),
                    warnings,
                };
            }
        };

        let xml = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_decode".into()),
                    error: Some(DryRunErrorDetail {
                        code: "invalid_utf8".into(),
                        description: format!("Decoded SAMLResponse is not valid UTF-8 XML: {e}"),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        details.decoded_xml = Some(xml.clone());

        let doc = match xmldsig::parse_xml(&xml) {
            Ok(d) => d,
            Err(e) => {
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: e.diagnostic_code().into(),
                        description: e.to_string(),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        let root = &doc.root;
        if root.is_named(xmldsig::SAMLP_NS, "Response") {
            details.response_id = root.attr("ID").map(str::to_owned);
            details.in_response_to = root.attr("InResponseTo").map(str::to_owned);
            details.issue_instant = root.attr("IssueInstant").map(str::to_owned);
            details.destination = root.attr("Destination").map(str::to_owned);
            details.issuer = root
                .first_child_named(xmldsig::SAML_NS, "Issuer")
                .and_then(xmldsig::XmlElement::trimmed_text);
            if let Some(status) = root.first_child_named(xmldsig::SAMLP_NS, "Status") {
                details.status_code = status
                    .first_child_named(xmldsig::SAMLP_NS, "StatusCode")
                    .and_then(|sc| sc.attr("Value"))
                    .map(str::to_owned);
                details.status_message = status
                    .first_child_named(xmldsig::SAMLP_NS, "StatusMessage")
                    .and_then(xmldsig::XmlElement::trimmed_text);
            }
        }

        let first_assertion = root.first_child_named(xmldsig::SAML_NS, "Assertion");
        let signature_present = root
            .first_child_named(xmldsig::DS_NS, "Signature")
            .is_some()
            || first_assertion
                .and_then(|a| a.first_child_named(xmldsig::DS_NS, "Signature"))
                .is_some();

        if let Some(assert_el) = first_assertion {
            details.assertion = Some(decode_saml_assertion_details(
                assert_el,
                signature_present,
                false,
                None,
            ));
        }

        // Report non-Success SAML Status before signature/assertion checks so IdP errors remain clear.
        if let Some(sc) = details.status_code.as_deref()
            && !is_saml_status_success(sc)
        {
            let short_code = sc
                .rsplit(':')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(sc)
                .to_owned();
            let description = match details.status_message.as_deref() {
                Some(msg) => format!("SAML IdP returned status '{sc}': {msg}"),
                None => format!("SAML IdP returned non-Success status '{sc}'"),
            };
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_status".into()),
                error: Some(DryRunErrorDetail {
                    code: short_code,
                    description,
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        }

        if details.assertion.is_none() {
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "missing_assertion".into(),
                    description:
                        "SAMLResponse does not contain a <saml:Assertion> element (assertion may be encrypted or omitted)."
                            .into(),
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        }

        // Perform real cryptographic XML-DSig verification (without touching the production replay cache).
        let verified = match xmldsig::verify_saml_response(&doc, &idp.idp_certificate_pem) {
            Ok(v) => {
                details.assertion = Some(decode_saml_assertion_details(
                    v.assertion,
                    true,
                    true,
                    Some(true),
                ));
                v
            }
            Err(err) => {
                if let Some(ref mut a) = details.assertion {
                    a.signature_verified = false;
                    a.certificate_matches_config = match &err {
                        xmldsig::XmlDsigError::MissingCertificate => {
                            warnings.push(
                                "No IdP X.509 certificate (idp_certificate_pem) is configured on this SAML provider."
                                    .into(),
                            );
                            None
                        }
                        xmldsig::XmlDsigError::InvalidCertificate(_) => {
                            warnings.push(
                                "Configured idp_certificate_pem could not be parsed as valid X.509 PEM/DER."
                                    .into(),
                            );
                            Some(false)
                        }
                        xmldsig::XmlDsigError::CertificateMismatch
                        | xmldsig::XmlDsigError::MissingSignature(_)
                        | xmldsig::XmlDsigError::SignatureInvalid(_) => Some(false),
                        _ => None,
                    };
                }
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: err.diagnostic_code().into(),
                        description: err.to_string(),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        };

        let Some(assertion) = details.assertion.clone() else {
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "missing_assertion".into(),
                    description: "Verified SAML assertion details unavailable.".into(),
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        };

        if let Some(dest) = details.destination.as_deref() {
            if !expected_acs_url.is_empty() && dest != expected_acs_url {
                let description = format!(
                    "SAML Response Destination ('{dest}') does not match expected ACS URL ('{expected_acs_url}')"
                );
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: "destination_mismatch".into(),
                        description,
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        } else {
            warnings.push("SAML Response omitted the Destination attribute.".into());
        }

        let effective_issuer = assertion.issuer.as_deref().or(details.issuer.as_deref());
        if let Some(iss) = effective_issuer
            && !idp.entity_id.trim().is_empty()
            && iss != idp.entity_id.trim()
        {
            let description = format!(
                "SAML Issuer ('{iss}') does not match configured IdP Entity ID ('{}')",
                idp.entity_id
            );
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "issuer_mismatch".into(),
                    description,
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        }

        if !assertion.audiences.is_empty() {
            if !expected_sp_entity_id.is_empty()
                && !assertion
                    .audiences
                    .iter()
                    .any(|a| a == expected_sp_entity_id)
            {
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: "audience_mismatch".into(),
                        description: format!(
                            "SAML AudienceRestriction ({:?}) does not include expected SP Entity ID ('{expected_sp_entity_id}')",
                            assertion.audiences
                        ),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        } else if !expected_sp_entity_id.is_empty() {
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "audience_mismatch".into(),
                    description: format!(
                        "SAML Assertion omitted <saml:AudienceRestriction> / <saml:Audience> matching '{expected_sp_entity_id}'."
                    ),
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        }

        let now = Utc::now();
        if let Some(ref nbf_str) = assertion.not_before {
            match DateTime::parse_from_rfc3339(nbf_str) {
                Ok(nbf) => {
                    if now + chrono::Duration::seconds(60) < nbf.with_timezone(&Utc) {
                        return SamlInspectionReport {
                            identity: None,
                            details,
                            error_stage: Some("saml_response_validation".into()),
                            error: Some(DryRunErrorDetail {
                                code: "assertion_not_yet_valid".into(),
                                description: format!(
                                    "SAML Assertion NotBefore ('{nbf_str}') is in the future"
                                ),
                                error_uri: None,
                                http_status: None,
                                raw_response: None,
                            }),
                            warnings,
                        };
                    }
                }
                Err(_) => {
                    return SamlInspectionReport {
                        identity: None,
                        details,
                        error_stage: Some("saml_response_validation".into()),
                        error: Some(DryRunErrorDetail {
                            code: "invalid_conditions".into(),
                            description: format!(
                                "SAML Assertion NotBefore ('{nbf_str}') is not a valid RFC3339 timestamp"
                            ),
                            error_uri: None,
                            http_status: None,
                            raw_response: None,
                        }),
                        warnings,
                    };
                }
            }
        }

        match assertion.not_on_or_after.as_deref() {
            Some(exp_str) => match DateTime::parse_from_rfc3339(exp_str) {
                Ok(exp) => {
                    if exp.with_timezone(&Utc) <= now {
                        return SamlInspectionReport {
                            identity: None,
                            details,
                            error_stage: Some("saml_response_validation".into()),
                            error: Some(DryRunErrorDetail {
                                code: "assertion_expired".into(),
                                description: format!(
                                    "SAML Assertion expired at NotOnOrAfter ('{exp_str}')"
                                ),
                                error_uri: None,
                                http_status: None,
                                raw_response: None,
                            }),
                            warnings,
                        };
                    }
                }
                Err(_) => {
                    return SamlInspectionReport {
                        identity: None,
                        details,
                        error_stage: Some("saml_response_validation".into()),
                        error: Some(DryRunErrorDetail {
                            code: "invalid_conditions".into(),
                            description: format!(
                                "SAML Assertion NotOnOrAfter ('{exp_str}') is not a valid RFC3339 timestamp"
                            ),
                            error_uri: None,
                            http_status: None,
                            raw_response: None,
                        }),
                        warnings,
                    };
                }
            },
            None => {
                return SamlInspectionReport {
                    identity: None,
                    details,
                    error_stage: Some("saml_response_validation".into()),
                    error: Some(DryRunErrorDetail {
                        code: "missing_not_on_or_after".into(),
                        description:
                            "SAML Assertion <saml:Conditions> is missing required NotOnOrAfter"
                                .into(),
                        error_uri: None,
                        http_status: None,
                        raw_response: None,
                    }),
                    warnings,
                };
            }
        }

        let Some(subject) = assertion.subject_name_id.clone() else {
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "missing_name_id".into(),
                    description: "SAML Assertion is missing a <saml:NameID> subject".into(),
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        };

        let raw_claims = xmldsig::extract_saml_attributes_from_assertion(verified.assertion);
        let ident = build_saml_federated_identity(subject, assertion.session_index, raw_claims);

        SamlInspectionReport {
            identity: Some(ident),
            details,
            error_stage: None,
            error: None,
            warnings,
        }
    }

    fn build_logout_request_url(
        &self,
        sp_entity_id: &str,
        slo_url: &str,
        name_id: &str,
        session_index: Option<&str>,
        relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        let id = format!("_rciam_slo_{}", Uuid::new_v4().simple());
        let instant = Utc::now().to_rfc3339();
        let session_index_xml = session_index
            .map(|si| format!("<samlp:SessionIndex>{si}</samlp:SessionIndex>"))
            .unwrap_or_default();
        let xml = format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{instant}" Destination="{slo_url}"><saml:Issuer>{sp_entity_id}</saml:Issuer><saml:NameID>{name_id}</saml:NameID>{session_index_xml}</samlp:LogoutRequest>"#
        );
        let encoded = STANDARD.encode(xml.as_bytes());
        let mut url = Url::parse(slo_url)
            .map_err(|e| DomainError::Validation(format!("invalid SAML slo_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("SAMLRequest", &encoded);
            if let Some(rs) = relay_state {
                pairs.append_pair("RelayState", rs);
            }
        }
        Ok(url.into())
    }

    fn build_logout_response_url(
        &self,
        sp_entity_id: &str,
        slo_url: &str,
        in_response_to: Option<&str>,
        relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        let id = format!("_rciam_slo_resp_{}", Uuid::new_v4().simple());
        let instant = Utc::now().to_rfc3339();
        let in_resp_attr = in_response_to
            .map(|r| format!(r#" InResponseTo="{r}""#))
            .unwrap_or_default();
        let xml = format!(
            r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{instant}" Destination="{slo_url}"{in_resp_attr}><saml:Issuer>{sp_entity_id}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"#
        );
        let encoded = STANDARD.encode(xml.as_bytes());
        let mut url = Url::parse(slo_url)
            .map_err(|e| DomainError::Validation(format!("invalid SAML slo_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("SAMLResponse", &encoded);
            if let Some(rs) = relay_state {
                pairs.append_pair("RelayState", rs);
            }
        }
        Ok(url.into())
    }

    fn parse_saml_logout_request(
        &self,
        _saml_request_b64: &str,
    ) -> Result<SamlLogoutData, DomainError> {
        Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description:
                "SAML LogoutRequest cannot be parsed without cryptographic IdP certificate verification"
                    .into(),
        })
    }

    fn verify_and_parse_saml_logout_request(
        &self,
        saml_request_b64: &str,
        idp: &SamlIdpConfig,
        expected_destination: Option<&str>,
    ) -> Result<SamlLogoutData, DomainError> {
        let cleaned_b64: String = saml_request_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = STANDARD
            .decode(&cleaned_b64)
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid base64 SAMLRequest".into(),
            })?;
        let xml = String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "SAMLRequest is not valid UTF-8".into(),
        })?;

        let doc = xmldsig::parse_xml(&xml).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("SAMLRequest XML validation failed: {e}"),
        })?;

        let logout_req = xmldsig::verify_saml_logout_request(&doc, &idp.idp_certificate_pem)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!("SAML LogoutRequest XML-DSig verification failed: {e}"),
            })?;

        let expected_idp_entity = idp.entity_id.trim();
        if !expected_idp_entity.is_empty() {
            let issuer = logout_req
                .first_child_named(xmldsig::SAML_NS, "Issuer")
                .and_then(xmldsig::XmlElement::trimmed_text)
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "SAML LogoutRequest missing Issuer".into(),
                })?;
            if issuer != expected_idp_entity {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: format!(
                        "SAML LogoutRequest Issuer ('{issuer}') does not match configured IdP Entity ID ('{expected_idp_entity}')"
                    ),
                });
            }
        }

        if let Some(expected_dest) = expected_destination.filter(|s| !s.is_empty())
            && let Some(dest) = logout_req.attr("Destination")
            && dest != expected_dest
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: format!(
                    "SAML LogoutRequest Destination ('{dest}') does not match expected SLO URL ('{expected_dest}')"
                ),
            });
        }

        let name_id = logout_req
            .first_child_named(xmldsig::SAML_NS, "NameID")
            .and_then(xmldsig::XmlElement::trimmed_text)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "SAML LogoutRequest missing NameID".into(),
            })?;
        let session_index = logout_req
            .first_child_named(xmldsig::SAMLP_NS, "SessionIndex")
            .and_then(xmldsig::XmlElement::trimmed_text);
        let request_id = logout_req
            .attr("ID")
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(SamlLogoutData {
            name_id,
            session_index,
            request_id,
        })
    }
}

#[async_trait]
impl SamlAssertionVerifier for Saml2SpClient {
    async fn verify_saml_bearer_assertion(
        &self,
        xml: &str,
        trusted_certificates: &[TrustedSamlCertificate],
        expected_audiences: &[String],
        replay_scope: &str,
    ) -> Result<VerifiedSamlBearerAssertion, DomainError> {
        if trusted_certificates.is_empty() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description:
                    "no trusted X.509 certificates configured for SAML 2.0 bearer assertion verification"
                        .into(),
            });
        }

        let doc = xmldsig::parse_xml(xml).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!("SAML assertion XML validation failed: {e}"),
        })?;

        let mut verified_assertion: Option<(&xmldsig::XmlElement, String)> = None;
        let mut last_err: Option<String> = None;

        for cert in trusted_certificates {
            match xmldsig::verify_saml_assertion(&doc, &cert.certificate_pem) {
                Ok(assertion_el) => {
                    let Some(issuer) = assertion_el
                        .first_child_named(xmldsig::SAML_NS, "Issuer")
                        .and_then(xmldsig::XmlElement::trimmed_text)
                    else {
                        return Err(DomainError::OAuth {
                            code: OAuthErrorCode::InvalidGrant,
                            description: "SAML assertion missing required Issuer".into(),
                        });
                    };
                    if let Some(ref expected_iss) = cert.expected_issuer
                        && !expected_iss.is_empty()
                        && &issuer != expected_iss
                    {
                        last_err = Some(format!(
                            "SAML assertion Issuer ('{issuer}') does not match expected IdP Entity ID ('{expected_iss}')"
                        ));
                        continue;
                    }
                    verified_assertion = Some((assertion_el, issuer));
                    break;
                }
                Err(e) => {
                    last_err = Some(e.to_string());
                }
            }
        }

        let (assertion, issuer) = verified_assertion.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: format!(
                "SAML assertion XML-DSig verification failed: {}",
                last_err.unwrap_or_else(|| "no matching trusted certificate".into())
            ),
        })?;

        let assertion_id = assertion
            .attr("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion missing ID attribute".into(),
            })?
            .to_owned();

        let now = Utc::now();
        let conditions = assertion
            .first_child_named(xmldsig::SAML_NS, "Conditions")
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion missing required Conditions".into(),
            })?;

        if let Some(nbf_str) = conditions.attr("NotBefore") {
            let nbf = DateTime::parse_from_rfc3339(nbf_str).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid SAML NotBefore timestamp".into(),
            })?;
            if now + chrono::Duration::seconds(60) < nbf.with_timezone(&Utc) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "SAML assertion NotBefore is in the future".into(),
                });
            }
        }

        let not_on_or_after_str =
            conditions
                .attr("NotOnOrAfter")
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidGrant,
                    description: "SAML assertion missing required NotOnOrAfter".into(),
                })?;
        let not_on_or_after = DateTime::parse_from_rfc3339(not_on_or_after_str)
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid SAML NotOnOrAfter timestamp".into(),
            })?
            .with_timezone(&Utc);
        if not_on_or_after <= now {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion has expired".into(),
            });
        }

        let audiences = extract_audiences_from_conditions(conditions);
        if expected_audiences.is_empty()
            || !audiences
                .iter()
                .any(|a| expected_audiences.iter().any(|exp| exp == a))
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion Audience does not match authorization server".into(),
            });
        }

        let subject = assertion
            .first_child_named(xmldsig::SAML_NS, "Subject")
            .and_then(|s| s.first_child_named(xmldsig::SAML_NS, "NameID"))
            .and_then(xmldsig::XmlElement::trimmed_text)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion missing NameID".into(),
            })?;

        let scoped_key = format!("{replay_scope}:{issuer}");
        self.replay_cache
            .check_and_record(&scoped_key, &assertion_id, not_on_or_after, now)
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: e.to_string(),
            })?;

        Ok(VerifiedSamlBearerAssertion {
            assertion_id,
            issuer,
            subject,
            not_on_or_after,
        })
    }
}

fn extract_subject_confirmation_data(
    subject_el: &xmldsig::XmlElement,
) -> Option<&xmldsig::XmlElement> {
    subject_el
        .child_elements_named(xmldsig::SAML_NS, "SubjectConfirmation")
        .find_map(|sc| sc.first_child_named(xmldsig::SAML_NS, "SubjectConfirmationData"))
}

fn extract_audiences_from_conditions(conditions: &xmldsig::XmlElement) -> Vec<String> {
    let mut audiences = Vec::new();
    for ar in conditions.child_elements_named(xmldsig::SAML_NS, "AudienceRestriction") {
        for aud in ar.child_elements_named(xmldsig::SAML_NS, "Audience") {
            if let Some(txt) = aud.trimmed_text() {
                audiences.push(txt);
            }
        }
    }
    audiences
}

fn decode_saml_assertion_details(
    assert_el: &xmldsig::XmlElement,
    signature_present: bool,
    signature_verified: bool,
    certificate_matches_config: Option<bool>,
) -> DecodedSamlAssertion {
    let assertion_id = assert_el.attr("ID").map(str::to_owned);
    let issuer = assert_el
        .first_child_named(xmldsig::SAML_NS, "Issuer")
        .and_then(xmldsig::XmlElement::trimmed_text);

    let (subject_name_id, name_id_format) = match assert_el
        .first_child_named(xmldsig::SAML_NS, "Subject")
        .and_then(|s| s.first_child_named(xmldsig::SAML_NS, "NameID"))
    {
        Some(name_el) => (
            name_el.trimmed_text(),
            name_el.attr("Format").map(str::to_owned),
        ),
        None => (None, None),
    };

    let authn_stmt = assert_el.first_child_named(xmldsig::SAML_NS, "AuthnStatement");
    let session_index = authn_stmt
        .and_then(|a| a.attr("SessionIndex"))
        .map(str::to_owned);
    let authn_instant = authn_stmt
        .and_then(|a| a.attr("AuthnInstant"))
        .map(str::to_owned);
    let authn_context_class_ref = authn_stmt
        .and_then(|a| a.first_child_named(xmldsig::SAML_NS, "AuthnContext"))
        .and_then(|ac| ac.first_child_named(xmldsig::SAML_NS, "AuthnContextClassRef"))
        .and_then(xmldsig::XmlElement::trimmed_text);

    let conditions = assert_el.first_child_named(xmldsig::SAML_NS, "Conditions");
    let not_before = conditions
        .and_then(|c| c.attr("NotBefore"))
        .map(str::to_owned);
    let not_on_or_after = conditions
        .and_then(|c| c.attr("NotOnOrAfter"))
        .map(str::to_owned);
    let audiences = conditions
        .map(extract_audiences_from_conditions)
        .unwrap_or_default();

    let attributes = xmldsig::extract_saml_attributes_from_assertion(assert_el);

    DecodedSamlAssertion {
        assertion_id,
        issuer,
        subject_name_id,
        name_id_format,
        session_index,
        authn_instant,
        authn_context_class_ref,
        not_before,
        not_on_or_after,
        audiences,
        signature_present,
        signature_verified,
        certificate_matches_config,
        attributes,
    }
}

fn build_saml_federated_identity(
    subject: String,
    session_index: Option<String>,
    raw_claims: serde_json::Map<String, serde_json::Value>,
) -> FederatedIdentity {
    let email = raw_claims
        .get("email")
        .and_then(first_json_string)
        .and_then(|s| EmailAddress::parse(s).ok())
        .or_else(|| EmailAddress::parse(&subject).ok());
    let display_name = raw_claims
        .get("displayName")
        .or_else(|| raw_claims.get("name"))
        .and_then(first_json_string)
        .map(str::to_owned);
    let email_verified = email.is_some();
    FederatedIdentity {
        subject,
        email,
        email_verified,
        display_name,
        session_index,
        raw_id_token: None,
        raw_claims,
    }
}

fn build_client_assertion_jwt(
    client_id: &str,
    token_endpoint: &str,
    pem: &str,
    kid: Option<&str>,
) -> Result<String, DomainError> {
    let (alg, key) = ParsedEncodingKey::detect_from_pkcs8_pem(pem)?;
    let header = JwtHeader {
        alg: alg.as_str().to_owned(),
        typ: Some("JWT".to_owned()),
        kid: kid.filter(|s| !s.is_empty()).map(str::to_owned),
        cty: None,
        enc: None,
        jwk: None,
    };
    let now = Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": token_endpoint,
        "iat": now,
        "exp": now + 60,
        "jti": Uuid::new_v4().to_string(),
    });
    encode_jws(&header, &claims, &key)
}

fn non_empty_truncated(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    Some(out)
}

fn parse_oauth_error_response(http_status: u16, raw_text: &str) -> DryRunErrorDetail {
    let code = serde_json::from_str::<serde_json::Value>(raw_text)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
        .filter(|code| {
            matches!(
                code.as_str(),
                "invalid_request"
                    | "invalid_client"
                    | "invalid_grant"
                    | "unauthorized_client"
                    | "unsupported_grant_type"
                    | "invalid_scope"
            )
        })
        .unwrap_or_else(|| format!("http_{http_status}"));
    DryRunErrorDetail {
        description: format!("Upstream OIDC token endpoint returned HTTP {http_status} ({code})"),
        code,
        error_uri: None,
        http_status: Some(http_status),
        raw_response: None,
    }
}

fn decode_b64url_bytes(segment: &str) -> Option<Vec<u8>> {
    let trimmed = segment.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed).ok()
}

fn decode_b64url_json_value(segment: &str) -> Option<serde_json::Value> {
    let bytes = decode_b64url_bytes(segment)?;
    serde_json::from_slice(&bytes).ok()
}

fn inspect_access_token_unverified(token: &str) -> DecodedAccessTokenInspection {
    let mut parts = token.split('.');
    if let (Some(h), Some(p), Some(_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
        && let Some(hdr_val) = decode_b64url_json_value(h)
        && hdr_val.is_object()
        && let Some(pay_val) = decode_b64url_json_value(p)
        && let Some(pay_obj) = pay_val.as_object()
    {
        return DecodedAccessTokenInspection {
            format: "jwt".into(),
            header: Some(hdr_val),
            payload: Some(pay_obj.clone()),
        };
    }
    DecodedAccessTokenInspection {
        format: "opaque".into(),
        header: None,
        payload: None,
    }
}

fn is_saml_status_success(status_code: &str) -> bool {
    status_code == "Success" || status_code.ends_with(":Success")
}

fn first_json_string(val: &serde_json::Value) -> Option<&str> {
    match val {
        serde_json::Value::String(s) => Some(s.as_str()),
        serde_json::Value::Array(arr) => arr.iter().find_map(|item| item.as_str()),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn upstream_jwks_coalesces_reads_and_refreshes_for_unknown_key() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/jwks", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for kid in ["first", "second", "second"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).await.unwrap();
                    assert!(read > 0 && request.len() + read <= 8192);
                    request.extend_from_slice(&buffer[..read]);
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                let body = format!(r#"{{"keys":[{{"kid":"{kid}"}}]}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let (first, concurrent) = tokio::join!(
            client.upstream_jwks("issuer", &uri, Some("first")),
            client.upstream_jwks("issuer", &uri, Some("first"))
        );
        assert_eq!(first.unwrap()["keys"][0]["kid"], "first");
        assert_eq!(concurrent.unwrap()["keys"][0]["kid"], "first");
        assert_eq!(
            client
                .upstream_jwks("issuer", &uri, Some("second"))
                .await
                .unwrap()["keys"][0]["kid"],
            "second"
        );
        let (missing, concurrent) =
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(
                    client.upstream_jwks("issuer", &uri, Some("missing")),
                    client.upstream_jwks("issuer", &uri, Some("missing"))
                )
            })
            .await
            .unwrap();
        assert_eq!(missing.unwrap()["keys"][0]["kid"], "second");
        assert_eq!(concurrent.unwrap()["keys"][0]["kid"], "second");
        assert_eq!(
            client
                .upstream_jwks("issuer", &uri, Some("another-missing"))
                .await
                .unwrap()["keys"][0]["kid"],
            "second"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cached_keys_remain_available_and_different_waiting_kids_refresh() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::oneshot;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/jwks", listener.local_addr().unwrap());
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut started = Some(started_tx);
            let mut release = Some(release_rx);
            for (index, kid) in ["known", "known", "rotated"].into_iter().enumerate() {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).await.unwrap();
                    assert!(read > 0 && request.len() + read <= 8192);
                    request.extend_from_slice(&buffer[..read]);
                }
                if index == 1 {
                    started.take().unwrap().send(()).unwrap();
                    release.take().unwrap().await.unwrap();
                }
                let body = format!(r#"{{"keys":[{{"kid":"{kid}"}}]}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        client
            .upstream_jwks("issuer", &uri, Some("known"))
            .await
            .unwrap();
        let first = tokio::spawn({
            let client = client.clone();
            let uri = uri.clone();
            async move { client.upstream_jwks("issuer", &uri, Some("missing")).await }
        });
        started_rx.await.unwrap();
        let cached = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            client.upstream_jwks("issuer", &uri, Some("known")),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(cached["keys"][0]["kid"], "known");
        let rotated = client.upstream_jwks("issuer", &uri, Some("rotated"));
        tokio::pin!(rotated);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut rotated)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        assert_eq!(first.await.unwrap().unwrap()["keys"][0]["kid"], "known");
        assert_eq!(rotated.await.unwrap()["keys"][0]["kid"], "rotated");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_jwks_refresh_is_backed_off_without_blocking_cached_keys() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/jwks", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for response in [
                "HTTP/1.1 200 OK\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{\"keys\":[{\"kid\":\"known\"}]}",
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        client
            .upstream_jwks("issuer", &uri, Some("known"))
            .await
            .unwrap();
        let first = client
            .upstream_jwks("issuer", &uri, Some("missing"))
            .await
            .unwrap_err();
        let second = client
            .upstream_jwks("issuer", &uri, Some("other"))
            .await
            .unwrap_err();
        assert_eq!(first, second);
        assert_eq!(
            client
                .upstream_jwks("issuer", &uri, Some("known"))
                .await
                .unwrap()["keys"][0]["kid"],
            "known"
        );
        server.await.unwrap();
    }

    #[test]
    fn token_errors_do_not_persist_upstream_secrets() {
        for body in [
            r#"{"error":"invalid_client","error_description":"secret-value","error_uri":"secret-value","session_token":"secret-value"}"#,
            r#"{"error":"secret-value"}"#,
            "secret-value",
        ] {
            let error = parse_oauth_error_response(401, body);
            assert!(
                !serde_json::to_string(&error)
                    .unwrap()
                    .contains("secret-value")
            );
        }
    }

    #[tokio::test]
    async fn saml2_sp_builds_authn_request_and_parses_signed_attributes() {
        let signer = xmldsig::test_support::default_rsa_signer();
        let sp = Saml2SpClient::new();
        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: None,
            idp_certificate_pem: signer.cert_pem().to_owned(),
        };

        let req_info = sp
            .build_authn_request_with_xml(
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/okta/acs",
                &idp,
                "relay123",
            )
            .unwrap();
        assert!(req_info.redirect_url.contains("SAMLRequest="));
        assert!(req_info.redirect_url.contains("RelayState=relay123"));
        let req_id = req_info.request_id.unwrap();

        let exp = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let raw_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_signed_1" InResponseTo="{req_id}" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/okta/acs"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_signed_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>fed-alice@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>engineering</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        );
        let signed_xml = signer
            .sign_enveloped_default(&raw_xml, "_assert_signed_1")
            .unwrap();
        let b64 = STANDARD.encode(signed_xml.as_bytes());
        let ctx = SamlResponseValidationContext {
            expected_sp_entity_id: Some("http://localhost:8080/t/dev"),
            expected_acs_url: Some("http://localhost:8080/t/dev/federation/saml/okta/acs"),
            expected_in_response_to: Some(&req_id),
        };
        let ident = sp
            .parse_saml_response_with_context(&b64, &idp, &ctx)
            .await
            .unwrap();
        assert_eq!(ident.subject, "fed-alice@example.com");
        assert_eq!(ident.raw_claims["department"], "engineering");

        // Replaying the same assertion ID must fail closed.
        assert!(
            sp.parse_saml_response_with_context(&b64, &idp, &ctx)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn oidc_federation_verifies_pq_mldsa_jwks_and_decrypts_mlkem_jwe() {
        use crate::crypto::CryptoProvider;
        use rciam_domain::models::key::{EncryptionAlgorithm, SigningAlgorithm};
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{KeyId, TenantId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let idp_sig_key = crypto
            .generate_signing_key(
                tenant_id,
                KeyId::parse("idp-pq-1").unwrap(),
                SigningAlgorithm::MlDsa65,
            )
            .await
            .unwrap();
        let sp_enc_key = crypto
            .generate_encryption_key(
                tenant_id,
                KeyId::parse("sp-enc-1").unwrap(),
                EncryptionAlgorithm::MlKem768,
            )
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");

        let now = Utc::now().timestamp();
        let id_claims = serde_json::json!({
            "iss": issuer,
            "sub": "pq-fed-user-42",
            "aud": "rciam-rp-client",
            "email": "pq-fed@example.com",
            "email_verified": true,
            "name": "PQ Federated User",
            "iat": now,
            "exp": now + 300,
        });
        let signed_id_token = crypto.sign_jwt(&idp_sig_key, &id_claims).await.unwrap();
        let encrypted_id_token = crypto
            .encrypt_jwe(
                &sp_enc_key.public_jwk,
                signed_id_token.as_bytes(),
                Some("JWT"),
            )
            .await
            .unwrap();

        let jwks_body = serde_json::json!({ "keys": [idp_sig_key.public_jwk] }).to_string();
        let token_body = serde_json::json!({ "id_token": encrypted_id_token }).to_string();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /token") {
                    &token_body
                } else {
                    &jwks_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: issuer.clone(),
            client_id: "rciam-rp-client".into(),
            auth_method: OidcClientAuthMethod::ClientSecretPost,
            client_secret: Some(secrecy::SecretString::from("secret".to_owned())),
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid email profile".into(),
        };

        let ident = client
            .exchange_code_with_keys(
                &cfg,
                "code-123",
                "http://localhost/callback",
                None,
                &[sp_enc_key],
            )
            .await
            .unwrap();
        assert_eq!(ident.subject, "pq-fed-user-42");
        assert_eq!(ident.email.unwrap().as_str(), "pq-fed@example.com");
        assert!(ident.email_verified);
        assert_eq!(ident.display_name.as_deref(), Some("PQ Federated User"));
        server.await.unwrap();
    }

    #[test]
    fn saml2_sp_builds_and_verifies_signed_logout_request_and_response() {
        let signer = xmldsig::test_support::default_rsa_signer();
        let sp = Saml2SpClient::new();
        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: Some("https://idp.example.com/slo".into()),
            idp_certificate_pem: signer.cert_pem().to_owned(),
        };

        // Outbound LogoutRequest builder still produces valid base64 XML.
        let req_url = sp
            .build_logout_request_url(
                "http://localhost:8080/t/dev",
                "https://idp.example.com/slo",
                "alice@example.com",
                Some("sess-42"),
                Some("/logged-out"),
            )
            .unwrap();
        let parsed_url = Url::parse(&req_url).unwrap();
        let unsigned_req = parsed_url
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap()
            .1;

        // Unsigned LogoutRequest must fail closed on both unverified and verified methods.
        assert!(sp.parse_saml_logout_request(&unsigned_req).is_err());
        assert!(
            sp.verify_and_parse_saml_logout_request(&unsigned_req, &idp, None)
                .is_err()
        );

        // Signed inbound LogoutRequest from IdP succeeds.
        let inbound_logout_xml = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_idp_slo_req_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/idp/slo"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID>alice@example.com</saml:NameID><samlp:SessionIndex>sess-42</samlp:SessionIndex></samlp:LogoutRequest>"#;
        let signed_logout = signer
            .sign_enveloped_default(inbound_logout_xml, "_idp_slo_req_1")
            .unwrap();
        let signed_b64 = STANDARD.encode(signed_logout.as_bytes());
        let data = sp
            .verify_and_parse_saml_logout_request(
                &signed_b64,
                &idp,
                Some("http://localhost:8080/t/dev/federation/saml/idp/slo"),
            )
            .unwrap();
        assert_eq!(data.name_id, "alice@example.com");
        assert_eq!(data.session_index.as_deref(), Some("sess-42"));
        assert_eq!(data.request_id.as_deref(), Some("_idp_slo_req_1"));

        let resp_url = sp
            .build_logout_response_url(
                "http://localhost:8080/t/dev",
                "https://idp.example.com/slo",
                data.request_id.as_deref(),
                Some("/logged-out"),
            )
            .unwrap();
        assert!(resp_url.contains("SAMLResponse="));
        assert!(resp_url.contains("RelayState=%2Flogged-out"));
    }

    #[tokio::test]
    async fn oidc_discover_metadata_supports_oidc_and_oauth_as_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}/oauth-only");

        let iss_clone = issuer.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /.well-known/oauth-authorization-server/oauth-only ") {
                    let body = serde_json::json!({
                        "issuer": iss_clone,
                        "authorization_endpoint": format!("{iss_clone}/authorize"),
                        "token_endpoint": format!("{iss_clone}/token"),
                        "jwks_uri": format!("{iss_clone}/jwks"),
                        "end_session_endpoint": format!("{iss_clone}/logout"),
                        "frontchannel_logout_supported": true,
                        "backchannel_logout_supported": true,
                        "scopes_supported": ["openid", "profile", "email"],
                        "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            }
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let meta = client.discover_metadata(&issuer).await.unwrap();
        assert_eq!(meta.issuer.as_deref(), Some(issuer.as_str()));
        assert_eq!(
            meta.authorization_endpoint.as_deref(),
            Some(format!("{issuer}/authorize").as_str())
        );
        assert_eq!(
            meta.token_endpoint.as_deref(),
            Some(format!("{issuer}/token").as_str())
        );
        assert_eq!(
            meta.jwks_uri.as_deref(),
            Some(format!("{issuer}/jwks").as_str())
        );
        assert_eq!(
            meta.end_session_endpoint.as_deref(),
            Some(format!("{issuer}/logout").as_str())
        );
        assert!(meta.frontchannel_logout_supported);
        assert!(meta.backchannel_logout_supported);
        assert_eq!(
            meta.recommended_auth_method,
            Some(OidcClientAuthMethod::ClientSecretBasic)
        );
        server.abort();
    }

    #[tokio::test]
    async fn oidc_dry_run_captures_401_invalid_client_oauth_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await.unwrap();
            let body = serde_json::json!({
                "error": "invalid_client",
                "error_description": "Client secret authentication failed",
                "error_uri": "https://idp.example.com/docs/errors#invalid_client"
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: issuer.clone(),
            client_id: "bad-client".into(),
            auth_method: OidcClientAuthMethod::ClientSecretBasic,
            client_secret: Some(secrecy::SecretString::from("wrong-secret".to_owned())),
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid email".into(),
        };

        let report = client
            .exchange_code_dry_run(
                &cfg,
                "auth-code-1",
                "http://localhost:8080/t/dev/federation/oidc/okta/callback",
                Some("nonce-1"),
                None,
                &[],
            )
            .await;

        assert!(report.identity.is_none());
        assert_eq!(report.error_stage.as_deref(), Some("token_exchange"));
        assert_eq!(report.details.token_endpoint_http_status, Some(401));
        let err = report.error.unwrap();
        assert_eq!(err.code, "invalid_client");
        assert_eq!(
            err.description,
            "Upstream OIDC token endpoint returned HTTP 401 (invalid_client)"
        );
        assert!(err.error_uri.is_none());
        assert_eq!(err.http_status, Some(401));
        assert!(err.raw_response.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oidc_dry_run_returns_decoded_id_token_on_issuer_and_audience_mismatch_and_inspects_jwt_access_token()
     {
        use crate::crypto::CryptoProvider;
        use rciam_domain::models::key::SigningAlgorithm;
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{KeyId, TenantId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let sig_key = crypto
            .generate_signing_key(
                tenant_id,
                KeyId::parse("idp-ed-1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let now = Utc::now().timestamp();
        let id_claims = serde_json::json!({
            "iss": "https://unexpected-issuer.example.com",
            "sub": "user-mismatch-99",
            "aud": "different-client-id",
            "nonce": "expected-nonce",
            "email": "mismatch@example.com",
            "department": "security",
            "iat": now,
            "exp": now + 300,
        });
        let signed_id_token = crypto.sign_jwt(&sig_key, &id_claims).await.unwrap();

        let at_claims = serde_json::json!({
            "iss": "https://unexpected-issuer.example.com",
            "sub": "user-mismatch-99",
            "scope": "openid profile email",
            "roles": ["viewer"],
            "exp": now + 300,
        });
        let jwt_access_token = crypto.sign_jwt(&sig_key, &at_claims).await.unwrap();

        let jwks_body = serde_json::json!({ "keys": [sig_key.public_jwk] }).to_string();
        let token_body = serde_json::json!({
            "access_token": jwt_access_token,
            "refresh_token": "secret-rt-do-not-expose",
            "id_token": signed_id_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid profile email",
            "ext_expires_in": 7200,
            "session_token": "do-not-persist",
            "custom": {"credential": "do-not-persist"}
        })
        .to_string();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /token") {
                    &token_body
                } else {
                    &jwks_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: base_url.clone(),
            client_id: "configured-client-id".into(),
            auth_method: OidcClientAuthMethod::ClientSecretPost,
            client_secret: Some(secrecy::SecretString::from("secret".to_owned())),
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{base_url}/authorize"),
            token_endpoint: format!("{base_url}/token"),
            jwks_uri: format!("{base_url}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid profile email".into(),
        };

        let report = client
            .exchange_code_dry_run(
                &cfg,
                "code-abc",
                "http://localhost:8080/callback",
                Some("expected-nonce"),
                None,
                &[],
            )
            .await;

        assert!(report.identity.is_none());
        assert_eq!(report.error_stage.as_deref(), Some("id_token_verification"));
        let err = report.error.unwrap();
        assert_eq!(err.code, "issuer_mismatch");

        let meta = report.details.oauth_token_response.unwrap();
        assert_eq!(meta.token_type.as_deref(), Some("Bearer"));
        assert_eq!(meta.expires_in, Some(3600));
        assert!(meta.id_token_present);
        assert!(meta.access_token_present);
        assert!(meta.refresh_token_present);
        assert_eq!(meta.additional_fields["ext_expires_in"], 7200);
        assert!(!meta.additional_fields.contains_key("access_token"));
        assert!(!meta.additional_fields.contains_key("refresh_token"));
        assert!(!meta.additional_fields.contains_key("id_token"));
        assert_eq!(meta.additional_fields.len(), 1);

        let id_inspection = report.details.id_token.unwrap();
        assert!(id_inspection.signature_verified);
        assert!(!id_inspection.issuer_matched);
        assert!(!id_inspection.audience_matched);
        assert!(id_inspection.nonce_matched);
        assert!(id_inspection.not_expired);
        assert!(id_inspection.verification_error.is_some());
        let id_payload = id_inspection.payload.unwrap();
        assert_eq!(id_payload["sub"], "user-mismatch-99");
        assert_eq!(id_payload["department"], "security");

        let at_inspection = report.details.access_token.unwrap();
        assert_eq!(at_inspection.format, "jwt");
        assert!(at_inspection.header.is_some());
        assert_eq!(
            at_inspection.payload.unwrap()["roles"],
            serde_json::json!(["viewer"])
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn oidc_dry_run_reports_opaque_access_token_and_valid_identity_on_success() {
        use crate::crypto::CryptoProvider;
        use rciam_domain::models::key::SigningAlgorithm;
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{KeyId, TenantId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let crypto = CryptoProvider::new();
        let sig_key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("idp-ok-1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");

        let now = Utc::now().timestamp();
        let id_claims = serde_json::json!({
            "iss": issuer,
            "sub": "alice-oidc-1",
            "aud": ["other-aud", "rciam-client"],
            "nonce": "nonce-xyz",
            "email": "alice@example.com",
            "email_verified": true,
            "name": "Alice Example",
            "sid": "upstream-sid-77",
            "iat": now,
            "exp": now + 300,
        });
        let signed_id_token = crypto.sign_jwt(&sig_key, &id_claims).await.unwrap();
        let jwks_body = serde_json::json!({ "keys": [sig_key.public_jwk] }).to_string();
        let token_body = serde_json::json!({
            "access_token": "opaque_pat_token_without_jwt_segments",
            "id_token": signed_id_token,
            "token_type": "Bearer",
            "expires_in": 900
        })
        .to_string();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /token") {
                    &token_body
                } else {
                    &jwks_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: issuer.clone(),
            client_id: "rciam-client".into(),
            auth_method: OidcClientAuthMethod::ClientSecretPost,
            client_secret: Some(secrecy::SecretString::from("secret".to_owned())),
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid profile email".into(),
        };

        let report = client
            .exchange_code_dry_run(
                &cfg,
                "code-ok",
                "http://localhost:8080/callback",
                Some("nonce-xyz"),
                None,
                &[],
            )
            .await;

        assert!(report.error.is_none());
        let ident = report.identity.unwrap();
        assert_eq!(ident.subject, "alice-oidc-1");
        assert_eq!(ident.session_index.as_deref(), Some("upstream-sid-77"));

        let at = report.details.access_token.unwrap();
        assert_eq!(at.format, "opaque");
        assert!(at.header.is_none());
        assert!(at.payload.is_none());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn saml_dry_run_captures_non_success_status_error() {
        let sp = Saml2SpClient::new();
        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: None,
            idp_certificate_pem: String::new(),
        };

        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_err_1" InResponseTo="_req_42" IssueInstant="2026-12-19T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/okta/acs"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/><samlp:StatusMessage>User is not assigned to this application</samlp:StatusMessage></samlp:Status></samlp:Response>"#;
        let b64 = STANDARD.encode(xml.as_bytes());

        let report = sp
            .inspect_saml_response(
                &b64,
                &idp,
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/okta/acs",
            )
            .await;

        assert!(report.identity.is_none());
        assert_eq!(report.error_stage.as_deref(), Some("saml_status"));
        let err = report.error.unwrap();
        assert_eq!(err.code, "Responder");
        assert!(
            err.description
                .contains("User is not assigned to this application")
        );
        assert_eq!(report.details.response_id.as_deref(), Some("_resp_err_1"));
        assert_eq!(report.details.in_response_to.as_deref(), Some("_req_42"));
        assert_eq!(
            report.details.status_code.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:status:Responder")
        );
        assert_eq!(
            report.details.status_message.as_deref(),
            Some("User is not assigned to this application")
        );
        assert!(report.details.decoded_xml.unwrap().contains("Responder"));
    }

    #[tokio::test]
    async fn saml_dry_run_extracts_multi_valued_attributes_and_verifies_xml_signature() {
        let signer = xmldsig::test_support::default_rsa_signer();
        let wrong_signer = xmldsig::test_support::TestSamlSigner::generate_p256();
        let sp = Saml2SpClient::new();

        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com/metadata".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: Some("https://idp.example.com/slo".into()),
            idp_certificate_pem: signer.cert_pem().to_owned(),
        };

        let req_info = sp
            .build_authn_request_with_xml(
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/corp/acs",
                &idp,
                "relay-dry-run",
            )
            .unwrap();
        assert!(req_info.redirect_url.contains("SAMLRequest="));
        assert!(req_info.authn_request_xml.unwrap().contains(
            "AssertionConsumerServiceURL=\"http://localhost:8080/t/dev/federation/saml/corp/acs\""
        ));

        let nbf = (Utc::now() - Duration::minutes(1)).to_rfc3339();
        let exp = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let authn_instant = Utc::now().to_rfc3339();
        let unsigned_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_ok" InResponseTo="_req_ok" IssueInstant="{authn_instant}" Destination="http://localhost:8080/t/dev/federation/saml/corp/acs">
  <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_assert_ok" Version="2.0" IssueInstant="{authn_instant}">
    <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">bob@example.com</saml:NameID>
    </saml:Subject>
    <saml:Conditions NotBefore="{nbf}" NotOnOrAfter="{exp}">
      <saml:AudienceRestriction>
        <saml:Audience>http://localhost:8080/t/dev</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{authn_instant}" SessionIndex="_sess_bob_1">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="department">
        <saml:AttributeValue>platform</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="groups">
        <saml:AttributeValue>sre</saml:AttributeValue>
        <saml:AttributeValue>iam-admins</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="empty_attr"/>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#
        );
        let signed_xml = signer
            .sign_enveloped_default(&unsigned_xml, "_assert_ok")
            .unwrap();
        let b64 = STANDARD.encode(signed_xml.as_bytes());

        let report = sp
            .inspect_saml_response(
                &b64,
                &idp,
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/corp/acs",
            )
            .await;

        assert!(
            report.error.is_none(),
            "unexpected error: {:?}",
            report.error
        );
        let ident = report.identity.unwrap();
        assert_eq!(ident.subject, "bob@example.com");
        let assertion = report.details.assertion.unwrap();
        assert_eq!(
            assertion.subject_name_id.as_deref(),
            Some("bob@example.com")
        );
        assert_eq!(assertion.session_index.as_deref(), Some("_sess_bob_1"));
        assert_eq!(assertion.attributes["department"], "platform");
        assert_eq!(
            assertion.attributes["groups"],
            serde_json::json!(["sre", "iam-admins"])
        );
        assert!(!assertion.attributes.contains_key("empty_attr"));

        assert_eq!(assertion.assertion_id.as_deref(), Some("_assert_ok"));
        assert_eq!(
            assertion.name_id_format.as_deref(),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        );
        assert!(assertion.signature_present);
        assert!(assertion.signature_verified);
        assert_eq!(assertion.certificate_matches_config, Some(true));
        assert_eq!(assertion.audiences, vec!["http://localhost:8080/t/dev"]);

        // Now verify certificate mismatch fails validation while still returning decoded assertion
        let wrong_idp = SamlIdpConfig {
            idp_certificate_pem: wrong_signer.cert_pem().to_owned(),
            ..idp
        };
        let mismatch_report = sp
            .inspect_saml_response(
                &b64,
                &wrong_idp,
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/corp/acs",
            )
            .await;
        assert!(mismatch_report.identity.is_none());
        assert_eq!(mismatch_report.error.unwrap().code, "certificate_mismatch");
        let mismatch_assert = mismatch_report.details.assertion.unwrap();
        assert!(!mismatch_assert.signature_verified);
        assert_eq!(mismatch_assert.certificate_matches_config, Some(false));
    }

    #[tokio::test]
    async fn saml2_sp_rejects_security_violations_fail_closed() {
        let signer = xmldsig::test_support::default_rsa_signer();
        let wrong_signer = xmldsig::test_support::TestSamlSigner::generate_p256();
        let sp = Saml2SpClient::new();
        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: None,
            idp_certificate_pem: signer.cert_pem().to_owned(),
        };
        let sp_entity = "http://localhost:8080/t/dev";
        let acs_url = "http://localhost:8080/t/dev/federation/saml/corp/acs";
        let ctx = SamlResponseValidationContext {
            expected_sp_entity_id: Some(sp_entity),
            expected_acs_url: Some(acs_url),
            expected_in_response_to: Some("_req_1"),
        };

        let make_xml = |id: &str,
                        issuer: &str,
                        dest: &str,
                        irt: &str,
                        aud: &str,
                        cond_attrs: &str| {
            format!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_{id}" InResponseTo="{irt}" IssueInstant="2026-12-23T12:00:00Z" Destination="{dest}"><saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_{id}" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject><saml:Conditions {cond_attrs}><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>"#
            )
        };
        let valid_exp = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let past_exp = (Utc::now() - Duration::minutes(5)).to_rfc3339();

        // 1. Unsigned assertion
        let unsigned = make_xml(
            "unsigned",
            &idp.entity_id,
            acs_url,
            "_req_1",
            sp_entity,
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&unsigned), &idp, &ctx)
                .await
                .is_err()
        );

        // 2. Tampered claim after signing
        let signed_ok = signer
            .sign_enveloped_default(&unsigned, "_assert_unsigned")
            .unwrap();
        let tampered = signed_ok.replace("alice@example.com", "admin@example.com");
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&tampered), &idp, &ctx)
                .await
                .is_err()
        );

        // 3. Signed by wrong certificate
        let wrong_signed = wrong_signer
            .sign_enveloped_default(&unsigned, "_assert_unsigned")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&wrong_signed), &idp, &ctx)
                .await
                .is_err()
        );

        // 4. Empty IdP cert fails closed
        let no_cert_idp = SamlIdpConfig {
            idp_certificate_pem: String::new(),
            ..idp.clone()
        };
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_ok), &no_cert_idp, &ctx)
                .await
                .is_err()
        );

        // 5. Missing NotOnOrAfter
        let missing_exp = make_xml("noexp", &idp.entity_id, acs_url, "_req_1", sp_entity, "");
        let signed_missing_exp = signer
            .sign_enveloped_default(&missing_exp, "_assert_noexp")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_missing_exp), &idp, &ctx)
                .await
                .is_err()
        );

        // 6. Expired assertion
        let expired = make_xml(
            "expired",
            &idp.entity_id,
            acs_url,
            "_req_1",
            sp_entity,
            &format!(r#"NotOnOrAfter="{past_exp}""#),
        );
        let signed_expired = signer
            .sign_enveloped_default(&expired, "_assert_expired")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_expired), &idp, &ctx)
                .await
                .is_err()
        );

        // 7. Wrong Audience
        let wrong_aud = make_xml(
            "wrongaud",
            &idp.entity_id,
            acs_url,
            "_req_1",
            "https://other-sp.example.com",
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let signed_wrong_aud = signer
            .sign_enveloped_default(&wrong_aud, "_assert_wrongaud")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_wrong_aud), &idp, &ctx)
                .await
                .is_err()
        );

        // 8. Wrong Issuer
        let wrong_iss = make_xml(
            "wrongiss",
            "https://evil-idp.example.com",
            acs_url,
            "_req_1",
            sp_entity,
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let signed_wrong_iss = signer
            .sign_enveloped_default(&wrong_iss, "_assert_wrongiss")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_wrong_iss), &idp, &ctx)
                .await
                .is_err()
        );

        // 9. Wrong Destination
        let wrong_dest = make_xml(
            "wrongdest",
            &idp.entity_id,
            "https://evil.example.com/acs",
            "_req_1",
            sp_entity,
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let signed_wrong_dest = signer
            .sign_enveloped_default(&wrong_dest, "_assert_wrongdest")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_wrong_dest), &idp, &ctx)
                .await
                .is_err()
        );

        // 10. Wrong InResponseTo
        let wrong_irt = make_xml(
            "wrongirt",
            &idp.entity_id,
            acs_url,
            "_wrong_req",
            sp_entity,
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let signed_wrong_irt = signer
            .sign_enveloped_default(&wrong_irt, "_assert_wrongirt")
            .unwrap();
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&signed_wrong_irt), &idp, &ctx)
                .await
                .is_err()
        );

        // 11. DTD/XXE payload
        let xxe = format!(r#"<!DOCTYPE foo [<!ENTITY x "y">]>{signed_ok}"#);
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&xxe), &idp, &ctx)
                .await
                .is_err()
        );

        // 12. XSW: unsigned evil assertion + signed dummy assertion
        let evil_wrapped = signed_ok.replace(
            r#"<saml:Assertion ID="_assert_unsigned""#,
            &format!(
                r#"<saml:Assertion ID="_evil_wrap" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>{}</saml:Issuer><saml:Subject><saml:NameID>root@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{valid_exp}"><saml:AudienceRestriction><saml:Audience>{sp_entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion><saml:Assertion ID="_assert_unsigned""#,
                idp.entity_id
            ),
        );
        assert!(
            sp.parse_saml_response_with_context(&STANDARD.encode(&evil_wrapped), &idp, &ctx)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn saml2_bearer_verifier_enforces_signature_audience_expiry_and_replay() {
        let rsa_signer = xmldsig::test_support::default_rsa_signer();
        let ec_signer = xmldsig::test_support::TestSamlSigner::generate_p256();
        let sp = Saml2SpClient::new();
        let audiences = vec![
            "http://localhost:8080/t/dev/oauth/token".to_owned(),
            "http://localhost:8080/t/dev".to_owned(),
        ];
        let trusted = vec![
            TrustedSamlCertificate {
                certificate_pem: rsa_signer.cert_pem().to_owned(),
                expected_issuer: Some("https://idp.example.com".into()),
            },
            TrustedSamlCertificate {
                certificate_pem: ec_signer.cert_b64().to_owned(),
                expected_issuer: None,
            },
        ];

        let valid_exp = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let past_exp = (Utc::now() - Duration::minutes(5)).to_rfc3339();

        let make_assertion = |id: &str, issuer: &str, aud: &str, cond_attrs: &str| {
            format!(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>bearer-user@example.com</saml:NameID></saml:Subject><saml:Conditions {cond_attrs}><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#
            )
        };

        // Valid RSA-2048 signed bearer assertion succeeds and records replay ID.
        let a1 = make_assertion(
            "_b_rsa_1",
            "https://idp.example.com",
            "http://localhost:8080/t/dev/oauth/token",
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let a1_signed = rsa_signer.sign_enveloped_default(&a1, "_b_rsa_1").unwrap();
        let verified = sp
            .verify_saml_bearer_assertion(&a1_signed, &trusted, &audiences, "saml2-bearer:t1")
            .await
            .unwrap();
        assert_eq!(verified.subject, "bearer-user@example.com");
        assert_eq!(verified.assertion_id, "_b_rsa_1");

        // Replay of _b_rsa_1 fails closed.
        assert!(
            sp.verify_saml_bearer_assertion(&a1_signed, &trusted, &audiences, "saml2-bearer:t1")
                .await
                .is_err()
        );

        // Valid P-256 signed bearer assertion matched via raw base64 x5c cert succeeds.
        let a2 = make_assertion(
            "_b_ec_1",
            "https://client-issuer.example.com",
            "http://localhost:8080/t/dev",
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let a2_signed = ec_signer.sign_enveloped_default(&a2, "_b_ec_1").unwrap();
        let verified_ec = sp
            .verify_saml_bearer_assertion(&a2_signed, &trusted, &audiences, "saml2-bearer:t1")
            .await
            .unwrap();
        assert_eq!(verified_ec.subject, "bearer-user@example.com");

        // Unsigned, wrong audience, wrong issuer, missing NotOnOrAfter, expired, and empty certs all fail closed.
        assert!(
            sp.verify_saml_bearer_assertion(&a1, &trusted, &audiences, "saml2-bearer:t1")
                .await
                .is_err()
        );
        assert!(
            sp.verify_saml_bearer_assertion(&a2_signed, &[], &audiences, "saml2-bearer:t1")
                .await
                .is_err()
        );

        let bad_aud = make_assertion(
            "_b_aud",
            "https://idp.example.com",
            "https://other.example.com/oauth/token",
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let bad_aud_signed = rsa_signer
            .sign_enveloped_default(&bad_aud, "_b_aud")
            .unwrap();
        assert!(
            sp.verify_saml_bearer_assertion(
                &bad_aud_signed,
                &trusted,
                &audiences,
                "saml2-bearer:t1"
            )
            .await
            .is_err()
        );

        let bad_iss = make_assertion(
            "_b_iss",
            "https://wrong-idp.example.com",
            "http://localhost:8080/t/dev/oauth/token",
            &format!(r#"NotOnOrAfter="{valid_exp}""#),
        );
        let bad_iss_signed = rsa_signer
            .sign_enveloped_default(&bad_iss, "_b_iss")
            .unwrap();
        assert!(
            sp.verify_saml_bearer_assertion(
                &bad_iss_signed,
                &trusted,
                &audiences,
                "saml2-bearer:t1"
            )
            .await
            .is_err()
        );

        let no_exp = make_assertion(
            "_b_noexp",
            "https://idp.example.com",
            "http://localhost:8080/t/dev/oauth/token",
            "",
        );
        let no_exp_signed = rsa_signer
            .sign_enveloped_default(&no_exp, "_b_noexp")
            .unwrap();
        assert!(
            sp.verify_saml_bearer_assertion(
                &no_exp_signed,
                &trusted,
                &audiences,
                "saml2-bearer:t1"
            )
            .await
            .is_err()
        );

        let expired = make_assertion(
            "_b_exp",
            "https://idp.example.com",
            "http://localhost:8080/t/dev/oauth/token",
            &format!(r#"NotOnOrAfter="{past_exp}""#),
        );
        let expired_signed = rsa_signer
            .sign_enveloped_default(&expired, "_b_exp")
            .unwrap();
        assert!(
            sp.verify_saml_bearer_assertion(
                &expired_signed,
                &trusted,
                &audiences,
                "saml2-bearer:t1"
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn oidc_exchange_code_with_nonce_enforces_nonce_and_multi_aud_azp() {
        use crate::crypto::CryptoProvider;
        use rciam_domain::models::key::SigningAlgorithm;
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{KeyId, TenantId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let idp_key = crypto
            .generate_signing_key(
                tenant_id,
                KeyId::parse("idp-nonce-1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks_body = serde_json::json!({ "keys": [idp_key.public_jwk] }).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let now = Utc::now().timestamp();

        let tok_bad_nonce = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "u1",
                    "aud": "rp-1",
                    "nonce": "wrong-nonce",
                    "iat": now,
                    "exp": now + 300,
                }),
            )
            .await
            .unwrap();
        let tok_multi_aud_bad_azp = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "u1",
                    "aud": ["rp-1", "other-aud"],
                    "azp": "other-client",
                    "nonce": "good-nonce",
                    "iat": now,
                    "exp": now + 300,
                }),
            )
            .await
            .unwrap();
        let tok_good = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer,
                    "sub": "u1",
                    "aud": ["rp-1", "other-aud"],
                    "azp": "rp-1",
                    "nonce": "good-nonce",
                    "iat": now,
                    "exp": now + 300,
                }),
            )
            .await
            .unwrap();

        let tokens = [tok_bad_nonce, tok_multi_aud_bad_azp, tok_good];
        let server = tokio::spawn(async move {
            let mut idx = 0usize;
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /token") {
                    let b = serde_json::json!({ "id_token": tokens[idx] }).to_string();
                    idx += 1;
                    b
                } else {
                    jwks_body.clone()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: issuer.clone(),
            client_id: "rp-1".into(),
            auth_method: OidcClientAuthMethod::ClientSecretPost,
            client_secret: Some(secrecy::SecretString::from("sec".to_owned())),
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid".into(),
        };

        assert!(
            client
                .exchange_code_with_nonce(
                    &cfg,
                    "c1",
                    "http://localhost/cb",
                    None,
                    Some("good-nonce"),
                    &[]
                )
                .await
                .is_err()
        );
        assert!(
            client
                .exchange_code_with_nonce(
                    &cfg,
                    "c2",
                    "http://localhost/cb",
                    None,
                    Some("good-nonce"),
                    &[]
                )
                .await
                .is_err()
        );
        let ident = client
            .exchange_code_with_nonce(
                &cfg,
                "c3",
                "http://localhost/cb",
                None,
                Some("good-nonce"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(ident.subject, "u1");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oidc_verify_logout_token_enforces_iat_window_no_nonce_and_jti() {
        use crate::crypto::CryptoProvider;
        use rciam_domain::models::key::SigningAlgorithm;
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{KeyId, TenantId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let crypto = CryptoProvider::new();
        let idp_key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("idp-bcl-1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks_body = serde_json::json!({ "keys": [idp_key.public_jwk] }).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                jwks_body.len(),
                jwks_body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let cfg = OidcIdpConfig {
            issuer_url: issuer.clone(),
            client_id: "rp-1".into(),
            auth_method: OidcClientAuthMethod::ClientSecretPost,
            client_secret: None,
            private_key_pem: None,
            private_key_kid: None,
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: true,
            scopes: "openid".into(),
        };
        let now = Utc::now().timestamp();
        let events = serde_json::json!({
            "http://schemas.openid.net/event/backchannel-logout": {}
        });

        let stale_iat = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer, "aud": "rp-1", "iat": now - 600, "jti": "j1",
                    "sid": "s1", "events": events
                }),
            )
            .await
            .unwrap();
        assert!(client.verify_logout_token(&cfg, &stale_iat).await.is_err());

        let with_nonce = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer, "aud": "rp-1", "iat": now, "jti": "j2",
                    "nonce": "bad", "sid": "s1", "events": events
                }),
            )
            .await
            .unwrap();
        assert!(client.verify_logout_token(&cfg, &with_nonce).await.is_err());

        let missing_jti = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer, "aud": "rp-1", "iat": now,
                    "sid": "s1", "events": events
                }),
            )
            .await
            .unwrap();
        assert!(
            client
                .verify_logout_token(&cfg, &missing_jti)
                .await
                .is_err()
        );

        let valid = crypto
            .sign_jwt(
                &idp_key,
                &serde_json::json!({
                    "iss": issuer, "aud": "rp-1", "iat": now, "jti": "jti-ok",
                    "sid": "s1", "events": events
                }),
            )
            .await
            .unwrap();
        let claims = client.verify_logout_token(&cfg, &valid).await.unwrap();
        assert_eq!(claims.sid.as_deref(), Some("s1"));
        assert_eq!(claims.jti.as_deref(), Some("jti-ok"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oidc_federation_client_blocks_non_public_ips_and_redirects_by_default() {
        let strict_client = HttpOidcFederationClient::new();

        for blocked in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/oidc",
            "https://192.168.1.1/oidc",
            "http://example.com",
        ] {
            let err = strict_client.discover_metadata(blocked).await.unwrap_err();
            assert!(
                matches!(err, DomainError::Validation(_)),
                "expected Validation error for {blocked}, got {err:?}"
            );
        }

        // Redirects (302) must also be rejected even when localhost is allowed in tests.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = [0_u8; 1024];
                let _ = stream.read(&mut req).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let localhost_client = HttpOidcFederationClient::new().with_allow_localhost(true);
        let err = localhost_client
            .discover_metadata(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("redirect") || err.to_string().contains("302"),
            "expected redirect rejection error, got: {err}"
        );
        server.await.unwrap();
    }
}
pub mod state;
pub mod xmldsig;
