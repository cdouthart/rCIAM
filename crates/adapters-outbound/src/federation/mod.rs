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
    OidcCodeExchangeReport, OidcFederationClient, SamlAuthnRequestInfo, SamlFederationClient,
    SamlInspectionReport,
};
use rciam_domain::values::web::EmailAddress;

use crate::crypto::jwt::{
    JwtHeader, JwtValidation, ParsedDecodingKey, ParsedEncodingKey, decode_header, decode_jws,
    decrypt_jwe_ml_kem, encode_jws, find_jwk_in_list, is_jwe_compact,
};

/// Upstream OIDC Relying Party HTTP client.
#[derive(Clone)]
pub struct HttpOidcFederationClient {
    http: reqwest::Client,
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
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            jwks_cache: Arc::new(Mutex::new(HashMap::new())),
        }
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
                .get(uri)
                .send()
                .await
                .map_err(|e| format!("upstream JWKS fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("upstream JWKS request failed: {e}"))?;
            let value: serde_json::Value = response
                .json()
                .await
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
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.to_owned()),
            ("redirect_uri", redirect_uri.to_owned()),
            ("client_id", cfg.client_id.clone()),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier", verifier.to_owned()));
        }

        let mut req = self.http.post(&cfg.token_endpoint);
        match cfg.auth_method {
            OidcClientAuthMethod::ClientSecretBasic => {
                let secret = cfg
                    .client_secret
                    .as_ref()
                    .map(ExposeSecret::expose_secret)
                    .unwrap_or("");
                let basic = STANDARD.encode(format!("{}:{secret}", cfg.client_id));
                req = req.header("Authorization", format!("Basic {basic}"));
            }
            OidcClientAuthMethod::ClientSecretPost => {
                if let Some(secret) = &cfg.client_secret {
                    form.push(("client_secret", secret.expose_secret().to_owned()));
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
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ));
                form.push(("client_assertion", assertion));
            }
        }

        let token_res = req
            .form(&form)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("upstream OIDC token error: {e}")))?;

        if !token_res.status().is_success() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!("upstream OIDC token HTTP {}", token_res.status()),
            });
        }

        let body: UpstreamTokenResponse = token_res
            .json()
            .await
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

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.to_owned()),
            ("redirect_uri", redirect_uri.to_owned()),
            ("client_id", cfg.client_id.clone()),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier", verifier.to_owned()));
        }

        let mut req = self.http.post(&cfg.token_endpoint);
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
                req = req.header("Authorization", format!("Basic {basic}"));
            }
            OidcClientAuthMethod::ClientSecretPost => {
                if let Some(secret) = &cfg.client_secret {
                    form.push(("client_secret", secret.expose_secret().to_owned()));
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
                            "client_assertion_type",
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                        ));
                        form.push(("client_assertion", assertion));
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

        let token_res = match req.form(&form).send().await {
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

        let status = token_res.status();
        let http_status = status.as_u16();
        details.token_endpoint_http_status = Some(http_status);

        let raw_text = match token_res.text().await {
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
            jti: claims
                .get("jti")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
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

        let mut last_err = String::from("no metadata endpoint responded");
        for url in candidates {
            let resp = match self.http.get(&url).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("GET {url} failed: {e}");
                    continue;
                }
            };
            if !resp.status().is_success() {
                last_err = format!("GET {url} returned HTTP {}", resp.status());
                continue;
            }
            let doc: serde_json::Value = match resp.json().await {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("invalid JSON from {url}: {e}");
                    continue;
                }
            };
            let Some(obj) = doc.as_object() else {
                last_err = format!("metadata from {url} is not a JSON object");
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

        Err(DomainError::Validation(format!(
            "failed to retrieve OIDC/OAuth metadata for '{issuer_url}': {last_err}"
        )))
    }
}

/// SAML 2.0 Service Provider adapter.
#[derive(Clone, Default)]
pub struct Saml2SpClient;

impl Saml2SpClient {
    #[must_use]
    pub fn new() -> Self {
        Self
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
        })
    }

    async fn parse_saml_response(
        &self,
        saml_response_b64: &str,
        _idp: &SamlIdpConfig,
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

        if find_xml_open_tag(&xml, "Assertion").is_none() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "SAMLResponse missing Assertion".into(),
            });
        }

        if let Some(not_on_or_after) = extract_xml_attr(&xml, "NotOnOrAfter") {
            let exp =
                DateTime::parse_from_rfc3339(not_on_or_after).map_err(|_| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "invalid SAML NotOnOrAfter".into(),
                })?;
            if exp.with_timezone(&Utc) <= Utc::now() {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "SAML assertion expired".into(),
                });
            }
        }

        let subject = extract_xml_tag_text(&xml, "NameID").ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "SAML assertion missing NameID".into(),
        })?;

        let raw_claims = extract_saml_attributes(&xml);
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

        let session_index = extract_xml_attr(&xml, "SessionIndex").map(str::to_owned);
        let email_verified = email.is_some();
        Ok(FederatedIdentity {
            subject,
            email,
            email_verified,
            display_name,
            session_index,
            raw_id_token: None,
            raw_claims,
        })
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

        if let Some((resp_open, _, _)) = find_xml_open_tag(&xml, "Response") {
            let open_tag = &xml[resp_open.0..resp_open.1];
            details.response_id = extract_attr_from_open_tag(open_tag, "ID").map(unescape_xml);
            details.in_response_to =
                extract_attr_from_open_tag(open_tag, "InResponseTo").map(unescape_xml);
            details.issue_instant =
                extract_attr_from_open_tag(open_tag, "IssueInstant").map(unescape_xml);
            details.destination =
                extract_attr_from_open_tag(open_tag, "Destination").map(unescape_xml);
        }

        let assertion_elem = extract_xml_element(&xml, "Assertion");
        let pre_assertion_slice = match find_xml_open_tag(&xml, "Assertion") {
            Some(((start, _), _, _)) => &xml[..start],
            None => xml.as_str(),
        };
        details.issuer = extract_xml_tag_text(pre_assertion_slice, "Issuer")
            .or_else(|| extract_xml_tag_text(&xml, "Issuer"));

        if let Some((_, status_body, _)) = extract_xml_element(&xml, "Status") {
            if let Some(((sc_start, sc_end), _, _)) = find_xml_open_tag(status_body, "StatusCode") {
                let sc_open = &status_body[sc_start..sc_end];
                details.status_code =
                    extract_attr_from_open_tag(sc_open, "Value").map(unescape_xml);
            }
            details.status_message = extract_xml_tag_text(status_body, "StatusMessage");
        }

        let signature_present = find_xml_open_tag(&xml, "Signature").is_some();
        let certificate_matches_config = if idp.idp_certificate_pem.trim().is_empty() {
            warnings.push(
                "No IdP X.509 certificate (idp_certificate_pem) is configured on this SAML provider."
                    .into(),
            );
            None
        } else if let Some(expected_cert) = normalize_x509_cert_der(&idp.idp_certificate_pem) {
            let embedded_certs = extract_all_xml_tag_texts(&xml, "X509Certificate");
            if embedded_certs.is_empty() {
                Some(false)
            } else {
                Some(
                    embedded_certs
                        .iter()
                        .filter_map(|c| normalize_x509_cert_der(c))
                        .any(|der| der == expected_cert),
                )
            }
        } else {
            warnings.push(
                "Configured idp_certificate_pem could not be parsed as base64/PEM X.509 data."
                    .into(),
            );
            Some(false)
        };

        if let Some((assert_open, assert_body, _)) = assertion_elem {
            let assertion_id = extract_attr_from_open_tag(assert_open, "ID").map(unescape_xml);
            let assertion_issuer = extract_xml_tag_text(assert_body, "Issuer");

            let (subject_name_id, name_id_format) = match extract_xml_element(assert_body, "NameID")
            {
                Some((name_open, name_inner, _)) => {
                    let fmt = extract_attr_from_open_tag(name_open, "Format").map(unescape_xml);
                    let val = clean_inner_text(name_inner);
                    (val, fmt)
                }
                None => (None, None),
            };

            let (session_index, authn_instant) =
                match find_xml_open_tag(assert_body, "AuthnStatement") {
                    Some(((s, e), _, _)) => {
                        let authn_open = &assert_body[s..e];
                        let si = extract_attr_from_open_tag(authn_open, "SessionIndex")
                            .map(unescape_xml)
                            .or_else(|| extract_xml_tag_text(assert_body, "SessionIndex"));
                        let ai = extract_attr_from_open_tag(authn_open, "AuthnInstant")
                            .map(unescape_xml);
                        (si, ai)
                    }
                    None => (None, None),
                };

            let authn_context_class_ref = extract_xml_tag_text(assert_body, "AuthnContextClassRef");

            let (not_before, not_on_or_after) = match find_xml_open_tag(assert_body, "Conditions") {
                Some(((s, e), _, _)) => {
                    let cond_open = &assert_body[s..e];
                    (
                        extract_attr_from_open_tag(cond_open, "NotBefore").map(unescape_xml),
                        extract_attr_from_open_tag(cond_open, "NotOnOrAfter").map(unescape_xml),
                    )
                }
                None => (None, None),
            };

            let audiences = extract_all_xml_tag_texts(assert_body, "Audience");
            let attributes = extract_saml_attributes(assert_body);

            details.assertion = Some(DecodedSamlAssertion {
                assertion_id,
                issuer: assertion_issuer,
                subject_name_id,
                name_id_format,
                session_index,
                authn_instant,
                authn_context_class_ref,
                not_before,
                not_on_or_after,
                audiences,
                signature_present,
                certificate_matches_config,
                attributes,
            });
        }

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

        let Some(assertion) = details.assertion.clone() else {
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
        };

        if certificate_matches_config == Some(false) {
            let desc = if !signature_present {
                "SAML response/assertion does not contain an XML <ds:Signature>, but idp_certificate_pem is configured.".to_owned()
            } else {
                "Embedded <ds:X509Certificate> in SAML response does not match configured idp_certificate_pem.".to_owned()
            };
            return SamlInspectionReport {
                identity: None,
                details,
                error_stage: Some("saml_response_validation".into()),
                error: Some(DryRunErrorDetail {
                    code: "certificate_mismatch".into(),
                    description: desc,
                    error_uri: None,
                    http_status: None,
                    raw_response: None,
                }),
                warnings,
            };
        }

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
        } else {
            warnings.push(
                "SAML Assertion omitted <saml:AudienceRestriction> / <saml:Audience>.".into(),
            );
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

        if let Some(ref exp_str) = assertion.not_on_or_after {
            match DateTime::parse_from_rfc3339(exp_str) {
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
            }
        }

        if assertion.subject_name_id.is_none() {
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
        }

        SamlInspectionReport {
            identity: None,
            details,
            error_stage: Some("saml_response_validation".into()),
            error: Some(DryRunErrorDetail {
                code: "signature_not_verified".into(),
                description: "SAML response is inspection-only: its XML signature was not cryptographically verified.".into(),
                error_uri: None,
                http_status: None,
                raw_response: None,
            }),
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
        saml_request_b64: &str,
    ) -> Result<SamlLogoutData, DomainError> {
        let bytes = STANDARD
            .decode(saml_request_b64.trim())
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "invalid base64 SAMLRequest".into(),
            })?;
        let xml = String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "SAMLRequest is not valid UTF-8".into(),
        })?;
        if !xml.contains("LogoutRequest") {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "SAMLRequest is not a LogoutRequest".into(),
            });
        }
        let name_id = extract_xml_tag_text(&xml, "NameID").ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "SAML LogoutRequest missing NameID".into(),
        })?;
        let session_index = extract_xml_tag_text(&xml, "SessionIndex");
        let request_id = extract_xml_attr(&xml, "ID").map(str::to_owned);
        Ok(SamlLogoutData {
            name_id,
            session_index,
            request_id,
        })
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

fn normalize_x509_cert_der(pem_or_b64: &str) -> Option<Vec<u8>> {
    let mut b64_only = String::new();
    for line in pem_or_b64.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN") || trimmed.starts_with("-----END") {
            continue;
        }
        for ch in trimmed.chars() {
            if !ch.is_ascii_whitespace() {
                b64_only.push(ch);
            }
        }
    }
    if b64_only.is_empty() {
        return None;
    }
    STANDARD.decode(&b64_only).ok()
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn clean_inner_text(inner: &str) -> Option<String> {
    let trimmed = inner.trim();
    if let Some(cdata) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        let cdata_trimmed = cdata.trim();
        return (!cdata_trimmed.is_empty()).then(|| cdata_trimmed.to_owned());
    }
    let before_child = trimmed
        .rsplit_once('<')
        .map_or(trimmed, |(text, _)| text)
        .trim();
    if before_child.is_empty() {
        None
    } else {
        Some(unescape_xml(before_child))
    }
}

fn find_tag_gt_respecting_quotes(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(idx);
        }
    }
    None
}

/// Finds an XML opening tag matching `<local_name` or `<prefix:local_name` on an exact
/// tag-name boundary, returning `((open_start, open_end), is_self_closing, next_search_offset)`.
fn find_xml_open_tag(xml: &str, local_name: &str) -> Option<((usize, usize), bool, usize)> {
    let bytes = xml.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let rel_lt = xml[cursor..].find('<')?;
        let lt_pos = cursor + rel_lt;
        let after_lt = &xml[lt_pos + 1..];
        let first_byte = after_lt.as_bytes().first().copied();
        if matches!(first_byte, Some(b'/' | b'!' | b'?') | None) {
            cursor = lt_pos + 1;
            continue;
        }
        let name_len = after_lt
            .as_bytes()
            .iter()
            .position(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
            .unwrap_or(after_lt.len());
        let raw_name = &after_lt[..name_len];
        let actual_local = raw_name.rsplit_once(':').map_or(raw_name, |(_, l)| l);
        let Some(rel_gt) = find_tag_gt_respecting_quotes(after_lt) else {
            break;
        };
        let open_end = lt_pos + 1 + rel_gt + 1;
        if actual_local == local_name {
            let before_gt = after_lt[..rel_gt].trim_end();
            let self_closing = before_gt.ends_with('/');
            return Some(((lt_pos, open_end), self_closing, open_end));
        }
        cursor = open_end;
    }
    None
}

fn find_xml_close_tag(xml: &str, local_name: &str) -> Option<(usize, usize)> {
    let mut cursor = 0;
    while cursor < xml.len() {
        let rel = xml[cursor..].find("</")?;
        let close_start = cursor + rel;
        let after_slash = &xml[close_start + 2..];
        let Some(rel_gt) = after_slash.find('>') else {
            break;
        };
        let raw_name = after_slash[..rel_gt].trim();
        let actual_local = raw_name.rsplit_once(':').map_or(raw_name, |(_, l)| l);
        let close_end = close_start + 2 + rel_gt + 1;
        if actual_local == local_name {
            return Some((close_start, close_end));
        }
        cursor = close_end;
    }
    None
}

/// Extracts `(open_tag, inner_xml, end_offset)` for the first matching XML element.
fn extract_xml_element<'a>(xml: &'a str, local_name: &str) -> Option<(&'a str, &'a str, usize)> {
    let ((open_start, open_end), self_closing, _) = find_xml_open_tag(xml, local_name)?;
    let open_tag = &xml[open_start..open_end];
    if self_closing {
        return Some((open_tag, "", open_end));
    }
    let rest = &xml[open_end..];
    let (rel_close_start, rel_close_end) = find_xml_close_tag(rest, local_name)?;
    let inner = &rest[..rel_close_start];
    Some((open_tag, inner, open_end + rel_close_end))
}

/// Extracts an exact attribute value from an XML opening tag `<Tag Attr="val" ...>`,
/// skipping quoted attribute values so spaces inside quotes are never treated as attribute boundaries.
fn extract_attr_from_open_tag<'a>(open_tag: &'a str, attr: &str) -> Option<&'a str> {
    let bytes = open_tag.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'>' {
        idx += 1;
    }
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] == b'>' || bytes[idx] == b'/' {
            break;
        }
        let name_start = idx;
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && bytes[idx] != b'='
            && bytes[idx] != b'>'
            && bytes[idx] != b'/'
        {
            idx += 1;
        }
        let current_name = &open_tag[name_start..idx];
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx < bytes.len() && bytes[idx] == b'=' {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                let q = bytes[idx];
                idx += 1;
                let val_start = idx;
                while idx < bytes.len() && bytes[idx] != q {
                    idx += 1;
                }
                let val = &open_tag[val_start..idx];
                if idx < bytes.len() {
                    idx += 1;
                }
                if current_name == attr {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn extract_xml_attr<'a>(xml: &'a str, attr: &str) -> Option<&'a str> {
    let bytes = xml.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let rel = xml[idx..].find(attr)?;
        let pos = idx + rel;
        let valid_boundary = pos > 0 && bytes[pos - 1].is_ascii_whitespace();
        let after_attr = &xml[pos + attr.len()..];
        if valid_boundary && let Some(after_eq) = after_attr.trim_start().strip_prefix('=') {
            let val_part = after_eq.trim_start();
            if let Some(q) = val_part.as_bytes().first().copied()
                && (q == b'"' || q == b'\'')
            {
                let content = &val_part[1..];
                if let Some(end) = content.find(char::from(q)) {
                    return Some(&content[..end]);
                }
            }
        }
        idx = pos + attr.len();
    }
    None
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let (_, inner, _) = extract_xml_element(xml, tag)?;
    clean_inner_text(inner)
}

fn extract_all_xml_tag_texts(xml: &str, tag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some((_, inner, next_offset)) = extract_xml_element(rest, tag) {
        if let Some(val) = clean_inner_text(inner) {
            values.push(val);
        }
        if next_offset == 0 || next_offset > rest.len() {
            break;
        }
        rest = &rest[next_offset..];
    }
    values
}

fn extract_saml_attributes(xml: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    let scope_xml = extract_xml_element(xml, "AttributeStatement").map_or(xml, |(_, body, _)| body);
    let mut rest = scope_xml;
    while let Some((attr_open, attr_body, next_offset)) = extract_xml_element(rest, "Attribute") {
        if let Some(raw_name) = extract_attr_from_open_tag(attr_open, "Name") {
            let attr_name = unescape_xml(raw_name);
            let values = extract_all_xml_tag_texts(attr_body, "AttributeValue");
            match values.len() {
                0 => {}
                1 => {
                    if let Some(single) = values.into_iter().next() {
                        map.insert(attr_name, serde_json::Value::String(single));
                    }
                }
                _ => {
                    map.insert(
                        attr_name,
                        serde_json::Value::Array(
                            values.into_iter().map(serde_json::Value::String).collect(),
                        ),
                    );
                }
            }
        }
        if next_offset == 0 || next_offset > rest.len() {
            break;
        }
        rest = &rest[next_offset..];
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Duration;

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
        let client = HttpOidcFederationClient::new();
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
        let client = HttpOidcFederationClient::new();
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
        let client = HttpOidcFederationClient::new();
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
    async fn saml2_sp_builds_authn_request_and_parses_attributes() {
        let sp = Saml2SpClient::new();
        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: None,
            idp_certificate_pem: String::new(),
        };

        let url = sp
            .build_authn_request_url(
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/okta/acs",
                &idp,
                "relay123",
            )
            .unwrap();
        assert!(url.contains("SAMLRequest="));
        assert!(url.contains("RelayState=relay123"));

        let exp = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        let resp_xml = format!(
            r#"<samlp:Response><saml:Assertion><saml:Subject><saml:NameID>fed-alice@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}" /><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>engineering</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        );
        let b64 = STANDARD.encode(resp_xml.as_bytes());
        let ident = sp.parse_saml_response(&b64, &idp).await.unwrap();
        assert_eq!(ident.subject, "fed-alice@example.com");
        assert_eq!(ident.raw_claims["department"], "engineering");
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

        let client = HttpOidcFederationClient::new();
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
    fn saml2_sp_builds_and_parses_logout_request_and_response() {
        let sp = Saml2SpClient::new();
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
        let saml_req = parsed_url
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap()
            .1;
        let data = sp.parse_saml_logout_request(&saml_req).unwrap();
        assert_eq!(data.name_id, "alice@example.com");
        assert_eq!(data.session_index.as_deref(), Some("sess-42"));
        assert!(data.request_id.is_some());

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

        let client = HttpOidcFederationClient::new();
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

        let client = HttpOidcFederationClient::new();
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

        let client = HttpOidcFederationClient::new();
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

        let client = HttpOidcFederationClient::new();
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
    async fn saml_dry_run_extracts_multi_valued_attributes_and_verifies_certificate_match() {
        let sp = Saml2SpClient::new();
        let cert_der_bytes = b"fake-x509-der-certificate-bytes-for-saml-idp-testing";
        let cert_b64 = STANDARD.encode(cert_der_bytes);
        let cert_pem =
            format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n");

        let idp = SamlIdpConfig {
            entity_id: "https://idp.example.com/metadata".into(),
            sso_url: "https://idp.example.com/sso".into(),
            slo_url: Some("https://idp.example.com/slo".into()),
            idp_certificate_pem: cert_pem,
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
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp_ok" InResponseTo="_req_ok" IssueInstant="{authn_instant}" Destination="http://localhost:8080/t/dev/federation/saml/corp/acs">
  <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_assert_ok" Version="2.0" IssueInstant="{authn_instant}">
    <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
    <ds:Signature>
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </ds:Signature>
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
        let b64 = STANDARD.encode(xml.as_bytes());

        let report = sp
            .inspect_saml_response(
                &b64,
                &idp,
                "http://localhost:8080/t/dev",
                "http://localhost:8080/t/dev/federation/saml/corp/acs",
            )
            .await;

        assert_eq!(report.error.unwrap().code, "signature_not_verified");
        assert!(report.identity.is_none());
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
        assert_eq!(assertion.certificate_matches_config, Some(true));
        assert_eq!(assertion.audiences, vec!["http://localhost:8080/t/dev"]);

        // Now verify certificate mismatch fails validation while still returning decoded assertion
        let wrong_cert_b64 = STANDARD.encode(b"completely-different-idp-certificate");
        let wrong_idp = SamlIdpConfig {
            idp_certificate_pem: format!(
                "-----BEGIN CERTIFICATE-----\n{wrong_cert_b64}\n-----END CERTIFICATE-----"
            ),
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
        assert_eq!(
            mismatch_report
                .details
                .assertion
                .unwrap()
                .certificate_matches_config,
            Some(false)
        );
    }
}
pub mod state;
