use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::federation::{
    FederatedIdentity, OidcClientAuthMethod, OidcDiscoveryMetadata, OidcIdpConfig,
    OidcLogoutClaims, SamlIdpConfig, SamlLogoutData,
};
use rciam_domain::models::key::EncryptionKey;
use rciam_domain::ports::federation::{OidcFederationClient, SamlFederationClient};
use rciam_domain::values::web::EmailAddress;

use crate::crypto::jwt::{
    JwtHeader, JwtValidation, ParsedDecodingKey, ParsedEncodingKey, decode_header, decode_jws,
    decrypt_jwe_ml_kem, encode_jws, find_jwk_in_list, is_jwe_compact,
};

/// Upstream OIDC Relying Party HTTP client.
#[derive(Clone)]
pub struct HttpOidcFederationClient {
    http: reqwest::Client,
}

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
        Self { http }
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

        let jwks_res = self
            .http
            .get(&cfg.jwks_uri)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("upstream JWKS fetch error: {e}")))?;
        let jwk_set: serde_json::Value = jwks_res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("invalid upstream JWKS JSON: {e}")))?;
        let jwks_keys = jwk_set
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DomainError::Internal("upstream JWKS missing keys array".into()))?;

        let header = decode_header(&id_token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("invalid upstream id_token header: {e}"),
        })?;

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

    async fn verify_logout_token(
        &self,
        cfg: &OidcIdpConfig,
        logout_token: &str,
    ) -> Result<OidcLogoutClaims, DomainError> {
        let jwks_res = self
            .http
            .get(&cfg.jwks_uri)
            .send()
            .await
            .map_err(|e| DomainError::Internal(format!("upstream JWKS fetch error: {e}")))?;
        let jwk_set: serde_json::Value = jwks_res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("invalid upstream JWKS JSON: {e}")))?;
        let jwks_keys = jwk_set
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DomainError::Internal("upstream JWKS missing keys array".into()))?;

        let header = decode_header(logout_token).map_err(|e| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: format!("invalid logout_token header: {e}"),
        })?;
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
        Ok(url.into())
    }

    async fn parse_saml_response(
        &self,
        saml_response_b64: &str,
        _idp: &SamlIdpConfig,
    ) -> Result<FederatedIdentity, DomainError> {
        let bytes = STANDARD
            .decode(saml_response_b64.trim())
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid base64 SAMLResponse".into(),
            })?;
        let xml = String::from_utf8(bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "SAMLResponse is not valid UTF-8".into(),
        })?;

        if !xml.contains("Assertion") {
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
            .and_then(|v| v.as_str())
            .and_then(|s| EmailAddress::parse(s).ok())
            .or_else(|| EmailAddress::parse(&subject).ok());
        let display_name = raw_claims
            .get("displayName")
            .or_else(|| raw_claims.get("name"))
            .and_then(|v| v.as_str())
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

fn extract_xml_attr<'a>(xml: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let start = xml.find(&needle)? + needle.len();
    let rest = &xml[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open_pos = xml
        .find(&format!("<{tag}"))
        .or_else(|| xml.find(&format!(":{tag}")))?;
    let after_open = &xml[open_pos..];
    let gt_pos = after_open.find('>')? + 1;
    let body = &after_open[gt_pos..];
    let close_pos = body
        .find(&format!("</{tag}>"))
        .or_else(|| body.find(&format!(":{tag}>")))?;
    let before_close = &body[..close_pos];
    let val = before_close
        .rsplit_once('<')
        .map_or(before_close, |(text, _)| text)
        .trim();
    (!val.is_empty()).then(|| val.to_owned())
}

fn extract_saml_attributes(xml: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("Name=\"") {
        let after_name = &rest[pos + 6..];
        let Some(end_name) = after_name.find('"') else {
            break;
        };
        let attr_name = &after_name[..end_name];
        let after_attr = &after_name[end_name..];
        if let Some(val) = extract_xml_tag_text(after_attr, "AttributeValue") {
            map.insert(attr_name.to_owned(), serde_json::Value::String(val));
        }
        rest = after_attr;
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Duration;

    use super::*;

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
}
