use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::values::oauth::{GrantType, ScopeSet};

use crate::grants::{
    GrantHandler, TokenRequestContext, TokenResponse, apply_dpop_binding, resolve_aud_claim,
};
use crate::keys::KeyManagerService;

/// `urn:ietf:params:oauth:grant-type:jwt-bearer` handler (RFC 7523).
#[derive(Clone)]
pub struct JwtBearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
}

impl JwtBearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self { keys, signer }
    }
}

#[async_trait]
impl GrantHandler for JwtBearerGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::JwtBearer
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let assertion = ctx.assertion.as_deref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "assertion is required".into(),
        })?;

        let mut jwks = self.keys.jwks_document(ctx.tenant.id).await?.keys;
        if let Some(client_jwks) = &ctx.client.jwks
            && let Some(arr) = client_jwks.get("keys").and_then(|v| v.as_array())
        {
            jwks.extend(arr.iter().cloned());
        }

        let claims = self
            .signer
            .verify_jwt_assertion(
                &jwks,
                assertion,
                &ctx.tenant.issuer.endpoint("/oauth/token"),
            )
            .await?;

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "assertion missing sub claim".into(),
            })?;

        issue_assertion_token(&self.keys, &self.signer, &ctx, sub).await
    }
}

/// `urn:ietf:params:oauth:grant-type:saml2-bearer` handler (RFC 7522).
#[derive(Clone)]
pub struct Saml2BearerGrantHandler {
    keys: KeyManagerService,
    signer: Arc<dyn TokenSigner>,
}

impl Saml2BearerGrantHandler {
    #[must_use]
    pub fn new(keys: KeyManagerService, signer: Arc<dyn TokenSigner>) -> Self {
        Self { keys, signer }
    }
}

#[async_trait]
impl GrantHandler for Saml2BearerGrantHandler {
    fn grant_type(&self) -> GrantType {
        GrantType::Saml2Bearer
    }

    async fn handle(&self, ctx: TokenRequestContext) -> Result<TokenResponse, DomainError> {
        let assertion = ctx.assertion.as_deref().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "assertion is required".into(),
        })?;

        let xml_bytes = URL_SAFE_NO_PAD
            .decode(assertion)
            .or_else(|_| STANDARD.decode(assertion))
            .map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid base64url SAML assertion".into(),
            })?;
        let xml = String::from_utf8(xml_bytes).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "SAML assertion is not valid UTF-8".into(),
        })?;

        let sub = parse_and_validate_saml2_assertion(&xml, Utc::now())?;
        issue_assertion_token(&self.keys, &self.signer, &ctx, &sub).await
    }
}

fn parse_and_validate_saml2_assertion(
    xml: &str,
    now: DateTime<Utc>,
) -> Result<String, DomainError> {
    if !xml.contains("Assertion") {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidGrant,
            description: "SAML payload missing Assertion element".into(),
        });
    }

    if let Some(not_on_or_after) = extract_xml_attr(xml, "NotOnOrAfter") {
        let exp =
            DateTime::parse_from_rfc3339(not_on_or_after).map_err(|_| DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "invalid SAML NotOnOrAfter timestamp".into(),
            })?;
        if exp.with_timezone(&Utc) <= now {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidGrant,
                description: "SAML assertion has expired".into(),
            });
        }
    }

    extract_xml_tag_text(xml, "NameID").ok_or_else(|| DomainError::OAuth {
        code: OAuthErrorCode::InvalidGrant,
        description: "SAML assertion missing NameID".into(),
    })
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

async fn issue_assertion_token(
    keys: &KeyManagerService,
    signer: &Arc<dyn TokenSigner>,
    ctx: &TokenRequestContext,
    sub: &str,
) -> Result<TokenResponse, DomainError> {
    let scope_str = match &ctx.requested_scopes {
        Some(req) => {
            for s in req.iter() {
                if !ctx.client.allowed_scopes.contains(s) {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidScope,
                        description: format!("scope '{s}' is not allowed for client"),
                    });
                }
            }
            ScopeSet::to_space_delimited(req)
        }
        None => ScopeSet::to_space_delimited(&ctx.client.allowed_scopes),
    };

    let signing_key = keys.ensure_active_key_for_tenant(&ctx.tenant).await?;
    let now = Utc::now().timestamp();
    let ttl = ctx.tenant.settings.access_token_ttl_secs;
    let exp = now.saturating_add(i64::try_from(ttl).unwrap_or(900));

    let mut claims = serde_json::json!({
        "iss": ctx.tenant.issuer.as_str(),
        "sub": sub,
        "aud": resolve_aud_claim(&ctx.tenant, &ctx.resources),
        "iat": now,
        "exp": exp,
        "jti": Uuid::new_v4().to_string(),
        "client_id": ctx.client.id.as_str(),
        "tenant_id": ctx.tenant.id.as_uuid().to_string(),
        "tenant_slug": ctx.tenant.slug.as_str(),
        "scope": scope_str,
    });
    let token_type = apply_dpop_binding(&mut claims, ctx.dpop_jkt.as_deref());
    let access_token = signer.sign_jwt(&signing_key, &claims).await?;

    Ok(TokenResponse {
        access_token,
        token_type,
        expires_in: ttl,
        scope: (!scope_str.is_empty()).then_some(scope_str),
        refresh_token: None,
        id_token: None,
        issued_token_type: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn saml2_assertion_validates_name_id_and_expiry() {
        let now = Utc::now();
        let future = (now + Duration::minutes(5)).to_rfc3339();
        let valid_xml = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
                <saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>
                <saml:Conditions NotOnOrAfter="{future}" />
            </saml:Assertion>"#
        );
        assert_eq!(
            parse_and_validate_saml2_assertion(&valid_xml, now).unwrap(),
            "alice@example.com"
        );

        let past = (now - Duration::minutes(5)).to_rfc3339();
        let expired_xml = format!(
            r#"<Assertion><Subject><NameID>alice@example.com</NameID></Subject><Conditions NotOnOrAfter="{past}" /></Assertion>"#
        );
        assert!(parse_and_validate_saml2_assertion(&expired_xml, now).is_err());
    }
}
