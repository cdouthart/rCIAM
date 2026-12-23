use std::fmt;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DomainError;

/// DNS- and URL-path-safe tenant slug (`[a-z0-9-]`, 2..=63 chars, no leading/trailing `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TenantSlug(String);

impl TenantSlug {
    pub fn parse(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into();
        let valid_len = (2..=63).contains(&s.len());
        let valid_chars = s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let valid_edges = !s.starts_with('-') && !s.ends_with('-');
        if !valid_len || !valid_chars || !valid_edges {
            return Err(DomainError::Validation(format!(
                "invalid tenant slug '{s}': must be 2..=63 lowercase alphanumeric or '-' chars"
            )));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TenantSlug {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<TenantSlug> for String {
    fn from(value: TenantSlug) -> Self {
        value.0
    }
}

impl fmt::Display for TenantSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated OIDC/OAuth Issuer URL (no query, no fragment, no trailing slash).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IssuerUrl(Url);

impl IssuerUrl {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let mut url = Url::parse(raw.as_ref())
            .map_err(|e| DomainError::Validation(format!("invalid issuer URL: {e}")))?;

        let is_localhost = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
        let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && is_localhost);
        if !scheme_ok {
            return Err(DomainError::Validation(
                "issuer URL must use https (http allowed only for localhost/127.0.0.1)".into(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(DomainError::Validation(
                "issuer URL must not contain query or fragment".into(),
            ));
        }

        // Normalize trailing slash per OIDC Discovery spec.
        let trimmed = url.path().trim_end_matches('/').to_owned();
        url.set_path(&trimmed);
        Ok(Self(url))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str().trim_end_matches('/')
    }

    /// Parses a validated server base URL (scheme, host, and optional port only — no path, query, or fragment).
    ///
    /// Used to override the origin advertised for tenant issuers, discovery metadata,
    /// device verification URIs, federation callbacks, and JWT `iss` claims.
    pub fn parse_base_url(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let trimmed = raw.as_ref().trim();
        let parsed = Self::parse(trimmed)?;
        if !parsed.0.username().is_empty() || parsed.0.password().is_some() {
            return Err(DomainError::Validation(
                "server base URL must not contain credentials (userinfo)".into(),
            ));
        }
        let path = parsed.0.path().trim_end_matches('/');
        if !path.is_empty() {
            return Err(DomainError::Validation(format!(
                "server base URL must not contain a path (got '{path}'); use scheme://host[:port]"
            )));
        }
        Ok(parsed)
    }

    /// Returns a copy of this issuer URL with its scheme, host, and port replaced by
    /// `base_url`'s origin, preserving the tenant's path (e.g. `/t/dev`).
    pub fn with_base_url(&self, base_url: &IssuerUrl) -> Result<Self, DomainError> {
        let path = self.0.path().trim_end_matches('/');
        let base = base_url.as_str();
        let combined = if path.is_empty() {
            base.to_owned()
        } else {
            format!("{base}{path}")
        };
        Self::parse(combined)
    }

    /// Joins a relative endpoint path (e.g. `"/oauth/token"`) onto the issuer.
    #[must_use]
    pub fn endpoint(&self, suffix: &str) -> String {
        let base = self.as_str();
        let suffix = suffix.trim_start_matches('/');
        format!("{base}/{suffix}")
    }
}

impl TryFrom<String> for IssuerUrl {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<IssuerUrl> for String {
    fn from(value: IssuerUrl) -> Self {
        value.as_str().to_owned()
    }
}

impl fmt::Display for IssuerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated OAuth `redirect_uri` (no fragment allowed per RFC 6749 Section 3.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RedirectUri(Url);

impl RedirectUri {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let url = Url::parse(raw.as_ref())
            .map_err(|e| DomainError::Validation(format!("invalid redirect_uri: {e}")))?;
        if url.fragment().is_some() {
            return Err(DomainError::Validation(
                "redirect_uri must not contain a fragment".into(),
            ));
        }
        Ok(Self(url))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for RedirectUri {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<RedirectUri> for String {
    fn from(value: RedirectUri) -> Self {
        value.0.into()
    }
}

impl fmt::Display for RedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated, normalized (lowercased) email address.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EmailAddress(String);

impl EmailAddress {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let normalized = raw.as_ref().trim().to_ascii_lowercase();
        let Some((local, domain)) = normalized.split_once('@') else {
            return Err(DomainError::Validation("invalid email address".into()));
        };
        if local.is_empty()
            || domain.is_empty()
            || !domain.contains('.')
            || normalized.contains(' ')
        {
            return Err(DomainError::Validation("invalid email address".into()));
        }
        Ok(Self(normalized))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EmailAddress {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<EmailAddress> for String {
    fn from(value: EmailAddress) -> Self {
        value.0
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn tenant_slug_validation() {
        assert!(TenantSlug::parse("acme-corp").is_ok());
        assert!(TenantSlug::parse("a").is_err());
        assert!(TenantSlug::parse("-acme").is_err());
        assert!(TenantSlug::parse("Acme").is_err());
    }

    #[test]
    fn issuer_url_strips_trailing_slash_and_rejects_query() {
        let iss = IssuerUrl::parse("https://auth.example.com/t/acme/").unwrap();
        assert_eq!(iss.as_str(), "https://auth.example.com/t/acme");
        assert_eq!(
            iss.endpoint("/oauth/token"),
            "https://auth.example.com/t/acme/oauth/token"
        );
        assert!(IssuerUrl::parse("https://auth.example.com?x=1").is_err());
        assert!(IssuerUrl::parse("http://auth.example.com").is_err());
        assert!(IssuerUrl::parse("http://localhost:8080/t/dev").is_ok());
    }

    #[test]
    fn parse_base_url_and_rewrite_issuer() {
        let base = IssuerUrl::parse_base_url("http://localhost:8081/").unwrap();
        assert_eq!(base.as_str(), "http://localhost:8081");

        let https_base = IssuerUrl::parse_base_url("https://auth.example.com:8443").unwrap();
        assert_eq!(https_base.as_str(), "https://auth.example.com:8443");

        let default_port = IssuerUrl::parse_base_url("https://auth.example.com:443").unwrap();
        assert_eq!(default_port.as_str(), "https://auth.example.com");

        assert!(IssuerUrl::parse_base_url("http://localhost:8081/t/dev").is_err());
        assert!(IssuerUrl::parse_base_url("http://auth.example.com").is_err());
        assert!(IssuerUrl::parse_base_url("https://auth.example.com?a=1").is_err());
        assert!(IssuerUrl::parse_base_url("https://user:pass@auth.example.com").is_err());
        assert!(IssuerUrl::parse_base_url("https://user@auth.example.com").is_err());

        let orig = IssuerUrl::parse("http://localhost:8080/t/dev").unwrap();
        assert_eq!(
            orig.with_base_url(&base).unwrap().as_str(),
            "http://localhost:8081/t/dev"
        );
        assert_eq!(
            orig.with_base_url(&https_base).unwrap().as_str(),
            "https://auth.example.com:8443/t/dev"
        );
        assert_eq!(
            orig.with_base_url(&default_port).unwrap().as_str(),
            "https://auth.example.com/t/dev"
        );
    }
}
