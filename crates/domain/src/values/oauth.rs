use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Validated RFC 6749 `scope` token (`NQCHAR`: `%x21 / %x23-5B / %x5D-7E`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Scope(String);

impl Scope {
    pub fn parse(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into();
        if s.is_empty() || !s.bytes().all(is_nqchar) {
            return Err(DomainError::Validation(format!(
                "invalid OAuth scope token: '{s}'"
            )));
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const fn is_nqchar(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

impl TryFrom<String> for Scope {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Scope> for String {
    fn from(value: Scope) -> Self {
        value.0
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Space-delimited set of validated OAuth scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSet(BTreeSet<Scope>);

impl ScopeSet {
    pub fn parse_space_delimited(raw: &str) -> Result<Self, DomainError> {
        let mut set = BTreeSet::new();
        for token in raw.split_whitespace() {
            set.insert(Scope::parse(token)?);
        }
        Ok(Self(set))
    }

    #[must_use]
    pub fn from_scopes(scopes: impl IntoIterator<Item = Scope>) -> Self {
        Self(scopes.into_iter().collect())
    }

    #[must_use]
    pub fn contains(&self, scope: &Scope) -> bool {
        self.0.contains(scope)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Scope> {
        self.0.iter()
    }

    #[must_use]
    pub fn to_space_delimited(&self) -> String {
        self.0
            .iter()
            .map(Scope::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Supported OAuth 2.0 grant types.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    AuthorizationCode,
    ClientCredentials,
    RefreshToken,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:jwt-bearer")]
    JwtBearer,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:saml2-bearer")]
    Saml2Bearer,
}

impl GrantType {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::ClientCredentials => "client_credentials",
            Self::RefreshToken => "refresh_token",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
            Self::TokenExchange => "urn:ietf:params:oauth:grant-type:token-exchange",
            Self::JwtBearer => "urn:ietf:params:oauth:grant-type:jwt-bearer",
            Self::Saml2Bearer => "urn:ietf:params:oauth:grant-type:saml2-bearer",
        }
    }

    /// Returns `true` if this grant supports interactive user login and therefore
    /// per-client local user/group assignment restrictions.
    #[must_use]
    pub const fn supports_user_assignments(&self) -> bool {
        matches!(self, Self::AuthorizationCode | Self::DeviceCode)
    }
}

impl fmt::Display for GrantType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated RFC 7636 PKCE `code_verifier` (43..=128 unreserved ASCII chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CodeVerifier(String);

impl CodeVerifier {
    pub fn parse(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into();
        let valid_len = (43..=128).contains(&s.len());
        let valid_chars = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid_len || !valid_chars {
            return Err(DomainError::OAuth {
                code: crate::error::OAuthErrorCode::InvalidRequest,
                description: "invalid PKCE code_verifier".into(),
            });
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CodeVerifier {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<CodeVerifier> for String {
    fn from(value: CodeVerifier) -> Self {
        value.0
    }
}

/// Validated RFC 7636 PKCE `code_challenge` (`S256` base64url, 43 chars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PkceChallenge(String);

impl PkceChallenge {
    pub fn parse(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into();
        let valid_chars = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if s.len() != 43 || !valid_chars {
            return Err(DomainError::OAuth {
                code: crate::error::OAuthErrorCode::InvalidRequest,
                description: "code_challenge must be a valid 43-char base64url S256 digest".into(),
            });
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PkceChallenge {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<PkceChallenge> for String {
    fn from(value: PkceChallenge) -> Self {
        value.0
    }
}

/// Validated RFC 8707 `resource` indicator.
///
/// Accepts absolute URIs without fragments (`https://api.example.com`) as well as
/// opaque resource identifiers understood by a resource server (e.g. `orders-db`),
/// rejecting empty values, whitespace, control characters, and `#` fragments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceIndicator(String);

impl ResourceIndicator {
    pub fn parse(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into().trim().to_owned();
        if s.is_empty() || s.len() > 512 {
            return Err(DomainError::OAuth {
                code: crate::error::OAuthErrorCode::InvalidTarget,
                description: "resource identifier must be 1..=512 characters".into(),
            });
        }
        if s.contains('#') || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DomainError::OAuth {
                code: crate::error::OAuthErrorCode::InvalidTarget,
                description: "resource identifier must not contain whitespace or '#' fragment"
                    .into(),
            });
        }
        if s.contains("://") {
            let parsed = url::Url::parse(&s).map_err(|e| DomainError::OAuth {
                code: crate::error::OAuthErrorCode::InvalidTarget,
                description: format!("invalid resource URI: {e}"),
            })?;
            if parsed.fragment().is_some() {
                return Err(DomainError::OAuth {
                    code: crate::error::OAuthErrorCode::InvalidTarget,
                    description: "resource URI must not contain a fragment".into(),
                });
            }
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ResourceIndicator {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ResourceIndicator> for String {
    fn from(value: ResourceIndicator) -> Self {
        value.0
    }
}

impl std::fmt::Display for ResourceIndicator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
