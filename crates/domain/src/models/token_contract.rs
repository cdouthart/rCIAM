use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::values::ids::TenantId;

/// Reference to a global or tenant-scoped token contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ContractScope {
    Global,
    Tenant,
}

/// Typed reference to a token contract (`"global:<slug>"` or `"tenant:<slug>"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContractRef {
    pub scope: ContractScope,
    pub slug: String,
}

impl ContractRef {
    #[must_use]
    pub fn global(slug: impl Into<String>) -> Self {
        Self {
            scope: ContractScope::Global,
            slug: slug.into(),
        }
    }

    #[must_use]
    pub fn tenant(slug: impl Into<String>) -> Self {
        Self {
            scope: ContractScope::Tenant,
            slug: slug.into(),
        }
    }

    /// Parses `"global:<slug>"` or `"tenant:<slug>"`. Bare `<slug>` defaults to `Tenant`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("contract reference cannot be empty".into());
        }
        if let Some(slug) = trimmed.strip_prefix("global:") {
            let slug = slug.trim();
            if slug.is_empty() {
                return Err("global contract slug cannot be empty".into());
            }
            return Ok(Self::global(slug));
        }
        if let Some(slug) = trimmed.strip_prefix("tenant:") {
            let slug = slug.trim();
            if slug.is_empty() {
                return Err("tenant contract slug cannot be empty".into());
            }
            return Ok(Self::tenant(slug));
        }
        Ok(Self::tenant(trimmed))
    }
}

impl fmt::Display for ContractRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.scope {
            ContractScope::Global => write!(f, "global:{}", self.slug),
            ContractScope::Tenant => write!(f, "tenant:{}", self.slug),
        }
    }
}

impl Serialize for ContractRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ContractRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Which JWT(s) a contract claim rule populates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenTarget {
    #[default]
    AccessToken,
    IdToken,
    Both,
}

/// Expected output type for a contract claim rule (enables save-time CEL type-checking).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimType {
    String,
    Bool,
    Int,
    StringList,
    #[default]
    Json,
}

/// How a contract claim value is produced from `AuthContext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ClaimSource {
    /// Native fast-path dot-separated lookup into `AuthContext` (e.g. `user.attributes.dept`).
    Path(String),
    /// Constant JSON value.
    Static(serde_json::Value),
    /// Pre-compiled CEL expression evaluated against `AuthContext`.
    Cel(String),
}

/// Single claim mapping rule within a `TokenContract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractClaimRule {
    pub name: String,
    #[serde(default)]
    pub target: TokenTarget,
    #[serde(default)]
    pub claim_type: ClaimType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub required_scope: Option<String>,
    pub source: ClaimSource,
}

/// Global (`tenant_id = None`) or tenant-scoped (`tenant_id = Some(...)`) token contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenContract {
    pub id: Uuid,
    pub tenant_id: Option<TenantId>,
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub extends: Option<ContractRef>,
    #[serde(default)]
    pub claims: Vec<ContractClaimRule>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
