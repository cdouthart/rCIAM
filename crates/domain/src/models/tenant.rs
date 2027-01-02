use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::models::auth_context::{ExternalApiConfig, TenantHookScripts};
use crate::models::client::ClientSecretRotationPolicy;
use crate::models::key::{EncryptionAlgorithm, SigningAlgorithm};
use crate::models::mfa::{AssuranceLevel, AuthenticatorKind};
use crate::models::resource::{CimdResourcePolicy, DcrResourcePolicy, TenantResourcePolicy};
use crate::models::token_contract::ContractRef;
use crate::values::ids::TenantId;
use crate::values::oauth::GrantType;
use crate::values::web::{IssuerUrl, TenantSlug};

/// Standard or custom OAuth 2.0 / OIDC scope definition for a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDefinition {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub standard: bool,
}

/// Standard OpenID Connect / OAuth 2.0 scopes available globally to every tenant.
#[must_use]
pub fn default_global_scopes() -> Vec<ScopeDefinition> {
    vec![
        ScopeDefinition {
            name: "openid".into(),
            description: "OIDC subject identifier".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "profile".into(),
            description: "Basic user profile claims".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "email".into(),
            description: "Email address and verification status".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "address".into(),
            description: "Postal address claims".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "phone".into(),
            description: "Phone number and verification status".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "offline_access".into(),
            description: "Issue rotating refresh tokens".into(),
            standard: true,
        },
        ScopeDefinition {
            name: "rciam:admin".into(),
            description: "Tenant-scoped administrative API and console access".into(),
            standard: false,
        },
        ScopeDefinition {
            name: "rciam:admin:global".into(),
            description: "Global administrative API access across all tenants".into(),
            standard: false,
        },
        ScopeDefinition {
            name: "rciam:dcr".into(),
            description: "RFC 7591 dynamic client registration access".into(),
            standard: false,
        },
    ]
}

fn default_key_grace_period_secs() -> u64 {
    86_400
}

const fn default_true() -> bool {
    true
}

fn default_cimd_blocked_scopes() -> Vec<String> {
    vec![
        "rciam:admin".into(),
        "rciam:admin:global".into(),
        "rciam:dcr".into(),
    ]
}

/// Per-tenant policy governing OAuth Client ID Metadata Documents (CIMD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CimdPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_cimd_blocked_scopes")]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_grants: Vec<GrantType>,
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    #[serde(default = "default_true")]
    pub require_private_key_jwt_for_obo: bool,
    #[serde(default)]
    pub resource_policy: CimdResourcePolicy,
}

impl Default for CimdPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            allowed_scopes: Vec::new(),
            blocked_scopes: default_cimd_blocked_scopes(),
            allowed_grants: Vec::new(),
            block_private_networks: true,
            require_private_key_jwt_for_obo: true,
            resource_policy: CimdResourcePolicy::default(),
        }
    }
}

const fn default_max_delegation_depth() -> u8 {
    3
}

const fn default_token_exchange_max_ttl_secs() -> u64 {
    300
}

fn default_blocked_obo_scopes() -> Vec<String> {
    vec![
        "rciam:admin".into(),
        "rciam:admin:global".into(),
        "offline_access".into(),
    ]
}

/// Per-tenant policy governing RFC 8693 Token Exchange and agentic On-Behalf-Of (OBO) delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangePolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_impersonation: bool,
    #[serde(default)]
    pub require_actor_token: bool,
    #[serde(default = "default_true")]
    pub require_scope_downscoping: bool,
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: u8,
    #[serde(default = "default_token_exchange_max_ttl_secs")]
    pub max_ttl_secs: u64,
    #[serde(default = "default_blocked_obo_scopes")]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

impl Default for TokenExchangePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_impersonation: false,
            require_actor_token: false,
            require_scope_downscoping: true,
            max_delegation_depth: default_max_delegation_depth(),
            max_ttl_secs: default_token_exchange_max_ttl_secs(),
            blocked_scopes: default_blocked_obo_scopes(),
            allowed_audiences: Vec::new(),
        }
    }
}

const fn default_dpop_proof_max_age_secs() -> u64 {
    60
}

fn default_dpop_allowed_algs() -> Vec<String> {
    vec![
        "ES256".into(),
        "ES384".into(),
        "EdDSA".into(),
        "RS256".into(),
        "ML-DSA-44".into(),
        "ML-DSA-65".into(),
        "ML-DSA-87".into(),
    ]
}

/// Per-tenant policy governing RFC 9449 Demonstrating Proof of Possession (DPoP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub require_dpop_for_public_clients: bool,
    #[serde(default)]
    pub require_nonce: bool,
    #[serde(default = "default_dpop_proof_max_age_secs")]
    pub proof_max_age_secs: u64,
    #[serde(default = "default_dpop_allowed_algs")]
    pub allowed_algs: Vec<String>,
}

impl Default for DpopPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            require_dpop_for_public_clients: false,
            require_nonce: false,
            proof_max_age_secs: default_dpop_proof_max_age_secs(),
            allowed_algs: default_dpop_allowed_algs(),
        }
    }
}

const fn default_par_ttl_secs() -> u64 {
    90
}

/// Per-tenant policy governing RFC 9126 Pushed Authorization Requests (PAR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
    #[serde(default = "default_par_ttl_secs")]
    pub request_uri_ttl_secs: u64,
}

impl Default for ParPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            require_pushed_authorization_requests: false,
            request_uri_ttl_secs: default_par_ttl_secs(),
        }
    }
}

fn default_dcr_initial_scope() -> String {
    "rciam:dcr".into()
}

fn default_dcr_allowed_grants() -> Vec<GrantType> {
    vec![GrantType::AuthorizationCode, GrantType::RefreshToken]
}

fn default_dcr_allowed_auth_methods() -> Vec<String> {
    vec![
        "none".into(),
        "client_secret_basic".into(),
        "client_secret_post".into(),
        "private_key_jwt".into(),
    ]
}

fn default_dcr_blocked_scopes() -> Vec<String> {
    vec!["rciam:admin".into(), "rciam:admin:global".into()]
}

/// Per-tenant policy governing RFC 7591 Dynamic Client Registration (DCR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicClientRegistrationPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub require_initial_access_token: bool,
    #[serde(default = "default_dcr_initial_scope")]
    pub required_initial_access_scope: String,
    #[serde(default = "default_dcr_allowed_grants")]
    pub allowed_grants: Vec<GrantType>,
    #[serde(default = "default_dcr_allowed_auth_methods")]
    pub allowed_auth_methods: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_dcr_blocked_scopes")]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub resource_policy: DcrResourcePolicy,
    #[serde(default = "default_true")]
    pub default_consent_required: bool,
    #[serde(default)]
    pub require_https_redirect_uris: bool,
    #[serde(default)]
    pub trusted_software_statement_jwks: Option<serde_json::Value>,
}

impl Default for DynamicClientRegistrationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            require_initial_access_token: true,
            required_initial_access_scope: default_dcr_initial_scope(),
            allowed_grants: default_dcr_allowed_grants(),
            allowed_auth_methods: default_dcr_allowed_auth_methods(),
            allowed_scopes: Vec::new(),
            blocked_scopes: default_dcr_blocked_scopes(),
            resource_policy: DcrResourcePolicy::default(),
            default_consent_required: true,
            require_https_redirect_uris: false,
            trusted_software_statement_jwks: None,
        }
    }
}

fn default_password_min_length() -> usize {
    8
}

fn default_password_max_length() -> usize {
    128
}

/// Per-tenant password complexity policy, starting from a reasonable security baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    #[serde(default = "default_password_min_length")]
    pub min_length: usize,
    #[serde(default = "default_password_max_length")]
    pub max_length: usize,
    #[serde(default = "default_true")]
    pub require_uppercase: bool,
    #[serde(default = "default_true")]
    pub require_lowercase: bool,
    #[serde(default = "default_true")]
    pub require_digit: bool,
    #[serde(default = "default_true")]
    pub require_special: bool,
    #[serde(default = "default_true")]
    pub disallow_email_substring: bool,
    #[serde(default)]
    pub forbidden_passwords: Vec<String>,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: default_password_min_length(),
            max_length: default_password_max_length(),
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_special: true,
            disallow_email_substring: true,
            forbidden_passwords: Vec::new(),
        }
    }
}

impl PasswordPolicy {
    /// Validates the policy configuration itself.
    pub fn validate_policy(&self) -> Result<(), String> {
        if self.min_length < 8 {
            return Err("password_policy.min_length must be at least 8".into());
        }
        if self.max_length < self.min_length || self.max_length > 256 {
            return Err("password_policy.max_length must be >= min_length and at most 256".into());
        }
        Ok(())
    }

    /// Evaluates a candidate password against this policy, returning a list of violated rules.
    #[must_use]
    pub fn check_password(&self, password: &str, email: Option<&str>) -> Vec<String> {
        let mut violations = Vec::new();
        let char_len = password.chars().count();
        if char_len < self.min_length {
            violations.push(format!(
                "Password must be at least {} characters long",
                self.min_length
            ));
        }
        if char_len > self.max_length {
            violations.push(format!(
                "Password must be at most {} characters long",
                self.max_length
            ));
        }
        if self.require_uppercase && !password.chars().any(|c| c.is_ascii_uppercase()) {
            violations.push("Password must contain at least one uppercase letter (A-Z)".into());
        }
        if self.require_lowercase && !password.chars().any(|c| c.is_ascii_lowercase()) {
            violations.push("Password must contain at least one lowercase letter (a-z)".into());
        }
        if self.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            violations.push("Password must contain at least one digit (0-9)".into());
        }
        if self.require_special
            && !password
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace())
        {
            violations.push("Password must contain at least one special character".into());
        }
        if self.disallow_email_substring
            && let Some(raw_email) = email
        {
            let lower_pw = password.to_ascii_lowercase();
            let lower_email = raw_email.trim().to_ascii_lowercase();
            if !lower_email.is_empty() && lower_pw.contains(&lower_email) {
                violations.push("Password must not contain your email address".into());
            } else if let Some((local, _)) = lower_email.split_once('@')
                && local.len() >= 3
                && lower_pw.contains(local)
            {
                violations.push("Password must not contain your email username".into());
            }
        }
        if !self.forbidden_passwords.is_empty() {
            let lower_pw = password.to_ascii_lowercase();
            if self
                .forbidden_passwords
                .iter()
                .any(|f| f.trim().eq_ignore_ascii_case(&lower_pw))
            {
                violations.push("Password is too common or forbidden by tenant policy".into());
            }
        }
        violations
    }
}

const fn default_lockout_max_failed_attempts() -> u32 {
    5
}

const fn default_lockout_base_secs() -> u64 {
    300
}

const fn default_lockout_max_secs() -> u64 {
    3600
}

const fn default_lockout_reset_window_secs() -> u64 {
    900
}

/// Per-tenant persistent per-user account lockout policy protecting against brute-force logins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_lockout_max_failed_attempts")]
    pub max_failed_attempts: u32,
    #[serde(default = "default_lockout_base_secs")]
    pub base_lockout_secs: u64,
    #[serde(default = "default_lockout_max_secs")]
    pub max_lockout_secs: u64,
    #[serde(default = "default_true")]
    pub exponential_backoff: bool,
    #[serde(default = "default_lockout_reset_window_secs")]
    pub reset_window_secs: u64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_failed_attempts: default_lockout_max_failed_attempts(),
            base_lockout_secs: default_lockout_base_secs(),
            max_lockout_secs: default_lockout_max_secs(),
            exponential_backoff: true,
            reset_window_secs: default_lockout_reset_window_secs(),
        }
    }
}

impl LockoutPolicy {
    /// Validates the lockout policy configuration.
    pub fn validate_policy(&self) -> Result<(), String> {
        if !(1..=1000).contains(&self.max_failed_attempts) {
            return Err("lockout_policy.max_failed_attempts must be between 1 and 1000".into());
        }
        if !(1..=86_400).contains(&self.base_lockout_secs) {
            return Err("lockout_policy.base_lockout_secs must be between 1 and 86400".into());
        }
        if self.max_lockout_secs < self.base_lockout_secs || self.max_lockout_secs > 604_800 {
            return Err(
                "lockout_policy.max_lockout_secs must be >= base_lockout_secs and at most 604800"
                    .into(),
            );
        }
        if !(1..=604_800).contains(&self.reset_window_secs) {
            return Err("lockout_policy.reset_window_secs must be between 1 and 604800".into());
        }
        Ok(())
    }

    /// Computes the lockout duration for a given consecutive failure count, or `None`
    /// if lockout is disabled or the threshold has not yet been reached.
    #[must_use]
    pub fn lockout_duration_for_attempt(&self, failed_attempts: u32) -> Option<chrono::Duration> {
        if !self.enabled || failed_attempts < self.max_failed_attempts {
            return None;
        }
        let secs = if self.exponential_backoff {
            let exp = (failed_attempts - self.max_failed_attempts).min(20);
            let factor = 1u64.checked_shl(exp).unwrap_or(u64::MAX);
            self.base_lockout_secs
                .saturating_mul(factor)
                .min(self.max_lockout_secs)
        } else {
            self.base_lockout_secs.min(self.max_lockout_secs)
        };
        i64::try_from(secs).ok().map(chrono::Duration::seconds)
    }
}

/// Enforcement mode for breached-password screening (HIBP k-anonymity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreachedPasswordMode {
    #[default]
    Block,
    Warn,
}

const fn default_breached_password_timeout_ms() -> u64 {
    2000
}

/// Per-tenant breached-password screening policy using privacy-preserving k-anonymity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachedPasswordPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: BreachedPasswordMode,
    #[serde(default = "default_breached_password_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

impl Default for BreachedPasswordPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: BreachedPasswordMode::Block,
            timeout_ms: default_breached_password_timeout_ms(),
            fail_open: true,
        }
    }
}

impl BreachedPasswordPolicy {
    /// Validates the breached-password policy configuration.
    pub fn validate_policy(&self) -> Result<(), String> {
        if !(100..=15_000).contains(&self.timeout_ms) {
            return Err("breached_password_policy.timeout_ms must be between 100 and 15000".into());
        }
        Ok(())
    }
}

/// Supported CAPTCHA providers for user self-registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaProvider {
    #[default]
    Builtin,
    Turnstile,
    Hcaptcha,
    Recaptcha,
}

/// Per-tenant CAPTCHA configuration for self-registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CaptchaPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: CaptchaProvider,
    #[serde(default)]
    pub site_key: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub secret_key_configured: bool,
}

impl CaptchaPolicy {
    /// Returns a redacted copy safe for HTTP API responses and configuration exports.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            enabled: self.enabled,
            provider: self.provider,
            site_key: self.site_key.clone(),
            secret_key: None,
            secret_key_configured: self.secret_key_configured
                || self.secret_key.as_deref().is_some_and(|s| !s.is_empty()),
        }
    }
}

const fn default_min_submit_secs() -> u64 {
    2
}

/// Per-tenant bot-detection configuration for self-registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotDetectionPolicy {
    #[serde(default = "default_true")]
    pub honeypot_enabled: bool,
    #[serde(default = "default_min_submit_secs")]
    pub min_submit_secs: u64,
    #[serde(default = "default_true")]
    pub block_suspicious_user_agents: bool,
}

impl Default for BotDetectionPolicy {
    fn default() -> Self {
        Self {
            honeypot_enabled: true,
            min_submit_secs: default_min_submit_secs(),
            block_suspicious_user_agents: true,
        }
    }
}

const fn default_verification_token_ttl_secs() -> u64 {
    86_400
}

const fn default_reg_rate_limit_max() -> u32 {
    10
}

const fn default_reg_rate_limit_window_secs() -> u64 {
    300
}

/// Per-tenant policy governing user self-registration (`prompt=create` and `/auth/register`).
/// Disabled by default; must be explicitly enabled by a tenant administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfRegistrationPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default)]
    pub blocked_email_domains: Vec<String>,
    #[serde(default)]
    pub allowed_ip_cidrs: Vec<String>,
    #[serde(default)]
    pub blocked_ip_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub require_email_verification: bool,
    #[serde(default = "default_verification_token_ttl_secs")]
    pub verification_token_ttl_secs: u64,
    #[serde(default)]
    pub default_groups: Vec<String>,
    #[serde(default = "default_reg_rate_limit_max")]
    pub rate_limit_max_requests: u32,
    #[serde(default = "default_reg_rate_limit_window_secs")]
    pub rate_limit_window_secs: u64,
    #[serde(default)]
    pub captcha: CaptchaPolicy,
    #[serde(default)]
    pub bot_detection: BotDetectionPolicy,
}

impl Default for SelfRegistrationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_email_domains: Vec::new(),
            blocked_email_domains: Vec::new(),
            allowed_ip_cidrs: Vec::new(),
            blocked_ip_cidrs: Vec::new(),
            require_email_verification: true,
            verification_token_ttl_secs: default_verification_token_ttl_secs(),
            default_groups: Vec::new(),
            rate_limit_max_requests: default_reg_rate_limit_max(),
            rate_limit_window_secs: default_reg_rate_limit_window_secs(),
            captcha: CaptchaPolicy::default(),
            bot_detection: BotDetectionPolicy::default(),
        }
    }
}

/// Parses an IPv4 or IPv6 CIDR string (or bare IP address) and checks if `ip` matches it.
pub fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> Result<bool, String> {
    let trimmed = cidr.trim();
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let net_ip: IpAddr = addr_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR network address: '{cidr}'"))?;
        let prefix: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR prefix length: '{cidr}'"))?;
        match (ip, net_ip) {
            (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
                if prefix > 32 {
                    return Err(format!("invalid IPv4 CIDR prefix length: '{cidr}'"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok((u32::from(ip4) & mask) == (u32::from(net4) & mask))
            }
            (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
                if prefix > 128 {
                    return Err(format!("invalid IPv6 CIDR prefix length: '{cidr}'"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok((u128::from(ip6) & mask) == (u128::from(net6) & mask))
            }
            _ => Ok(false),
        }
    } else {
        let net_ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("invalid IP/CIDR entry: '{cidr}'"))?;
        Ok(ip == net_ip)
    }
}

/// Validates a CIDR string syntax without needing a target IP.
pub fn validate_cidr(cidr: &str) -> Result<(), String> {
    let probe: IpAddr = if cidr.contains(':') {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    ip_matches_cidr(probe, cidr).map(|_| ())
}

/// Per-tenant policy and token configuration.
const fn default_signing_algorithm() -> SigningAlgorithm {
    SigningAlgorithm::EdDSA
}

/// Default absolute maximum session TTL: 12 hours (43,200 seconds).
pub const DEFAULT_SESSION_MAX_TTL_SECS: u64 = 43_200;

const fn default_session_max_ttl_secs() -> u64 {
    DEFAULT_SESSION_MAX_TTL_SECS
}

/// Per-tenant user session lifetime and inactivity policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    /// Absolute maximum lifetime of a session in seconds (default: 43,200 = 12 hours).
    #[serde(default = "default_session_max_ttl_secs")]
    pub max_ttl_secs: u64,
    /// Optional inactivity timeout in seconds. When set, sessions with no activity
    /// (refresh, introspection, userinfo, authorize, account actions) within this window
    /// are invalidated.
    #[serde(default)]
    pub inactivity_timeout_secs: Option<u64>,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            max_ttl_secs: default_session_max_ttl_secs(),
            inactivity_timeout_secs: None,
        }
    }
}

impl SessionPolicy {
    /// Validates the session policy configuration.
    pub fn validate_policy(&self) -> Result<(), String> {
        if self.max_ttl_secs == 0 {
            return Err("session_policy.max_ttl_secs must be greater than 0".into());
        }
        if let Some(inactivity) = self.inactivity_timeout_secs
            && inactivity == 0
        {
            return Err("session_policy.inactivity_timeout_secs must be greater than 0".into());
        }
        Ok(())
    }
}

/// Visual theme preset for tenant-branded authentication pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    #[default]
    Modern,
    Minimal,
    Corporate,
}

/// Color scheme mode for tenant-branded authentication pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ColorMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Page layout style for tenant-branded authentication pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthLayout {
    #[default]
    Centered,
    SplitScreen,
}

/// Border radius scale for UI components on tenant-branded pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BorderRadiusScale {
    Sharp,
    #[default]
    Rounded,
    Pill,
}

/// Font family category for tenant-branded authentication pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FontFamily {
    #[default]
    System,
    Sans,
    Serif,
    Mono,
}

/// Per-tenant branding and theme configuration for hosted authentication UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TenantBranding {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default)]
    pub logo_alt: Option<String>,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub tagline: Option<String>,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub privacy_url: Option<String>,
    #[serde(default)]
    pub terms_url: Option<String>,
    #[serde(default)]
    pub footer_text: Option<String>,
    #[serde(default)]
    pub preset: ThemePreset,
    #[serde(default)]
    pub color_mode: ColorMode,
    #[serde(default)]
    pub layout: AuthLayout,
    #[serde(default)]
    pub primary_color: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub background_color: Option<String>,
    #[serde(default)]
    pub surface_color: Option<String>,
    #[serde(default)]
    pub text_color: Option<String>,
    #[serde(default)]
    pub border_radius: BorderRadiusScale,
    #[serde(default)]
    pub font_family: FontFamily,
}

fn validate_branding_url(field: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("branding.{field} must not be empty or whitespace"));
    }

    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(format!(
                "branding.{field} must not be a protocol-relative URL"
            ));
        }
        return Ok(());
    }

    let parsed = url::Url::parse(trimmed)
        .map_err(|_| format!("branding.{field} must be a valid https:// URL, http://localhost URL, or relative / path"))?;

    match parsed.scheme() {
        "https" if parsed.has_host() => Ok(()),
        "http" => match parsed.host() {
            Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case("localhost") => Ok(()),
            Some(url::Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST => Ok(()),
            _ => Err(format!(
                "branding.{field} only allows http:// for localhost or 127.0.0.1"
            )),
        },
        scheme => Err(format!(
            "branding.{field} has disallowed URL scheme '{scheme}'"
        )),
    }
}

fn validate_hex_color(field: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    let Some(hex) = trimmed.strip_prefix('#') else {
        return Err(format!(
            "branding.{field} must be a valid CSS hex color (#RGB, #RRGGBB, or #RRGGBBAA)"
        ));
    };
    if !matches!(hex.len(), 3 | 6 | 8) || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "branding.{field} must be a valid CSS hex color (#RGB, #RRGGBB, or #RRGGBBAA)"
        ));
    }
    Ok(())
}

impl TenantBranding {
    /// Validates all URL and CSS hex color fields in the branding configuration.
    pub fn validate(&self) -> Result<(), String> {
        let url_fields = [
            ("logo_url", self.logo_url.as_deref()),
            ("favicon_url", self.favicon_url.as_deref()),
            ("support_url", self.support_url.as_deref()),
            ("privacy_url", self.privacy_url.as_deref()),
            ("terms_url", self.terms_url.as_deref()),
        ];
        for (field, value) in url_fields {
            if let Some(v) = value {
                validate_branding_url(field, v)?;
            }
        }

        let color_fields = [
            ("primary_color", self.primary_color.as_deref()),
            ("accent_color", self.accent_color.as_deref()),
            ("background_color", self.background_color.as_deref()),
            ("surface_color", self.surface_color.as_deref()),
            ("text_color", self.text_color.as_deref()),
        ];
        for (field, value) in color_fields {
            if let Some(v) = value {
                validate_hex_color(field, v)?;
            }
        }

        Ok(())
    }

    /// Returns a copy of this branding with any `Some(...)` fields from `ov` applied.
    #[must_use]
    pub fn apply_override(&self, ov: &OrganizationBrandingOverride) -> Self {
        Self {
            display_name: ov
                .display_name
                .clone()
                .or_else(|| self.display_name.clone()),
            logo_url: ov.logo_url.clone().or_else(|| self.logo_url.clone()),
            logo_alt: ov.logo_alt.clone().or_else(|| self.logo_alt.clone()),
            favicon_url: ov.favicon_url.clone().or_else(|| self.favicon_url.clone()),
            tagline: ov.tagline.clone().or_else(|| self.tagline.clone()),
            support_url: ov.support_url.clone().or_else(|| self.support_url.clone()),
            privacy_url: ov.privacy_url.clone().or_else(|| self.privacy_url.clone()),
            terms_url: ov.terms_url.clone().or_else(|| self.terms_url.clone()),
            footer_text: ov.footer_text.clone().or_else(|| self.footer_text.clone()),
            preset: ov.preset.unwrap_or(self.preset),
            color_mode: ov.color_mode.unwrap_or(self.color_mode),
            layout: ov.layout.unwrap_or(self.layout),
            primary_color: ov
                .primary_color
                .clone()
                .or_else(|| self.primary_color.clone()),
            accent_color: ov
                .accent_color
                .clone()
                .or_else(|| self.accent_color.clone()),
            background_color: ov
                .background_color
                .clone()
                .or_else(|| self.background_color.clone()),
            surface_color: ov
                .surface_color
                .clone()
                .or_else(|| self.surface_color.clone()),
            text_color: ov.text_color.clone().or_else(|| self.text_color.clone()),
            border_radius: ov.border_radius.unwrap_or(self.border_radius),
            font_family: ov.font_family.unwrap_or(self.font_family),
        }
    }
}

/// Partial per-organization branding override layered on top of [`TenantBranding`].
/// Every field is optional so overriding a subset preserves tenant defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OrganizationBrandingOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_alt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tagline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<ThemePreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_mode: Option<ColorMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<AuthLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub border_radius: Option<BorderRadiusScale>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_family: Option<FontFamily>,
}

impl OrganizationBrandingOverride {
    /// Validates all URL and CSS hex color fields present in the override.
    pub fn validate(&self) -> Result<(), String> {
        let url_fields = [
            ("logo_url", self.logo_url.as_deref()),
            ("favicon_url", self.favicon_url.as_deref()),
            ("support_url", self.support_url.as_deref()),
            ("privacy_url", self.privacy_url.as_deref()),
            ("terms_url", self.terms_url.as_deref()),
        ];
        for (field, value) in url_fields {
            if let Some(v) = value {
                validate_branding_url(field, v)?;
            }
        }

        let color_fields = [
            ("primary_color", self.primary_color.as_deref()),
            ("accent_color", self.accent_color.as_deref()),
            ("background_color", self.background_color.as_deref()),
            ("surface_color", self.surface_color.as_deref()),
            ("text_color", self.text_color.as_deref()),
        ];
        for (field, value) in color_fields {
            if let Some(v) = value {
                validate_hex_color(field, v)?;
            }
        }

        Ok(())
    }
}
pub const DEFAULT_SECRET_ROTATION_GRACE_PERIOD_SECS: u64 = 86_400;

/// Maximum configurable grace period (7 days) for `client_secret` rotation overlap.
pub const MAX_SECRET_ROTATION_GRACE_PERIOD_SECS: u64 = 7 * 86_400;

const fn default_secret_rotation_grace_period_secs() -> u64 {
    DEFAULT_SECRET_ROTATION_GRACE_PERIOD_SECS
}

/// Per-tenant default policy for automatic `client_secret` rotation and notifications.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSecretRotationTenantPolicy {
    /// Default rotation policy applied to confidential clients unless overridden per client.
    #[serde(default)]
    pub policy: ClientSecretRotationPolicy,
    /// Grace period in seconds during which the previous secret remains valid after rotation.
    #[serde(default = "default_secret_rotation_grace_period_secs")]
    pub grace_period_secs: u64,
    /// Fallback client admin email for rotation warnings and notifications.
    #[serde(default)]
    pub default_admin_email: Option<String>,
    /// Fallback webhook URL invoked when a client's secret is rotated.
    #[serde(default)]
    pub default_webhook_url: Option<String>,
    /// Fallback HMAC-SHA256 signing secret for rotation webhook deliveries.
    /// Redacted in API responses and config exports; use `default_webhook_has_secret` to check presence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_webhook_secret: Option<String>,
    /// Indicates whether a tenant-level fallback webhook signing secret is configured.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_webhook_has_secret: bool,
}

impl std::fmt::Debug for ClientSecretRotationTenantPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSecretRotationTenantPolicy")
            .field("policy", &self.policy)
            .field("grace_period_secs", &self.grace_period_secs)
            .field("default_admin_email", &self.default_admin_email)
            .field("default_webhook_url", &self.default_webhook_url)
            .field(
                "default_webhook_secret",
                &self.default_webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "default_webhook_has_secret",
                &self.default_webhook_has_secret,
            )
            .finish()
    }
}

impl Default for ClientSecretRotationTenantPolicy {
    fn default() -> Self {
        Self {
            policy: ClientSecretRotationPolicy::default(),
            grace_period_secs: DEFAULT_SECRET_ROTATION_GRACE_PERIOD_SECS,
            default_admin_email: None,
            default_webhook_url: None,
            default_webhook_secret: None,
            default_webhook_has_secret: false,
        }
    }
}

impl ClientSecretRotationTenantPolicy {
    /// Validates tenant-level secret rotation policy bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.grace_period_secs > MAX_SECRET_ROTATION_GRACE_PERIOD_SECS {
            return Err(format!(
                "client_secret_rotation.grace_period_secs must be <= {MAX_SECRET_ROTATION_GRACE_PERIOD_SECS}"
            ));
        }
        Ok(())
    }

    /// Returns a redacted copy safe for HTTP API responses and config exports.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            policy: self.policy,
            grace_period_secs: self.grace_period_secs,
            default_admin_email: self.default_admin_email.clone(),
            default_webhook_url: self.default_webhook_url.clone(),
            default_webhook_secret: None,
            default_webhook_has_secret: self.default_webhook_has_secret
                || self
                    .default_webhook_secret
                    .as_deref()
                    .is_some_and(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSettings {
    pub access_token_ttl_secs: u64,
    pub id_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_key_grace_period_secs")]
    pub key_grace_period_secs: u64,
    #[serde(default = "default_signing_algorithm")]
    pub default_signing_algorithm: SigningAlgorithm,
    #[serde(default)]
    pub default_encryption_algorithm: Option<EncryptionAlgorithm>,
    pub require_pkce_for_public_clients: bool,
    #[serde(default = "default_true")]
    pub include_groups_in_access_token: bool,
    #[serde(default = "default_true")]
    pub include_groups_in_id_token: bool,
    #[serde(default)]
    pub rbac: crate::models::rbac::RbacSettings,
    pub allowed_grants: Vec<GrantType>,
    #[serde(default)]
    pub supported_scopes: Vec<ScopeDefinition>,
    #[serde(default)]
    pub resource_policy: TenantResourcePolicy,
    #[serde(default)]
    pub hooks: TenantHookScripts,
    #[serde(default)]
    pub external_apis: Vec<ExternalApiConfig>,
    #[serde(default)]
    pub cimd: CimdPolicy,
    #[serde(default)]
    pub token_exchange: TokenExchangePolicy,
    #[serde(default)]
    pub dpop: DpopPolicy,
    #[serde(default)]
    pub par: ParPolicy,
    #[serde(default)]
    pub dcr: DynamicClientRegistrationPolicy,
    #[serde(default)]
    pub self_registration: SelfRegistrationPolicy,
    #[serde(default)]
    pub password_policy: PasswordPolicy,
    #[serde(default)]
    pub lockout_policy: LockoutPolicy,
    #[serde(default)]
    pub breached_password_policy: BreachedPasswordPolicy,
    #[serde(default)]
    pub session_policy: SessionPolicy,
    #[serde(default)]
    pub authenticators: AuthenticatorPolicy,
    #[serde(default)]
    pub client_secret_rotation: ClientSecretRotationTenantPolicy,
    #[serde(default)]
    pub branding: TenantBranding,
    #[serde(default)]
    pub default_token_contract: Option<ContractRef>,
    #[serde(default)]
    pub default_auth_flow_slug: Option<String>,
    #[serde(default)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            access_token_ttl_secs: 900,
            id_token_ttl_secs: 900,
            refresh_token_ttl_secs: 86_400 * 30,
            key_grace_period_secs: default_key_grace_period_secs(),
            default_signing_algorithm: default_signing_algorithm(),
            default_encryption_algorithm: None,
            require_pkce_for_public_clients: true,
            include_groups_in_access_token: true,
            include_groups_in_id_token: true,
            rbac: crate::models::rbac::RbacSettings::default(),
            allowed_grants: vec![
                GrantType::AuthorizationCode,
                GrantType::ClientCredentials,
                GrantType::RefreshToken,
                GrantType::DeviceCode,
                GrantType::TokenExchange,
                GrantType::JwtBearer,
                GrantType::Saml2Bearer,
            ],
            supported_scopes: Vec::new(),
            resource_policy: TenantResourcePolicy::default(),
            hooks: TenantHookScripts::default(),
            external_apis: Vec::new(),
            cimd: CimdPolicy::default(),
            token_exchange: TokenExchangePolicy::default(),
            dpop: DpopPolicy::default(),
            par: ParPolicy::default(),
            dcr: DynamicClientRegistrationPolicy::default(),
            self_registration: SelfRegistrationPolicy::default(),
            password_policy: PasswordPolicy::default(),
            lockout_policy: LockoutPolicy::default(),
            breached_password_policy: BreachedPasswordPolicy::default(),
            session_policy: SessionPolicy::default(),
            authenticators: AuthenticatorPolicy::default(),
            client_secret_rotation: ClientSecretRotationTenantPolicy::default(),
            branding: TenantBranding::default(),
            default_token_contract: None,
            default_auth_flow_slug: None,
            attributes: serde_json::Map::new(),
        }
    }
}

impl TenantSettings {
    /// Returns a copy of these settings with sensitive fields (default secret-rotation
    /// webhook signing secret, external API credentials, and CAPTCHA secret key) redacted
    /// for HTTP API responses and configuration exports.
    #[must_use]
    pub fn redacted_for_api(&self) -> Self {
        let mut copy = self.clone();
        copy.client_secret_rotation = self.client_secret_rotation.redacted();
        copy.external_apis = self
            .external_apis
            .iter()
            .map(ExternalApiConfig::redacted)
            .collect();
        copy.self_registration.captcha = self.self_registration.captcha.redacted();
        copy
    }

    /// Returns all effective scopes for this tenant: all `global_scopes` plus
    /// tenant-specific custom scopes (deduplicated by name, global scopes first).
    #[must_use]
    pub fn effective_scopes(&self, global_scopes: &[ScopeDefinition]) -> Vec<ScopeDefinition> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(global_scopes.len() + self.supported_scopes.len());
        for s in global_scopes {
            if seen.insert(s.name.clone()) {
                out.push(s.clone());
            }
        }
        for s in &self.supported_scopes {
            if seen.insert(s.name.clone()) {
                out.push(s.clone());
            }
        }
        out
    }

    /// Validates `authenticators` policy rules together with cross-policy invariants
    /// (including mandatory strong MFA device registration when self-registration is enabled).
    pub fn validate_authenticator_policies(&self) -> Result<(), DomainError> {
        self.authenticators.validate()?;
        if self.self_registration.enabled
            && self.authenticators.require_mfa_on_self_registration
            && !self.authenticators.totp.enabled
            && !self.authenticators.webauthn.enabled
        {
            return Err(DomainError::Validation(
                "self-registration requires MFA device registration, so at least one strong MFA method (totp or webauthn) must be enabled; email_otp alone does not satisfy this requirement"
                    .into(),
            ));
        }
        Ok(())
    }
}

const fn default_totp_max_devices() -> u32 {
    5
}

const fn default_email_otp_digits() -> u8 {
    8
}

const fn default_email_otp_ttl_secs() -> u64 {
    300
}

const fn default_email_otp_max_attempts() -> u32 {
    5
}

const fn default_email_otp_max_consecutive_failures() -> u32 {
    100
}

const fn default_email_otp_resend_cooldown_secs() -> u64 {
    30
}

const fn default_email_otp_max_sends_per_hour() -> u32 {
    5
}

const fn default_webauthn_max_credentials() -> u32 {
    10
}

const fn default_step_up_window_secs() -> u64 {
    300
}

const fn default_recovery_delay_hours() -> u32 {
    24
}

fn default_allowed_first_factors() -> Vec<AuthenticatorKind> {
    vec![AuthenticatorKind::Passkey]
}

fn default_allowed_second_factors() -> Vec<AuthenticatorKind> {
    vec![AuthenticatorKind::Totp, AuthenticatorKind::SecurityKey]
}

/// WebAuthn user verification requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UserVerificationPolicy {
    #[default]
    Required,
    Preferred,
    Discouraged,
}

/// WebAuthn attestation conveyance preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AttestationPolicy {
    #[default]
    None,
    Direct,
}

/// Native app association configuration for iOS/macOS (`apple-app-site-association`)
/// and Android (`assetlinks.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NativeAppAssociationPolicy {
    #[serde(default)]
    pub apple_app_ids: Vec<String>,
    #[serde(default)]
    pub android_package_names: Vec<String>,
    #[serde(default)]
    pub android_sha256_cert_fingerprints: Vec<String>,
}

/// Per-tenant TOTP authenticator settings (enabled by default for backward compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_totp_max_devices")]
    pub max_devices: u32,
}

impl Default for TotpPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_devices: default_totp_max_devices(),
        }
    }
}

/// Per-tenant Email OTP settings (disabled by default; strictly AAL1 per NIST SP 800-63B-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailOtpPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_email_otp_digits")]
    pub digits: u8,
    #[serde(default = "default_email_otp_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_email_otp_max_attempts")]
    pub max_attempts_per_code: u32,
    #[serde(default = "default_email_otp_max_consecutive_failures")]
    pub max_consecutive_failures: u32,
    #[serde(default = "default_email_otp_resend_cooldown_secs")]
    pub resend_cooldown_secs: u64,
    #[serde(default = "default_email_otp_max_sends_per_hour")]
    pub max_sends_per_hour: u32,
}

impl Default for EmailOtpPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            digits: default_email_otp_digits(),
            ttl_secs: default_email_otp_ttl_secs(),
            max_attempts_per_code: default_email_otp_max_attempts(),
            max_consecutive_failures: default_email_otp_max_consecutive_failures(),
            resend_cooldown_secs: default_email_otp_resend_cooldown_secs(),
            max_sends_per_hour: default_email_otp_max_sends_per_hour(),
        }
    }
}

/// Per-tenant WebAuthn / Passkey / Security Key settings (disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_id_locked: bool,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub related_origins: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_synced_passkeys: bool,
    #[serde(default = "default_true")]
    pub allow_device_bound_passkeys: bool,
    #[serde(default = "default_true")]
    pub allow_roaming_security_keys: bool,
    #[serde(default)]
    pub user_verification_passwordless: UserVerificationPolicy,
    #[serde(default = "default_uv_preferred")]
    pub user_verification_second_factor: UserVerificationPolicy,
    #[serde(default)]
    pub attestation: AttestationPolicy,
    #[serde(default)]
    pub allowed_aaguids: Vec<String>,
    #[serde(default)]
    pub require_fido_mds: bool,
    #[serde(default)]
    pub native_apps: NativeAppAssociationPolicy,
    #[serde(default = "default_webauthn_max_credentials")]
    pub max_credentials: u32,
}

const fn default_uv_preferred() -> UserVerificationPolicy {
    UserVerificationPolicy::Preferred
}

impl Default for WebAuthnPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: None,
            rp_id_locked: false,
            allowed_origins: Vec::new(),
            related_origins: Vec::new(),
            allow_synced_passkeys: true,
            allow_device_bound_passkeys: true,
            allow_roaming_security_keys: true,
            user_verification_passwordless: UserVerificationPolicy::Required,
            user_verification_second_factor: UserVerificationPolicy::Preferred,
            attestation: AttestationPolicy::None,
            allowed_aaguids: Vec::new(),
            require_fido_mds: false,
            native_apps: NativeAppAssociationPolicy::default(),
            max_credentials: default_webauthn_max_credentials(),
        }
    }
}

/// Per-tenant recovery policy governing whether email alone may reset stronger factors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPolicy {
    #[serde(default)]
    pub allow_email_factor_reset: bool,
    #[serde(default = "default_recovery_delay_hours")]
    pub recovery_delay_hours: u32,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            allow_email_factor_reset: false,
            recovery_delay_hours: default_recovery_delay_hours(),
        }
    }
}

fn default_required_assurance() -> AssuranceLevel {
    AssuranceLevel::Aal1
}

/// Unified per-tenant authenticator and assurance policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorPolicy {
    #[serde(default)]
    pub totp: TotpPolicy,
    #[serde(default)]
    pub email_otp: EmailOtpPolicy,
    #[serde(default)]
    pub webauthn: WebAuthnPolicy,
    #[serde(default)]
    pub recovery: RecoveryPolicy,
    #[serde(default = "default_allowed_first_factors")]
    pub allowed_first_factors: Vec<AuthenticatorKind>,
    #[serde(default = "default_allowed_second_factors")]
    pub allowed_second_factors: Vec<AuthenticatorKind>,
    #[serde(default = "default_required_assurance")]
    pub required_assurance: AssuranceLevel,
    /// Requires new self-registered users to enroll at least one strong MFA device
    /// (passkey, security key, or TOTP — never email OTP alone) before receiving a full session.
    #[serde(default = "default_true")]
    pub require_mfa_on_self_registration: bool,
    #[serde(default = "default_step_up_window_secs")]
    pub step_up_window_secs: u64,
    #[serde(default)]
    pub enrollment_grace_period_hours: u32,
}

impl Default for AuthenticatorPolicy {
    fn default() -> Self {
        Self {
            totp: TotpPolicy::default(),
            email_otp: EmailOtpPolicy::default(),
            webauthn: WebAuthnPolicy::default(),
            recovery: RecoveryPolicy::default(),
            allowed_first_factors: default_allowed_first_factors(),
            allowed_second_factors: default_allowed_second_factors(),
            required_assurance: default_required_assurance(),
            require_mfa_on_self_registration: true,
            step_up_window_secs: default_step_up_window_secs(),
            enrollment_grace_period_hours: 0,
        }
    }
}

impl AuthenticatorPolicy {
    /// Validates internal consistency and NIST SP 800-63B-4 security bounds.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.totp.max_devices == 0 {
            return Err(DomainError::Validation(
                "authenticators.totp.max_devices must be at least 1".into(),
            ));
        }

        if !(6..=8).contains(&self.email_otp.digits) {
            return Err(DomainError::Validation(
                "authenticators.email_otp.digits must be between 6 and 8".into(),
            ));
        }
        if self.email_otp.ttl_secs == 0 || self.email_otp.ttl_secs > 600 {
            return Err(DomainError::Validation(
                "authenticators.email_otp.ttl_secs must be between 1 and 600".into(),
            ));
        }
        if self.email_otp.max_attempts_per_code == 0 || self.email_otp.max_attempts_per_code > 10 {
            return Err(DomainError::Validation(
                "authenticators.email_otp.max_attempts_per_code must be between 1 and 10".into(),
            ));
        }
        if self.email_otp.max_consecutive_failures == 0
            || self.email_otp.max_consecutive_failures > 100
        {
            return Err(DomainError::Validation(
                "authenticators.email_otp.max_consecutive_failures must be between 1 and 100"
                    .into(),
            ));
        }
        if self.email_otp.resend_cooldown_secs < 15 {
            return Err(DomainError::Validation(
                "authenticators.email_otp.resend_cooldown_secs must be at least 15".into(),
            ));
        }
        if self.email_otp.max_sends_per_hour == 0 || self.email_otp.max_sends_per_hour > 20 {
            return Err(DomainError::Validation(
                "authenticators.email_otp.max_sends_per_hour must be between 1 and 20".into(),
            ));
        }

        if self.webauthn.max_credentials == 0 {
            return Err(DomainError::Validation(
                "authenticators.webauthn.max_credentials must be at least 1".into(),
            ));
        }
        if let Some(rp_id) = self.webauthn.rp_id.as_deref() {
            let trimmed = rp_id.trim();
            if trimmed.is_empty()
                || trimmed.contains("://")
                || trimmed.contains('/')
                || trimmed.contains('*')
                || trimmed.contains(char::is_whitespace)
            {
                return Err(DomainError::Validation(
                    "authenticators.webauthn.rp_id must be a bare domain name without scheme, path, or wildcard"
                        .into(),
                ));
            }
        }
        for origin in self
            .webauthn
            .allowed_origins
            .iter()
            .chain(self.webauthn.related_origins.iter())
        {
            if origin.contains('*') {
                return Err(DomainError::Validation(format!(
                    "wildcard WebAuthn origin is not allowed: {origin}"
                )));
            }
            let parsed = url::Url::parse(origin).map_err(|_| {
                DomainError::Validation(format!("invalid WebAuthn origin URL: {origin}"))
            })?;
            let is_localhost = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
            if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_localhost) {
                return Err(DomainError::Validation(format!(
                    "WebAuthn origin must use https (http allowed only for localhost): {origin}"
                )));
            }
        }

        if self.required_assurance >= AssuranceLevel::Aal2
            && !self.totp.enabled
            && !self.webauthn.enabled
        {
            return Err(DomainError::Validation(
                "required_assurance AAL2 or higher requires totp or webauthn to be enabled; email_otp never satisfies AAL2+".into(),
            ));
        }
        if self.required_assurance == AssuranceLevel::Aal3 && !self.webauthn.enabled {
            return Err(DomainError::Validation(
                "required_assurance AAL3 requires webauthn to be enabled".into(),
            ));
        }

        if self.step_up_window_secs == 0 || self.step_up_window_secs > 3600 {
            return Err(DomainError::Validation(
                "authenticators.step_up_window_secs must be between 1 and 3600".into(),
            ));
        }

        Ok(())
    }
}

/// Core multi-tenant aggregate root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    pub slug: TenantSlug,
    pub display_name: String,
    pub issuer: IssuerUrl,
    pub enabled: bool,
    pub settings: TenantSettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn password_policy_enforces_baseline_and_custom_rules() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate_policy().is_ok());

        let bad = policy.check_password("alice", Some("alice@example.com"));
        assert!(bad.len() >= 4);

        let ok = policy.check_password("S3cure!Pass99", Some("alice@example.com"));
        assert!(ok.is_empty(), "expected no violations, got {ok:?}");

        let mut custom = policy;
        custom.min_length = 4;
        assert!(custom.validate_policy().is_err());
    }

    #[test]
    fn cidr_matching_supports_ipv4_and_ipv6() {
        let v4: IpAddr = "192.168.10.42".parse().unwrap();
        assert!(ip_matches_cidr(v4, "192.168.10.0/24").unwrap());
        assert!(!ip_matches_cidr(v4, "10.0.0.0/8").unwrap());
        assert!(ip_matches_cidr(v4, "192.168.10.42").unwrap());

        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(ip_matches_cidr(v6, "2001:db8::/32").unwrap());
        assert!(!ip_matches_cidr(v6, "2001:db9::/32").unwrap());
        assert!(validate_cidr("not-a-cidr").is_err());
    }

    #[test]
    fn session_policy_defaults_to_12_hours_and_validates() {
        let policy = SessionPolicy::default();
        assert_eq!(policy.max_ttl_secs, 43_200);
        assert_eq!(policy.inactivity_timeout_secs, None);
        assert!(policy.validate_policy().is_ok());

        let zero_ttl = SessionPolicy {
            max_ttl_secs: 0,
            inactivity_timeout_secs: None,
        };
        assert!(zero_ttl.validate_policy().is_err());

        let zero_idle = SessionPolicy {
            max_ttl_secs: 3600,
            inactivity_timeout_secs: Some(0),
        };
        assert!(zero_idle.validate_policy().is_err());
    }

    #[test]
    fn tenant_branding_defaults_and_backward_compatible_deserialization() {
        let branding = TenantBranding::default();
        assert_eq!(branding.preset, ThemePreset::Modern);
        assert_eq!(branding.color_mode, ColorMode::Auto);
        assert_eq!(branding.layout, AuthLayout::Centered);
        assert_eq!(branding.border_radius, BorderRadiusScale::Rounded);
        assert_eq!(branding.font_family, FontFamily::System);
        assert!(branding.validate().is_ok());

        let json = serde_json::to_string(&branding).unwrap();
        let roundtrip: TenantBranding = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, branding);

        let partial: TenantBranding =
            serde_json::from_str(r#"{"preset":"corporate","layout":"split_screen"}"#).unwrap();
        assert_eq!(partial.preset, ThemePreset::Corporate);
        assert_eq!(partial.layout, AuthLayout::SplitScreen);
        assert_eq!(partial.color_mode, ColorMode::Auto);

        // Omit `branding` completely from TenantSettings JSON
        let mut settings_value = serde_json::to_value(TenantSettings::default()).unwrap();
        settings_value.as_object_mut().unwrap().remove("branding");
        let deserialized: TenantSettings = serde_json::from_value(settings_value).unwrap();
        assert_eq!(deserialized.branding, TenantBranding::default());
    }

    #[test]
    fn tenant_branding_validates_urls_and_hex_colors() {
        let valid = TenantBranding {
            logo_url: Some("https://cdn.example.com/logo.svg".into()),
            favicon_url: Some("/assets/favicon.ico".into()),
            support_url: Some("http://localhost:3000/support".into()),
            privacy_url: Some("http://127.0.0.1:8080/privacy".into()),
            terms_url: Some("https://example.com/terms".into()),
            primary_color: Some("#0af".into()),
            accent_color: Some("#1A2b3C".into()),
            background_color: Some("#11223344".into()),
            surface_color: Some("#ffffff".into()),
            text_color: Some("#000".into()),
            ..TenantBranding::default()
        };
        assert!(valid.validate().is_ok());

        let invalid_urls = [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "http://example.com/logo.png",
            "http://localhost.evil.com/logo.png",
            "//evil.com/logo.png",
            "   ",
            "",
        ];
        for bad_url in invalid_urls {
            let b = TenantBranding {
                logo_url: Some(bad_url.into()),
                ..TenantBranding::default()
            };
            assert!(b.validate().is_err(), "expected error for url '{bad_url}'");
        }

        let invalid_colors = [
            "red", "123456", "#12", "#1234", "#12345", "#1234567", "#GGGGGG", "",
        ];
        for bad_color in invalid_colors {
            let b = TenantBranding {
                primary_color: Some(bad_color.into()),
                ..TenantBranding::default()
            };
            assert!(
                b.validate().is_err(),
                "expected error for color '{bad_color}'"
            );
        }
    }

    #[test]
    fn tenant_settings_redacted_for_api_strips_all_secrets_and_is_idempotent() {
        use crate::models::auth_context::{ExternalApiAuth, ExternalApiConfig};

        let settings = TenantSettings {
            external_apis: vec![
                ExternalApiConfig {
                    name: "crm".into(),
                    base_url: "https://crm.example.com".into(),
                    timeout_ms: Some(3_000),
                    auth: ExternalApiAuth::Basic {
                        username: "svc".into(),
                        password: "basic-secret-password".into(),
                        password_configured: false,
                    },
                },
                ExternalApiConfig {
                    name: "crm-empty".into(),
                    base_url: "https://crm2.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::Basic {
                        username: "svc2".into(),
                        password: String::new(),
                        password_configured: false,
                    },
                },
                ExternalApiConfig {
                    name: "risk".into(),
                    base_url: "https://risk.example.com".into(),
                    timeout_ms: Some(2_000),
                    auth: ExternalApiAuth::ApiKey {
                        header_name: "X-Risk-Key".into(),
                        prefix: Some("Token".into()),
                        api_key: "risk-secret-key".into(),
                        api_key_configured: false,
                    },
                },
                ExternalApiConfig {
                    name: "risk-empty".into(),
                    base_url: "https://risk2.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::ApiKey {
                        header_name: "X-Risk-Key".into(),
                        prefix: None,
                        api_key: String::new(),
                        api_key_configured: false,
                    },
                },
                ExternalApiConfig {
                    name: "cc".into(),
                    base_url: "https://cc.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::ClientCredentials {
                        client_id: "hook-cli".into(),
                        audience: Some("https://cc.example.com".into()),
                        scopes: vec!["hooks:read".into()],
                        ttl_secs: 120,
                    },
                },
            ],
            self_registration: SelfRegistrationPolicy {
                captcha: CaptchaPolicy {
                    enabled: true,
                    provider: CaptchaProvider::Turnstile,
                    site_key: Some("site-pub-key".into()),
                    secret_key: Some("turnstile-super-secret".into()),
                    secret_key_configured: false,
                },
                ..SelfRegistrationPolicy::default()
            },
            client_secret_rotation: ClientSecretRotationTenantPolicy {
                default_webhook_url: Some("https://hooks.example.com/rotate".into()),
                default_webhook_secret: Some("webhook-hmac-secret".into()),
                ..ClientSecretRotationTenantPolicy::default()
            },
            ..TenantSettings::default()
        };

        let redacted = settings.redacted_for_api();
        let serialized = serde_json::to_string(&redacted).unwrap();
        assert!(!serialized.contains("basic-secret-password"));
        assert!(!serialized.contains("risk-secret-key"));
        assert!(!serialized.contains("turnstile-super-secret"));
        assert!(!serialized.contains("webhook-hmac-secret"));

        assert_eq!(
            redacted.external_apis[0].auth,
            ExternalApiAuth::Basic {
                username: "svc".into(),
                password: String::new(),
                password_configured: true,
            }
        );
        assert_eq!(
            redacted.external_apis[1].auth,
            ExternalApiAuth::Basic {
                username: "svc2".into(),
                password: String::new(),
                password_configured: false,
            }
        );
        assert_eq!(
            redacted.external_apis[2].auth,
            ExternalApiAuth::ApiKey {
                header_name: "X-Risk-Key".into(),
                prefix: Some("Token".into()),
                api_key: String::new(),
                api_key_configured: true,
            }
        );
        assert_eq!(
            redacted.external_apis[3].auth,
            ExternalApiAuth::ApiKey {
                header_name: "X-Risk-Key".into(),
                prefix: None,
                api_key: String::new(),
                api_key_configured: false,
            }
        );
        assert_eq!(redacted.self_registration.captcha.secret_key, None);
        assert!(redacted.self_registration.captcha.secret_key_configured);
        assert_eq!(
            redacted.self_registration.captcha.site_key.as_deref(),
            Some("site-pub-key")
        );
        assert_eq!(redacted.client_secret_rotation.default_webhook_secret, None);
        assert!(redacted.client_secret_rotation.default_webhook_has_secret);

        // Redacting an already-redacted copy preserves all `*_configured` flags.
        let redacted_again = redacted.redacted_for_api();
        assert_eq!(redacted_again, redacted);

        // Backward-compatible deserialization of legacy DB JSON without `*_configured` fields
        // and incoming API payloads that omit secret fields.
        let legacy_basic: ExternalApiAuth =
            serde_json::from_str(r#"{"type":"basic","username":"svc"}"#).unwrap();
        assert_eq!(
            legacy_basic,
            ExternalApiAuth::Basic {
                username: "svc".into(),
                password: String::new(),
                password_configured: false,
            }
        );
        let legacy_apikey: ExternalApiAuth =
            serde_json::from_str(r#"{"type":"api_key","header_name":"X-Key"}"#).unwrap();
        assert_eq!(
            legacy_apikey,
            ExternalApiAuth::ApiKey {
                header_name: "X-Key".into(),
                prefix: None,
                api_key: String::new(),
                api_key_configured: false,
            }
        );
        let legacy_captcha: CaptchaPolicy =
            serde_json::from_str(r#"{"enabled":true,"provider":"hcaptcha","site_key":"pub"}"#)
                .unwrap();
        assert!(!legacy_captcha.secret_key_configured);
        assert_eq!(legacy_captcha.secret_key, None);
    }

    #[test]
    fn authenticator_policy_defaults_and_validations() {
        let defaults = TenantSettings::default();
        assert!(defaults.authenticators.totp.enabled);
        assert!(!defaults.authenticators.email_otp.enabled);
        assert!(!defaults.authenticators.webauthn.enabled);
        assert!(defaults.authenticators.require_mfa_on_self_registration);
        assert!(defaults.validate_authenticator_policies().is_ok());

        // Self-registration with MFA required rejects Email-OTP-only configuration.
        let mut settings = TenantSettings::default();
        settings.self_registration.enabled = true;
        settings.authenticators.totp.enabled = false;
        settings.authenticators.webauthn.enabled = false;
        settings.authenticators.email_otp.enabled = true;
        assert!(settings.validate_authenticator_policies().is_err());

        // Enabling passkeys satisfies mandatory MFA on self-registration.
        settings.authenticators.webauthn.enabled = true;
        assert!(settings.validate_authenticator_policies().is_ok());

        // Reject out-of-range OTP settings and wildcard/HTTP origins.
        let mut bad = AuthenticatorPolicy::default();
        bad.email_otp.digits = 4;
        assert!(bad.validate().is_err());

        let mut bad_ttl = AuthenticatorPolicy::default();
        bad_ttl.email_otp.ttl_secs = 601;
        assert!(bad_ttl.validate().is_err());

        let mut bad_origin = AuthenticatorPolicy::default();
        bad_origin.webauthn.allowed_origins = vec!["https://*.example.com".into()];
        assert!(bad_origin.validate().is_err());

        let mut bad_http = AuthenticatorPolicy::default();
        bad_http.webauthn.allowed_origins = vec!["http://auth.example.com".into()];
        assert!(bad_http.validate().is_err());

        let mut ok_localhost = AuthenticatorPolicy::default();
        ok_localhost.webauthn.allowed_origins = vec!["http://localhost:8080".into()];
        assert!(ok_localhost.validate().is_ok());

        // Requiring AAL2 with only Email OTP fails.
        let mut bad_aal = AuthenticatorPolicy::default();
        bad_aal.totp.enabled = false;
        bad_aal.webauthn.enabled = false;
        bad_aal.email_otp.enabled = true;
        bad_aal.required_assurance = AssuranceLevel::Aal2;
        assert!(bad_aal.validate().is_err());
    }

    #[test]
    fn lockout_and_breached_password_policies_validate_and_backoff() {
        let policy = LockoutPolicy::default();
        assert!(policy.validate_policy().is_ok());
        assert_eq!(policy.lockout_duration_for_attempt(4), None);
        assert_eq!(
            policy.lockout_duration_for_attempt(5),
            Some(chrono::Duration::seconds(300))
        );
        assert_eq!(
            policy.lockout_duration_for_attempt(6),
            Some(chrono::Duration::seconds(600))
        );
        assert_eq!(
            policy.lockout_duration_for_attempt(20),
            Some(chrono::Duration::seconds(3600))
        );

        let fixed = LockoutPolicy {
            exponential_backoff: false,
            ..policy.clone()
        };
        assert_eq!(
            fixed.lockout_duration_for_attempt(8),
            Some(chrono::Duration::seconds(300))
        );

        let disabled = LockoutPolicy {
            enabled: false,
            ..policy.clone()
        };
        assert_eq!(disabled.lockout_duration_for_attempt(100), None);

        let bad_attempts = LockoutPolicy {
            max_failed_attempts: 0,
            ..policy.clone()
        };
        assert!(bad_attempts.validate_policy().is_err());

        let bad_max = LockoutPolicy {
            base_lockout_secs: 600,
            max_lockout_secs: 300,
            ..policy
        };
        assert!(bad_max.validate_policy().is_err());

        let bp = BreachedPasswordPolicy::default();
        assert!(bp.validate_policy().is_ok());
        assert!(!bp.enabled);
        assert_eq!(bp.mode, BreachedPasswordMode::Block);
        assert!(bp.fail_open);

        let bad_bp = BreachedPasswordPolicy {
            timeout_ms: 50,
            ..bp
        };
        assert!(bad_bp.validate_policy().is_err());

        // Serde defaults for older JSON payloads omitting the new fields.
        let decoded: TenantSettings = serde_json::from_value(
            serde_json::to_value(TenantSettings::default())
                .unwrap()
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| {
                    k.as_str() != "lockout_policy" && k.as_str() != "breached_password_policy"
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<serde_json::Map<String, serde_json::Value>>()
                .into(),
        )
        .unwrap();
        assert_eq!(decoded.lockout_policy, LockoutPolicy::default());
        assert_eq!(
            decoded.breached_password_policy,
            BreachedPasswordPolicy::default()
        );
    }
}
