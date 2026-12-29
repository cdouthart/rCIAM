use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::federation::AttributeMappingRule;
use crate::values::ids::TenantId;

/// Supported pluggable user store backends for tenant-scoped username/password authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStoreKind {
    LocalPostgres,
    Ldap,
    ExternalPostgres,
}

impl UserStoreKind {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalPostgres => "local_postgres",
            Self::Ldap => "ldap",
            Self::ExternalPostgres => "external_postgres",
        }
    }
}

/// Transport security mode for LDAP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapTlsMode {
    #[default]
    None,
    StartTls,
    Ldaps,
}

/// How directory group memberships are resolved on LDAP lookup/authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapGroupResolutionMode {
    #[default]
    MemberOfAttribute,
    GroupSearchFilter,
    Both,
}

/// Password reset write-back strategy for an LDAP user store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapPasswordResetMode {
    #[default]
    Disabled,
    /// RFC 3062 LDAP Password Modify Extended Operation (`1.3.6.1.4.1.4203.1.11.1`).
    Rfc3062,
    /// LDAP Modify Replace on the `userPassword` attribute.
    UserPasswordModify,
    /// LLDAP HTTP/GraphQL admin API password change adapter.
    LldapGraphql,
    /// Redirect users to an external self-service password reset URL.
    SelfServiceUrl,
}

fn default_connect_timeout_secs() -> u64 {
    5
}

fn default_user_search_filter() -> String {
    "(|(uid={0})(mail={0}))".into()
}

fn default_external_id_attribute() -> String {
    "entryUUID".into()
}

fn default_username_attribute() -> String {
    "uid".into()
}

fn default_email_attribute() -> String {
    "mail".into()
}

fn default_display_name_attribute() -> String {
    "displayName".into()
}

fn default_member_of_attribute() -> String {
    "memberOf".into()
}

fn default_group_name_attribute() -> String {
    "cn".into()
}

const fn default_true() -> bool {
    true
}

/// Configuration for an LDAP / Active Directory / FreeIPA / LLDAP user store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapUserStoreConfig {
    pub url: String,
    #[serde(default)]
    pub tls_mode: LdapTlsMode,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    pub bind_dn: String,
    #[serde(default, skip_serializing)]
    pub bind_password: Option<SecretString>,
    pub user_search_base: String,
    #[serde(default = "default_user_search_filter")]
    pub user_search_filter: String,
    #[serde(default = "default_external_id_attribute")]
    pub external_id_attribute: String,
    #[serde(default = "default_username_attribute")]
    pub username_attribute: String,
    #[serde(default = "default_email_attribute")]
    pub email_attribute: String,
    #[serde(default = "default_display_name_attribute")]
    pub display_name_attribute: String,
    #[serde(default)]
    pub extra_attributes: Vec<AttributeMappingRule>,
    #[serde(default)]
    pub group_resolution_mode: LdapGroupResolutionMode,
    /// Typically `memberOf` (OpenLDAP/AD/LLDAP) or `isMemberOf` (389ds/FreeIPA/PingDirectory).
    #[serde(default = "default_member_of_attribute")]
    pub member_of_attribute: String,
    #[serde(default)]
    pub group_search_base: Option<String>,
    #[serde(default)]
    pub group_search_filter: Option<String>,
    #[serde(default = "default_group_name_attribute")]
    pub group_name_attribute: String,
    #[serde(default = "default_true")]
    pub extract_cn_from_dn: bool,
    #[serde(default)]
    pub password_reset_mode: LdapPasswordResetMode,
    #[serde(default)]
    pub lldap_http_url: Option<String>,
    #[serde(default)]
    pub lldap_admin_user: Option<String>,
    #[serde(default, skip_serializing)]
    pub lldap_admin_password: Option<SecretString>,
    #[serde(default)]
    pub self_service_reset_url: Option<String>,
}

/// Password hashing algorithm used when verifying/updating hashes in an external Postgres store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalPostgresHashAlgorithm {
    #[default]
    Auto,
    Argon2,
    Bcrypt,
    Scrypt,
    Pbkdf2,
}

/// Configuration for an external PostgreSQL user store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalPostgresUserStoreConfig {
    #[serde(default, skip_serializing)]
    pub connection_url: Option<SecretString>,
    /// Parameterized query (`$1` = login identifier) returning:
    /// `external_id, username, email, display_name, password_hash, enabled`.
    pub lookup_query: String,
    /// Optional parameterized query (`$1` = `external_id`) returning a single `TEXT` column of group names.
    #[serde(default)]
    pub groups_query: Option<String>,
    /// Optional parameterized update statement (`$1` = `external_id`, `$2` = `new_password_hash`).
    #[serde(default)]
    pub password_update_query: Option<String>,
    #[serde(default)]
    pub hash_algorithm: ExternalPostgresHashAlgorithm,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default)]
    pub self_service_reset_url: Option<String>,
}

/// Tenant-scoped pluggable user store definition.
#[derive(Debug, Clone)]
pub struct UserStore {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub slug: String,
    pub display_name: String,
    pub kind: UserStoreKind,
    pub priority: i32,
    pub enabled: bool,
    pub allow_email_linking: bool,
    pub ldap: Option<LdapUserStoreConfig>,
    pub external_postgres: Option<ExternalPostgresUserStoreConfig>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Normalized user profile returned by an external `UserStoreProvider` lookup or authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedStoreUser {
    pub external_id: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub groups: Vec<String>,
}

/// Password reset capability reported by a user store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PasswordResetCapability {
    Writable,
    SelfServiceRedirect { url: String },
    Unsupported,
}

/// Diagnostic result returned by `UserStoreProvider::test_connection`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserStoreTestResult {
    pub success: bool,
    pub latency_ms: u64,
    pub message: String,
    #[serde(default)]
    pub sample_user: Option<AuthenticatedStoreUser>,
    #[serde(default)]
    pub resolved_dn: Option<String>,
}

/// Reserved slug representing the built-in local Postgres `users` table.
pub const LOCAL_USER_STORE_SLUG: &str = "local";
