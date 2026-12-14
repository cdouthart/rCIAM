use std::net::SocketAddr;
use std::path::Path;

use figment::Figment;
use figment::providers::{Env, Format, Toml, Yaml};
use serde::Deserialize;

pub use rciam_application::BootstrapManifest;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub email: EmailConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapSettings {
    pub file: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditTransportKind {
    InMemory,
    #[default]
    ValkeyStreams,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub enabled: bool,
    pub transport: AuditTransportKind,
    pub channel_capacity: usize,
    pub pii_hmac_secret: String,
    pub built_in_consumer_enabled: bool,
    pub valkey: ValkeyAuditConfig,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: AuditTransportKind::ValkeyStreams,
            channel_capacity: 16_384,
            pii_hmac_secret: String::new(),
            built_in_consumer_enabled: true,
            valkey: ValkeyAuditConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ValkeyAuditConfig {
    pub url: String,
    pub stream_key: String,
    pub consumer_group: String,
    pub max_len: usize,
}

impl Default for ValkeyAuditConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379".to_owned(),
            stream_key: "rciam:audit:events".to_owned(),
            consumer_group: "rciam-audit-log".to_owned(),
            max_len: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailTransportKind {
    #[default]
    Logging,
    Smtp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsModeConfig {
    #[default]
    None,
    StartTls,
    Tls,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EmailConfig {
    pub transport: EmailTransportKind,
    pub from_address: String,
    pub from_name: String,
    pub smtp: SmtpConfig,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            transport: EmailTransportKind::Logging,
            from_address: "noreply@rciam.local".to_owned(),
            from_name: "rCIAM".to_owned(),
            smtp: SmtpConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: SmtpTlsModeConfig,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 1025,
            username: None,
            password: None,
            tls: SmtpTlsModeConfig::None,
        }
    }
}

const fn default_true() -> bool {
    true
}

impl AppConfig {
    /// Loads layered configuration:
    /// 1. `config/default.toml`
    /// 2. `config/local.toml` (optional)
    /// 3. Environment variables prefixed with `RCIAM_` (e.g. `RCIAM_DATABASE__URL`)
    pub fn load() -> anyhow::Result<Self> {
        let figment = Figment::new()
            .merge(Toml::file("config/default.toml"))
            .merge(Toml::file("config/local.toml"))
            .merge(Env::prefixed("RCIAM_").split("__"));

        Ok(figment.extract()?)
    }
}

/// Loads a declarative [`BootstrapManifest`] from a YAML or JSON file.
pub fn load_bootstrap_manifest(path: impl AsRef<Path>) -> anyhow::Result<BootstrapManifest> {
    let path = path.as_ref();
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    if is_json {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    } else {
        Ok(Figment::new().merge(Yaml::file(path)).extract()?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::tenant::TenantSettings;

    #[test]
    fn parses_full_bootstrap_yaml_with_applications_groups_and_idps() {
        let yaml = r#"
overwrite: false
tenants:
  - slug: acme
    display_name: "Acme Corp"
    issuer: "https://auth.acme.example/t/acme"
    settings:
      access_token_ttl_secs: 600
      include_groups_in_access_token: true
      cimd:
        enabled: true
        allowed_domains: ["app.acme.example"]
        block_private_networks: true
    groups:
      - name: admins
        description: "Platform admins"
    applications:
      - id: acme-web
        name: "Acme Web App"
        kind: confidential
        auth_method: client_secret_post
        secret: "super-secret"
        redirect_uris: ["https://app.acme.example/cb"]
        allowed_grants: ["authorization_code", "refresh_token"]
        allowed_scopes: "openid profile email"
    users:
      - email: "jane@acme.example"
        display_name: "Jane"
        password: "Password123!"
        email_verified: true
        groups: ["admins"]
        attributes:
          department: "security"
    identity_providers:
      - slug: okta
        display_name: "Okta"
        protocol: oidc
        oidc:
          issuer_url: "https://acme.okta.com"
          client_id: "okta-cid"
          auth_method: client_secret_basic
          client_secret: "okta-secret"
          authorization_endpoint: "https://acme.okta.com/oauth2/v1/authorize"
          token_endpoint: "https://acme.okta.com/oauth2/v1/token"
          jwks_uri: "https://acme.okta.com/oauth2/v1/keys"
"#;
        let manifest: BootstrapManifest =
            Figment::new().merge(Yaml::string(yaml)).extract().unwrap();
        assert!(!manifest.overwrite);
        assert_eq!(manifest.tenants.len(), 1);
        let t = &manifest.tenants[0];
        assert_eq!(t.slug, "acme");
        assert_eq!(t.groups.len(), 1);
        assert_eq!(t.applications.len(), 1);
        assert_eq!(t.users[0].groups, vec!["admins"]);
        assert_eq!(t.identity_providers.len(), 1);

        let merged = t
            .settings
            .clone()
            .unwrap()
            .into_tenant_settings(TenantSettings::default());
        assert_eq!(merged.access_token_ttl_secs, 600);
        assert_eq!(merged.id_token_ttl_secs, 900);
        assert_eq!(
            merged.cimd.allowed_domains,
            vec!["app.acme.example".to_owned()]
        );
    }

    #[test]
    fn parses_app_config_with_default_audit_when_omitted() {
        let toml_str = r#"
[server]
bind_addr = "127.0.0.1:8080"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        assert!(cfg.audit.enabled);
        assert_eq!(cfg.audit.transport, AuditTransportKind::ValkeyStreams);
        assert_eq!(cfg.audit.channel_capacity, 16_384);
        assert!(cfg.audit.built_in_consumer_enabled);
        assert_eq!(cfg.audit.valkey.url, "redis://127.0.0.1:6379");
        assert_eq!(cfg.audit.valkey.stream_key, "rciam:audit:events");
        assert_eq!(cfg.audit.valkey.consumer_group, "rciam-audit-log");
        assert_eq!(cfg.audit.valkey.max_len, 1_000_000);
    }

    #[test]
    fn parses_app_config_with_explicit_audit_and_in_memory_transport() {
        let toml_str = r#"
[server]
bind_addr = "0.0.0.0:9090"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 30

[audit]
enabled = false
transport = "in_memory"
channel_capacity = 4096
pii_hmac_secret = "test-secret"
built_in_consumer_enabled = false

[audit.valkey]
url = "redis://valkey:6379"
stream_key = "custom:audit"
consumer_group = "custom-group"
max_len = 50000
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        assert!(!cfg.audit.enabled);
        assert_eq!(cfg.audit.transport, AuditTransportKind::InMemory);
        assert_eq!(cfg.audit.channel_capacity, 4096);
        assert_eq!(cfg.audit.pii_hmac_secret, "test-secret");
        assert!(!cfg.audit.built_in_consumer_enabled);
        assert_eq!(cfg.audit.valkey.url, "redis://valkey:6379");
        assert_eq!(cfg.audit.valkey.stream_key, "custom:audit");
        assert_eq!(cfg.audit.valkey.consumer_group, "custom-group");
        assert_eq!(cfg.audit.valkey.max_len, 50_000);
    }
}
