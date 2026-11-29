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
}
