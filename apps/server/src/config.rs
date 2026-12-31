use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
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
    #[serde(default)]
    pub federation_state: FederationStateConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub observability: ObservabilityConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    /// Enable the internal Prometheus `/metrics` listener and metrics bridge layer.
    /// Env override: `RCIAM_OBSERVABILITY__METRICS_ENABLED`.
    pub metrics_enabled: bool,
    /// Interval in seconds between periodic PostgreSQL pool gauge snapshots.
    /// Env override: `RCIAM_OBSERVABILITY__DB_POOL_SAMPLE_INTERVAL_SECS`.
    pub db_pool_sample_interval_secs: u64,
    /// OpenTelemetry OTLP trace export configuration.
    pub otel: OtelConfig,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            metrics_enabled: true,
            db_pool_sample_interval_secs: 15,
            otel: OtelConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OtelConfig {
    /// Enable OpenTelemetry OTLP HTTP/protobuf trace export.
    /// Env override: `RCIAM_OBSERVABILITY__OTEL__ENABLED`.
    pub enabled: bool,
    /// Optional OTLP HTTP traces endpoint URL. Falls back to
    /// `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT`, or
    /// `http://127.0.0.1:4318/v1/traces`.
    /// Env override: `RCIAM_OBSERVABILITY__OTEL__ENDPOINT`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub endpoint: Option<String>,
    /// OpenTelemetry `service.name` resource attribute.
    /// Env override: `RCIAM_OBSERVABILITY__OTEL__SERVICE_NAME`.
    pub service_name: String,
    /// Parent-based head trace sampling ratio in `[0.0, 1.0]`.
    /// Env override: `RCIAM_OBSERVABILITY__OTEL__SAMPLE_RATIO`.
    pub sample_ratio: f64,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            service_name: "rciam-server".to_owned(),
            sample_ratio: 1.0,
        }
    }
}

impl OtelConfig {
    /// Resolves the effective OTLP HTTP traces endpoint URL.
    #[must_use]
    pub fn effective_endpoint(&self) -> String {
        if let Some(ep) = self
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ep.to_owned();
        }
        if let Ok(ep) = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        if let Ok(ep) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                return if trimmed.ends_with("/v1/traces") {
                    trimmed.to_owned()
                } else {
                    format!("{}/v1/traces", trimmed.trim_end_matches('/'))
                };
            }
        }
        "http://127.0.0.1:4318/v1/traces".to_owned()
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Maximum HTTP requests allowed per client IP and normalized path bucket per window.
    /// Env override: `RCIAM_RATE_LIMIT__MAX_REQUESTS`.
    pub max_requests: u32,
    /// Sliding-window duration in seconds.
    /// Env override: `RCIAM_RATE_LIMIT__WINDOW_SECS`.
    pub window_secs: u64,
    /// Optional dedicated Valkey URL for distributed HTTP rate limiting.
    /// Falls back to `federation_state.valkey_url` when unset.
    /// Env override: `RCIAM_RATE_LIMIT__VALKEY_URL`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub valkey_url: Option<String>,
    /// Enable Valkey Cluster mode for `rate_limit.valkey_url`.
    /// Env override: `RCIAM_RATE_LIMIT__VALKEY_CLUSTER`.
    pub valkey_cluster: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 120,
            window_secs: 60,
            valkey_url: None,
            valkey_cluster: false,
        }
    }
}

impl std::fmt::Debug for RateLimitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitConfig")
            .field("max_requests", &self.max_requests)
            .field("window_secs", &self.window_secs)
            .field(
                "valkey_url",
                &self.valkey_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("valkey_cluster", &self.valkey_cluster)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    /// Dedicated internal bind address for the Prometheus `/metrics` endpoint.
    /// Defaults to `127.0.0.1:9090`. Empty/whitespace disables the dedicated listener.
    /// Never expose this listener on public ingress.
    /// Env override: `RCIAM_SERVER__METRICS_BIND_ADDR`.
    #[serde(
        default = "default_metrics_bind_addr",
        deserialize_with = "deserialize_optional_socket_addr"
    )]
    pub metrics_bind_addr: Option<SocketAddr>,
    /// Optional externally reachable server base URL (`scheme://host[:port]`, no path),
    /// e.g. `http://localhost:8081` or `https://auth.example.com`.
    /// Env override: `RCIAM_SERVER__BASE_URL`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub base_url: Option<String>,
    /// Optional tenant slug acting as the control-plane tenant permitted to issue
    /// `rciam:admin:global` tokens. Defaults to `"admin"` in `config/default.toml`;
    /// empty/whitespace disables control-plane pinning (`None`).
    /// Env override: `RCIAM_SERVER__GLOBAL_ADMIN_TENANT`.
    #[serde(
        default = "default_global_admin_tenant",
        deserialize_with = "deserialize_optional_non_empty_string"
    )]
    pub global_admin_tenant: Option<String>,
    /// Reverse-proxy IP/CIDR allowlist trusted to supply `X-Forwarded-For` / `X-Real-Ip` headers.
    /// Env override: `RCIAM_SERVER__TRUSTED_PROXIES`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

fn default_global_admin_tenant() -> Option<String> {
    Some("admin".to_owned())
}

fn default_metrics_bind_addr() -> Option<SocketAddr> {
    Some(SocketAddr::from(([127, 0, 0, 1], 9090)))
}

fn deserialize_optional_socket_addr<'de, D>(deserializer: D) -> Result<Option<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<SocketAddr>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}

fn deserialize_optional_non_empty_string<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }))
}

#[derive(Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    #[serde(default = "default_true")]
    pub run_migrations: bool,
}

impl std::fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .field("run_migrations", &self.run_migrations)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationStateBackend {
    #[default]
    Postgres,
    Valkey,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct FederationStateConfig {
    pub backend: FederationStateBackend,
    pub valkey_url: Option<String>,
    pub valkey_cluster: bool,
}

impl std::fmt::Debug for FederationStateConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationStateConfig")
            .field("backend", &self.backend)
            .field(
                "valkey_url",
                &self.valkey_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("valkey_cluster", &self.valkey_cluster)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapSettings {
    pub dir: String,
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

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub enabled: bool,
    pub transport: AuditTransportKind,
    pub channel_capacity: usize,
    pub pii_hmac_secret: String,
    pub built_in_consumer_enabled: bool,
    pub valkey: ValkeyAuditConfig,
}

impl std::fmt::Debug for AuditConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditConfig")
            .field("enabled", &self.enabled)
            .field("transport", &self.transport)
            .field("channel_capacity", &self.channel_capacity)
            .field("pii_hmac_secret", &"[REDACTED]")
            .field("built_in_consumer_enabled", &self.built_in_consumer_enabled)
            .field("valkey", &self.valkey)
            .finish()
    }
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

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct ValkeyAuditConfig {
    pub url: String,
    pub stream_key: String,
    pub consumer_group: String,
    pub max_len: usize,
}

impl std::fmt::Debug for ValkeyAuditConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyAuditConfig")
            .field("url", &"[REDACTED]")
            .field("stream_key", &self.stream_key)
            .field("consumer_group", &self.consumer_group)
            .field("max_len", &self.max_len)
            .finish()
    }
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
    #[serde(default)]
    pub log_sensitive_payloads: bool,
    pub smtp: SmtpConfig,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            transport: EmailTransportKind::Logging,
            from_address: "noreply@rciam.local".to_owned(),
            from_name: "rCIAM".to_owned(),
            log_sensitive_payloads: false,
            smtp: SmtpConfig::default(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: SmtpTlsModeConfig,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tls", &self.tls)
            .finish()
    }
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

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Optional secret used to derive HMAC-SHA256 DPoP nonces across replicas.
    /// Env override: `RCIAM_SECURITY__DPOP_NONCE_SECRET`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub dpop_nonce_secret: Option<String>,
    /// Optional master encryption key (base64 or hex) used for encrypting secrets at rest.
    /// Falls back to legacy `RCIAM_CRYPTO__MASTER_KEY` via [`Self::effective_master_key`].
    /// Env override: `RCIAM_SECURITY__MASTER_KEY`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub master_key: Option<String>,
    /// Identifier for the active master key. Defaults to `"k1"`.
    /// Env override: `RCIAM_SECURITY__MASTER_KEY_ID`.
    #[serde(default = "default_master_key_id")]
    pub master_key_id: String,
    /// Optional map of retired `key_id -> raw_key` entries kept decrypt-only for
    /// zero-downtime master-key rotation.
    #[serde(default)]
    pub retired_master_keys: std::collections::BTreeMap<String, String>,
    /// Optional secret used to sign self-registration form and built-in CAPTCHA tokens across replicas.
    /// Env override: `RCIAM_SECURITY__REGISTRATION_HMAC_SECRET`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub registration_hmac_secret: Option<String>,
    /// Optional secret used to key HMAC-SHA256 digests for Email OTP challenges and enrollment tokens.
    /// Env override: `RCIAM_SECURITY__EMAIL_OTP_HMAC_SECRET`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub email_otp_hmac_secret: Option<String>,
    /// Opt-in flag allowing loopback outbound HTTP (`localhost`, `127.0.0.1`, `::1`) for local
    /// development and functional test harnesses while still blocking RFC1918/metadata IPs.
    /// Env override: `RCIAM_SECURITY__ALLOW_LOCALHOST_OUTBOUND_HTTP`.
    #[serde(default)]
    pub allow_localhost_outbound_http: bool,
    /// Optional override URL for the HIBP Pwned Passwords k-anonymity range API.
    /// Defaults to `https://api.pwnedpasswords.com/range/`.
    /// Env override: `RCIAM_SECURITY__HIBP_API_BASE_URL`.
    #[serde(default, deserialize_with = "deserialize_optional_non_empty_string")]
    pub hibp_api_base_url: Option<String>,
}

fn default_master_key_id() -> String {
    "k1".to_owned()
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            dpop_nonce_secret: None,
            master_key: None,
            master_key_id: default_master_key_id(),
            retired_master_keys: std::collections::BTreeMap::new(),
            registration_hmac_secret: None,
            email_otp_hmac_secret: None,
            allow_localhost_outbound_http: false,
            hibp_api_base_url: None,
        }
    }
}

impl SecurityConfig {
    /// Returns `security.master_key` (`RCIAM_SECURITY__MASTER_KEY`), falling back to
    /// `RCIAM_CRYPTO__MASTER_KEY` when unset or blank.
    #[must_use]
    pub fn effective_master_key(&self) -> Option<String> {
        self.master_key.clone().or_else(|| {
            std::env::var("RCIAM_CRYPTO__MASTER_KEY")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
    }
}

impl std::fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityConfig")
            .field(
                "dpop_nonce_secret",
                &self.dpop_nonce_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "email_otp_hmac_secret",
                &self.email_otp_hmac_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("master_key_id", &self.master_key_id)
            .field(
                "retired_master_keys",
                &self
                    .retired_master_keys
                    .keys()
                    .map(|k| (k.as_str(), "[REDACTED]"))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .field(
                "registration_hmac_secret",
                &self.registration_hmac_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "allow_localhost_outbound_http",
                &self.allow_localhost_outbound_http,
            )
            .field("hibp_api_base_url", &self.hibp_api_base_url)
            .finish()
    }
}

/// Validates every IP or CIDR entry in `server.trusted_proxies` at startup.
pub fn validate_trusted_proxies(trusted_proxies: &[String]) -> anyhow::Result<()> {
    for cidr in trusted_proxies {
        rciam_domain::models::tenant::validate_cidr(cidr).map_err(|msg| {
            anyhow::anyhow!(
                "invalid server.trusted_proxies entry '{cidr}' (RCIAM_SERVER__TRUSTED_PROXIES): {msg}"
            )
        })?;
    }
    Ok(())
}

/// Validates observability listener, sampling interval, and OTLP exporter configuration.
pub fn validate_observability_config(
    server: &ServerConfig,
    obs: &ObservabilityConfig,
) -> anyhow::Result<()> {
    if obs.metrics_enabled && server.metrics_bind_addr == Some(server.bind_addr) {
        anyhow::bail!(
            "server.metrics_bind_addr ({}) must differ from server.bind_addr ({}) so /metrics is never exposed on the public listener",
            server.bind_addr,
            server.bind_addr
        );
    }
    if obs.db_pool_sample_interval_secs == 0 {
        anyhow::bail!(
            "observability.db_pool_sample_interval_secs must be >= 1 (RCIAM_OBSERVABILITY__DB_POOL_SAMPLE_INTERVAL_SECS)"
        );
    }
    if !obs.otel.sample_ratio.is_finite() || !(0.0..=1.0).contains(&obs.otel.sample_ratio) {
        anyhow::bail!(
            "observability.otel.sample_ratio ({}) must be a finite number between 0.0 and 1.0",
            obs.otel.sample_ratio
        );
    }
    if obs.otel.enabled {
        let endpoint = obs.otel.effective_endpoint();
        let parsed = url::Url::parse(&endpoint)
            .with_context(|| format!("invalid observability.otel.endpoint URL '{endpoint}'"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            anyhow::bail!("observability.otel.endpoint '{endpoint}' must use http:// or https://");
        }
        if obs.otel.service_name.trim().is_empty() {
            anyhow::bail!("observability.otel.service_name must not be empty");
        }
    }
    Ok(())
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

/// Loads a declarative [`BootstrapManifest`] from a YAML file.
fn load_bootstrap_yaml(path: &Path) -> anyhow::Result<BootstrapManifest> {
    Ok(Figment::new().merge(Yaml::file(path)).extract()?)
}

/// Collects bootstrap YAML file paths from a directory in strict lexicographic order.
///
/// Only non-hidden regular files (or symlinks to files) with a `.yaml` or `.yml` extension
/// (case-insensitive) are collected, sorted by file name (e.g., `01-XYz.yaml` before `02-ABC.yaml`).
pub fn collect_bootstrap_files(dir: impl AsRef<Path>) -> anyhow::Result<Vec<PathBuf>> {
    let dir = dir.as_ref();
    if !dir.is_dir() {
        anyhow::bail!(
            "bootstrap path '{}' does not exist or is not a directory",
            dir.display()
        );
    }

    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read bootstrap directory '{}'", dir.display()))?
    {
        let entry = entry.with_context(|| {
            format!(
                "failed to read entry in bootstrap directory '{}'",
                dir.display()
            )
        })?;
        let entry_path = entry.path();
        if !entry_path.is_file() {
            continue;
        }
        let Some(file_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name.starts_with('.') {
            continue;
        }
        let is_yaml = entry_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
        if is_yaml {
            files.push(entry_path);
        }
    }

    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

/// Loads all [`BootstrapManifest`]s from one or more directories (separated by `:` on Unix)
/// of YAML files in strict lexicographic order by file name.
pub fn load_bootstrap_manifests_from_spec(
    dirs_spec: &str,
) -> anyhow::Result<Vec<(PathBuf, BootstrapManifest)>> {
    let mut files = Vec::new();
    for dir in std::env::split_paths(dirs_spec) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if !dir.exists() {
            tracing::warn!(dir = %dir.display(), "bootstrap directory not found; skipping");
            continue;
        }
        files.extend(collect_bootstrap_files(&dir)?);
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    let mut manifests = Vec::with_capacity(files.len());
    for file_path in files {
        let manifest = load_bootstrap_yaml(&file_path).with_context(|| {
            format!(
                "failed to load bootstrap manifest '{}'",
                file_path.display()
            )
        })?;
        manifests.push((file_path, manifest));
    }
    Ok(manifests)
}

/// Loads all [`BootstrapManifest`]s from a single directory of YAML files
/// in strict lexicographic order by file name.
#[cfg(test)]
pub fn load_bootstrap_manifests(
    dir: impl AsRef<Path>,
) -> anyhow::Result<Vec<(PathBuf, BootstrapManifest)>> {
    let files = collect_bootstrap_files(dir)?;
    let mut manifests = Vec::with_capacity(files.len());
    for file_path in files {
        let manifest = load_bootstrap_yaml(&file_path).with_context(|| {
            format!(
                "failed to load bootstrap manifest '{}'",
                file_path.display()
            )
        })?;
        manifests.push((file_path, manifest));
    }
    Ok(manifests)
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

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "rciam_bootstrap_test_{}_{}",
                std::process::id(),
                name
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loads_bootstrap_directory_in_strict_lexicographic_order() {
        let dir = TempDirGuard::new("lex_order");

        // Create files out of order and include edge cases:
        // - uppercase vs lowercase ASCII lexicographic order: 'A' < 'X' < 'a'
        // - numeric prefix order: 01 < 02 < 10
        // - .yml and .yaml extensions
        // - dotfiles, subdirectories, and non-yaml files should be ignored
        let files = [
            ("10-final.yml", "final"),
            ("02-ABC.yaml", "two_abc"),
            ("01-XYz.yaml", "one_xyz"),
            ("01-ABC.yaml", "one_abc"),
            ("01-abc.yaml", "one_lower_abc"),
        ];
        for (filename, slug) in files {
            let content = format!(
                "tenants:\n  - slug: {slug}\n    display_name: \"{slug}\"\n    issuer: \"https://auth.example/t/{slug}\"\n"
            );
            std::fs::write(dir.0.join(filename), content).unwrap();
        }

        // Ignored entries
        std::fs::write(dir.0.join(".hidden.yaml"), "tenants: []\n").unwrap();
        std::fs::write(dir.0.join("README.md"), "# docs\n").unwrap();
        std::fs::write(dir.0.join("00-ignored.yaml.bak"), "tenants: []\n").unwrap();
        std::fs::create_dir_all(dir.0.join("00-subdir.yaml")).unwrap();

        let manifests = load_bootstrap_manifests(&dir.0).unwrap();
        let loaded_names: Vec<&str> = manifests
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            loaded_names,
            vec![
                "01-ABC.yaml",
                "01-XYz.yaml",
                "01-abc.yaml",
                "02-ABC.yaml",
                "10-final.yml",
            ]
        );

        let loaded_slugs: Vec<&str> = manifests
            .iter()
            .map(|(_, m)| m.tenants[0].slug.as_str())
            .collect();
        assert_eq!(
            loaded_slugs,
            vec!["one_abc", "one_xyz", "one_lower_abc", "two_abc", "final"]
        );
    }

    #[test]
    fn rejects_non_directory_and_handles_empty_directory() {
        let dir = TempDirGuard::new("empty_and_file_err");
        let manifests = load_bootstrap_manifests(&dir.0).unwrap();
        assert!(manifests.is_empty());

        let single = dir.0.join("single.yaml");
        std::fs::write(&single, "tenants: []\n").unwrap();
        assert!(load_bootstrap_manifests(&single).is_err());
    }

    #[test]
    fn bootstrap_settings_parses_dir() {
        let toml_str = r#"
[server]
bind_addr = "127.0.0.1:8080"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10

[bootstrap]
dir = "config/bootstrap.d"
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        let bootstrap = cfg.bootstrap.unwrap();
        assert_eq!(bootstrap.dir, "config/bootstrap.d");
        assert!(bootstrap.enabled);
    }

    #[test]
    fn loads_multiple_bootstrap_directories_in_strict_lexicographic_order() {
        let dir1 = TempDirGuard::new("multi_dir_1");
        let dir2 = TempDirGuard::new("multi_dir_2");

        std::fs::write(
            dir1.0.join("01-base.yaml"),
            "tenants:\n  - slug: base\n    display_name: \"Base\"\n    issuer: \"https://auth.example/t/base\"\n",
        )
        .unwrap();
        std::fs::write(
            dir2.0.join("02-local.yaml"),
            "tenants:\n  - slug: local\n    display_name: \"Local\"\n    issuer: \"https://auth.example/t/local\"\n",
        )
        .unwrap();
        std::fs::write(
            dir2.0.join("00-pre.yaml"),
            "tenants:\n  - slug: pre\n    display_name: \"Pre\"\n    issuer: \"https://auth.example/t/pre\"\n",
        )
        .unwrap();

        let missing = dir1.0.join("does-not-exist");
        let spec = std::env::join_paths([&dir1.0, &missing, &dir2.0]).unwrap();
        let manifests = load_bootstrap_manifests_from_spec(spec.to_str().unwrap()).unwrap();
        let loaded_slugs: Vec<&str> = manifests
            .iter()
            .map(|(_, m)| m.tenants[0].slug.as_str())
            .collect();
        assert_eq!(loaded_slugs, vec!["pre", "base", "local"]);
    }

    #[test]
    fn server_base_url_treats_empty_string_as_none() {
        let toml_empty = r#"
[server]
bind_addr = "0.0.0.0:8080"
base_url = "   "

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_empty))
            .extract()
            .unwrap();
        assert_eq!(cfg.server.base_url, None);

        let toml_set = r#"
[server]
bind_addr = "0.0.0.0:8080"
base_url = "http://localhost:8081"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_set))
            .extract()
            .unwrap();
        assert_eq!(
            cfg.server.base_url.as_deref(),
            Some("http://localhost:8081")
        );
    }

    #[test]
    fn server_global_admin_tenant_defaults_and_treats_empty_as_none() {
        let toml_default = r#"
[server]
bind_addr = "0.0.0.0:8080"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_default))
            .extract()
            .unwrap();
        assert_eq!(cfg.server.global_admin_tenant.as_deref(), Some("admin"));

        let toml_empty = r#"
[server]
bind_addr = "0.0.0.0:8080"
global_admin_tenant = "   "

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_empty))
            .extract()
            .unwrap();
        assert_eq!(cfg.server.global_admin_tenant, None);

        let toml_custom = r#"
[server]
bind_addr = "0.0.0.0:8080"
global_admin_tenant = "control-plane"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_custom))
            .extract()
            .unwrap();
        assert_eq!(
            cfg.server.global_admin_tenant.as_deref(),
            Some("control-plane")
        );
    }

    #[test]
    fn config_debug_redacts_secrets() {
        let cfg = AppConfig {
            server: ServerConfig {
                bind_addr: "127.0.0.1:8080".parse().unwrap(),
                metrics_bind_addr: Some("127.0.0.1:9090".parse().unwrap()),
                base_url: None,
                global_admin_tenant: Some("admin".into()),
                trusted_proxies: vec!["10.0.0.0/8".into()],
            },
            database: DatabaseConfig {
                url: "postgres://user:supersecret_db_pw@db:5432/rciam".into(),
                max_connections: 10,
                run_migrations: true,
            },
            bootstrap: None,
            audit: AuditConfig {
                pii_hmac_secret: "supersecret_hmac".into(),
                valkey: ValkeyAuditConfig {
                    url: "redis://:supersecret_valkey@redis:6379".into(),
                    ..ValkeyAuditConfig::default()
                },
                ..AuditConfig::default()
            },
            email: EmailConfig {
                smtp: SmtpConfig {
                    password: Some("supersecret_smtp".into()),
                    ..SmtpConfig::default()
                },
                ..EmailConfig::default()
            },
            federation_state: FederationStateConfig {
                backend: FederationStateBackend::Valkey,
                valkey_url: Some("redis://:supersecret_fed@redis:6379".into()),
                valkey_cluster: false,
            },
            security: SecurityConfig {
                dpop_nonce_secret: Some("supersecret_dpop".into()),
                email_otp_hmac_secret: None,
                master_key: Some("supersecret_master_key".into()),
                master_key_id: "k1".into(),
                retired_master_keys: std::collections::BTreeMap::new(),
                registration_hmac_secret: Some("supersecret_reg_hmac".into()),
                allow_localhost_outbound_http: false,
                hibp_api_base_url: None,
            },
            rate_limit: RateLimitConfig::default(),
            observability: ObservabilityConfig::default(),
        };
        let dbg = format!("{cfg:?}");
        for secret in [
            "supersecret_db_pw",
            "supersecret_hmac",
            "supersecret_valkey",
            "supersecret_smtp",
            "supersecret_fed",
            "supersecret_dpop",
            "supersecret_master_key",
            "supersecret_reg_hmac",
        ] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn database_run_migrations_defaults_true_and_debug_includes_flag() {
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
        assert!(cfg.database.run_migrations);
        let dbg = format!("{:?}", cfg.database);
        assert!(dbg.contains("run_migrations: true"), "got: {dbg}");
        assert!(!dbg.contains("postgres://"));
    }

    #[test]
    fn security_config_defaults_and_effective_master_key() {
        let toml_str = r#"
[server]
bind_addr = "127.0.0.1:8080"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10

[security]
master_key = "primary-key-value"
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        assert_eq!(cfg.security.master_key_id, "k1");
        assert_eq!(
            cfg.security.effective_master_key().as_deref(),
            Some("primary-key-value")
        );
    }

    #[test]
    fn observability_config_defaults_and_validation() {
        let toml_str = r#"
[server]
bind_addr = "127.0.0.1:8080"

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let mut cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        assert_eq!(
            cfg.server.metrics_bind_addr,
            Some("127.0.0.1:9090".parse().unwrap())
        );
        assert!(cfg.observability.metrics_enabled);
        assert_eq!(cfg.observability.db_pool_sample_interval_secs, 15);
        assert!(!cfg.observability.otel.enabled);
        assert_eq!(cfg.observability.otel.service_name, "rciam-server");
        validate_observability_config(&cfg.server, &cfg.observability).unwrap();

        // Reject metrics listener colliding with public listener.
        cfg.server.metrics_bind_addr = Some(cfg.server.bind_addr);
        assert!(validate_observability_config(&cfg.server, &cfg.observability).is_err());

        // Reject invalid sample ratio.
        cfg.server.metrics_bind_addr = Some("127.0.0.1:9090".parse().unwrap());
        cfg.observability.otel.sample_ratio = 1.5;
        assert!(validate_observability_config(&cfg.server, &cfg.observability).is_err());

        // Reject invalid OTLP endpoint scheme when enabled.
        cfg.observability.otel.sample_ratio = 0.5;
        cfg.observability.otel.enabled = true;
        cfg.observability.otel.endpoint = Some("ftp://collector:4318/v1/traces".into());
        assert!(validate_observability_config(&cfg.server, &cfg.observability).is_err());

        // Accept valid HTTPS OTLP endpoint.
        cfg.observability.otel.endpoint = Some("https://collector.example:4318/v1/traces".into());
        validate_observability_config(&cfg.server, &cfg.observability).unwrap();
    }

    #[test]
    fn metrics_bind_addr_empty_string_disables_listener() {
        let toml_str = r#"
[server]
bind_addr = "127.0.0.1:8080"
metrics_bind_addr = ""

[database]
url = "postgres://postgres:postgres@localhost:5432/rciam"
max_connections = 10
"#;
        let cfg: AppConfig = Figment::new()
            .merge(Toml::string(toml_str))
            .extract()
            .unwrap();
        assert_eq!(cfg.server.metrics_bind_addr, None);
    }
}
