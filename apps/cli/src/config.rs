use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
pub use rciam_client::validate_base_url;
use rciam_client::validate_slug;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080";
pub const DEFAULT_PROFILE: &str = "default";

/// Persisted CLI configuration file (`$XDG_CONFIG_HOME/rciam/config.json` or `~/.config/rciam/config.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(default)]
    pub active_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// Per-profile CLI settings and saved bearer credentials.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

impl std::fmt::Debug for ProfileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileConfig")
            .field("url", &self.url)
            .field("tenant", &self.tenant)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_id", &self.client_id)
            .finish()
    }
}

/// Tracks where the active bearer token originated (for `rciam auth status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSource {
    Flag,
    Env,
    Profile,
    None,
}

/// Fully resolved runtime configuration for a CLI invocation.
#[derive(Clone)]
pub struct ResolvedConfig {
    pub profile_name: String,
    pub base_url: String,
    pub tenant: Option<String>,
    pub bearer_token: Option<SecretString>,
    pub token_source: TokenSource,
    pub config_path: Option<PathBuf>,
}

impl std::fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("profile_name", &self.profile_name)
            .field("base_url", &self.base_url)
            .field("tenant", &self.tenant)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_source", &self.token_source)
            .field("config_path", &self.config_path)
            .finish()
    }
}

/// Returns the default CLI config file path (`$XDG_CONFIG_HOME/rciam/config.json` or `~/.config/rciam/config.json`).
pub fn default_config_path() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("RCIAM_CONFIG")
        && !explicit.trim().is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("rciam").join("config.json"));
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("rciam")
                .join("config.json")
        })
}

/// Loads the config file if it exists, returning a default empty config otherwise.
pub fn load_config_file(path: &Path) -> anyhow::Result<ConfigFile> {
    if !path.exists() {
        return Ok(ConfigFile::default());
    }
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read CLI config file '{}'", path.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("failed to parse CLI config file '{}'", path.display()))
}

/// Atomically persists the config file with restrictive (`0600`) permissions on Unix systems.
pub fn save_config_file(path: &Path, config: &ConfigFile) -> anyhow::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write CLI config file through symlink '{}'",
            path.display()
        );
    }

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent
        && !dir.exists()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| {
                    format!("failed to create config directory '{}'", dir.display())
                })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir).with_context(|| {
                format!("failed to create config directory '{}'", dir.display())
            })?;
        }
    }

    let json = serde_json::to_string_pretty(config).context("failed to serialize CLI config")?;
    let payload = format!("{json}\n");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}", std::process::id());
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let write_result = (|| -> anyhow::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).with_context(|| {
            format!(
                "failed to create temporary CLI config file '{}'",
                tmp_path.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!("failed to set 0600 permissions on '{}'", tmp_path.display())
                })?;
        }

        file.write_all(payload.as_bytes())
            .with_context(|| format!("failed to write CLI config file '{}'", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to flush CLI config file '{}'", tmp_path.display()))?;
        drop(file);

        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "failed to atomically replace CLI config file '{}'",
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Resolves effective runtime settings using precedence:
/// CLI flags → environment variables → active profile → built-in defaults.
pub fn resolve_config(
    flag_url: Option<String>,
    flag_tenant: Option<String>,
    flag_token: Option<String>,
    flag_profile: Option<String>,
) -> anyhow::Result<ResolvedConfig> {
    let config_path = default_config_path();
    let cfg_file = match &config_path {
        Some(p) => load_config_file(p)?,
        None => ConfigFile::default(),
    };

    let profile_name = flag_profile
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("RCIAM_PROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or(cfg_file.active_profile.clone())
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());

    let profile = cfg_file.profiles.get(&profile_name);

    let raw_url = flag_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("RCIAM_URL").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| profile.and_then(|p| p.url.clone()))
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
    let base_url = validate_base_url(&raw_url).map_err(|e| anyhow::anyhow!(e))?;

    let raw_tenant = flag_tenant
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("RCIAM_TENANT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| profile.and_then(|p| p.tenant.clone()));

    let tenant = match raw_tenant {
        Some(t) => Some(
            validate_slug("tenant", &t)
                .map(ToOwned::to_owned)
                .map_err(|e| anyhow::anyhow!(e))?,
        ),
        None => None,
    };

    let (bearer_token, token_source) =
        if let Some(tok) = flag_token.filter(|s| !s.trim().is_empty()) {
            (Some(SecretString::from(tok)), TokenSource::Flag)
        } else if let Some(tok) = env::var("RCIAM_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        {
            (Some(SecretString::from(tok)), TokenSource::Env)
        } else if let Some(tok) = profile
            .and_then(|p| p.access_token.clone())
            .filter(|s| !s.trim().is_empty())
        {
            (Some(SecretString::from(tok)), TokenSource::Profile)
        } else {
            (None, TokenSource::None)
        };

    Ok(ResolvedConfig {
        profile_name,
        base_url,
        tenant,
        bearer_token,
        token_source,
        config_path,
    })
}

/// Ensures a tenant slug is configured, returning a helpful error if missing.
pub fn require_tenant(cfg: &ResolvedConfig) -> Result<&str, String> {
    cfg.tenant.as_deref().ok_or_else(|| {
        "tenant is required (pass --tenant <slug>, set RCIAM_TENANT, or run `rciam auth login`)"
            .to_owned()
    })
}

/// Returns the non-secret metadata view of a [`ResolvedConfig`] for `rciam auth status`.
pub fn config_status_json(cfg: &ResolvedConfig) -> serde_json::Value {
    serde_json::json!({
        "profile": cfg.profile_name,
        "url": cfg.base_url,
        "tenant": cfg.tenant,
        "authenticated": cfg.bearer_token.as_ref().is_some_and(|t| !t.expose_secret().trim().is_empty()),
        "token_source": cfg.token_source,
        "config_path": cfg.config_path.as_ref().map(|p| p.display().to_string()),
    })
}

/// Saves a token (and optional URL/tenant/refresh_token/client_id) into the given profile.
pub fn save_profile_credentials(
    path: &Path,
    profile_name: &str,
    url: &str,
    tenant: Option<&str>,
    access_token: String,
    refresh_token: Option<String>,
    client_id: Option<String>,
) -> anyhow::Result<()> {
    let mut cfg = load_config_file(path)?;
    if cfg.active_profile.is_none() {
        cfg.active_profile = Some(profile_name.to_owned());
    }
    let entry = cfg.profiles.entry(profile_name.to_owned()).or_default();
    entry.url = Some(url.to_owned());
    if let Some(t) = tenant {
        entry.tenant = Some(t.to_owned());
    }
    entry.access_token = Some(access_token);
    entry.refresh_token = refresh_token;
    entry.client_id = client_id;
    save_config_file(path, &cfg)
}

/// Removes saved tokens from the given profile, keeping its URL/tenant settings.
pub fn clear_profile_credentials(path: &Path, profile_name: &str) -> anyhow::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let mut cfg = load_config_file(path)?;
    let Some(entry) = cfg.profiles.get_mut(profile_name) else {
        return Ok(false);
    };
    let had_token = entry.access_token.is_some() || entry.refresh_token.is_some();
    entry.access_token = None;
    entry.refresh_token = None;
    save_config_file(path, &cfg)?;
    Ok(had_token)
}

/// Helper to fail fast with a clear message if a path isn't present.
pub fn require_config_path(cfg: &ResolvedConfig) -> anyhow::Result<&Path> {
    match cfg.config_path.as_deref() {
        Some(p) => Ok(p),
        None => {
            bail!("cannot determine config file path (set HOME, XDG_CONFIG_HOME, or RCIAM_CONFIG)")
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_base_url_checks_scheme_and_host() {
        assert_eq!(
            validate_base_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_base_url("https://auth.example.com").unwrap(),
            "https://auth.example.com"
        );
        assert!(validate_base_url("ftp://auth.example.com").is_err());
        assert!(validate_base_url("not-a-url").is_err());
    }

    #[test]
    fn profile_config_debug_redacts_tokens() {
        let profile = ProfileConfig {
            url: Some("http://127.0.0.1:8080".to_owned()),
            tenant: Some("admin".to_owned()),
            access_token: Some("super-secret-access".to_owned()),
            refresh_token: Some("super-secret-refresh".to_owned()),
            client_id: Some("rciam-cli".to_owned()),
        };
        let dbg = format!("{profile:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-access"));
        assert!(!dbg.contains("super-secret-refresh"));
    }

    #[test]
    fn save_profile_credentials_replaces_stale_refresh_token_and_sets_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "rciam-cli-cfg-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("config.json");

        save_profile_credentials(
            &path,
            "default",
            "http://127.0.0.1:8080",
            Some("admin"),
            "tok-1".to_owned(),
            Some("refresh-1".to_owned()),
            Some("rciam-cli".to_owned()),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Re-login via --token-stdin (no refresh_token or client_id) must clear stale values.
        save_profile_credentials(
            &path,
            "default",
            "http://127.0.0.1:8080",
            Some("admin"),
            "tok-2".to_owned(),
            None,
            None,
        )
        .unwrap();

        let loaded = load_config_file(&path).unwrap();
        let prof = loaded.profiles.get("default").unwrap();
        assert_eq!(prof.access_token.as_deref(), Some("tok-2"));
        assert!(prof.refresh_token.is_none());
        assert!(prof.client_id.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
