use std::fmt;
use std::net::SocketAddr;

use anyhow::{Context, bail};
use secrecy::SecretString;
use url::Url;

/// Transport mode for the rCIAM MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Local JSON-RPC over stdin/stdout (Claude Desktop, IDEs, CLI agents).
    Stdio,
    /// Remote Streamable HTTP server mounted on Axum (`/mcp`).
    Http,
}

/// Runtime configuration loaded from environment variables and optional CLI flags.
#[derive(Clone)]
pub struct McpConfig {
    pub transport: TransportMode,
    pub bind_addr: SocketAddr,
    /// Base URL of the rCIAM server (e.g. `http://127.0.0.1:8080`).
    pub rciam_url: String,
    /// Optional externally reachable rCIAM base URL advertised in RFC 9728 `authorization_servers`
    /// when `rciam_url` uses an internal container/cluster hostname.
    pub rciam_public_url: Option<String>,
    /// Public URL of this MCP server (used in RFC 9728 `resource` / `WWW-Authenticate`).
    pub public_url: String,
    /// Default tenant slug when a tool call omits `tenant_slug`.
    pub default_tenant: Option<String>,
    /// Optional static bearer token for `stdio` mode (never logged, never used in HTTP mode).
    pub bearer_token: Option<SecretString>,
    /// Opt-in flag enabling mutating admin tools. Defaults to `false` (read-only).
    pub allow_writes: bool,
    /// Additional allowed `Host` / `host:port` authorities in Streamable HTTP mode.
    pub allowed_hosts: Vec<String>,
    /// Explicitly allowed browser `Origin` values in Streamable HTTP mode.
    pub allowed_origins: Vec<String>,
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConfig")
            .field("transport", &self.transport)
            .field("bind_addr", &self.bind_addr)
            .field("rciam_url", &self.rciam_url)
            .field("rciam_public_url", &self.rciam_public_url)
            .field("public_url", &self.public_url)
            .field("default_tenant", &self.default_tenant)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_writes", &self.allow_writes)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn validate_http_url(label: &str, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("invalid {label}: URL must not be empty");
    }
    let parsed = Url::parse(trimmed).with_context(|| format!("invalid {label} '{raw}'"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "invalid {label} '{raw}': URL scheme must be 'http' or 'https' (got '{}')",
            parsed.scheme()
        );
    }
    if !parsed.has_host() {
        bail!("invalid {label} '{raw}': URL must include a host");
    }
    Ok(trimmed.to_owned())
}

impl McpConfig {
    /// Loads configuration from `MCP_*` environment variables, then applies CLI overrides.
    pub fn from_env_and_args() -> anyhow::Result<Self> {
        let env = |key: &str| std::env::var(key).ok();
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.iter().any(|a| a == "--help" || a == "-h") {
            println!(
                "rciam-mcp — Model Context Protocol server for rCIAM\n\n\
                 Options:\n\
                 \t--transport <stdio|http>      Transport mode (env: MCP_TRANSPORT, default: stdio)\n\
                 \t--bind-addr <ADDR>            HTTP bind address (env: MCP_BIND_ADDR, default: 127.0.0.1:8090)\n\
                 \t--rciam-url <URL>             rCIAM server base URL (env: MCP_RCIAM_URL, default: http://127.0.0.1:8080)\n\
                 \t--rciam-public-url <URL>      External rCIAM URL for RFC 9728 metadata (env: MCP_RCIAM_PUBLIC_URL)\n\
                 \t--public-url <URL>            Public MCP server URL (env: MCP_PUBLIC_URL)\n\
                 \t--allowed-hosts <CSV>         Comma-separated allowed Host headers (env: MCP_ALLOWED_HOSTS)\n\
                 \t--allowed-origins <CSV>       Comma-separated allowed browser Origins (env: MCP_ALLOWED_ORIGINS)\n\
                 \t--tenant <SLUG>               Default tenant slug (env: MCP_TENANT)\n\
                 \t--bearer-token <TOKEN>        Static bearer token for stdio mode (env: MCP_BEARER_TOKEN)\n\
                 \t--allow-writes                Enable curated mutating tools (env: MCP_ALLOW_WRITES=true)\n\
                 \t--read-only                   Disable mutating tools (default)\n"
            );
            std::process::exit(0);
        }
        Self::from_parts(env, args)
    }

    pub(crate) fn from_parts<F>(env: F, args: Vec<String>) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut transport = match env("MCP_TRANSPORT")
            .unwrap_or_else(|| "stdio".to_owned())
            .to_ascii_lowercase()
            .as_str()
        {
            "stdio" => TransportMode::Stdio,
            "http" | "streamable-http" => TransportMode::Http,
            other => bail!("unsupported MCP_TRANSPORT: {other} (expected 'stdio' or 'http')"),
        };

        let bind_raw = env("MCP_BIND_ADDR").unwrap_or_else(|| "127.0.0.1:8090".into());
        let mut bind_addr: SocketAddr = bind_raw
            .parse()
            .with_context(|| format!("invalid MCP_BIND_ADDR: {bind_raw}"))?;

        let mut rciam_url = env("MCP_RCIAM_URL").unwrap_or_else(|| "http://127.0.0.1:8080".into());
        let mut rciam_public_url = env("MCP_RCIAM_PUBLIC_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut public_url = env("MCP_PUBLIC_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut default_tenant = env("MCP_TENANT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut bearer_token = env("MCP_BEARER_TOKEN")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        let mut allow_writes = matches!(
            env("MCP_ALLOW_WRITES")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        );
        let mut allowed_hosts = env("MCP_ALLOWED_HOSTS")
            .map(|s| parse_csv_list(&s))
            .unwrap_or_default();
        let mut allowed_origins = env("MCP_ALLOWED_ORIGINS")
            .map(|s| parse_csv_list(&s))
            .unwrap_or_default();

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--transport" => {
                    let val = iter
                        .next()
                        .context("--transport requires a value ('stdio' or 'http')")?;
                    transport = match val.to_ascii_lowercase().as_str() {
                        "stdio" => TransportMode::Stdio,
                        "http" | "streamable-http" => TransportMode::Http,
                        other => {
                            bail!(
                                "unsupported --transport value: {other} (expected 'stdio' or 'http')"
                            )
                        }
                    };
                }
                "--bind-addr" => {
                    let val = iter
                        .next()
                        .context("--bind-addr requires a socket address")?;
                    bind_addr = val
                        .parse()
                        .with_context(|| format!("invalid --bind-addr: {val}"))?;
                }
                "--rciam-url" => {
                    rciam_url = iter.next().context("--rciam-url requires a URL")?;
                }
                "--rciam-public-url" => {
                    let val = iter.next().context("--rciam-public-url requires a URL")?;
                    rciam_public_url = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.trim().to_owned())
                    };
                }
                "--public-url" => {
                    let val = iter.next().context("--public-url requires a URL")?;
                    public_url = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.trim().to_owned())
                    };
                }
                "--allowed-hosts" => {
                    let val = iter
                        .next()
                        .context("--allowed-hosts requires a comma-separated host list")?;
                    allowed_hosts = parse_csv_list(&val);
                }
                "--allowed-origins" => {
                    let val = iter
                        .next()
                        .context("--allowed-origins requires a comma-separated origin list")?;
                    allowed_origins = parse_csv_list(&val);
                }
                "--tenant" => {
                    let val = iter.next().context("--tenant requires a tenant slug")?;
                    default_tenant = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.trim().to_owned())
                    };
                }
                "--bearer-token" => {
                    let val = iter
                        .next()
                        .context("--bearer-token requires a token string")?;
                    bearer_token = if val.trim().is_empty() {
                        None
                    } else {
                        Some(SecretString::from(val.trim().to_owned()))
                    };
                }
                "--allow-writes" => {
                    allow_writes = true;
                }
                "--read-only" => {
                    allow_writes = false;
                }
                other => bail!("unknown argument: {other} (use --help for usage)"),
            }
        }

        let rciam_url = validate_http_url("MCP_RCIAM_URL", &rciam_url)?;
        let rciam_public_url = rciam_public_url
            .map(|u| validate_http_url("MCP_RCIAM_PUBLIC_URL", &u))
            .transpose()?;
        // Resolve default public_url AFTER --bind-addr has been parsed.
        let raw_public_url = public_url.unwrap_or_else(|| format!("http://{bind_addr}"));
        let public_url = validate_http_url("MCP_PUBLIC_URL", &raw_public_url)?;
        let default_tenant = default_tenant
            .map(|slug| {
                crate::client::validate_slug("MCP_TENANT", &slug)
                    .map(str::to_owned)
                    .map_err(anyhow::Error::msg)
            })
            .transpose()?;

        Ok(Self {
            transport,
            bind_addr,
            rciam_url,
            rciam_public_url,
            public_url,
            default_tenant,
            bearer_token,
            allow_writes,
            allowed_hosts,
            allowed_origins,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn default_public_url_reflects_bind_addr_cli_override() {
        let cfg = McpConfig::from_parts(
            |_| None,
            vec![
                "--transport".into(),
                "http".into(),
                "--bind-addr".into(),
                "0.0.0.0:9000".into(),
            ],
        )
        .unwrap();
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(cfg.bind_addr, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(cfg.public_url, "http://0.0.0.0:9000");
    }

    #[test]
    fn explicit_public_url_overrides_bind_addr_default() {
        let cfg = McpConfig::from_parts(
            |_| None,
            vec![
                "--bind-addr".into(),
                "0.0.0.0:9000".into(),
                "--public-url".into(),
                "https://mcp.example.com/".into(),
            ],
        )
        .unwrap();
        assert_eq!(cfg.public_url, "https://mcp.example.com");
    }

    #[test]
    fn startup_validation_rejects_invalid_urls_and_tenant_slug() {
        for (flag, bad_val) in [
            ("--rciam-url", "ftp://rciam.example.com"),
            ("--rciam-url", "not-a-url"),
            ("--rciam-url", "http://"),
            ("--public-url", "ws://mcp.example.com"),
            ("--public-url", "relative/path"),
            ("--rciam-public-url", "file:///etc/passwd"),
            ("--rciam-public-url", "://missing-scheme"),
            ("--tenant", "../../admin"),
            ("--tenant", "bad/slug"),
            ("--tenant", "bad.slug"),
        ] {
            let res = McpConfig::from_parts(|_| None, vec![flag.into(), bad_val.into()]);
            assert!(
                res.is_err(),
                "expected validation failure for {flag}={bad_val}"
            );
            let err = res.unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "expected error message for {flag}={bad_val}"
            );
        }
    }

    #[test]
    fn csv_hosts_origins_and_rciam_public_url_parse_from_env_and_cli() {
        let cfg = McpConfig::from_parts(
            |k| match k {
                "MCP_RCIAM_PUBLIC_URL" => Some("https://auth.example.com/".into()),
                "MCP_ALLOWED_HOSTS" => Some("mcp.example.com, mcp.example.com:8443 , ".into()),
                "MCP_ALLOWED_ORIGINS" => {
                    Some("https://console.example.com:443, http://localhost:*".into())
                }
                _ => None,
            },
            vec!["--tenant".into(), "acme_1".into()],
        )
        .unwrap();
        assert_eq!(
            cfg.rciam_public_url.as_deref(),
            Some("https://auth.example.com")
        );
        assert_eq!(
            cfg.allowed_hosts,
            vec!["mcp.example.com", "mcp.example.com:8443"]
        );
        assert_eq!(
            cfg.allowed_origins,
            vec!["https://console.example.com:443", "http://localhost:*"]
        );
        assert_eq!(cfg.default_tenant.as_deref(), Some("acme_1"));
    }

    #[test]
    fn debug_redacts_bearer_token() {
        let secret_raw = "super-secret-bearer-jwt-value-12345";
        let cfg = McpConfig::from_parts(
            |k| match k {
                "MCP_BEARER_TOKEN" => Some(secret_raw.into()),
                _ => None,
            },
            vec![],
        )
        .unwrap();
        let formatted = format!("{cfg:?}");
        assert!(
            formatted.contains("[REDACTED]"),
            "expected [REDACTED] in Debug output: {formatted}"
        );
        assert!(
            !formatted.contains(secret_raw),
            "bearer token leaked in Debug output: {formatted}"
        );
    }
}
