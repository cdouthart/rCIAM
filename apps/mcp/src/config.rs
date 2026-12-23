use std::net::SocketAddr;

use anyhow::{Context, bail};

/// Transport mode for the rCIAM MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Local JSON-RPC over stdin/stdout (Claude Desktop, IDEs, CLI agents).
    Stdio,
    /// Remote Streamable HTTP server mounted on Axum (`/mcp`).
    Http,
}

/// Runtime configuration loaded from environment variables and optional CLI flags.
#[derive(Debug, Clone)]
pub struct McpConfig {
    pub transport: TransportMode,
    pub bind_addr: SocketAddr,
    /// Base URL of the rCIAM server (e.g. `http://127.0.0.1:8080`).
    pub rciam_url: String,
    /// Public URL of this MCP server (used in RFC 9728 `resource` / `WWW-Authenticate`).
    pub public_url: String,
    /// Default tenant slug when a tool call omits `tenant_slug`.
    pub default_tenant: Option<String>,
    /// Optional static bearer token for `stdio` mode (never logged, never used in HTTP mode).
    pub bearer_token: Option<String>,
    /// Opt-in flag enabling mutating admin tools. Defaults to `false` (read-only).
    pub allow_writes: bool,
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
                 \t--transport <stdio|http>   Transport mode (env: MCP_TRANSPORT, default: stdio)\n\
                 \t--bind-addr <ADDR>         HTTP bind address (env: MCP_BIND_ADDR, default: 127.0.0.1:8090)\n\
                 \t--rciam-url <URL>          rCIAM server base URL (env: MCP_RCIAM_URL, default: http://127.0.0.1:8080)\n\
                 \t--public-url <URL>         Public MCP server URL (env: MCP_PUBLIC_URL)\n\
                 \t--tenant <SLUG>            Default tenant slug (env: MCP_TENANT)\n\
                 \t--bearer-token <TOKEN>     Static bearer token for stdio mode (env: MCP_BEARER_TOKEN)\n\
                 \t--allow-writes             Enable curated mutating tools (env: MCP_ALLOW_WRITES=true)\n\
                 \t--read-only                Disable mutating tools (default)\n"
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
        let mut public_url = env("MCP_PUBLIC_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut default_tenant = env("MCP_TENANT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut bearer_token = env("MCP_BEARER_TOKEN")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut allow_writes = matches!(
            env("MCP_ALLOW_WRITES")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        );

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
                "--public-url" => {
                    let val = iter.next().context("--public-url requires a URL")?;
                    public_url = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.trim().to_owned())
                    };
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
                        Some(val.trim().to_owned())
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

        let rciam_url = rciam_url.trim_end_matches('/').to_owned();
        // Resolve default public_url AFTER --bind-addr has been parsed.
        let public_url = public_url
            .unwrap_or_else(|| format!("http://{bind_addr}"))
            .trim_end_matches('/')
            .to_owned();

        Ok(Self {
            transport,
            bind_addr,
            rciam_url,
            public_url,
            default_tenant,
            bearer_token,
            allow_writes,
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
}
