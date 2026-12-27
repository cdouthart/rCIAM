mod auth;
mod cli;
mod config;
mod io;
mod schema;

use std::process::ExitCode;
use std::str::FromStr;

use clap::Parser;
use rciam_client::{ForwardedAuth, RciamClient, validate_client_id, validate_slug, validate_uuid};
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use crate::cli::{
    ApiArgs, AuthCommand, AuthFlowCommand, Cli, ClientCommand, Command, ContractCommand,
    DiscoveryCommand, GroupCommand, IdpCommand, KeyCommand, ResourceCommand, ScopeCommand,
    SessionCommand, TenantCommand, UserCommand,
};
use crate::config::{ResolvedConfig, require_tenant, resolve_config};
use crate::io::{CliError, exit_code, print_json, read_input_bytes, read_json_input, require_yes};

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();
    match run(args).await {
        Ok(()) => ExitCode::from(exit_code::OK),
        Err(err) => {
            eprintln!("error: {}", err.message);
            ExitCode::from(err.code)
        }
    }
}

async fn exec_json(
    client: &RciamClient,
    method: Method,
    url: &str,
    body: Option<&Value>,
    dry_run: bool,
    compact: bool,
) -> Result<(), CliError> {
    if dry_run {
        return print_json(
            &json!({
                "dry_run": true,
                "method": method.as_str(),
                "url": url,
                "body": body,
            }),
            compact,
        );
    }

    let result = client
        .request_json_typed(method, url, &ForwardedAuth::default(), body)
        .await?;
    print_json(&result, compact)
}

async fn run_api(
    client: &RciamClient,
    api: ApiArgs,
    dry_run: bool,
    compact: bool,
) -> Result<(), CliError> {
    let method = Method::from_str(&api.method.trim().to_ascii_uppercase())
        .map_err(|_| CliError::usage(format!("invalid HTTP method '{}'", api.method)))?;
    let url = client.build_url(&api.path).map_err(CliError::usage)?;

    let mut headers = HeaderMap::new();
    for raw in &api.headers {
        let Some((name, val)) = raw.split_once(':') else {
            return Err(CliError::usage(format!(
                "invalid header '{raw}': expected 'Name: Value'"
            )));
        };
        let hn = HeaderName::from_str(name.trim())
            .map_err(|_| CliError::usage(format!("invalid header name '{}'", name.trim())))?;
        let hv = HeaderValue::from_str(val.trim())
            .map_err(|_| CliError::usage(format!("invalid header value for '{}'", name.trim())))?;
        headers.insert(hn, hv);
    }

    let body = match api.input.as_deref() {
        Some(path) => {
            if !headers.contains_key(CONTENT_TYPE) {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            }
            Some(read_input_bytes(path)?)
        }
        None => None,
    };

    if dry_run {
        let body_preview = body
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        return print_json(
            &json!({
                "dry_run": true,
                "method": method.as_str(),
                "url": url,
                "body": body_preview,
            }),
            compact,
        );
    }

    let resp = client
        .request_raw(method, &url, &ForwardedAuth::default(), &headers, body)
        .await?;

    if !(200..300).contains(&resp.status) {
        return Err(match resp.status {
            401 | 403 => CliError::auth(format!(
                "rCIAM returned HTTP {}: {}",
                resp.status, resp.body
            )),
            404 => CliError::not_found(format!(
                "rCIAM returned HTTP {}: {}",
                resp.status, resp.body
            )),
            _ => CliError::api(format!(
                "rCIAM returned HTTP {}: {}",
                resp.status, resp.body
            )),
        });
    }

    if api.raw {
        println!("{}", resp.body);
        return Ok(());
    }

    if resp.body.trim().is_empty() {
        return print_json(&json!({ "ok": true, "status": resp.status }), compact);
    }

    if let Ok(parsed) = serde_json::from_str::<Value>(&resp.body) {
        return print_json(&parsed, compact);
    }

    println!("{}", resp.body);
    Ok(())
}

fn tenant_url(
    cfg: &ResolvedConfig,
    client: &RciamClient,
    segments: &[&str],
) -> Result<String, CliError> {
    let tenant = require_tenant(cfg).map_err(CliError::usage)?;
    client
        .build_tenant_url(tenant, segments)
        .map_err(CliError::usage)
}

async fn run(args: Cli) -> Result<(), CliError> {
    let cfg = resolve_config(args.url, args.tenant, args.token, args.profile)
        .map_err(|e| CliError::usage(e.to_string()))?;
    let client = RciamClient::new(cfg.base_url.clone(), cfg.bearer_token.clone())
        .map_err(|e| CliError::api(e.to_string()))?;
    let compact = args.compact;
    let dry_run = args.dry_run;

    match args.command {
        Command::Auth { command } => match command {
            AuthCommand::Status => auth::cmd_status(&cfg, compact),
            AuthCommand::Logout => auth::cmd_logout(&cfg, compact),
            AuthCommand::Login {
                token_stdin,
                client_id,
                scope,
            } => auth::cmd_login(&cfg, &client, token_stdin, client_id, scope, compact).await,
        },
        Command::Api(api) => run_api(&client, api, dry_run, compact).await,
        Command::Schema {
            filter,
            summary,
            schemas,
        } => schema::cmd_schema(&client, filter.as_deref(), summary, schemas, compact).await,
        Command::Discovery { command } => {
            let segs: &[&str] = match command {
                DiscoveryCommand::Openid => &[".well-known", "openid-configuration"],
                DiscoveryCommand::ProtectedResource => &[".well-known", "oauth-protected-resource"],
                DiscoveryCommand::Jwks => &[".well-known", "jwks.json"],
            };
            let url = tenant_url(&cfg, &client, segs)?;
            exec_json(&client, Method::GET, &url, None, dry_run, compact).await
        }
        Command::Tenant { command } => match command {
            TenantCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "tenants"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            TenantCommand::Settings => {
                let url = tenant_url(&cfg, &client, &["admin", "tenant", "settings"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            TenantCommand::UpdateSettings { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "tenant", "settings"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            TenantCommand::GlobalSettings => {
                let url = tenant_url(&cfg, &client, &["admin", "settings"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
        Command::Client { command } => match command {
            ClientCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "clients"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ClientCommand::Assignments { client_id } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "assignments"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ClientCommand::Upsert { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "clients"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            ClientCommand::SetAssignments { client_id, input } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "assignments"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            ClientCommand::SecretRotation { client_id } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "secret-rotation"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ClientCommand::UpdateSecretRotation { client_id, input } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "secret-rotation"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            ClientCommand::DeleteSecretWebhook { client_id, yes } => {
                if !dry_run {
                    require_yes(yes, "delete client secret-rotation webhook")?;
                }
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(
                    &cfg,
                    &client,
                    &["admin", "clients", cid, "secret-rotation", "webhook"],
                )?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
        },
        Command::Resource { command } => match command {
            ResourceCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "resources"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ResourceCommand::Upsert { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "resources"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            ResourceCommand::Delete { id, yes } => {
                if !dry_run {
                    require_yes(yes, "delete protected resource")?;
                }
                let rid = validate_uuid("resource_id", &id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "resources", &rid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
        },
        Command::User { command } => match command {
            UserCommand::List {
                limit,
                offset,
                search,
            } => {
                let tenant = require_tenant(&cfg).map_err(CliError::usage)?;
                if !(1..=200).contains(&limit) {
                    return Err(CliError::usage("limit must be between 1 and 200"));
                }
                let mut query = vec![("limit", limit.to_string()), ("offset", offset.to_string())];
                if let Some(s) = search.filter(|q| !q.trim().is_empty()) {
                    query.push(("search", s));
                }
                let url = client
                    .build_tenant_url_with_query(tenant, &["admin", "users"], &query)
                    .map_err(CliError::usage)?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserCommand::Get { user_id } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
        Command::Group { command } => match command {
            GroupCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "groups"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            GroupCommand::Members { group_id } => {
                let gid = validate_uuid("group_id", &group_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "groups", &gid, "members"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            GroupCommand::Upsert { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "groups"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            GroupCommand::Update { group_id, input } => {
                let gid = validate_uuid("group_id", &group_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "groups", &gid])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
        },
        Command::Session { command } => match command {
            SessionCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "sessions"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            SessionCommand::Revoke { session_id, yes } => {
                if !dry_run {
                    require_yes(yes, "revoke session")?;
                }
                let sid = validate_uuid("session_id", &session_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "sessions", &sid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            SessionCommand::Extend { session_id, input } => {
                let sid = validate_uuid("session_id", &session_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "sessions", &sid, "extend"])?;
                let body = match input {
                    Some(path) => read_json_input(&path)?,
                    None => json!({}),
                };
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
        },
        Command::Scope { command } => match command {
            ScopeCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "scopes"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
        Command::Contract { command } => match command {
            ContractCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "contracts"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ContractCommand::ListGlobal => {
                let url = tenant_url(&cfg, &client, &["admin", "global-contracts"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ContractCommand::Test { slug, input } => {
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "contracts", s, "test"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            ContractCommand::Upsert { slug, input } => {
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "contracts", s])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            ContractCommand::UpsertGlobal { slug, input } => {
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "global-contracts", s])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            ContractCommand::Delete { slug, yes } => {
                if !dry_run {
                    require_yes(yes, "delete token contract")?;
                }
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "contracts", s])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
        },
        Command::AuthFlow { command } => match command {
            AuthFlowCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "auth-flows"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            AuthFlowCommand::Get { slug } => {
                let s = validate_slug("auth_flow_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "auth-flows", s])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
        Command::Idp { command } => match command {
            IdpCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "idps"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            IdpCommand::Discover { issuer_url } => {
                let url = tenant_url(&cfg, &client, &["admin", "idps", "oidc", "discover"])?;
                let body = json!({ "issuer_url": issuer_url });
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            IdpCommand::DryRun { slug, dry_run_id } => {
                let s = validate_slug("idp_slug", &slug).map_err(CliError::usage)?;
                let did = validate_uuid("dry_run_id", &dry_run_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "idps", s, "dry-run", &did])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
        Command::Key { command } => match command {
            KeyCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "keys"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            KeyCommand::Jwks => {
                let url = tenant_url(&cfg, &client, &[".well-known", "jwks.json"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
        },
    }
}
