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
    DiscoveryCommand, GroupCommand, IdpCommand, KeyCommand, OrgCommand, PermissionCommand,
    ResourceCommand, RoleCommand, ScopeCommand, SessionCommand, TenantCommand, UserCommand,
    UserStoreCommand, WebhookCommand,
};
use crate::config::{ResolvedConfig, require_tenant, resolve_config};
use crate::io::{
    CliError, exit_code, print_json, read_input_bytes, read_json_input, require_yes,
    write_stdout_line,
};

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
        return write_stdout_line(&resp.body);
    }

    if resp.body.trim().is_empty() {
        return print_json(&json!({ "ok": true, "status": resp.status }), compact);
    }

    if let Ok(parsed) = serde_json::from_str::<Value>(&resp.body) {
        return print_json(&parsed, compact);
    }

    write_stdout_line(&resp.body)
}

/// Unwraps a `TenantSummaryDto` (`{ id, slug, display_name, issuer, enabled, settings }`)
/// down to its inner `settings` object so `rciam tenant settings | rciam tenant update-settings -f -`
/// works directly.
fn extract_tenant_settings_object(
    value: Value,
) -> Result<serde_json::Map<String, Value>, CliError> {
    let Value::Object(mut map) = value else {
        return Err(CliError::usage(
            "expected a JSON object for tenant settings payload",
        ));
    };
    let is_summary_wrapper = map.get("settings").is_some_and(Value::is_object)
        && map.keys().all(|k| {
            matches!(
                k.as_str(),
                "id" | "slug" | "display_name" | "issuer" | "enabled" | "settings"
            )
        });
    if is_summary_wrapper && let Some(Value::Object(inner)) = map.remove("settings") {
        return Ok(inner);
    }
    Ok(map)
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
            AuthCommand::Logout => auth::cmd_logout(&cfg, dry_run, compact),
            AuthCommand::Login {
                token_stdin,
                client_id,
                scope,
            } => {
                auth::cmd_login(
                    &cfg,
                    &client,
                    token_stdin,
                    client_id,
                    scope,
                    dry_run,
                    compact,
                )
                .await
            }
        },
        Command::Api(api) => run_api(&client, api, dry_run, compact).await,
        Command::Schema {
            filter,
            summary,
            schemas,
        } => {
            schema::cmd_schema(
                &client,
                filter.as_deref(),
                summary,
                schemas,
                dry_run,
                compact,
            )
            .await
        }
        Command::Discovery { command } => {
            let segs: &[&str] = match command {
                DiscoveryCommand::Openid => &[".well-known", "openid-configuration"],
                DiscoveryCommand::OauthAuthorizationServer => {
                    &[".well-known", "oauth-authorization-server"]
                }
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
            TenantCommand::Upsert { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "tenants"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            TenantCommand::Settings => {
                let url = tenant_url(&cfg, &client, &["admin", "tenant", "settings"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            TenantCommand::UpdateSettings { input, replace } => {
                let url = tenant_url(&cfg, &client, &["admin", "tenant", "settings"])?;
                let patch_map = extract_tenant_settings_object(read_json_input(&input)?)?;
                if replace {
                    let body = Value::Object(patch_map);
                    return exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact)
                        .await;
                }
                if dry_run {
                    return print_json(
                        &json!({
                            "dry_run": true,
                            "mode": "merge",
                            "method": "PUT",
                            "url": url,
                            "body": Value::Object(patch_map),
                        }),
                        compact,
                    );
                }
                let current = client
                    .request_json_typed(
                        Method::GET,
                        &url,
                        &ForwardedAuth::default(),
                        Option::<&Value>::None,
                    )
                    .await?;
                let mut merged = extract_tenant_settings_object(current)?;
                for (k, v) in patch_map {
                    merged.insert(k, v);
                }
                let body = Value::Object(merged);
                exec_json(&client, Method::PUT, &url, Some(&body), false, compact).await
            }
            TenantCommand::GlobalSettings => {
                let url = tenant_url(&cfg, &client, &["admin", "settings"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            TenantCommand::UpdateGlobalSettings { input } => {
                let url = tenant_url(&cfg, &client, &["admin", "settings"])?;
                let body = read_json_input(&input)?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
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
            ClientCommand::Roles { client_id } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "roles"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            ClientCommand::SetRoles {
                client_id,
                role_ids,
            } => {
                let cid = validate_client_id("client_id", &client_id).map_err(CliError::usage)?;
                let mut valid_ids = Vec::with_capacity(role_ids.len());
                for r in &role_ids {
                    valid_ids.push(validate_uuid("role_id", r).map_err(CliError::usage)?);
                }
                let url = tenant_url(&cfg, &client, &["admin", "clients", cid, "roles"])?;
                let body = json!({ "role_ids": valid_ids });
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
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
            UserCommand::Authenticators { user_id } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "authenticators"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserCommand::Unlock { user_id } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "unlock"])?;
                exec_json(&client, Method::POST, &url, None, dry_run, compact).await
            }
            UserCommand::Roles { user_id } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "roles"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserCommand::SetRoles {
                user_id,
                role_ids,
                organization_id,
            } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let mut valid_ids = Vec::with_capacity(role_ids.len());
                for r in &role_ids {
                    valid_ids.push(validate_uuid("role_id", r).map_err(CliError::usage)?);
                }
                let org = organization_id
                    .as_deref()
                    .map(|o| validate_uuid("organization_id", o).map_err(CliError::usage))
                    .transpose()?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "roles"])?;
                let body = json!({ "role_ids": valid_ids, "organization_id": org });
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            UserCommand::EffectiveAccess {
                user_id,
                client_id,
                organization,
                resource,
                scope,
            } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let base_url =
                    tenant_url(&cfg, &client, &["admin", "users", &uid, "effective-access"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| CliError::usage(format!("invalid URL: {e}")))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(c) = client_id {
                        qp.append_pair("client_id", &c);
                    }
                    if let Some(o) = organization {
                        qp.append_pair("organization", &o);
                    }
                    if let Some(r) = resource {
                        qp.append_pair("resource", &r);
                    }
                    if let Some(s) = scope {
                        qp.append_pair("scope", &s);
                    }
                }
                let url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserCommand::Identities { user_id } => {
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "identities"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserCommand::UnlinkIdentity {
                user_id,
                identity_id,
                yes,
            } => {
                if !yes && !dry_run {
                    return Err(CliError::usage(
                        "refusing to unlink federated identity without --yes",
                    ));
                }
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let iid = validate_uuid("identity_id", &identity_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "users", &uid, "identities", &iid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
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
            GroupCommand::Roles { group_id } => {
                let gid = validate_uuid("group_id", &group_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "groups", &gid, "roles"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            GroupCommand::SetRoles {
                group_id,
                role_ids,
                organization_id,
            } => {
                let gid = validate_uuid("group_id", &group_id).map_err(CliError::usage)?;
                let mut valid_ids = Vec::with_capacity(role_ids.len());
                for r in &role_ids {
                    valid_ids.push(validate_uuid("role_id", r).map_err(CliError::usage)?);
                }
                let org = organization_id
                    .as_deref()
                    .map(|o| validate_uuid("organization_id", o).map_err(CliError::usage))
                    .transpose()?;
                let url = tenant_url(&cfg, &client, &["admin", "groups", &gid, "roles"])?;
                let body = json!({ "role_ids": valid_ids, "organization_id": org });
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
            SessionCommand::Extend {
                session_id,
                seconds,
                input,
            } => {
                let sid = validate_uuid("session_id", &session_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "sessions", &sid, "extend"])?;
                let body = match (seconds, input) {
                    (Some(secs), None) => json!({ "extend_by_secs": secs }),
                    (None, Some(path)) => read_json_input(&path)?,
                    _ => {
                        return Err(CliError::usage(
                            "pass --seconds <SECS> or --input <FILE|-> to 'rciam session extend'",
                        ));
                    }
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
            ContractCommand::Test {
                slug,
                input,
                global,
            } => {
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "contracts", s, "test"])?;
                let raw = read_json_input(&input)?;
                let Value::Object(mut map) = raw else {
                    return Err(CliError::usage(
                        "expected a JSON object (TestTokenContractRequest or AuthContext)",
                    ));
                };
                let body = if map.contains_key("context") {
                    if global {
                        map.insert("global".to_owned(), Value::Bool(true));
                    }
                    Value::Object(map)
                } else {
                    json!({
                        "global": global,
                        "context": Value::Object(map),
                    })
                };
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
            ContractCommand::DeleteGlobal { slug, yes } => {
                if !dry_run {
                    require_yes(yes, "delete global token contract")?;
                }
                let s = validate_slug("contract_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "global-contracts", s])?;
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
        Command::UserStores { command } => match command {
            UserStoreCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "user-stores"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserStoreCommand::Get { slug } => {
                let s = validate_slug("user_store_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "user-stores", s])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            UserStoreCommand::Create { input } => {
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "user-stores"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            UserStoreCommand::Update { slug, input } => {
                let s = validate_slug("user_store_slug", &slug).map_err(CliError::usage)?;
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "user-stores", s])?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            UserStoreCommand::Delete { slug, yes } => {
                require_yes(yes, "delete user store")?;
                let s = validate_slug("user_store_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "user-stores", s])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            UserStoreCommand::Test { slug, identifier } => {
                let s = validate_slug("user_store_slug", &slug).map_err(CliError::usage)?;
                let body = json!({ "identifier": identifier });
                let url = tenant_url(&cfg, &client, &["admin", "user-stores", s, "test"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
        },
        Command::Webhook { command } => match command {
            WebhookCommand::EventTypes => {
                let url = tenant_url(&cfg, &client, &["admin", "webhooks", "event-types"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            WebhookCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "webhooks"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            WebhookCommand::Get { webhook_id } => {
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "webhooks", &wid])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            WebhookCommand::Create { input } => {
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "webhooks"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            WebhookCommand::Update { webhook_id, input } => {
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "webhooks", &wid])?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            WebhookCommand::Delete { webhook_id, yes } => {
                if !dry_run {
                    require_yes(yes, "delete webhook subscription")?;
                }
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "webhooks", &wid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            WebhookCommand::Test { webhook_id } => {
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "webhooks", &wid, "test"])?;
                exec_json(&client, Method::POST, &url, None, dry_run, compact).await
            }
            WebhookCommand::Deliveries {
                webhook_id,
                status,
                event_type,
                limit,
                offset,
            } => {
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let base = tenant_url(&cfg, &client, &["admin", "webhooks", &wid, "deliveries"])?;
                let mut parsed =
                    reqwest::Url::parse(&base).map_err(|e| CliError::usage(e.to_string()))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(st) = status {
                        qp.append_pair("status", st.trim());
                    }
                    if let Some(et) = event_type {
                        qp.append_pair("event_type", et.trim());
                    }
                    if let Some(l) = limit {
                        qp.append_pair("limit", &l.to_string());
                    }
                    if let Some(o) = offset {
                        qp.append_pair("offset", &o.to_string());
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base
                };
                exec_json(&client, Method::GET, &final_url, None, dry_run, compact).await
            }
            WebhookCommand::Redrive {
                webhook_id,
                delivery_id,
            } => {
                let wid = validate_uuid("webhook_id", &webhook_id).map_err(CliError::usage)?;
                let did = validate_uuid("delivery_id", &delivery_id).map_err(CliError::usage)?;
                let url = tenant_url(
                    &cfg,
                    &client,
                    &["admin", "webhooks", &wid, "deliveries", &did, "redrive"],
                )?;
                exec_json(&client, Method::POST, &url, None, dry_run, compact).await
            }
        },
        Command::Org { command } => match command {
            OrgCommand::List { q } => {
                let base = tenant_url(&cfg, &client, &["admin", "organizations"])?;
                let mut parsed =
                    reqwest::Url::parse(&base).map_err(|e| CliError::usage(e.to_string()))?;
                if let Some(q) = q {
                    parsed.query_pairs_mut().append_pair("q", q.trim());
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base
                };
                exec_json(&client, Method::GET, &final_url, None, dry_run, compact).await
            }
            OrgCommand::Get { org } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            OrgCommand::Create { input } => {
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            OrgCommand::Update { org, input } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let body = read_json_input(&input)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o])?;
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
            OrgCommand::Delete { org, yes } => {
                if !dry_run {
                    require_yes(yes, "delete organization")?;
                }
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            OrgCommand::Members {
                org,
                q,
                limit,
                offset,
            } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let base = tenant_url(&cfg, &client, &["admin", "organizations", o, "members"])?;
                let mut parsed =
                    reqwest::Url::parse(&base).map_err(|e| CliError::usage(e.to_string()))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(q) = q {
                        qp.append_pair("q", q.trim());
                    }
                    if let Some(l) = limit {
                        qp.append_pair("limit", &l.to_string());
                    }
                    if let Some(off) = offset {
                        qp.append_pair("offset", &off.to_string());
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base
                };
                exec_json(&client, Method::GET, &final_url, None, dry_run, compact).await
            }
            OrgCommand::AddMember {
                org,
                user_id,
                roles,
            } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let body = json!({ "user_id": uid, "roles": roles });
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "members"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            OrgCommand::RemoveMember { org, user_id, yes } => {
                if !dry_run {
                    require_yes(yes, "remove organization member")?;
                }
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let uid = validate_uuid("user_id", &user_id).map_err(CliError::usage)?;
                let url = tenant_url(
                    &cfg,
                    &client,
                    &["admin", "organizations", o, "members", &uid],
                )?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            OrgCommand::Idps { org } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "idps"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            OrgCommand::BindIdp {
                org,
                idp_id,
                auto_redirect,
            } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let iid = validate_uuid("idp_id", &idp_id).map_err(CliError::usage)?;
                let body = json!({ "idp_id": iid, "auto_redirect": auto_redirect });
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "idps"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            OrgCommand::UnbindIdp { org, idp_id, yes } => {
                if !dry_run {
                    require_yes(yes, "unbind organization IdP")?;
                }
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let iid = validate_uuid("idp_id", &idp_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "idps", &iid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            OrgCommand::Invitations { org } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "invitations"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            OrgCommand::Invite {
                org,
                email,
                roles,
                ttl_secs,
                send_email,
            } => {
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let mut body = json!({
                    "email": email.trim(),
                    "roles": roles,
                    "send_email": send_email,
                });
                if let Some(ttl) = ttl_secs {
                    body["ttl_secs"] = json!(ttl);
                }
                let url = tenant_url(&cfg, &client, &["admin", "organizations", o, "invitations"])?;
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            OrgCommand::RevokeInvitation {
                org,
                invitation_id,
                yes,
            } => {
                if !dry_run {
                    require_yes(yes, "revoke organization invitation")?;
                }
                let o = validate_slug("org", &org).map_err(CliError::usage)?;
                let iid =
                    validate_uuid("invitation_id", &invitation_id).map_err(CliError::usage)?;
                let url = tenant_url(
                    &cfg,
                    &client,
                    &["admin", "organizations", o, "invitations", &iid],
                )?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
        },
        Command::Role { command } => match command {
            RoleCommand::List => {
                let url = tenant_url(&cfg, &client, &["admin", "roles"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            RoleCommand::Get { role_id } => {
                let rid = validate_uuid("role_id", &role_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "roles", &rid])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            RoleCommand::Create {
                name,
                display_name,
                description,
                client_id,
            } => {
                let url = tenant_url(&cfg, &client, &["admin", "roles"])?;
                let body = json!({
                    "name": name,
                    "display_name": display_name,
                    "description": description,
                    "client_id": client_id,
                });
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            RoleCommand::Update {
                role_id,
                display_name,
                description,
            } => {
                let rid = validate_uuid("role_id", &role_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "roles", &rid])?;
                let body = json!({
                    "display_name": display_name,
                    "description": description,
                });
                exec_json(&client, Method::PATCH, &url, Some(&body), dry_run, compact).await
            }
            RoleCommand::Delete { role_id, yes } => {
                if !dry_run {
                    require_yes(yes, "delete role")?;
                }
                let rid = validate_uuid("role_id", &role_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "roles", &rid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
            }
            RoleCommand::Permissions { role_id } => {
                let rid = validate_uuid("role_id", &role_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "roles", &rid, "permissions"])?;
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            RoleCommand::SetPermissions {
                role_id,
                permission_ids,
            } => {
                let rid = validate_uuid("role_id", &role_id).map_err(CliError::usage)?;
                let mut valid_ids = Vec::with_capacity(permission_ids.len());
                for p in &permission_ids {
                    valid_ids.push(validate_uuid("permission_id", p).map_err(CliError::usage)?);
                }
                let url = tenant_url(&cfg, &client, &["admin", "roles", &rid, "permissions"])?;
                let body = json!({ "permission_ids": valid_ids });
                exec_json(&client, Method::PUT, &url, Some(&body), dry_run, compact).await
            }
        },
        Command::Permission { command } => match command {
            PermissionCommand::List { resource_id } => {
                let base_url = tenant_url(&cfg, &client, &["admin", "permissions"])?;
                let url = if let Some(rid) = resource_id {
                    let valid = validate_uuid("resource_id", &rid).map_err(CliError::usage)?;
                    format!("{base_url}?resource_id={valid}")
                } else {
                    base_url
                };
                exec_json(&client, Method::GET, &url, None, dry_run, compact).await
            }
            PermissionCommand::Create {
                name,
                description,
                resource_id,
            } => {
                let rid = resource_id
                    .as_deref()
                    .map(|r| validate_uuid("resource_id", r).map_err(CliError::usage))
                    .transpose()?;
                let url = tenant_url(&cfg, &client, &["admin", "permissions"])?;
                let body = json!({
                    "name": name,
                    "description": description,
                    "resource_id": rid,
                });
                exec_json(&client, Method::POST, &url, Some(&body), dry_run, compact).await
            }
            PermissionCommand::Delete { permission_id, yes } => {
                if !dry_run {
                    require_yes(yes, "delete permission")?;
                }
                let pid =
                    validate_uuid("permission_id", &permission_id).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "permissions", &pid])?;
                exec_json(&client, Method::DELETE, &url, None, dry_run, compact).await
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
            IdpCommand::StartDryRun { slug } => {
                let s = validate_slug("idp_slug", &slug).map_err(CliError::usage)?;
                let url = tenant_url(&cfg, &client, &["admin", "idps", s, "dry-run"])?;
                exec_json(&client, Method::POST, &url, None, dry_run, compact).await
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
