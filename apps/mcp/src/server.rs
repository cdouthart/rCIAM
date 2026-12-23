use std::borrow::Cow;
use std::sync::Arc;

use axum::http::header::AUTHORIZATION;
use rmcp::ErrorData as McpError;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig, TextContent, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Value, json};

use crate::client::{ForwardedAuth, RciamClient, validate_slug, validate_uuid};

/// MCP server exposing rCIAM management, diagnostic, and discovery operations.
#[derive(Clone)]
pub struct RciamMcpServer {
    client: RciamClient,
    default_tenant: Option<String>,
    allow_writes: bool,
}

impl RciamMcpServer {
    pub fn new(client: RciamClient, default_tenant: Option<String>, allow_writes: bool) -> Self {
        Self {
            client,
            default_tenant,
            allow_writes,
        }
    }

    fn resolve_tenant(&self, args: Option<&JsonObject>) -> Result<String, String> {
        let raw = if let Some(slug) = args
            .and_then(|m| m.get("tenant_slug"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            slug.to_owned()
        } else {
            self.default_tenant.clone().ok_or_else(|| {
                "missing tenant_slug parameter (and no default MCP_TENANT configured)".to_owned()
            })?
        };
        validate_slug("tenant_slug", &raw).map(str::to_owned)
    }

    fn require_string(args: Option<&JsonObject>, key: &str) -> Result<String, String> {
        args.and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("missing required string parameter: {key}"))
    }

    fn require_slug(args: Option<&JsonObject>, key: &str) -> Result<String, String> {
        let raw = Self::require_string(args, key)?;
        validate_slug(key, &raw).map(str::to_owned)
    }

    fn require_uuid(args: Option<&JsonObject>, key: &str) -> Result<String, String> {
        let raw = Self::require_string(args, key)?;
        validate_uuid(key, &raw)
    }

    fn require_object(args: Option<&JsonObject>, key: &str) -> Result<Value, String> {
        args.and_then(|m| m.get(key))
            .filter(|v| v.is_object())
            .cloned()
            .ok_or_else(|| format!("missing required JSON object parameter: {key}"))
    }

    fn extract_auth(context: &RequestContext<RoleServer>) -> ForwardedAuth {
        let Some(parts) = context.extensions.get::<axum::http::request::Parts>() else {
            return ForwardedAuth::default();
        };
        let authorization = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        ForwardedAuth { authorization }
    }

    fn json_ok(value: &Value) -> CallToolResult {
        let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        CallToolResult::success(vec![ContentBlock::Text(TextContent::new(text))])
    }

    fn json_err(message: impl Into<String>) -> CallToolResult {
        CallToolResult::error(vec![ContentBlock::Text(TextContent::new(message.into()))])
    }

    fn read_annotations() -> ToolAnnotations {
        let mut ann = ToolAnnotations::default();
        ann.read_only_hint = Some(true);
        ann.destructive_hint = Some(false);
        ann.idempotent_hint = Some(true);
        ann.open_world_hint = Some(false);
        ann
    }

    fn write_annotations(destructive: bool, idempotent: bool) -> ToolAnnotations {
        let mut ann = ToolAnnotations::default();
        ann.read_only_hint = Some(false);
        ann.destructive_hint = Some(destructive);
        ann.idempotent_hint = Some(idempotent);
        ann.open_world_hint = Some(false);
        ann
    }

    fn make_tool(
        name: &'static str,
        description: &'static str,
        schema: Value,
        annotations: ToolAnnotations,
    ) -> Tool {
        let obj = match schema {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        };
        let mut tool = Tool::new(
            Cow::Borrowed(name),
            Cow::Borrowed(description),
            Arc::new(obj),
        );
        tool.annotations = Some(annotations);
        tool
    }

    fn tenant_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "tenant_slug": {
                    "type": "string",
                    "description": "Target tenant slug (defaults to MCP_TENANT when configured)"
                }
            }
        })
    }

    fn build_tools(&self) -> Vec<Tool> {
        let ro = Self::read_annotations();
        let mut tools = vec![
            Self::make_tool(
                "get_discovery",
                "Fetch OIDC Discovery / OAuth 2.0 Authorization Server metadata for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_protected_resource_metadata",
                "Fetch RFC 9728 OAuth 2.0 Protected Resource Metadata for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_tenants",
                "List tenants visible to the caller's bearer token (requires rciam:admin:global).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_tenant_settings",
                "Fetch tenant OAuth, token exchange, CIMD, DPoP, and DCR settings.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_effective_scopes",
                "List effective OAuth/OIDC scopes available in a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_clients",
                "List registered OAuth/OIDC clients for a tenant (secrets are never returned).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_resources",
                "List RFC 8707 protected resource indicators registered for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_users",
                "List users in a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_user",
                "Get a single user by UUID in a tenant.",
                json!({
                    "type": "object",
                    "required": ["user_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "user_id": { "type": "string", "description": "User UUID" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_groups",
                "List groups in a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_sessions",
                "List active sessions in a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_idps",
                "List external OIDC/SAML identity providers configured for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "discover_oidc_idp",
                "Fetch and inspect discovery metadata for an external OIDC issuer URL.",
                json!({
                    "type": "object",
                    "required": ["issuer_url"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "issuer_url": { "type": "string", "description": "External OIDC issuer URL" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_keys",
                "List public signing and encryption key metadata (kid, algorithm, status) for a tenant. Private key material is never exposed.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_contracts",
                "List token contracts configured for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "test_contract",
                "Dry-run a token contract against sample claims to inspect resulting JWT claims.",
                json!({
                    "type": "object",
                    "required": ["slug", "payload"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "slug": { "type": "string", "description": "Token contract slug" },
                        "payload": { "type": "object", "description": "TestTokenContractRequest JSON body" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_auth_flows",
                "List server-side authentication flows for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_auth_flow",
                "Get a single authentication flow definition by slug.",
                json!({
                    "type": "object",
                    "required": ["slug"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "slug": { "type": "string", "description": "Auth flow slug" }
                    }
                }),
                ro,
            ),
        ];

        if self.allow_writes {
            tools.extend([
                Self::make_tool(
                    "upsert_client",
                    "Create or update an OAuth/OIDC client in a tenant.",
                    json!({
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "payload": { "type": "object", "description": "UpsertClientRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "upsert_resource",
                    "Create or update an RFC 8707 protected resource indicator in a tenant.",
                    json!({
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "payload": { "type": "object", "description": "UpsertResourceRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "upsert_group",
                    "Create or update a group in a tenant.",
                    json!({
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "payload": { "type": "object", "description": "UpsertGroupRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "revoke_session",
                    "Revoke an active user session by UUID.",
                    json!({
                        "type": "object",
                        "required": ["session_id"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "session_id": { "type": "string", "description": "Session UUID" }
                        }
                    }),
                    Self::write_annotations(true, true),
                ),
                Self::make_tool(
                    "extend_session",
                    "Extend an active user session's expiry.",
                    json!({
                        "type": "object",
                        "required": ["session_id", "payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "session_id": { "type": "string", "description": "Session UUID" },
                            "payload": { "type": "object", "description": "ExtendSessionRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, false),
                ),
                Self::make_tool(
                    "upsert_contract",
                    "Create or update a token contract in a tenant.",
                    json!({
                        "type": "object",
                        "required": ["slug", "payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "slug": { "type": "string", "description": "Token contract slug" },
                            "payload": { "type": "object", "description": "UpsertTokenContractRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_tenant_settings",
                    "Replace tenant settings (token exchange, CIMD, DPoP, DCR, TTLs).",
                    json!({
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "payload": { "type": "object", "description": "TenantSettings JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
            ]);
        }

        tools
    }

    async fn dispatch_tool(
        &self,
        name: &str,
        args: Option<&JsonObject>,
        auth: &ForwardedAuth,
    ) -> Result<Value, String> {
        match name {
            "get_discovery" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &[".well-known", "openid-configuration"])?;
                self.client.get_json(&url, auth).await
            }
            "get_protected_resource_metadata" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &[".well-known", "oauth-protected-resource"])?;
                self.client.get_json(&url, auth).await
            }
            "list_tenants" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "tenants"])?;
                self.client.get_json(&url, auth).await
            }
            "get_tenant_settings" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "tenant", "settings"])?;
                self.client.get_json(&url, auth).await
            }
            "list_effective_scopes" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "scopes"])?;
                self.client.get_json(&url, auth).await
            }
            "list_clients" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients"])?;
                self.client.get_json(&url, auth).await
            }
            "list_resources" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "resources"])?;
                self.client.get_json(&url, auth).await
            }
            "list_users" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self.client.build_tenant_url(&tenant, &["admin", "users"])?;
                self.client.get_json(&url, auth).await
            }
            "get_user" => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id])?;
                self.client.get_json(&url, auth).await
            }
            "list_groups" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups"])?;
                self.client.get_json(&url, auth).await
            }
            "list_sessions" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "sessions"])?;
                self.client.get_json(&url, auth).await
            }
            "list_idps" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self.client.build_tenant_url(&tenant, &["admin", "idps"])?;
                self.client.get_json(&url, auth).await
            }
            "discover_oidc_idp" => {
                let tenant = self.resolve_tenant(args)?;
                let issuer_url = Self::require_string(args, "issuer_url")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "idps", "oidc", "discover"])?;
                self.client
                    .post_json(&url, auth, &json!({ "issuer_url": issuer_url }))
                    .await
            }
            "list_keys" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self.client.build_tenant_url(&tenant, &["admin", "keys"])?;
                self.client.get_json(&url, auth).await
            }
            "list_contracts" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "contracts"])?;
                self.client.get_json(&url, auth).await
            }
            "test_contract" => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "contracts", &slug, "test"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "list_auth_flows" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "auth-flows"])?;
                self.client.get_json(&url, auth).await
            }
            "get_auth_flow" => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "auth-flows", &slug])?;
                self.client.get_json(&url, auth).await
            }
            // Write tools (only enabled with --allow-writes / MCP_ALLOW_WRITES=true)
            "upsert_client" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "upsert_resource" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "resources"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "upsert_group" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "revoke_session" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let session_id = Self::require_uuid(args, "session_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "sessions", &session_id])?;
                self.client.delete_json(&url, auth).await
            }
            "extend_session" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let session_id = Self::require_uuid(args, "session_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "sessions", &session_id, "extend"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "upsert_contract" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "contracts", &slug])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "update_tenant_settings" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "tenant", "settings"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            other if !self.allow_writes => Err(format!(
                "tool '{other}' is unknown or disabled in read-only mode (pass --allow-writes to enable mutations)"
            )),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    async fn resolve_resource_url(&self, uri: &str) -> Result<String, McpError> {
        let rest = uri
            .strip_prefix("rciam://")
            .ok_or_else(|| McpError::invalid_params("URI must start with rciam://", None))?;
        let (raw_tenant, resource) = rest.split_once('/').ok_or_else(|| {
            McpError::invalid_params("expected rciam://{tenant}/{resource}", None)
        })?;
        let tenant = validate_slug("tenant_slug", raw_tenant)
            .map_err(|e| McpError::invalid_params(e, None))?;
        let segments: &[&str] = match resource {
            "discovery" => &[".well-known", "openid-configuration"],
            "settings" => &["admin", "tenant", "settings"],
            "scopes" => &["admin", "scopes"],
            other => {
                return Err(McpError::resource_not_found(
                    format!("unknown resource '{other}'"),
                    None,
                ));
            }
        };
        self.client
            .build_tenant_url(tenant, segments)
            .map_err(|e| McpError::invalid_params(e, None))
    }
}

impl ServerHandler for RciamMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut caps = ServerCapabilities::default();
        caps.tools = Some(Default::default());
        caps.resources = Some(Default::default());
        let mut info = ServerConfig::new(caps);
        info.server_info = Implementation::new("rciam-mcp", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(
            "rCIAM MCP server for inspecting and (when --allow-writes is enabled) managing multi-tenant OAuth 2.0 / OIDC configuration."
                .to_owned(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let result = ListToolsResult {
            tools: self.build_tools(),
            ..Default::default()
        };
        Ok(result)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let auth = Self::extract_auth(&context);
        let outcome = self
            .dispatch_tool(&request.name, request.arguments.as_ref(), &auth)
            .await;
        let result = match outcome {
            Ok(val) => Self::json_ok(&val),
            Err(err) => Self::json_err(err),
        };
        Ok(CallToolResponse::Complete(result))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let Some(tenant) = &self.default_tenant else {
            return Ok(ListResourcesResult::default());
        };
        let entries = [
            (
                format!("rciam://{tenant}/discovery"),
                "OIDC Discovery Metadata",
                "OpenID Connect Discovery / OAuth 2.0 AS metadata document",
            ),
            (
                format!("rciam://{tenant}/settings"),
                "Tenant Settings",
                "Tenant OAuth, token exchange, CIMD, DPoP, and DCR policy settings",
            ),
            (
                format!("rciam://{tenant}/scopes"),
                "Effective Scopes",
                "Effective OAuth/OIDC scopes supported by the tenant",
            ),
        ];
        let resources = entries
            .into_iter()
            .map(|(uri, name, desc)| {
                let mut res = Resource::new(uri, name);
                res.description = Some(desc.to_owned());
                res.mime_type = Some("application/json".to_owned());
                res
            })
            .collect();
        Ok(ListResourcesResult {
            resources,
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let url = self.resolve_resource_url(request.uri.as_str()).await?;
        let auth = Self::extract_auth(&context);
        let value = self
            .client
            .get_json(&url, &auth)
            .await
            .map_err(|e| McpError::internal_error(e, None))?;
        let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
            vec![ResourceContents::text(text, request.uri)],
        )))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_server(default_tenant: Option<&str>, allow_writes: bool) -> RciamMcpServer {
        let client = RciamClient::new("http://127.0.0.1:8080".to_owned(), None).unwrap();
        RciamMcpServer::new(client, default_tenant.map(str::to_owned), allow_writes)
    }

    #[test]
    fn read_only_mode_excludes_mutating_tools() {
        let server = test_server(Some("dev"), false);
        let tools = server.build_tools();
        assert!(tools.iter().any(|t| t.name == "list_clients"));
        assert!(tools.iter().any(|t| t.name == "test_contract"));
        assert!(!tools.iter().any(|t| t.name == "upsert_client"));
        assert!(!tools.iter().any(|t| t.name == "revoke_session"));
        assert!(
            tools
                .iter()
                .all(|t| t.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true))
        );
    }

    #[test]
    fn allow_writes_mode_includes_curated_mutating_tools() {
        let server = test_server(Some("dev"), true);
        let tools = server.build_tools();
        let upsert_client = tools.iter().find(|t| t.name == "upsert_client").unwrap();
        assert_eq!(
            upsert_client
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint),
            Some(false)
        );
        let revoke = tools.iter().find(|t| t.name == "revoke_session").unwrap();
        assert_eq!(
            revoke.annotations.as_ref().and_then(|a| a.destructive_hint),
            Some(true)
        );
    }

    #[tokio::test]
    async fn read_only_mode_rejects_write_dispatch() {
        let server = test_server(Some("dev"), false);
        let err = server
            .dispatch_tool("upsert_client", None, &ForwardedAuth::default())
            .await
            .unwrap_err();
        assert!(err.contains("read-only mode"));
    }

    #[tokio::test]
    async fn path_traversal_and_fragment_injection_are_rejected() {
        let server = test_server(Some("dev"), true);

        let mut contract_args = JsonObject::new();
        contract_args.insert("slug".into(), json!("../../keys/rotate#"));
        contract_args.insert("payload".into(), json!({}));
        let err = server
            .dispatch_tool(
                "test_contract",
                Some(&contract_args),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap_err();
        assert!(err.contains("invalid slug"));

        let mut user_args = JsonObject::new();
        user_args.insert("user_id".into(), json!("../../admin/config/export"));
        let err = server
            .dispatch_tool("get_user", Some(&user_args), &ForwardedAuth::default())
            .await
            .unwrap_err();
        assert!(err.contains("expected a valid UUID"));

        let mut session_args = JsonObject::new();
        session_args.insert("session_id".into(), json!("../keys/rotate"));
        let err = server
            .dispatch_tool(
                "revoke_session",
                Some(&session_args),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap_err();
        assert!(err.contains("expected a valid UUID"));

        assert!(
            server
                .resolve_resource_url("rciam://../../admin/config/export/settings")
                .await
                .is_err()
        );
        assert!(
            server
                .resolve_resource_url("rciam://dev#frag/settings")
                .await
                .is_err()
        );
        assert_eq!(
            server
                .resolve_resource_url("rciam://dev/settings")
                .await
                .unwrap(),
            "http://127.0.0.1:8080/t/dev/admin/tenant/settings"
        );
    }

    #[test]
    fn list_tenants_accepts_tenant_slug() {
        let server = test_server(Some("dev"), false);
        let tools = server.build_tools();
        let lt = tools.iter().find(|t| t.name == "list_tenants").unwrap();
        assert!(
            lt.input_schema
                .get("properties")
                .and_then(|p| p.get("tenant_slug"))
                .is_some()
        );
    }

    #[test]
    fn server_info_enables_tools_and_resources() {
        let server = test_server(Some("dev"), false);
        let info = server.get_info();
        assert_eq!(info.server_info.name, "rciam-mcp");
        assert!(info.capabilities.tools.is_some());
        assert!(info.capabilities.resources.is_some());
    }
}
