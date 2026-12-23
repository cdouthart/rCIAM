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

use crate::client::{ForwardedAuth, RciamClient, validate_client_id, validate_slug, validate_uuid};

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

    fn require_client_id(args: Option<&JsonObject>, key: &str) -> Result<String, String> {
        let raw = Self::require_string(args, key)?;
        validate_client_id(key, &raw).map(str::to_owned)
    }

    fn optional_u64(args: Option<&JsonObject>, key: &str) -> Result<Option<u64>, String> {
        let Some(val) = args.and_then(|m| m.get(key)) else {
            return Ok(None);
        };
        if val.is_null() {
            return Ok(None);
        }
        val.as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid parameter '{key}': expected a non-negative integer"))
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
                "get_global_settings",
                "Fetch instance-wide server settings including the effective server base URL (requires rciam:admin:global).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_tenant_settings",
                "Fetch tenant OAuth, token exchange, CIMD, DPoP, DCR, and client secret rotation settings.",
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
                "get_client_assignments",
                "Get optional local user and group assignments restricting login to a client.",
                json!({
                    "type": "object",
                    "required": ["client_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "client_id": { "type": "string", "description": "OAuth/OIDC client identifier" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "get_client_secret_rotation",
                "Get client_secret rotation policy, schedule, and webhook status for a client (secrets are never returned).",
                json!({
                    "type": "object",
                    "required": ["client_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "client_id": { "type": "string", "description": "OAuth/OIDC client identifier" }
                    }
                }),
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
                "List users in a tenant (supports optional limit and offset pagination).",
                json!({
                    "type": "object",
                    "properties": {
                        "tenant_slug": {
                            "type": "string",
                            "description": "Target tenant slug (defaults to MCP_TENANT when configured)"
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 200,
                            "description": "Maximum users to return (server caps at 200)"
                        },
                        "offset": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Pagination offset"
                        }
                    }
                }),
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
                "List active sessions in a tenant (transient federated sessions have a nil user_id and set upstream_idp_slug).",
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
                "List tenant-scoped token contracts configured for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_global_contracts",
                "List global token contracts across tenants (requires rciam:admin:global).",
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
                    "set_client_assignments",
                    "Replace optional local user and group assignments restricting login to a client (empty arrays clear all restrictions).",
                    json!({
                        "type": "object",
                        "required": ["client_id", "payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "client_id": { "type": "string", "description": "OAuth/OIDC client identifier" },
                            "payload": {
                                "type": "object",
                                "description": "ClientAssignmentsDto JSON body (optional user_ids and group_ids arrays of UUID strings; empty arrays clear all restrictions)",
                                "properties": {
                                    "user_ids": { "type": "array", "items": { "type": "string" } },
                                    "group_ids": { "type": "array", "items": { "type": "string" } }
                                }
                            }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_client_secret_rotation",
                    "Update a client's client_secret rotation policy, admin email, and/or webhook configuration.",
                    json!({
                        "type": "object",
                        "required": ["client_id", "payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "client_id": { "type": "string", "description": "OAuth/OIDC client identifier" },
                            "payload": {
                                "type": "object",
                                "description": "UpdateClientSecretRotationRequest JSON body (optional tri-state policy, admin_email, webhook_url, webhook_secret; null clears, omit keeps current)"
                            }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "delete_client_secret_webhook",
                    "Unregister a client's client_secret rotation webhook.",
                    json!({
                        "type": "object",
                        "required": ["client_id"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "client_id": { "type": "string", "description": "OAuth/OIDC client identifier" }
                        }
                    }),
                    Self::write_annotations(true, true),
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
                    "upsert_global_contract",
                    "Create or update a global token contract (requires rciam:admin:global).",
                    json!({
                        "type": "object",
                        "required": ["slug", "payload"],
                        "properties": {
                            "tenant_slug": { "type": "string" },
                            "slug": { "type": "string", "description": "Global token contract slug" },
                            "payload": { "type": "object", "description": "UpsertTokenContractRequest JSON body" }
                        }
                    }),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_tenant_settings",
                    "Replace tenant settings (token exchange, CIMD, DPoP, DCR, TTLs, client secret rotation). Pass the TenantSettings object (the 'settings' field returned by get_tenant_settings).",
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
            "get_global_settings" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "settings"])?;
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
            "get_client_assignments" => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients", &client_id, "assignments"])?;
                self.client.get_json(&url, auth).await
            }
            "get_client_secret_rotation" => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "clients", &client_id, "secret-rotation"],
                )?;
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
                let mut query = Vec::new();
                if let Some(limit) = Self::optional_u64(args, "limit")? {
                    query.push(("limit", limit.to_string()));
                }
                if let Some(offset) = Self::optional_u64(args, "offset")? {
                    query.push(("offset", offset.to_string()));
                }
                let url = self.client.build_tenant_url_with_query(
                    &tenant,
                    &["admin", "users"],
                    &query,
                )?;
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
            "list_global_contracts" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "global-contracts"])?;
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
            "set_client_assignments" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients", &client_id, "assignments"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "update_client_secret_rotation" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "clients", &client_id, "secret-rotation"],
                )?;
                self.client.put_json(&url, auth, &payload).await
            }
            "delete_client_secret_webhook" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "clients", &client_id, "secret-rotation", "webhook"],
                )?;
                self.client.delete_json(&url, auth).await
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
            "upsert_global_contract" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "global-contracts", &slug])?;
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
        for name in [
            "list_clients",
            "get_global_settings",
            "get_client_assignments",
            "get_client_secret_rotation",
            "list_global_contracts",
            "test_contract",
        ] {
            assert!(tools.iter().any(|t| t.name == name), "missing tool {name}");
        }
        for name in [
            "upsert_client",
            "update_global_settings",
            "set_client_assignments",
            "update_client_secret_rotation",
            "delete_client_secret_webhook",
            "upsert_global_contract",
            "revoke_session",
            "rotate_client_secret",
        ] {
            assert!(
                !tools.iter().any(|t| t.name == name),
                "unexpected tool {name}"
            );
        }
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
        for (name, destructive, idempotent) in [
            ("set_client_assignments", false, true),
            ("update_client_secret_rotation", false, true),
            ("delete_client_secret_webhook", true, true),
            ("upsert_global_contract", false, true),
            ("revoke_session", true, true),
        ] {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let ann = tool.annotations.as_ref().unwrap();
            assert_eq!(ann.read_only_hint, Some(false), "{name} read_only_hint");
            assert_eq!(
                ann.destructive_hint,
                Some(destructive),
                "{name} destructive_hint"
            );
            assert_eq!(
                ann.idempotent_hint,
                Some(idempotent),
                "{name} idempotent_hint"
            );
        }
        assert!(!tools.iter().any(|t| t.name == "rotate_client_secret"));
        assert!(!tools.iter().any(|t| t.name == "update_global_settings"));
    }

    #[tokio::test]
    async fn read_only_mode_rejects_write_dispatch() {
        let server = test_server(Some("dev"), false);
        for tool in [
            "upsert_client",
            "set_client_assignments",
            "update_client_secret_rotation",
            "delete_client_secret_webhook",
            "upsert_global_contract",
        ] {
            let err = server
                .dispatch_tool(tool, None, &ForwardedAuth::default())
                .await
                .unwrap_err();
            assert!(err.contains("read-only mode"), "tool {tool}: {err}");
        }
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

        let err = server
            .dispatch_tool(
                "upsert_global_contract",
                Some(&contract_args),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap_err();
        assert!(err.contains("invalid slug"));

        for bad_client_id in ["../keys/rotate#", "a/b", ".."] {
            let mut client_args = JsonObject::new();
            client_args.insert("client_id".into(), json!(bad_client_id));
            client_args.insert("payload".into(), json!({}));
            for tool in [
                "get_client_assignments",
                "set_client_assignments",
                "get_client_secret_rotation",
                "update_client_secret_rotation",
                "delete_client_secret_webhook",
            ] {
                let err = server
                    .dispatch_tool(tool, Some(&client_args), &ForwardedAuth::default())
                    .await
                    .unwrap_err();
                assert!(
                    err.contains("invalid client_id"),
                    "tool {tool} client_id {bad_client_id}: {err}"
                );
            }
        }

        for (key, bad_val) in [("limit", json!("25")), ("offset", json!(-1))] {
            let mut list_args = JsonObject::new();
            list_args.insert(key.into(), bad_val);
            let err = server
                .dispatch_tool("list_users", Some(&list_args), &ForwardedAuth::default())
                .await
                .unwrap_err();
            assert!(err.contains("non-negative integer"), "{key}: {err}");
        }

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

    #[tokio::test]
    async fn updated_tools_send_expected_http_requests() {
        use axum::extract::{Request, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::any;
        use axum::{Json, Router};
        use tokio::sync::Mutex;

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Captured {
            method: String,
            path_and_query: String,
            auth: Option<String>,
            body: Option<Value>,
        }

        let captured: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .fallback(any(
                |State(log): State<Arc<Mutex<Vec<Captured>>>>, req: Request| async move {
                    let method = req.method().to_string();
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
                    let auth = req
                        .headers()
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let bytes = axum::body::to_bytes(req.into_body(), 65_536).await.unwrap();
                    let body = if bytes.is_empty() {
                        None
                    } else {
                        Some(serde_json::from_slice(&bytes).unwrap())
                    };
                    log.lock().await.push(Captured {
                        method: method.clone(),
                        path_and_query,
                        auth,
                        body,
                    });
                    if method == "DELETE" {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
                    }
                },
            ))
            .with_state(captured.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RciamClient::new(format!("http://{addr}"), None).unwrap();
        let server = RciamMcpServer::new(client, Some("dev".into()), true);
        let auth = ForwardedAuth {
            authorization: Some("Bearer test-token".into()),
        };

        let make_args = |val: Value| match val {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        };

        let assignments_body = json!({
            "user_ids": ["00000000-0000-0000-0000-000000000001"],
            "group_ids": []
        });
        let rotation_body = json!({ "policy": "90d", "admin_email": "ops@example.com" });
        let contract_body = json!({ "display_name": "Base Claims", "claims": [] });

        server
            .dispatch_tool(
                "list_users",
                Some(&make_args(json!({ "limit": 25, "offset": 50 }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "get_client_assignments",
                Some(&make_args(json!({ "client_id": "my.app" }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "set_client_assignments",
                Some(&make_args(json!({
                    "client_id": "my.app",
                    "payload": assignments_body.clone()
                }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "get_client_secret_rotation",
                Some(&make_args(json!({ "client_id": "my.app" }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "update_client_secret_rotation",
                Some(&make_args(json!({
                    "client_id": "my.app",
                    "payload": rotation_body.clone()
                }))),
                &auth,
            )
            .await
            .unwrap();
        let del_res = server
            .dispatch_tool(
                "delete_client_secret_webhook",
                Some(&make_args(json!({ "client_id": "my.app" }))),
                &auth,
            )
            .await
            .unwrap();
        assert_eq!(del_res, json!({ "ok": true, "status": 204 }));
        server
            .dispatch_tool("list_global_contracts", None, &auth)
            .await
            .unwrap();
        server
            .dispatch_tool("get_global_settings", None, &auth)
            .await
            .unwrap();
        server
            .dispatch_tool(
                "upsert_global_contract",
                Some(&make_args(json!({
                    "slug": "base-claims",
                    "payload": contract_body.clone()
                }))),
                &auth,
            )
            .await
            .unwrap();

        handle.abort();

        let requests = captured.lock().await;
        let expected = vec![
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/users?limit=25&offset=50".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/clients/my.app/assignments".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "PUT".into(),
                path_and_query: "/t/dev/admin/clients/my.app/assignments".into(),
                auth: Some("Bearer test-token".into()),
                body: Some(assignments_body),
            },
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/clients/my.app/secret-rotation".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "PUT".into(),
                path_and_query: "/t/dev/admin/clients/my.app/secret-rotation".into(),
                auth: Some("Bearer test-token".into()),
                body: Some(rotation_body),
            },
            Captured {
                method: "DELETE".into(),
                path_and_query: "/t/dev/admin/clients/my.app/secret-rotation/webhook".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/global-contracts".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/settings".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "PUT".into(),
                path_and_query: "/t/dev/admin/global-contracts/base-claims".into(),
                auth: Some("Bearer test-token".into()),
                body: Some(contract_body),
            },
        ];
        assert_eq!(*requests, expected);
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
