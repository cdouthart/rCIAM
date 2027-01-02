use std::borrow::Cow;
use std::sync::Arc;

use axum::http::header::AUTHORIZATION;
use rmcp::ErrorData as McpError;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListResourceTemplatesResult, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    Resource, ResourceContents, ResourceTemplate, ServerCapabilities, ServerConfig, TextContent,
    Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Value, json};

use crate::schemas::{
    AddOrganizationMemberToolInput, AssignClientRolesToolInput, AssignGroupRolesToolInput,
    AssignUserRolesToolInput, BindOrganizationIdpToolInput, CreateOrganizationToolInput,
    CreatePermissionToolInput, CreateRoleToolInput, ExtendSessionToolInput,
    RemoveOrganizationMemberToolInput, SetClientAssignmentsToolInput, SetRolePermissionsToolInput,
    TestContractToolInput, UnbindOrganizationIdpToolInput, UnlockUserToolInput,
    UpdateClientSecretRotationToolInput, UpdateGroupToolInput, UpdateOrganizationToolInput,
    UpdateRoleToolInput, UpdateTenantSettingsToolInput, UpsertClientToolInput,
    UpsertContractToolInput, UpsertGlobalContractToolInput, UpsertGroupToolInput,
    UpsertResourceToolInput, tool_schema,
};
use rciam_client::{ForwardedAuth, RciamClient, validate_client_id, validate_slug, validate_uuid};

/// Top-level `TenantSettings` policy keys permitted through `update_tenant_settings`.
/// `hooks` and `external_apis` are intentionally excluded by `rciam-mcp` safety policy.
const ALLOWED_TENANT_SETTINGS_KEYS: &[&str] = &[
    "access_token_ttl_secs",
    "id_token_ttl_secs",
    "refresh_token_ttl_secs",
    "key_grace_period_secs",
    "default_signing_algorithm",
    "default_encryption_algorithm",
    "require_pkce_for_public_clients",
    "include_groups_in_access_token",
    "include_groups_in_id_token",
    "allowed_grants",
    "supported_scopes",
    "resource_policy",
    "cimd",
    "token_exchange",
    "dpop",
    "par",
    "dcr",
    "self_registration",
    "password_policy",
    "lockout_policy",
    "breached_password_policy",
    "session_policy",
    "client_secret_rotation",
    "branding",
    "default_token_contract",
    "default_auth_flow_slug",
    "attributes",
    "authenticators",
];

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

    fn optional_string(args: Option<&JsonObject>, key: &str) -> Result<Option<String>, String> {
        let Some(val) = args.and_then(|m| m.get(key)) else {
            return Ok(None);
        };
        if val.is_null() {
            return Ok(None);
        }
        val.as_str()
            .map(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            })
            .ok_or_else(|| format!("invalid parameter '{key}': expected a string"))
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
            .map(str::trim)
            .and_then(|h| {
                if let Some((scheme, rest)) = h.split_once(char::is_whitespace)
                    && scheme.eq_ignore_ascii_case("bearer")
                {
                    let tok = rest.trim();
                    (!tok.is_empty()).then(|| format!("Bearer {tok}"))
                } else if !h.is_empty() {
                    Some(h.to_owned())
                } else {
                    None
                }
            });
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

    fn open_world_read_annotations() -> ToolAnnotations {
        let mut ann = Self::read_annotations();
        ann.open_world_hint = Some(true);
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

    fn build_resource_templates() -> Vec<ResourceTemplate> {
        let templates = [
            (
                "rciam://{tenant}/discovery",
                "OIDC Discovery Metadata",
                "OpenID Connect Discovery / OAuth 2.0 AS metadata document for a tenant",
            ),
            (
                "rciam://{tenant}/settings",
                "Tenant Settings",
                "Tenant OAuth, token exchange, CIMD, DPoP, and DCR policy settings",
            ),
            (
                "rciam://{tenant}/scopes",
                "Effective Scopes",
                "Effective OAuth/OIDC scopes supported by a tenant",
            ),
            (
                "rciam://{tenant}/jwks",
                "Tenant JWKS",
                "Public JSON Web Key Set (JWKS) published for a tenant",
            ),
        ];
        templates
            .into_iter()
            .map(|(uri_template, name, desc)| {
                ResourceTemplate::new(uri_template, name)
                    .with_description(desc)
                    .with_mime_type("application/json")
            })
            .collect()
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
                "get_jwks",
                "Fetch the public JSON Web Key Set (JWKS) published for a tenant.",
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
                "List users in a tenant (supports optional limit in 1..=200, offset pagination, and case-insensitive search).",
                json!({
                    "type": "object",
                    "properties": {
                        "tenant_slug": {
                            "type": "string",
                            "description": "Target tenant slug (defaults to MCP_TENANT when configured)"
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                            "description": "Maximum users to return (1..=200)"
                        },
                        "offset": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Pagination offset"
                        },
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive filter on email or display name"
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
                "list_user_authenticators",
                "List metadata-only authenticators (passkeys, security keys, TOTP, email OTP) for a user in a tenant. Never returns secrets, seeds, or key material.",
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
                "list_audit_events",
                "Query tamper-evident hash-chained audit events for a tenant.",
                json!({
                    "type": "object",
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "target_user_id": { "type": "string", "description": "Optional target user UUID filter" },
                        "category": { "type": "string", "description": "Optional audit category filter" },
                        "event_type": { "type": "string", "description": "Optional dotted event type filter (e.g. Authenticator.Revoked)" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                        "before_seq": { "type": "integer", "minimum": 1 }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "verify_audit_chain",
                "Verify the SHA-256 hash chain integrity of persisted audit events for a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_webhooks",
                "List general-purpose event webhook subscriptions configured for a tenant (signing secrets are never returned).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_webhook",
                "Get a single event webhook subscription by UUID (signing secret is never returned).",
                json!({
                    "type": "object",
                    "required": ["webhook_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "webhook_id": { "type": "string", "description": "Webhook subscription UUID" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_webhook_deliveries",
                "List paginated delivery attempts and dead-letter status for an event webhook subscription.",
                json!({
                    "type": "object",
                    "required": ["webhook_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "webhook_id": { "type": "string", "description": "Webhook subscription UUID" },
                        "status": { "type": "string", "enum": ["pending", "delivered", "retrying", "dead_letter"] },
                        "event_type": { "type": "string", "description": "Optional exact event type filter (e.g. User.Created)" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "offset": { "type": "integer", "minimum": 0 }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_webhook_event_types",
                "List available audit event types and wildcard prefixes supported by event webhook subscriptions.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "list_organizations",
                "List B2B organizations configured in a tenant.",
                json!({
                    "type": "object",
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "q": { "type": "string", "description": "Optional search filter matching slug, display name, or verified domain" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "get_organization",
                "Get a B2B organization by UUID or slug.",
                json!({
                    "type": "object",
                    "required": ["org_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "org_id": { "type": "string", "description": "Organization UUID or slug" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_organization_members",
                "List paginated member users and roles assigned to an organization.",
                json!({
                    "type": "object",
                    "required": ["org_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "org_id": { "type": "string", "description": "Organization UUID or slug" },
                        "q": { "type": "string", "description": "Optional email or display name filter" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "offset": { "type": "integer", "minimum": 0 }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_organization_idps",
                "List upstream identity providers bound to an organization (including auto_redirect flag).",
                json!({
                    "type": "object",
                    "required": ["org_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "org_id": { "type": "string", "description": "Organization UUID or slug" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_organization_invitations",
                "List organization invitations and their statuses (raw invitation tokens are never returned).",
                json!({
                    "type": "object",
                    "required": ["org_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "org_id": { "type": "string", "description": "Organization UUID or slug" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_roles",
                "List tenant- and client-scoped RBAC roles in a tenant.",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_role",
                "Get an RBAC role and its attached permissions by UUID.",
                json!({
                    "type": "object",
                    "required": ["role_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "role_id": { "type": "string", "description": "Role UUID" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_permissions",
                "List RBAC permissions in a tenant, optionally filtered by resource UUID.",
                json!({
                    "type": "object",
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "resource_id": { "type": "string", "description": "Optional RFC 8707 resource UUID filter" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_user_roles",
                "List direct RBAC role assignments for a user (including organization-scoped assignments).",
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
                "list_group_roles",
                "List RBAC role assignments for a group.",
                json!({
                    "type": "object",
                    "required": ["group_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "group_id": { "type": "string", "description": "Group UUID" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_client_roles",
                "List RBAC roles assigned to an OAuth client for M2M tokens.",
                json!({
                    "type": "object",
                    "required": ["client_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "client_id": { "type": "string", "description": "OAuth client ID" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "get_user_effective_access",
                "Simulate effective roles, client_roles, and audience-filtered permissions for a user.",
                json!({
                    "type": "object",
                    "required": ["user_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "user_id": { "type": "string", "description": "User UUID" },
                        "client_id": { "type": "string" },
                        "organization": { "type": "string", "description": "Organization slug or UUID" },
                        "resource": { "type": "string", "description": "Comma-separated RFC 8707 resource indicators" },
                        "scope": { "type": "string", "description": "Space- or comma-separated scopes" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "list_user_federated_identities",
                "List persistent external identity provider links associated with a user.",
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
                "get_group_members",
                "List member users currently assigned to a group.",
                json!({
                    "type": "object",
                    "required": ["group_id"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "group_id": { "type": "string", "description": "Group UUID" }
                    }
                }),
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
                "list_user_stores",
                "List pluggable user stores (LDAP, external Postgres) configured for a tenant (secrets redacted).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "get_user_store",
                "Get configuration details for a single tenant user store by slug (secrets redacted).",
                json!({
                    "type": "object",
                    "required": ["slug"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "slug": { "type": "string", "description": "User store slug" }
                    }
                }),
                ro.clone(),
            ),
            Self::make_tool(
                "test_user_store",
                "Test connectivity, bind/authentication, and optional user/group lookup for a configured user store.",
                json!({
                    "type": "object",
                    "required": ["slug"],
                    "properties": {
                        "tenant_slug": { "type": "string" },
                        "slug": { "type": "string", "description": "User store slug" },
                        "identifier": { "type": "string", "description": "Optional username or email to test lookup & group resolution" }
                    }
                }),
                Self::open_world_read_annotations(),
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
                Self::open_world_read_annotations(),
            ),
            Self::make_tool(
                "get_idp_dry_run",
                "Fetch the status and captured diagnostic report for an external IdP dry-run session.",
                json!({
                    "type": "object",
                    "required": ["slug", "dry_run_id"],
                    "properties": {
                        "tenant_slug": {
                            "type": "string",
                            "description": "Target tenant slug (defaults to MCP_TENANT when configured)"
                        },
                        "slug": {
                            "type": "string",
                            "description": "Identity provider slug"
                        },
                        "dry_run_id": {
                            "type": "string",
                            "description": "Dry-run diagnostic session UUID"
                        }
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
                "List global token contracts across tenants (requires rciam:admin).",
                Self::tenant_schema(),
                ro.clone(),
            ),
            Self::make_tool(
                "test_contract",
                "Dry-run a token contract against sample claims to inspect resulting JWT claims.",
                tool_schema::<TestContractToolInput>(),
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
                    "Create or update an OAuth/OIDC client in a tenant (overwriting an existing client's live secret and setting secret_rotation_webhook_secret are excluded by safety policy).",
                    tool_schema::<UpsertClientToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "set_client_assignments",
                    "Replace optional local user and group assignments restricting login to a client (empty arrays clear all restrictions).",
                    tool_schema::<SetClientAssignmentsToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_client_secret_rotation",
                    "Update a client's client_secret rotation policy, admin email, and/or webhook configuration.",
                    tool_schema::<UpdateClientSecretRotationToolInput>(),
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
                    tool_schema::<UpsertResourceToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "upsert_group",
                    "Create or update a group in a tenant.",
                    tool_schema::<UpsertGroupToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_group",
                    "Update an existing tenant group's name and description by UUID.",
                    tool_schema::<UpdateGroupToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "unlock_user",
                    "Unlock a locked user account and reset persisted failed login counters.",
                    tool_schema::<UnlockUserToolInput>(),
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
                    tool_schema::<ExtendSessionToolInput>(),
                    Self::write_annotations(false, false),
                ),
                Self::make_tool(
                    "upsert_contract",
                    "Create or update a token contract in a tenant.",
                    tool_schema::<UpsertContractToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "upsert_global_contract",
                    "Create or update a global token contract (requires rciam:admin:global).",
                    tool_schema::<UpsertGlobalContractToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "update_tenant_settings",
                    "Update tenant policy settings (merges caller-provided top-level policy keys onto existing settings; 'hooks' and 'external_apis' are excluded by safety policy).",
                    tool_schema::<UpdateTenantSettingsToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "create_organization",
                    "Create a B2B organization in a tenant.",
                    tool_schema::<CreateOrganizationToolInput>(),
                    Self::write_annotations(false, false),
                ),
                Self::make_tool(
                    "update_organization",
                    "Update an existing B2B organization's display name, verified domains, branding override, metadata, or enabled state.",
                    tool_schema::<UpdateOrganizationToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "add_organization_member",
                    "Add a local tenant user as a member of an organization with optional org-scoped roles.",
                    tool_schema::<AddOrganizationMemberToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "remove_organization_member",
                    "Remove a user from an organization by UUID.",
                    tool_schema::<RemoveOrganizationMemberToolInput>(),
                    Self::write_annotations(true, true),
                ),
                Self::make_tool(
                    "bind_organization_idp",
                    "Bind an existing tenant upstream Identity Provider to an organization (at most one auto_redirect IdP per org).",
                    tool_schema::<BindOrganizationIdpToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "unbind_organization_idp",
                    "Unbind an upstream Identity Provider from an organization by IdP UUID.",
                    tool_schema::<UnbindOrganizationIdpToolInput>(),
                    Self::write_annotations(true, true),
                ),
                Self::make_tool(
                    "create_role",
                    "Create a tenant- or client-scoped RBAC role.",
                    tool_schema::<CreateRoleToolInput>(),
                    Self::write_annotations(false, false),
                ),
                Self::make_tool(
                    "update_role",
                    "Update mutable metadata (display_name, description) on a non-system RBAC role.",
                    tool_schema::<UpdateRoleToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "create_permission",
                    "Create a tenant-global or RFC 8707 resource-bound RBAC permission.",
                    tool_schema::<CreatePermissionToolInput>(),
                    Self::write_annotations(false, false),
                ),
                Self::make_tool(
                    "set_role_permissions",
                    "Replace the set of permissions attached to a non-system RBAC role.",
                    tool_schema::<SetRolePermissionsToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "assign_user_roles",
                    "Replace direct RBAC role assignments for a user (optionally scoped to an organization).",
                    tool_schema::<AssignUserRolesToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "assign_group_roles",
                    "Replace RBAC role assignments for a group (optionally scoped to an organization).",
                    tool_schema::<AssignGroupRolesToolInput>(),
                    Self::write_annotations(false, true),
                ),
                Self::make_tool(
                    "assign_client_roles",
                    "Replace RBAC roles assigned to an OAuth client for M2M tokens.",
                    tool_schema::<AssignClientRolesToolInput>(),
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
            "get_jwks" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &[".well-known", "jwks.json"])?;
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
                    if !(1..=200).contains(&limit) {
                        return Err(format!(
                            "invalid parameter 'limit': must be between 1 and 200 (got {limit})"
                        ));
                    }
                    query.push(("limit", limit.to_string()));
                }
                if let Some(offset) = Self::optional_u64(args, "offset")? {
                    query.push(("offset", offset.to_string()));
                }
                if let Some(search) = Self::optional_string(args, "search")? {
                    query.push(("search", search));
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
            "list_user_authenticators" => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "authenticators"])?;
                self.client.get_json(&url, auth).await
            }
            "list_audit_events" => {
                let tenant = self.resolve_tenant(args)?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "audit", "events"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid audit events URL: {e}"))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(uid) = args
                        .and_then(|m| m.get("target_user_id"))
                        .and_then(|v| v.as_str())
                    {
                        let uid = uid.trim();
                        if !uid.is_empty() {
                            rciam_client::validate_uuid(uid, "target_user_id")?;
                            qp.append_pair("target_user_id", uid);
                        }
                    }
                    if let Some(cat) = args
                        .and_then(|m| m.get("category"))
                        .and_then(|v| v.as_str())
                    {
                        let cat = cat.trim();
                        if !cat.is_empty() {
                            qp.append_pair("category", cat);
                        }
                    }
                    if let Some(et) = args
                        .and_then(|m| m.get("event_type"))
                        .and_then(|v| v.as_str())
                    {
                        let et = et.trim();
                        if !et.is_empty() {
                            qp.append_pair("event_type", et);
                        }
                    }
                    if let Some(limit) = args.and_then(|m| m.get("limit")).and_then(|v| v.as_u64())
                    {
                        qp.append_pair("limit", &limit.clamp(1, 500).to_string());
                    }
                    if let Some(before_seq) = args
                        .and_then(|m| m.get("before_seq"))
                        .and_then(|v| v.as_i64())
                    {
                        qp.append_pair("before_seq", &before_seq.to_string());
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "verify_audit_chain" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "audit", "verify-chain"])?;
                self.client.get_json(&url, auth).await
            }
            "list_webhooks" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "webhooks"])?;
                self.client.get_json(&url, auth).await
            }
            "get_webhook" => {
                let tenant = self.resolve_tenant(args)?;
                let webhook_id = Self::require_uuid(args, "webhook_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "webhooks", &webhook_id])?;
                self.client.get_json(&url, auth).await
            }
            "list_webhook_deliveries" => {
                let tenant = self.resolve_tenant(args)?;
                let webhook_id = Self::require_uuid(args, "webhook_id")?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "webhooks", &webhook_id, "deliveries"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid webhook deliveries URL: {e}"))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(status) = Self::optional_string(args, "status")? {
                        if !matches!(
                            status.as_str(),
                            "pending" | "delivered" | "retrying" | "dead_letter"
                        ) {
                            return Err(format!(
                                "invalid status '{status}': expected pending, delivered, retrying, or dead_letter"
                            ));
                        }
                        qp.append_pair("status", &status);
                    }
                    if let Some(event_type) = Self::optional_string(args, "event_type")? {
                        qp.append_pair("event_type", &event_type);
                    }
                    if let Some(limit) = Self::optional_u64(args, "limit")? {
                        if !(1..=200).contains(&limit) {
                            return Err("invalid limit: must be between 1 and 200".into());
                        }
                        qp.append_pair("limit", &limit.to_string());
                    }
                    if let Some(offset) = Self::optional_u64(args, "offset")? {
                        qp.append_pair("offset", &offset.to_string());
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "list_webhook_event_types" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "webhooks", "event-types"])?;
                self.client.get_json(&url, auth).await
            }
            "list_organizations" => {
                let tenant = self.resolve_tenant(args)?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid organizations URL: {e}"))?;
                if let Some(q) = Self::optional_string(args, "q")? {
                    parsed.query_pairs_mut().append_pair("q", &q);
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "list_roles" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self.client.build_tenant_url(&tenant, &["admin", "roles"])?;
                self.client.get_json(&url, auth).await
            }
            "get_role" => {
                let tenant = self.resolve_tenant(args)?;
                let role_id = Self::require_uuid(args, "role_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "roles", &role_id])?;
                self.client.get_json(&url, auth).await
            }
            "list_permissions" => {
                let tenant = self.resolve_tenant(args)?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "permissions"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid permissions URL: {e}"))?;
                if let Some(res_id) = Self::optional_string(args, "resource_id")? {
                    let valid = validate_uuid("resource_id", &res_id)
                        .map_err(|e| format!("invalid resource_id: {e}"))?;
                    parsed.query_pairs_mut().append_pair("resource_id", &valid);
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "list_user_roles" => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "roles"])?;
                self.client.get_json(&url, auth).await
            }
            "list_group_roles" => {
                let tenant = self.resolve_tenant(args)?;
                let group_id = Self::require_uuid(args, "group_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups", &group_id, "roles"])?;
                self.client.get_json(&url, auth).await
            }
            "list_client_roles" => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients", &client_id, "roles"])?;
                self.client.get_json(&url, auth).await
            }
            "get_user_effective_access" => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "effective-access"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid effective-access URL: {e}"))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    for key in ["client_id", "organization", "resource", "scope"] {
                        if let Some(val) = Self::optional_string(args, key)? {
                            qp.append_pair(key, &val);
                        }
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "list_user_federated_identities" => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "identities"])?;
                self.client.get_json(&url, auth).await
            }
            "get_organization" => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id])?;
                self.client.get_json(&url, auth).await
            }
            "list_organization_members" => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let base_url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id, "members"])?;
                let mut parsed = reqwest::Url::parse(&base_url)
                    .map_err(|e| format!("invalid organization members URL: {e}"))?;
                {
                    let mut qp = parsed.query_pairs_mut();
                    if let Some(q) = Self::optional_string(args, "q")? {
                        qp.append_pair("q", &q);
                    }
                    if let Some(limit) = Self::optional_u64(args, "limit")? {
                        if !(1..=200).contains(&limit) {
                            return Err("invalid limit: must be between 1 and 200".into());
                        }
                        qp.append_pair("limit", &limit.to_string());
                    }
                    if let Some(offset) = Self::optional_u64(args, "offset")? {
                        qp.append_pair("offset", &offset.to_string());
                    }
                }
                let final_url = if parsed.query().is_some_and(|q| !q.is_empty()) {
                    parsed.to_string()
                } else {
                    base_url
                };
                self.client.get_json(&final_url, auth).await
            }
            "list_organization_idps" => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id, "idps"])?;
                self.client.get_json(&url, auth).await
            }
            "list_organization_invitations" => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "organizations", &org_id, "invitations"],
                )?;
                self.client.get_json(&url, auth).await
            }
            "list_groups" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups"])?;
                self.client.get_json(&url, auth).await
            }
            "get_group_members" => {
                let tenant = self.resolve_tenant(args)?;
                let group_id = Self::require_uuid(args, "group_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups", &group_id, "members"])?;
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
            "list_user_stores" => {
                let tenant = self.resolve_tenant(args)?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "user-stores"])?;
                self.client.get_json(&url, auth).await
            }
            "get_user_store" => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "user-stores", &slug])?;
                self.client.get_json(&url, auth).await
            }
            "test_user_store" => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let identifier = args
                    .and_then(|m| m.get("identifier"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "user-stores", &slug, "test"])?;
                self.client
                    .post_json(&url, auth, &json!({ "identifier": identifier }))
                    .await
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
            "get_idp_dry_run" => {
                let tenant = self.resolve_tenant(args)?;
                let slug = Self::require_slug(args, "slug")?;
                let dry_run_id = Self::require_uuid(args, "dry_run_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "idps", &slug, "dry-run", &dry_run_id])?;
                self.client.get_json(&url, auth).await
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
                let payload_obj = payload
                    .as_object()
                    .ok_or_else(|| "missing required JSON object parameter: payload".to_owned())?;

                if payload_obj.contains_key("secret_rotation_webhook_secret") {
                    return Err(
                        "safety policy violation: 'secret_rotation_webhook_secret' is excluded from rciam-mcp; plaintext webhook signing secrets must not be sent via upsert_client"
                            .to_owned(),
                    );
                }

                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients"])?;

                if payload_obj.get("secret").is_some_and(|v| !v.is_null()) {
                    let raw_id = payload_obj
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            "missing required string field 'id' in upsert_client payload".to_owned()
                        })?;
                    let target_id = validate_client_id("id", raw_id)?;
                    let existing = self.client.get_json(&url, auth).await?;
                    let clients = existing.as_array().ok_or_else(|| {
                        "unexpected response from GET /admin/clients: expected JSON array"
                            .to_owned()
                    })?;
                    if clients
                        .iter()
                        .any(|c| c.get("id").and_then(Value::as_str) == Some(target_id))
                    {
                        return Err(format!(
                            "safety policy violation: overwriting an existing client's live secret ('{target_id}') is excluded from rciam-mcp; omit 'secret' to update non-secret fields, or rotate secrets via the Admin Console / core REST API"
                        ));
                    }
                }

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
                if payload.get("webhook_secret").is_some_and(|v| !v.is_null()) {
                    return Err(
                        "safety policy violation: setting plaintext 'webhook_secret' is excluded from rciam-mcp; omit 'webhook_secret' to keep the existing secret, pass null to clear it, or configure secrets via the Admin Console / core REST API"
                            .to_owned(),
                    );
                }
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
            "update_group" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let group_id = Self::require_uuid(args, "group_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups", &group_id])?;
                self.client.put_json(&url, auth, &payload).await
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
            "unlock_user" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "unlock"])?;
                self.client.post_json(&url, auth, &json!({})).await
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
            "create_organization" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "create_role" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self.client.build_tenant_url(&tenant, &["admin", "roles"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "update_role" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let role_id = Self::require_uuid(args, "role_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "roles", &role_id])?;
                self.client.patch_json(&url, auth, &payload).await
            }
            "create_permission" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "permissions"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "set_role_permissions" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let role_id = Self::require_uuid(args, "role_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "roles", &role_id, "permissions"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "assign_user_roles" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "users", &user_id, "roles"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "assign_group_roles" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let group_id = Self::require_uuid(args, "group_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "groups", &group_id, "roles"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "assign_client_roles" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let client_id = Self::require_client_id(args, "client_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "clients", &client_id, "roles"])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "update_organization" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id])?;
                self.client.put_json(&url, auth, &payload).await
            }
            "add_organization_member" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id, "members"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "remove_organization_member" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let user_id = Self::require_uuid(args, "user_id")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "organizations", &org_id, "members", &user_id],
                )?;
                self.client.delete_json(&url, auth).await
            }
            "bind_organization_idp" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let payload = Self::require_object(args, "payload")?;
                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "organizations", &org_id, "idps"])?;
                self.client.post_json(&url, auth, &payload).await
            }
            "unbind_organization_idp" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let org_id = Self::require_slug(args, "org_id")?;
                let idp_id = Self::require_uuid(args, "idp_id")?;
                let url = self.client.build_tenant_url(
                    &tenant,
                    &["admin", "organizations", &org_id, "idps", &idp_id],
                )?;
                self.client.delete_json(&url, auth).await
            }
            "update_tenant_settings" if self.allow_writes => {
                let tenant = self.resolve_tenant(args)?;
                let payload = Self::require_object(args, "payload")?;
                let payload_obj = payload
                    .as_object()
                    .ok_or_else(|| "missing required JSON object parameter: payload".to_owned())?;

                if payload_obj.contains_key("hooks") || payload_obj.contains_key("external_apis") {
                    return Err(
                        "safety policy violation: 'hooks' and 'external_apis' mutations are excluded from rciam-mcp; manage lifecycle hooks and external APIs via the Admin Console or core REST API"
                            .to_owned(),
                    );
                }
                if payload_obj
                    .get("self_registration")
                    .and_then(|sr| sr.get("captcha"))
                    .and_then(|c| c.get("secret_key"))
                    .is_some_and(|v| !v.is_null())
                {
                    return Err(
                        "safety policy violation: setting plaintext 'self_registration.captcha.secret_key' is excluded from rciam-mcp; omit 'secret_key' to keep the existing secret, pass null to clear it, or configure it via the Admin Console / core REST API"
                            .to_owned(),
                    );
                }
                for key in payload_obj.keys() {
                    if !ALLOWED_TENANT_SETTINGS_KEYS.contains(&key.as_str()) {
                        return Err(format!(
                            "unsupported TenantSettings field '{key}' in update_tenant_settings payload"
                        ));
                    }
                }

                let url = self
                    .client
                    .build_tenant_url(&tenant, &["admin", "tenant", "settings"])?;
                let current = self.client.get_json(&url, auth).await?;
                let mut merged = match current {
                    Value::Object(mut map) => match map.remove("settings") {
                        Some(Value::Object(settings_obj)) => settings_obj,
                        Some(_) => {
                            return Err(
                                "unexpected 'settings' field in GET /admin/tenant/settings response"
                                    .to_owned(),
                            );
                        }
                        None => map,
                    },
                    _ => {
                        return Err(
                            "unexpected response from GET /admin/tenant/settings: expected JSON object"
                                .to_owned(),
                        );
                    }
                };
                for (k, v) in payload_obj {
                    merged.insert(k.clone(), v.clone());
                }
                self.client
                    .put_json(&url, auth, &Value::Object(merged))
                    .await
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
            "jwks" => &[".well-known", "jwks.json"],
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
            (
                format!("rciam://{tenant}/jwks"),
                "Tenant JWKS",
                "Public JSON Web Key Set (JWKS) published for the tenant",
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

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(ListResourceTemplatesResult {
            resource_templates: Self::build_resource_templates(),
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
    fn read_only_mode_excludes_mutating_tools_and_sets_annotations() {
        let server = test_server(Some("dev"), false);
        let tools = server.build_tools();
        for name in [
            "get_discovery",
            "get_protected_resource_metadata",
            "get_jwks",
            "list_clients",
            "get_global_settings",
            "get_client_assignments",
            "get_client_secret_rotation",
            "get_idp_dry_run",
            "get_group_members",
            "list_global_contracts",
            "test_contract",
        ] {
            assert!(tools.iter().any(|t| t.name == name), "missing tool {name}");
        }
        for name in [
            "upsert_client",
            "update_group",
            "update_global_settings",
            "set_client_assignments",
            "update_client_secret_rotation",
            "delete_client_secret_webhook",
            "update_group",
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

        let discover = tools
            .iter()
            .find(|t| t.name == "discover_oidc_idp")
            .unwrap();
        assert_eq!(
            discover
                .annotations
                .as_ref()
                .and_then(|a| a.open_world_hint),
            Some(true),
            "discover_oidc_idp must advertise open_world_hint = true"
        );
    }

    #[test]
    fn allow_writes_mode_includes_curated_mutating_tools_with_typed_schemars_schemas() {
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

        // Verify all 11 write/test tools expose non-opaque typed payload schemas via schemars.
        for (tool_name, expected_payload_field) in [
            ("test_contract", "context"),
            ("upsert_client", "auth_method"),
            ("set_client_assignments", "user_ids"),
            ("update_client_secret_rotation", "policy"),
            ("upsert_resource", "identifier"),
            ("upsert_group", "name"),
            ("update_group", "name"),
            ("extend_session", "extend_by_secs"),
            ("upsert_contract", "claims"),
            ("upsert_global_contract", "claims"),
            ("update_tenant_settings", "access_token_ttl_secs"),
        ] {
            let tool = tools.iter().find(|t| t.name == tool_name).unwrap();
            assert_eq!(
                tool.input_schema.get("type").and_then(Value::as_str),
                Some("object"),
                "{tool_name} root schema type"
            );
            let payload_schema = tool
                .input_schema
                .get("properties")
                .and_then(|p| p.get("payload"))
                .and_then(Value::as_object)
                .unwrap();
            let payload_props = payload_schema.get("properties").and_then(Value::as_object);
            assert!(
                payload_props.is_some(),
                "{tool_name} payload schema must define typed properties"
            );
            let payload_props = payload_props.unwrap();
            assert!(
                payload_props.contains_key(expected_payload_field),
                "{tool_name} payload schema missing expected field '{expected_payload_field}': {payload_props:?}"
            );
        }

        // Verify safety-excluded fields are omitted from advertised write schemas.
        let client_payload_props = tools
            .iter()
            .find(|t| t.name == "upsert_client")
            .unwrap()
            .input_schema["properties"]["payload"]["properties"]
            .as_object()
            .unwrap();
        assert!(!client_payload_props.contains_key("secret_rotation_webhook_secret"));

        let settings_payload_props = tools
            .iter()
            .find(|t| t.name == "update_tenant_settings")
            .unwrap()
            .input_schema["properties"]["payload"]["properties"]
            .as_object()
            .unwrap();
        assert!(!settings_payload_props.contains_key("hooks"));
        assert!(!settings_payload_props.contains_key("external_apis"));
    }

    #[tokio::test]
    async fn read_only_mode_rejects_write_dispatch() {
        let server = test_server(Some("dev"), false);
        for tool in [
            "upsert_client",
            "set_client_assignments",
            "update_client_secret_rotation",
            "delete_client_secret_webhook",
            "update_group",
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
    async fn path_traversal_limit_bounds_and_fragment_injection_are_rejected() {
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

        for out_of_range_limit in [0_u64, 201_u64, 5_000_u64] {
            let mut list_args = JsonObject::new();
            list_args.insert("limit".into(), json!(out_of_range_limit));
            let err = server
                .dispatch_tool("list_users", Some(&list_args), &ForwardedAuth::default())
                .await
                .unwrap_err();
            assert!(
                err.contains("between 1 and 200"),
                "expected 1..=200 error for limit={out_of_range_limit}, got: {err}"
            );
        }

        let mut dry_run_bad_slug = JsonObject::new();
        dry_run_bad_slug.insert("slug".into(), json!("../../keys"));
        dry_run_bad_slug.insert(
            "dry_run_id".into(),
            json!("00000000-0000-0000-0000-000000000001"),
        );
        let err = server
            .dispatch_tool(
                "get_idp_dry_run",
                Some(&dry_run_bad_slug),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap_err();
        assert!(err.contains("invalid slug"));

        let mut dry_run_bad_uuid = JsonObject::new();
        dry_run_bad_uuid.insert("slug".into(), json!("okta"));
        dry_run_bad_uuid.insert("dry_run_id".into(), json!("not-a-uuid"));
        let err = server
            .dispatch_tool(
                "get_idp_dry_run",
                Some(&dry_run_bad_uuid),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap_err();
        assert!(err.contains("expected a valid UUID"));

        let mut user_args = JsonObject::new();
        user_args.insert("user_id".into(), json!("../../admin/config/export"));
        let err = server
            .dispatch_tool("get_user", Some(&user_args), &ForwardedAuth::default())
            .await
            .unwrap_err();
        assert!(err.contains("expected a valid UUID"));

        let mut group_args = JsonObject::new();
        group_args.insert("group_id".into(), json!("not-a-uuid"));
        group_args.insert("payload".into(), json!({ "name": "eng" }));
        for tool in ["get_group_members", "update_group"] {
            let err = server
                .dispatch_tool(tool, Some(&group_args), &ForwardedAuth::default())
                .await
                .unwrap_err();
            assert!(err.contains("expected a valid UUID"), "tool {tool}: {err}");
        }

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
        assert_eq!(
            server
                .resolve_resource_url("rciam://dev/jwks")
                .await
                .unwrap(),
            "http://127.0.0.1:8080/t/dev/.well-known/jwks.json"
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
        let rotation_body = json!({ "policy": "90_days", "admin_email": "ops@example.com" });
        let contract_body = json!({ "display_name": "Base Claims", "claims": [] });
        let group_body = json!({ "name": "platform-eng", "description": "Platform team" });
        let group_id = "00000000-0000-0000-0000-000000000099";
        let dry_run_id = "00000000-0000-0000-0000-000000000042";

        server.dispatch_tool("get_jwks", None, &auth).await.unwrap();
        server
            .dispatch_tool(
                "get_idp_dry_run",
                Some(&make_args(json!({
                    "slug": "okta-prod",
                    "dry_run_id": dry_run_id
                }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "list_users",
                Some(&make_args(
                    json!({ "limit": 25, "offset": 50, "search": "alice smith" }),
                )),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "get_group_members",
                Some(&make_args(json!({ "group_id": group_id }))),
                &auth,
            )
            .await
            .unwrap();
        server
            .dispatch_tool(
                "update_group",
                Some(&make_args(json!({
                    "group_id": group_id,
                    "payload": group_body.clone()
                }))),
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
                path_and_query: "/t/dev/.well-known/jwks.json".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: format!("/t/dev/admin/idps/okta-prod/dry-run/{dry_run_id}"),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: "/t/dev/admin/users?limit=25&offset=50&search=alice+smith".into(),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "GET".into(),
                path_and_query: format!("/t/dev/admin/groups/{group_id}/members"),
                auth: Some("Bearer test-token".into()),
                body: None,
            },
            Captured {
                method: "PUT".into(),
                path_and_query: format!("/t/dev/admin/groups/{group_id}"),
                auth: Some("Bearer test-token".into()),
                body: Some(group_body),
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

    #[tokio::test]
    async fn update_tenant_settings_blocks_hooks_and_external_apis_and_merges_partial_updates() {
        use axum::extract::{Request, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use axum::{Json, Router};
        use tokio::sync::Mutex;

        let make_args = |val: Value| match val {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        };

        let server_no_http = test_server(Some("dev"), true);
        for forbidden in [
            json!({ "payload": { "hooks": { "pre_auth": "console.log(1)" } } }),
            json!({ "payload": { "external_apis": [{ "name": "crm", "base_url": "https://crm.example" }] } }),
        ] {
            let err = server_no_http
                .dispatch_tool(
                    "update_tenant_settings",
                    Some(&make_args(forbidden)),
                    &ForwardedAuth::default(),
                )
                .await
                .unwrap_err();
            assert!(
                err.contains("safety policy"),
                "expected safety policy error, got: {err}"
            );
        }

        let initial_settings = json!({
            "access_token_ttl_secs": 900,
            "id_token_ttl_secs": 900,
            "refresh_token_ttl_secs": 2_592_000,
            "require_pkce_for_public_clients": true,
            "allowed_grants": ["authorization_code", "refresh_token"],
            "branding": {
                "display_name": "Acme Identity",
                "primary_color": "#112233"
            },
            "hooks": {
                "pre_token_issue": "ctx.access_token_claims.keep = true;"
            },
            "external_apis": [
                { "name": "crm", "base_url": "https://crm.example.com" }
            ]
        });

        let put_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let settings_for_get = initial_settings.clone();
        let app = Router::new()
            .route(
                "/t/dev/admin/tenant/settings",
                get(move || {
                    let s = settings_for_get.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": "00000000-0000-0000-0000-000000000001",
                                "slug": "dev",
                                "display_name": "Dev Tenant",
                                "issuer": "http://127.0.0.1:8080/t/dev",
                                "enabled": true,
                                "settings": s
                            })),
                        )
                    }
                })
                .put(
                    |State(puts): State<Arc<Mutex<Vec<Value>>>>, req: Request| async move {
                        let bytes = axum::body::to_bytes(req.into_body(), 65_536).await.unwrap();
                        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
                        puts.lock().await.push(parsed.clone());
                        (StatusCode::OK, Json(parsed)).into_response()
                    },
                ),
            )
            .with_state(put_bodies.clone());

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

        server
            .dispatch_tool(
                "update_tenant_settings",
                Some(&make_args(json!({
                    "payload": {
                        "access_token_ttl_secs": 1800
                    }
                }))),
                &auth,
            )
            .await
            .unwrap();

        handle.abort();

        let puts = put_bodies.lock().await;
        assert_eq!(puts.len(), 1);
        let sent = &puts[0];
        assert_eq!(sent["access_token_ttl_secs"], 1800);
        assert_eq!(sent["id_token_ttl_secs"], 900);
        assert_eq!(sent["branding"]["primary_color"], "#112233");
        assert_eq!(
            sent["hooks"]["pre_token_issue"],
            "ctx.access_token_claims.keep = true;"
        );
        assert_eq!(sent["external_apis"][0]["name"], "crm");
    }

    #[tokio::test]
    async fn upsert_client_enforces_secret_overwrite_and_webhook_secret_guards() {
        use axum::extract::{Request, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use axum::{Json, Router};
        use tokio::sync::Mutex;

        let make_args = |val: Value| match val {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        };

        let posted: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/t/dev/admin/clients",
                get(|| async {
                    Json(json!([
                        {
                            "id": "existing-confidential",
                            "name": "Existing Confidential App",
                            "kind": "confidential",
                            "auth_method": "client_secret_basic"
                        }
                    ]))
                })
                .post(
                    |State(log): State<Arc<Mutex<Vec<Value>>>>, req: Request| async move {
                        let bytes = axum::body::to_bytes(req.into_body(), 65_536).await.unwrap();
                        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
                        log.lock().await.push(parsed);
                        StatusCode::CREATED.into_response()
                    },
                ),
            )
            .with_state(posted.clone());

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

        // 1. Plaintext webhook signing secret is always rejected.
        let err_webhook_secret = server
            .dispatch_tool(
                "upsert_client",
                Some(&make_args(json!({
                    "payload": {
                        "id": "new-client",
                        "name": "New Client",
                        "kind": "confidential",
                        "auth_method": "client_secret_basic",
                        "secret_rotation_webhook_secret": "plaintext-hmac-secret"
                    }
                }))),
                &auth,
            )
            .await
            .unwrap_err();
        assert!(err_webhook_secret.contains("secret_rotation_webhook_secret"));

        // 2. Overwriting an existing client's live `secret` is rejected.
        let err_overwrite = server
            .dispatch_tool(
                "upsert_client",
                Some(&make_args(json!({
                    "payload": {
                        "id": "existing-confidential",
                        "name": "Existing Confidential App",
                        "kind": "confidential",
                        "auth_method": "client_secret_basic",
                        "secret": "overwritten-live-secret"
                    }
                }))),
                &auth,
            )
            .await
            .unwrap_err();
        assert!(err_overwrite.contains("safety policy"));
        assert!(err_overwrite.contains("existing-confidential"));

        // 3. Updating non-secret fields on an existing client is allowed.
        server
            .dispatch_tool(
                "upsert_client",
                Some(&make_args(json!({
                    "payload": {
                        "id": "existing-confidential",
                        "name": "Renamed Existing App",
                        "kind": "confidential",
                        "auth_method": "client_secret_basic",
                        "allowed_scopes": "openid profile"
                    }
                }))),
                &auth,
            )
            .await
            .unwrap();

        // 4. Creating a brand-new client with an initial `secret` is allowed.
        server
            .dispatch_tool(
                "upsert_client",
                Some(&make_args(json!({
                    "payload": {
                        "id": "brand-new-confidential",
                        "name": "Brand New App",
                        "kind": "confidential",
                        "auth_method": "client_secret_basic",
                        "secret": "initial-secret"
                    }
                }))),
                &auth,
            )
            .await
            .unwrap();

        handle.abort();

        let posts = posted.lock().await;
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0]["id"], "existing-confidential");
        assert!(posts[0].get("secret").is_none());
        assert_eq!(posts[1]["id"], "brand-new-confidential");
        assert_eq!(posts[1]["secret"], "initial-secret");
    }

    #[test]
    fn resource_templates_cover_discovery_settings_scopes_and_jwks() {
        let templates = RciamMcpServer::build_resource_templates();
        let uris: Vec<&str> = templates.iter().map(|t| t.uri_template.as_str()).collect();
        assert_eq!(
            uris,
            vec![
                "rciam://{tenant}/discovery",
                "rciam://{tenant}/settings",
                "rciam://{tenant}/scopes",
                "rciam://{tenant}/jwks",
            ]
        );
        assert!(
            templates
                .iter()
                .all(|t| t.mime_type.as_deref() == Some("application/json"))
        );
    }

    #[tokio::test]
    async fn mcp_protocol_lists_resources_and_resource_templates_including_jwks() {
        use axum::body::Body;
        use axum::http::header::{ACCEPT, CONTENT_TYPE, HOST};
        use axum::http::{Request, StatusCode};
        use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
        use rmcp::transport::streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService,
        };
        use tower::ServiceExt;

        let svc = StreamableHttpService::new(
            || {
                let client = RciamClient::new("http://127.0.0.1:8080".to_owned(), None).unwrap();
                Ok(RciamMcpServer::new(client, Some("dev".into()), false))
            },
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default().with_json_response(true),
        );

        let init_res = svc
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "localhost")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": {},
                                "clientInfo": { "name": "test", "version": "0.1.0" }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let session_id = init_res
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();

        // Send notifications/initialized
        let _ = svc
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "localhost")
                    .header("mcp-session-id", &session_id)
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Call resources/templates/list
        let tmpl_res = svc
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "localhost")
                    .header("mcp-session-id", &session_id)
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "resources/templates/list"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tmpl_res.status(), StatusCode::OK);
        let tmpl_bytes = axum::body::to_bytes(Body::new(tmpl_res.into_body()), 65_536)
            .await
            .unwrap();
        let tmpl_text = String::from_utf8(tmpl_bytes.to_vec()).unwrap();
        assert!(tmpl_text.contains("rciam://{tenant}/discovery"));
        assert!(tmpl_text.contains("rciam://{tenant}/settings"));
        assert!(tmpl_text.contains("rciam://{tenant}/scopes"));
        assert!(tmpl_text.contains("rciam://{tenant}/jwks"));

        // Call resources/list
        let res_list = svc
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(HOST, "localhost")
                    .header("mcp-session-id", &session_id)
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "resources/list"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_list.status(), StatusCode::OK);
        let res_bytes = axum::body::to_bytes(Body::new(res_list.into_body()), 65_536)
            .await
            .unwrap();
        let res_text = String::from_utf8(res_bytes.to_vec()).unwrap();
        assert!(res_text.contains("rciam://dev/jwks"));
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

    #[test]
    fn unlock_user_and_threat_protection_settings_are_gated_and_allowlisted() {
        let ro_server = test_server(Some("dev"), false);
        assert!(
            !ro_server
                .build_tools()
                .iter()
                .any(|t| t.name == "unlock_user")
        );

        let rw_server = test_server(Some("dev"), true);
        assert!(
            rw_server
                .build_tools()
                .iter()
                .any(|t| t.name == "unlock_user")
        );
        assert!(ALLOWED_TENANT_SETTINGS_KEYS.contains(&"lockout_policy"));
        assert!(ALLOWED_TENANT_SETTINGS_KEYS.contains(&"breached_password_policy"));
    }

    #[tokio::test]
    async fn unlock_user_rejects_invalid_uuid_and_calls_unlock_endpoint() {
        use axum::Json;
        use axum::extract::Path;
        use axum::routing::post;

        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let captured_clone = captured.clone();
        let app = axum::Router::new().route(
            "/t/{tenant}/admin/users/{user_id}/unlock",
            post(move |Path((tenant, user_id)): Path<(String, String)>| {
                let captured = captured_clone.clone();
                async move {
                    captured.lock().await.push(format!("{tenant}:{user_id}"));
                    Json(json!({ "id": user_id, "locked": false, "failed_login_attempts": 0 }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RciamClient::new(format!("http://{addr}"), None).unwrap();
        let server = RciamMcpServer::new(client, Some("dev".into()), true);

        let bad_args: JsonObject =
            serde_json::from_value(json!({ "user_id": "not-a-uuid" })).unwrap();
        assert!(
            server
                .dispatch_tool("unlock_user", Some(&bad_args), &ForwardedAuth::default())
                .await
                .is_err()
        );

        let uid = "11111111-2222-3333-4444-555555555555";
        let ok_args: JsonObject = serde_json::from_value(json!({ "user_id": uid })).unwrap();
        let res = server
            .dispatch_tool("unlock_user", Some(&ok_args), &ForwardedAuth::default())
            .await
            .unwrap();
        assert_eq!(res["locked"], false);
        assert_eq!(*captured.lock().await, vec![format!("dev:{uid}")]);
    }

    #[tokio::test]
    async fn webhook_read_tools_are_always_enabled_and_validate_inputs() {
        use axum::Json;
        use axum::extract::{Path, Query};
        use axum::routing::get;
        use std::collections::HashMap;

        let app = axum::Router::new()
            .route(
                "/t/{tenant}/admin/webhooks/event-types",
                get(|| async {
                    Json(json!({
                        "event_types": ["User.Created"],
                        "wildcard_prefixes": ["User.*"]
                    }))
                }),
            )
            .route(
                "/t/{tenant}/admin/webhooks",
                get(|| async {
                    Json(json!([{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "has_signing_secret": true }]))
                }),
            )
            .route(
                "/t/{tenant}/admin/webhooks/{webhook_id}",
                get(|Path((_t, id)): Path<(String, String)>| async move {
                    Json(json!({ "id": id, "has_signing_secret": true }))
                }),
            )
            .route(
                "/t/{tenant}/admin/webhooks/{webhook_id}/deliveries",
                get(
                    |Path((_t, id)): Path<(String, String)>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        Json(json!({
                            "webhook_id": id,
                            "status_filter": q.get("status"),
                            "limit": q.get("limit"),
                            "deliveries": []
                        }))
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RciamClient::new(format!("http://{addr}"), None).unwrap();
        let ro_server = RciamMcpServer::new(client, Some("dev".into()), false);
        let tool_names: Vec<_> = ro_server
            .build_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect();
        for expected in [
            "list_webhooks",
            "get_webhook",
            "list_webhook_deliveries",
            "list_webhook_event_types",
        ] {
            assert!(
                tool_names.contains(&expected.to_owned()),
                "missing {expected}"
            );
        }

        let wid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let bad_args: JsonObject = serde_json::from_value(json!({ "webhook_id": "bad" })).unwrap();
        assert!(
            ro_server
                .dispatch_tool("get_webhook", Some(&bad_args), &ForwardedAuth::default())
                .await
                .is_err()
        );

        let bad_limit: JsonObject = serde_json::from_value(json!({
            "webhook_id": wid,
            "limit": 201
        }))
        .unwrap();
        assert!(
            ro_server
                .dispatch_tool(
                    "list_webhook_deliveries",
                    Some(&bad_limit),
                    &ForwardedAuth::default()
                )
                .await
                .is_err()
        );

        let bad_status: JsonObject = serde_json::from_value(json!({
            "webhook_id": wid,
            "status": "unknown"
        }))
        .unwrap();
        assert!(
            ro_server
                .dispatch_tool(
                    "list_webhook_deliveries",
                    Some(&bad_status),
                    &ForwardedAuth::default()
                )
                .await
                .is_err()
        );

        let ok_deliv_args: JsonObject = serde_json::from_value(json!({
            "webhook_id": wid,
            "status": "dead_letter",
            "limit": 25
        }))
        .unwrap();
        let deliv_res = ro_server
            .dispatch_tool(
                "list_webhook_deliveries",
                Some(&ok_deliv_args),
                &ForwardedAuth::default(),
            )
            .await
            .unwrap();
        assert_eq!(deliv_res["status_filter"], "dead_letter");
        assert_eq!(deliv_res["limit"], "25");

        let types_res = ro_server
            .dispatch_tool("list_webhook_event_types", None, &ForwardedAuth::default())
            .await
            .unwrap();
        assert_eq!(types_res["wildcard_prefixes"][0], "User.*");
        let list_res = ro_server
            .dispatch_tool("list_webhooks", None, &ForwardedAuth::default())
            .await
            .unwrap();
        assert_eq!(list_res[0]["has_signing_secret"], true);
    }

    #[tokio::test]
    async fn organization_tools_respect_write_gating_and_validate_inputs() {
        use axum::Json;
        use axum::extract::{Path, Query};
        use axum::routing::{delete, get, post};
        use std::collections::HashMap;
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let c1 = calls.clone();
        let c2 = calls.clone();
        let c3 = calls.clone();
        let c4 = calls.clone();
        let c5 = calls.clone();
        let c6 = calls.clone();
        let c7 = calls.clone();

        let app =
            axum::Router::new()
                .route(
                    "/t/{tenant}/admin/organizations",
                    get(|Query(q): Query<HashMap<String, String>>| async move {
                        Json(json!([{ "slug": "acme-b2b", "query": q.get("q") }]))
                    })
                    .post(
                        move |Path(_t): Path<String>, Json(body): Json<Value>| {
                            let c = c1.clone();
                            async move {
                                c.lock().await.push(format!("POST org {}", body["slug"]));
                                Json(body)
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}",
                    get(|Path((_t, id)): Path<(String, String)>| async move {
                        Json(json!({ "slug": id }))
                    })
                    .put(
                        move |Path((_t, id)): Path<(String, String)>, Json(body): Json<Value>| {
                            let c = c2.clone();
                            async move {
                                c.lock().await.push(format!("PUT org {id}"));
                                Json(body)
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}/members",
                    get(|Path((_t, id)): Path<(String, String)>| async move {
                        Json(
                            json!({ "items": [], "total": 0, "limit": 50, "offset": 0, "org": id }),
                        )
                    })
                    .post(
                        move |Path((_t, id)): Path<(String, String)>, Json(body): Json<Value>| {
                            let c = c3.clone();
                            async move {
                                c.lock()
                                    .await
                                    .push(format!("POST member {id} {}", body["user_id"]));
                                Json(body)
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}/members/{user_id}",
                    delete(
                        move |Path((_t, org_id, uid)): Path<(String, String, String)>| {
                            let c = c4.clone();
                            async move {
                                c.lock().await.push(format!("DELETE member {org_id} {uid}"));
                                Json(json!({ "removed": true }))
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}/idps",
                    get(|| async { Json(json!([])) }).post(
                        move |Path((_t, id)): Path<(String, String)>, Json(body): Json<Value>| {
                            let c = c5.clone();
                            async move {
                                c.lock()
                                    .await
                                    .push(format!("POST idp {id} {}", body["idp_id"]));
                                Json(body)
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}/idps/{idp_id}",
                    delete(
                        move |Path((_t, org_id, idp_id)): Path<(String, String, String)>| {
                            let c = c6.clone();
                            async move {
                                c.lock().await.push(format!("DELETE idp {org_id} {idp_id}"));
                                Json(json!({ "removed": true }))
                            }
                        },
                    ),
                )
                .route(
                    "/t/{tenant}/admin/organizations/{org_id}/invitations",
                    get(|| async { Json(json!([])) }),
                )
                .route(
                    "/t/{tenant}/admin/clients",
                    post(move |Json(body): Json<Value>| {
                        let c = c7.clone();
                        async move {
                            c.lock().await.push(format!(
                                "POST client org_mode={}",
                                body["organization_mode"]
                            ));
                            Json(body)
                        }
                    }),
                );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RciamClient::new(format!("http://{addr}"), None).unwrap();
        let ro = RciamMcpServer::new(client.clone(), Some("dev".into()), false);
        let ro_names: Vec<_> = ro
            .build_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect();
        for expected in [
            "list_organizations",
            "get_organization",
            "list_organization_members",
            "list_organization_idps",
            "list_organization_invitations",
        ] {
            assert!(
                ro_names.contains(&expected.to_owned()),
                "missing read tool {expected}"
            );
        }
        for excluded in [
            "create_organization",
            "update_organization",
            "add_organization_member",
            "remove_organization_member",
            "bind_organization_idp",
            "unbind_organization_idp",
            "delete_organization",
            "create_organization_invitation",
            "revoke_organization_invitation",
        ] {
            assert!(
                !ro_names.contains(&excluded.to_owned()),
                "unexpected tool in ro mode: {excluded}"
            );
        }

        // Reject path traversal
        let bad: JsonObject = serde_json::from_value(json!({ "org_id": "../secret" })).unwrap();
        assert!(
            ro.dispatch_tool("get_organization", Some(&bad), &ForwardedAuth::default())
                .await
                .is_err()
        );

        let rw = RciamMcpServer::new(client, Some("dev".into()), true);
        let rw_names: Vec<_> = rw
            .build_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect();
        for expected in [
            "create_organization",
            "update_organization",
            "add_organization_member",
            "remove_organization_member",
            "bind_organization_idp",
            "unbind_organization_idp",
        ] {
            assert!(
                rw_names.contains(&expected.to_owned()),
                "missing write tool {expected}"
            );
        }
        for excluded in [
            "delete_organization",
            "create_organization_invitation",
            "revoke_organization_invitation",
        ] {
            assert!(
                !rw_names.contains(&excluded.to_owned()),
                "excluded tool must not appear: {excluded}"
            );
        }

        let uid = "11111111-2222-3333-4444-555555555555";
        let idp_id = "22222222-3333-4444-5555-666666666666";
        let auth = ForwardedAuth::default();
        let listed = ro
            .dispatch_tool(
                "list_organizations",
                Some(&serde_json::from_value(json!({ "q": "acme" })).unwrap()),
                &auth,
            )
            .await
            .unwrap();
        assert_eq!(listed[0]["query"], "acme");
        assert!(
            ro.dispatch_tool(
                "list_organization_members",
                Some(&serde_json::from_value(json!({ "org_id": "acme-b2b" })).unwrap()),
                &auth
            )
            .await
            .is_ok()
        );
        assert!(
            ro.dispatch_tool(
                "list_organization_idps",
                Some(&serde_json::from_value(json!({ "org_id": "acme-b2b" })).unwrap()),
                &auth
            )
            .await
            .is_ok()
        );
        assert!(
            ro.dispatch_tool(
                "list_organization_invitations",
                Some(&serde_json::from_value(json!({ "org_id": "acme-b2b" })).unwrap()),
                &auth
            )
            .await
            .is_ok()
        );

        rw.dispatch_tool(
            "create_organization",
            Some(
                &serde_json::from_value(
                    json!({ "payload": { "slug": "acme-b2b", "display_name": "Acme" } }),
                )
                .unwrap(),
            ),
            &auth,
        )
        .await
        .unwrap();
        rw.dispatch_tool(
            "update_organization",
            Some(
                &serde_json::from_value(
                    json!({ "org_id": "acme-b2b", "payload": { "display_name": "Acme Updated" } }),
                )
                .unwrap(),
            ),
            &auth,
        )
        .await
        .unwrap();
        rw.dispatch_tool("add_organization_member", Some(&serde_json::from_value(json!({ "org_id": "acme-b2b", "payload": { "user_id": uid, "roles": ["org_admin"] } })).unwrap()), &auth).await.unwrap();
        rw.dispatch_tool(
            "remove_organization_member",
            Some(&serde_json::from_value(json!({ "org_id": "acme-b2b", "user_id": uid })).unwrap()),
            &auth,
        )
        .await
        .unwrap();
        rw.dispatch_tool("bind_organization_idp", Some(&serde_json::from_value(json!({ "org_id": "acme-b2b", "payload": { "idp_id": idp_id, "auto_redirect": true } })).unwrap()), &auth).await.unwrap();
        rw.dispatch_tool(
            "unbind_organization_idp",
            Some(
                &serde_json::from_value(json!({ "org_id": "acme-b2b", "idp_id": idp_id })).unwrap(),
            ),
            &auth,
        )
        .await
        .unwrap();
        rw.dispatch_tool("upsert_client", Some(&serde_json::from_value(json!({ "payload": { "id": "b2b-app", "name": "B2B", "kind": "public", "auth_method": "none", "organization_mode": "required" } })).unwrap()), &auth).await.unwrap();

        let recorded = calls.lock().await.clone();
        assert!(
            recorded.contains(&"POST org \"acme-b2b\"".to_owned()),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&"PUT org acme-b2b".to_owned()),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&format!("POST member acme-b2b \"{uid}\"")),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&format!("DELETE member acme-b2b {uid}")),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&format!("POST idp acme-b2b \"{idp_id}\"")),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&format!("DELETE idp acme-b2b {idp_id}")),
            "got {recorded:?}"
        );
        assert!(
            recorded.contains(&"POST client org_mode=\"required\"".to_owned()),
            "got {recorded:?}"
        );
    }

    #[test]
    fn rbac_tools_respect_read_only_and_write_gating() {
        let ro_server = RciamMcpServer::new(
            RciamClient::new("http://127.0.0.1:9".to_owned(), None).unwrap(),
            Some("dev".into()),
            false,
        );
        let ro_names: Vec<String> = ro_server
            .build_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect();
        for name in [
            "list_roles",
            "get_role",
            "list_permissions",
            "list_user_roles",
            "list_group_roles",
            "list_client_roles",
            "get_user_effective_access",
            "list_user_federated_identities",
        ] {
            assert!(
                ro_names.contains(&name.to_owned()),
                "missing read tool {name}"
            );
        }
        for name in [
            "create_role",
            "update_role",
            "create_permission",
            "set_role_permissions",
            "assign_user_roles",
            "assign_group_roles",
            "assign_client_roles",
            "delete_role",
            "delete_permission",
            "unlink_user_federated_identity",
            "delete_user_federated_identity",
        ] {
            assert!(
                !ro_names.contains(&name.to_owned()),
                "unexpected tool {name}"
            );
        }

        let rw_server = RciamMcpServer::new(
            RciamClient::new("http://127.0.0.1:9".to_owned(), None).unwrap(),
            Some("dev".into()),
            true,
        );
        let rw_names: Vec<String> = rw_server
            .build_tools()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect();
        for name in [
            "create_role",
            "update_role",
            "create_permission",
            "set_role_permissions",
            "assign_user_roles",
            "assign_group_roles",
            "assign_client_roles",
        ] {
            assert!(
                rw_names.contains(&name.to_owned()),
                "missing write tool {name}"
            );
        }
        assert!(!rw_names.contains(&"delete_role".to_owned()));
        assert!(!rw_names.contains(&"delete_permission".to_owned()));
        assert!(!rw_names.contains(&"unlink_user_federated_identity".to_owned()));
        assert!(!rw_names.contains(&"delete_user_federated_identity".to_owned()));
    }
}
