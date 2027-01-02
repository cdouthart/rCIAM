use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "rciam",
    version,
    about = "Agent-friendly CLI for the rCIAM REST API",
    long_about = "Communicates exclusively with rCIAM over HTTP using the core REST API as the single source of truth.\n\nConfiguration precedence: CLI flags -> env vars (RCIAM_URL, RCIAM_TENANT, RCIAM_TOKEN, RCIAM_PROFILE) -> profile config -> defaults.\n\nExit codes: 0 ok | 1 API/transport error | 2 usage/validation error | 3 auth error (401/403) | 4 not found (404)"
)]
pub struct Cli {
    /// Base URL of rciam-server (env: RCIAM_URL)
    #[arg(long, global = true)]
    pub url: Option<String>,

    /// Default tenant slug (env: RCIAM_TENANT)
    #[arg(long, short = 't', global = true)]
    pub tenant: Option<String>,

    /// Bearer access token (env: RCIAM_TOKEN; prefer RCIAM_TOKEN or `auth login --token-stdin` on shared hosts to keep tokens out of process arguments)
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// Named profile in the CLI config file (env: RCIAM_PROFILE)
    #[arg(long, short = 'P', global = true)]
    pub profile: Option<String>,

    /// Emit compact single-line JSON output
    #[arg(long, global = true)]
    pub compact: bool,

    /// Print the HTTP request that would be executed without sending it
    #[arg(long, global = true)]
    pub dry_run: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate and manage saved CLI profiles
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },

    /// Make an authenticated request to any rCIAM HTTP API endpoint (escape hatch, like `gh api`)
    Api(ApiArgs),

    /// Inspect live OpenAPI 3.1 schema from rciam-server (`/openapi.json`)
    Schema {
        /// Case-insensitive substring filter for path, method, summary, or schema name
        filter: Option<String>,

        /// Output a compact list of `{method, path, summary}` entries
        #[arg(long)]
        summary: bool,

        /// Output matching `components.schemas` definitions instead of paths
        #[arg(long)]
        schemas: bool,
    },

    /// Fetch OIDC / RFC 9728 discovery metadata and JWKS
    Discovery {
        #[command(subcommand)]
        command: DiscoveryCommand,
    },

    /// Inspect or update tenants and global/tenant settings
    Tenant {
        #[command(subcommand)]
        command: TenantCommand,
    },

    /// Manage OAuth 2.0 / OIDC clients, assignments, and secret rotation policy
    Client {
        #[command(subcommand)]
        command: ClientCommand,
    },

    /// Manage RFC 8707 protected resources
    Resource {
        #[command(subcommand)]
        command: ResourceCommand,
    },

    /// Inspect users
    User {
        #[command(subcommand)]
        command: UserCommand,
    },

    /// Inspect and manage groups
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },

    /// Inspect, extend, or revoke sessions
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },

    /// Inspect effective OAuth/OIDC scopes
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },

    /// Inspect, dry-run, and manage token contracts
    Contract {
        #[command(subcommand)]
        command: ContractCommand,
    },

    /// Inspect authentication flows
    AuthFlow {
        #[command(subcommand)]
        command: AuthFlowCommand,
    },

    /// Manage pluggable user stores (LDAP, external PostgreSQL)
    UserStores {
        #[command(subcommand)]
        command: UserStoreCommand,
    },

    /// Manage general-purpose event webhook subscriptions and deliveries
    Webhook {
        #[command(subcommand)]
        command: WebhookCommand,
    },

    /// Manage B2B organizations, members, IdP bindings, and invitations
    #[command(visible_alias = "organization")]
    Org {
        #[command(subcommand)]
        command: OrgCommand,
    },

    /// Manage RBAC roles and attached permissions
    Role {
        #[command(subcommand)]
        command: RoleCommand,
    },

    /// Manage RBAC permissions (tenant-global or RFC 8707 resource-bound)
    Permission {
        #[command(subcommand)]
        command: PermissionCommand,
    },

    /// Inspect and discover upstream identity providers
    Idp {
        #[command(subcommand)]
        command: IdpCommand,
    },

    /// Inspect public signing/encryption keys and JWKS
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Save credentials via OAuth 2.0 Device Flow or `--token-stdin`
    Login {
        /// Read bearer token directly from stdin and save to the active profile
        #[arg(long)]
        token_stdin: bool,

        /// OAuth 2.0 public client ID for Device Authorization Flow
        #[arg(long)]
        client_id: Option<String>,

        /// OAuth scopes to request during Device Authorization Flow
        #[arg(long, default_value = "openid profile email rciam:admin")]
        scope: String,
    },

    /// Show active URL, tenant, profile, and credential source (never prints raw tokens)
    Status,

    /// Clear saved tokens from the active profile
    Logout,
}

#[derive(Debug, Args)]
pub struct ApiArgs {
    /// HTTP method (GET, POST, PUT, PATCH, DELETE)
    pub method: String,

    /// Relative API path (e.g. `/t/admin/admin/clients`)
    pub path: String,

    /// Read request body from a file path, or `-` for stdin
    #[arg(long, short = 'f')]
    pub input: Option<String>,

    /// Additional HTTP header in `Name: Value` form (repeatable)
    #[arg(long = "header", short = 'H')]
    pub headers: Vec<String>,

    /// Print the raw response body without JSON formatting
    #[arg(long)]
    pub raw: bool,
}

#[derive(Debug, Subcommand)]
pub enum DiscoveryCommand {
    /// Fetch `/t/{tenant}/.well-known/openid-configuration`
    Openid,
    /// Fetch `/t/{tenant}/.well-known/oauth-authorization-server` (RFC 8414)
    OauthAuthorizationServer,
    /// Fetch `/t/{tenant}/.well-known/oauth-protected-resource`
    ProtectedResource,
    /// Fetch `/t/{tenant}/.well-known/jwks.json`
    Jwks,
}

#[derive(Debug, Subcommand)]
pub enum TenantCommand {
    /// List all tenants (requires `rciam:admin:global`)
    List,
    /// Create or update a tenant from JSON (`POST /t/{tenant}/admin/tenants`, requires `rciam:admin:global`)
    Upsert {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Fetch tenant settings (`GET /t/{tenant}/admin/tenant/settings`)
    Settings,
    /// Update tenant settings (`PUT /t/{tenant}/admin/tenant/settings`); merges top-level keys by default
    UpdateSettings {
        /// JSON payload file path (`TenantSettings` partial/full object or `TenantSummaryDto`), or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
        /// Replace the entire `TenantSettings` object instead of fetching and merging top-level keys
        #[arg(long)]
        replace: bool,
    },
    /// Fetch global settings (requires `rciam:admin:global`)
    GlobalSettings,
    /// Update global settings (`PUT /t/{tenant}/admin/settings`, requires `rciam:admin:global`)
    UpdateGlobalSettings {
        /// JSON payload file path (`{"server_base_url": "..."}`), or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// List clients in the active tenant
    List,
    /// Get user/group assignments for a client
    Assignments { client_id: String },
    /// Create or update a client from JSON (`POST /t/{tenant}/admin/clients`)
    Upsert {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Replace user/group assignments for a client (`PUT /t/{tenant}/admin/clients/{id}/assignments`)
    SetAssignments {
        client_id: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Get secret rotation policy for a client
    SecretRotation { client_id: String },
    /// Update secret rotation policy for a client
    UpdateSecretRotation {
        client_id: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete secret rotation webhook for a client (requires `--yes`)
    DeleteSecretWebhook {
        client_id: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// List RBAC roles assigned to a client
    Roles { client_id: String },
    /// Replace RBAC roles assigned to a client
    SetRoles {
        client_id: String,
        /// Role UUIDs (repeatable)
        #[arg(long = "role-id")]
        role_ids: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ResourceCommand {
    /// List RFC 8707 protected resources
    List,
    /// Create or update a protected resource (`POST /t/{tenant}/admin/resources`)
    Upsert {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete a protected resource by UUID (requires `--yes`)
    Delete {
        id: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// List users with optional pagination and search
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
        #[arg(long)]
        search: Option<String>,
    },
    /// Get a single user by UUID
    Get { user_id: String },
    /// List metadata-only authenticators enrolled by a user
    Authenticators { user_id: String },
    /// Unlock a locked user account and reset persisted failed login counters
    Unlock { user_id: String },
    /// List direct RBAC role assignments for a user
    Roles { user_id: String },
    /// Replace direct RBAC role assignments for a user
    SetRoles {
        user_id: String,
        /// Role UUIDs (repeatable)
        #[arg(long = "role-id")]
        role_ids: Vec<String>,
        /// Optional organization UUID scoping these assignments
        #[arg(long)]
        organization_id: Option<String>,
    },
    /// Simulate effective roles, client_roles, and permissions for a user
    EffectiveAccess {
        user_id: String,
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long)]
        organization: Option<String>,
        #[arg(long)]
        resource: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// List persistent federated identities linked to a user
    Identities { user_id: String },
    /// Unlink a federated identity from a user and revoke IdP-synced grants
    UnlinkIdentity {
        user_id: String,
        identity_id: String,
        /// Confirm destructive unlink operation
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// List groups
    List,
    /// List members of a group by UUID
    Members { group_id: String },
    /// Create or update a group (`POST /t/{tenant}/admin/groups`)
    Upsert {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Update a group's name/description by UUID (`PUT /t/{tenant}/admin/groups/{id}`)
    Update {
        group_id: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// List RBAC role assignments for a group
    Roles { group_id: String },
    /// Replace RBAC role assignments for a group
    SetRoles {
        group_id: String,
        /// Role UUIDs (repeatable)
        #[arg(long = "role-id")]
        role_ids: Vec<String>,
        /// Optional organization UUID scoping these assignments
        #[arg(long)]
        organization_id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionCommand {
    /// List active sessions
    List,
    /// Revoke a single session by UUID (requires `--yes`)
    Revoke {
        session_id: String,
        /// Confirm revocation
        #[arg(long)]
        yes: bool,
    },
    /// Extend a session's expiry (`POST /t/{tenant}/admin/sessions/{id}/extend`)
    Extend {
        session_id: String,
        /// Number of seconds to extend the active session by (`extend_by_secs`)
        #[arg(long, conflicts_with = "input")]
        seconds: Option<u64>,
        /// JSON payload file path (`{"extend_by_secs": <u64>}`), or `-` for stdin
        #[arg(long, short = 'f', conflicts_with = "seconds")]
        input: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// List global, tenant, and effective OAuth/OIDC scopes
    List,
}

#[derive(Debug, Subcommand)]
pub enum ContractCommand {
    /// List tenant token contracts
    List,
    /// List global token contracts
    ListGlobal,
    /// Dry-run evaluate a token contract (`POST /t/{tenant}/admin/contracts/{slug}/test`)
    Test {
        slug: String,
        /// JSON payload file path (`TestTokenContractRequest` or `AuthContext`), or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
        /// Evaluate a global token contract (`"global": true`) instead of a tenant contract
        #[arg(long)]
        global: bool,
    },
    /// Create or update a tenant token contract
    Upsert {
        slug: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Create or update a global token contract
    UpsertGlobal {
        slug: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete a tenant token contract (requires `--yes`)
    Delete {
        slug: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// Delete a global token contract (requires `--yes` and `rciam:admin:global`)
    DeleteGlobal {
        slug: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuthFlowCommand {
    /// List custom authentication flows
    List,
    /// Get a single authentication flow by slug
    Get { slug: String },
}

#[derive(Debug, Subcommand)]
pub enum IdpCommand {
    /// List configured upstream identity providers
    List,
    /// Discover metadata for an external OIDC issuer URL
    Discover { issuer_url: String },
    /// Initiate a new IdP dry-run diagnostic session (`POST /t/{tenant}/admin/idps/{slug}/dry-run`)
    StartDryRun { slug: String },
    /// Inspect an IdP dry-run diagnostic session
    DryRun { slug: String, dry_run_id: String },
}

#[derive(Debug, Subcommand)]
pub enum UserStoreCommand {
    /// List configured tenant user stores (secrets redacted)
    List,
    /// Get a single user store by slug (secrets redacted)
    Get { slug: String },
    /// Create a user store from a JSON payload file or stdin (`-`)
    Create {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Update a user store from a JSON payload file or stdin (`-`)
    Update {
        slug: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete a user store by slug (requires `--yes`)
    Delete {
        slug: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// Test connectivity, bind/auth, and optional user/group lookup
    Test {
        slug: String,
        /// Optional username or email to test lookup & group resolution
        #[arg(long)]
        identifier: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebhookCommand {
    /// List available event types and wildcard prefixes supported by webhooks
    EventTypes,
    /// List event webhook subscriptions for the tenant (signing secrets redacted)
    List,
    /// Get a single event webhook subscription by UUID
    Get { webhook_id: String },
    /// Create a webhook subscription from a JSON payload file or stdin (`-`)
    Create {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Update a webhook subscription from a JSON payload file or stdin (`-`)
    Update {
        webhook_id: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete a webhook subscription by UUID (requires `--yes`)
    Delete {
        webhook_id: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// Execute a synchronous synthetic `Webhook.Test` delivery
    Test { webhook_id: String },
    /// List paginated delivery history for a webhook subscription
    Deliveries {
        webhook_id: String,
        /// Optional status filter (`pending`, `delivered`, `retrying`, `dead_letter`)
        #[arg(long)]
        status: Option<String>,
        /// Optional exact event type filter (e.g. `User.Created`)
        #[arg(long)]
        event_type: Option<String>,
        /// Maximum number of deliveries to return (1..=200)
        #[arg(long)]
        limit: Option<i64>,
        /// Pagination offset (>= 0)
        #[arg(long)]
        offset: Option<i64>,
    },
    /// Redrive a dead-letter delivery keeping its original `X-rCIAM-Delivery-Id`
    Redrive {
        webhook_id: String,
        delivery_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum OrgCommand {
    /// List B2B organizations in the tenant
    List {
        /// Optional search filter matching slug, display name, or verified domain
        #[arg(long)]
        q: Option<String>,
    },
    /// Get a B2B organization by UUID or slug
    Get { org: String },
    /// Create an organization from a JSON payload file or stdin (`-`)
    Create {
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Update an organization from a JSON payload file or stdin (`-`)
    Update {
        org: String,
        /// JSON payload file path, or `-` for stdin
        #[arg(long, short = 'f')]
        input: String,
    },
    /// Delete an organization (cascades members, IdP bindings, and invitations; requires `--yes`)
    Delete {
        org: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// List paginated members of an organization
    Members {
        org: String,
        /// Optional email or display name filter
        #[arg(long)]
        q: Option<String>,
        /// Maximum number of members to return (1..=200)
        #[arg(long)]
        limit: Option<i64>,
        /// Pagination offset (>= 0)
        #[arg(long)]
        offset: Option<i64>,
    },
    /// Add or update a member in an organization
    AddMember {
        org: String,
        /// Local user UUID
        #[arg(long)]
        user_id: String,
        /// Organization-scoped role (repeatable)
        #[arg(long = "role")]
        roles: Vec<String>,
    },
    /// Remove a member from an organization (requires `--yes`)
    RemoveMember {
        org: String,
        user_id: String,
        /// Confirm destructive removal
        #[arg(long)]
        yes: bool,
    },
    /// List upstream Identity Providers bound to an organization
    Idps { org: String },
    /// Bind an upstream Identity Provider UUID to an organization
    BindIdp {
        org: String,
        /// Tenant upstream Identity Provider UUID
        #[arg(long)]
        idp_id: String,
        /// Auto-redirect logins matching this organization to this IdP (at most one per org)
        #[arg(long)]
        auto_redirect: bool,
    },
    /// Unbind an upstream Identity Provider from an organization (requires `--yes`)
    UnbindIdp {
        org: String,
        idp_id: String,
        /// Confirm destructive unbinding
        #[arg(long)]
        yes: bool,
    },
    /// List invitations for an organization (raw tokens are redacted)
    Invitations { org: String },
    /// Create a single-use organization invitation (prints one-time token on stdout)
    Invite {
        org: String,
        /// Invitee email address
        #[arg(long)]
        email: String,
        /// Organization-scoped role granted upon acceptance (repeatable)
        #[arg(long = "role")]
        roles: Vec<String>,
        /// Invitation TTL in seconds
        #[arg(long)]
        ttl_secs: Option<i64>,
        /// Send invitation email using the configured tenant mailer
        #[arg(long)]
        send_email: bool,
    },
    /// Revoke an organization invitation (requires `--yes`)
    RevokeInvitation {
        org: String,
        invitation_id: String,
        /// Confirm destructive revocation
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// List public signing/encryption key metadata
    List,
    /// Fetch the tenant public JWKS document
    Jwks,
}

#[derive(Debug, Subcommand)]
pub enum RoleCommand {
    /// List tenant- and client-scoped RBAC roles
    List,
    /// Get a role and its attached permissions by UUID
    Get { role_id: String },
    /// Create a role
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        client_id: Option<String>,
    },
    /// Update mutable metadata on a role
    Update {
        role_id: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a non-system role by UUID (requires `--yes`)
    Delete {
        role_id: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
    /// List permissions attached to a role
    Permissions { role_id: String },
    /// Replace permissions attached to a role
    SetPermissions {
        role_id: String,
        /// Permission UUIDs (repeatable)
        #[arg(long = "permission-id")]
        permission_ids: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PermissionCommand {
    /// List RBAC permissions, optionally filtered by RFC 8707 resource UUID
    List {
        #[arg(long)]
        resource_id: Option<String>,
    },
    /// Create a tenant-global or resource-bound RBAC permission
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        resource_id: Option<String>,
    },
    /// Delete a non-system permission by UUID (requires `--yes`)
    Delete {
        permission_id: String,
        /// Confirm destructive deletion
        #[arg(long)]
        yes: bool,
    },
}
