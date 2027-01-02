// Schema-only definitions used with `schemars::schema_for!` to advertise typed MCP tool input
// schemas matching core OpenAPI DTOs without duplicating runtime deserialization.
#![allow(dead_code)]

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

/// Generates an MCP-compliant JSON Schema (`type: "object"`) from a typed `JsonSchema` struct
/// via `schemars::schema_for!`, stripping the top-level Rust struct `title`.
pub fn tool_schema<T: JsonSchema>() -> Value {
    let mut val = schemars::schema_for!(T).to_value();
    if let Some(obj) = val.as_object_mut() {
        obj.remove("title");
    }
    val
}

// ============================================================================
// Shared domain enums & nested policy schemas matching core OpenAPI DTOs
// ============================================================================

/// OAuth 2.0 client classification (RFC 6749 Section 2.1).
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientKindSchema {
    Public,
    Confidential,
}

/// Supported client authentication methods at `/oauth/token`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethodSchema {
    None,
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// Supported OAuth 2.0 grant types.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantTypeSchema {
    AuthorizationCode,
    ClientCredentials,
    RefreshToken,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:jwt-bearer")]
    JwtBearer,
    #[serde(rename = "urn:ietf:params:oauth:grant-type:saml2-bearer")]
    Saml2Bearer,
}

/// Supported automatic `client_secret` rotation intervals.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub enum ClientSecretRotationPolicySchema {
    #[default]
    #[serde(rename = "manual")]
    Manual,
    #[serde(rename = "30_days")]
    Days30,
    #[serde(rename = "60_days")]
    Days60,
    #[serde(rename = "90_days")]
    Days90,
    #[serde(rename = "180_days")]
    Days180,
    #[serde(rename = "365_days")]
    Days365,
}

/// Supported JWS signing algorithms (classical + post-quantum ML-DSA).
#[derive(Debug, Deserialize, JsonSchema)]
pub enum SigningAlgorithmSchema {
    EdDSA,
    RS256,
    ES256,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

/// Supported JWE key encapsulation algorithms (post-quantum ML-KEM).
#[derive(Debug, Deserialize, JsonSchema)]
pub enum EncryptionAlgorithmSchema {
    #[serde(rename = "ML-KEM-512")]
    MlKem512,
    #[serde(rename = "ML-KEM-768")]
    MlKem768,
    #[serde(rename = "ML-KEM-1024")]
    MlKem1024,
}

/// How a client's RFC 8707 resource access policy is evaluated.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientResourceAccessModeSchema {
    #[default]
    InheritTenantDefault,
    AllowList,
    DenyList,
    AllowAllRegistered,
}

/// Per-client rule governing access to a specific tenant RFC 8707 resource.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClientResourceRuleSchema {
    /// Registered RFC 8707 resource identifier or URI.
    pub resource_identifier: String,
    /// Optional subset of scopes permitted for this resource.
    #[serde(default)]
    pub allowed_scopes: Option<Vec<String>>,
    /// Optional subset of grant types permitted for this resource.
    #[serde(default)]
    pub allowed_grants: Option<Vec<GrantTypeSchema>>,
}

/// Per-client RFC 8707 resource access policy.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ClientResourcePolicySchema {
    #[serde(default)]
    pub mode: ClientResourceAccessModeSchema,
    #[serde(default)]
    pub rules: Vec<ClientResourceRuleSchema>,
}

/// Per-client guardrails for RFC 8693 Token Exchange / On-Behalf-Of (OBO).
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ClientOboPolicySchema {
    #[serde(default)]
    pub allow_impersonation: Option<bool>,
    #[serde(default)]
    pub require_actor_token: Option<bool>,
    #[serde(default)]
    pub allowed_subject_clients: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

// ============================================================================
// 1. test_contract (`TestTokenContractRequest`)
// ============================================================================

/// Lifecycle stage for `AuthContext` evaluation.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HookStageSchema {
    PreAuth,
    PostAuth,
    PreTokenIssue,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct TenantHookContextSchema {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ClientContextSchema {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub software_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct RequestMetadataSchema {
    pub client_id: String,
    #[serde(default)]
    pub grant_type: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UserContextSchema {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

/// Sample `AuthContext` evaluated during a token contract dry-run.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuthContextSchema {
    pub stage: HookStageSchema,
    pub tenant_id: String,
    pub tenant_slug: String,
    #[serde(default)]
    pub tenant: TenantHookContextSchema,
    #[serde(default)]
    pub client: Option<ClientContextSchema>,
    pub request: RequestMetadataSchema,
    #[serde(default)]
    pub user: Option<UserContextSchema>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Effective tenant-scoped (and active-org) RBAC role names.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Effective client-scoped RBAC role names.
    #[serde(default)]
    pub client_roles: Vec<String>,
    /// Effective audience-filtered RBAC permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Optional organization context for B2B multi-organization claims.
    #[serde(default)]
    pub org: Option<Value>,
    #[serde(default)]
    pub upstream_claims: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub access_token_claims: BTreeMap<String, Value>,
    #[serde(default)]
    pub id_token_claims: BTreeMap<String, Value>,
    #[serde(default)]
    pub rest_response: Option<Value>,
    #[serde(default)]
    pub denied_reason: Option<String>,
}

/// Request body for `POST /t/{tenant_slug}/admin/contracts/{slug}/test`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct TestTokenContractPayload {
    /// Set `true` to test a global token contract rather than a tenant-scoped contract.
    #[serde(default)]
    pub global: bool,
    /// Sample authorization context to evaluate contract claim rules against.
    pub context: AuthContextSchema,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestContractToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Token contract slug.
    pub slug: String,
    /// `TestTokenContractRequest` JSON body.
    pub payload: TestTokenContractPayload,
}

// ============================================================================
// 2. upsert_client (`UpsertClientRequest` minus MCP-excluded webhook secret)
// ============================================================================

/// Request body for `POST /t/{tenant_slug}/admin/clients`.
///
/// Note: `secret_rotation_webhook_secret` and overwriting an existing client's live `secret`
/// are excluded by `rciam-mcp` safety policy.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpsertClientPayload {
    /// Unique OAuth 2.0 `client_id` within the tenant.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Client type (`public` or `confidential`).
    pub kind: ClientKindSchema,
    /// Token-endpoint authentication method.
    pub auth_method: ClientAuthMethodSchema,
    /// Initial plaintext `client_secret` when creating a new confidential client.
    /// Omit (or pass `null`) when updating an existing client; overwriting an existing client's
    /// live secret is blocked by `rciam-mcp` safety policy.
    #[serde(default)]
    pub secret: Option<String>,
    /// Allowed OAuth 2.0 redirect URIs.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Allowed OIDC RP-Initiated Logout 1.0 post-logout redirect URIs.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// Optional OIDC Back-Channel Logout 1.0 endpoint URI.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// Whether the `sid` claim is required in back-channel logout tokens.
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    /// Optional OIDC Front-Channel Logout 1.0 endpoint URI.
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    /// Whether `iss` and `sid` parameters are required in front-channel logout requests.
    #[serde(default)]
    pub frontchannel_logout_session_required: bool,
    /// Enabled OAuth 2.0 grant types for this client.
    #[serde(default)]
    pub allowed_grants: Vec<GrantTypeSchema>,
    /// Space-delimited list of allowed OAuth/OIDC scopes.
    #[serde(default)]
    pub allowed_scopes: String,
    /// Per-client RFC 8707 resource access policy.
    #[serde(default)]
    pub resource_policy: ClientResourcePolicySchema,
    /// Whether interactive user consent is required (defaults to `true` on create).
    #[serde(default)]
    pub consent_required: Option<bool>,
    /// Whether issued access tokens must be sender-constrained with RFC 9449 DPoP.
    #[serde(default)]
    pub dpop_bound_access_tokens: bool,
    /// Whether the client is enabled (defaults to `true` on create).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Per-client RFC 8693 Token Exchange / On-Behalf-Of policy.
    #[serde(default)]
    pub obo_policy: ClientOboPolicySchema,
    /// B2B organization mode (`disabled`, `optional`, or `required`).
    #[serde(default)]
    pub organization_mode: Option<String>,
    /// Optional token contract reference (`global:<slug>` or `tenant:<slug>`).
    #[serde(default)]
    pub token_contract: Option<String>,
    /// Optional authentication flow slug override.
    #[serde(default)]
    pub auth_flow_slug: Option<String>,
    /// Inline public JWKS JSON object for `private_key_jwt` authentication.
    #[serde(default)]
    pub jwks: Option<Value>,
    /// Remote JWKS URI for `private_key_jwt` authentication.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Client administrator email for `client_secret` rotation notifications.
    #[serde(default)]
    pub admin_email: Option<String>,
    /// Per-client `client_secret` rotation policy (`null` inherits tenant policy).
    #[serde(default)]
    pub secret_rotation_policy: Option<ClientSecretRotationPolicySchema>,
    /// Optional HTTPS webhook URL notified on automatic secret rotation.
    #[serde(default)]
    pub secret_rotation_webhook_url: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertClientToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// `UpsertClientRequest` JSON body.
    pub payload: UpsertClientPayload,
}

// ============================================================================
// 3. set_client_assignments (`ClientAssignmentsDto`)
// ============================================================================

/// Request body for `PUT /t/{tenant_slug}/admin/clients/{client_id}/assignments`.
/// Passing empty arrays clears all restrictions so all eligible tenant users may log in.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct ClientAssignmentsPayload {
    /// Local user UUIDs allowed to log in to this client.
    #[serde(default)]
    pub user_ids: Vec<String>,
    /// Local group UUIDs whose members are allowed to log in to this client.
    #[serde(default)]
    pub group_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetClientAssignmentsToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// OAuth/OIDC client identifier.
    pub client_id: String,
    /// `ClientAssignmentsDto` JSON body.
    pub payload: ClientAssignmentsPayload,
}

// ============================================================================
// 4. update_client_secret_rotation (`UpdateClientSecretRotationRequest`)
// ============================================================================

/// Request body for `PUT /t/{tenant_slug}/admin/clients/{client_id}/secret-rotation`.
/// Tri-state semantics: omit a field to keep its current value, or pass `null` to clear/reset.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpdateClientSecretRotationPayload {
    /// Per-client rotation policy (`null` resets to inheriting tenant policy; omit keeps current).
    #[serde(default)]
    pub policy: Option<ClientSecretRotationPolicySchema>,
    /// Client admin email notified 7 days prior and upon rotation (`null` clears; omit keeps current).
    #[serde(default)]
    pub admin_email: Option<String>,
    /// HTTPS webhook URL invoked on secret rotation (`null` clears URL and secret; omit keeps current).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Clears the existing HMAC-SHA256 signing secret when set to `null`; omitted keeps current.
    /// Setting a plaintext secret string is rejected by `rciam-mcp` safety policy.
    #[serde(default)]
    pub webhook_secret: Option<()>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateClientSecretRotationToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// OAuth/OIDC client identifier.
    pub client_id: String,
    /// `UpdateClientSecretRotationRequest` JSON body.
    pub payload: UpdateClientSecretRotationPayload,
}

// ============================================================================
// 5. upsert_resource (`UpsertResourceRequest`)
// ============================================================================

/// Request body for `POST /t/{tenant_slug}/admin/resources`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpsertResourcePayload {
    /// Optional existing resource UUID when updating by ID.
    #[serde(default)]
    pub id: Option<String>,
    /// RFC 8707 resource indicator URI or identifier (must not contain `#` fragment).
    pub identifier: String,
    /// Human-readable display name for the protected resource.
    pub name: String,
    /// Optional description of the resource server / API.
    #[serde(default)]
    pub description: String,
    /// Whether the resource is enabled (defaults to `true` on create).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Space-delimited list of scopes supported by this resource.
    #[serde(default)]
    pub allowed_scopes: String,
    /// Optional access-token TTL override in seconds when issuing tokens for this resource.
    #[serde(default)]
    pub token_ttl_secs: Option<u64>,
    /// Optional token contract reference (`global:<slug>` or `tenant:<slug>`).
    #[serde(default)]
    pub token_contract: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertResourceToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// `UpsertResourceRequest` JSON body.
    pub payload: UpsertResourcePayload,
}

// ============================================================================
// 6. upsert_group (`UpsertGroupRequest`)
// ============================================================================

/// Request body for `POST /t/{tenant_slug}/admin/groups`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpsertGroupPayload {
    /// Group name within the tenant.
    pub name: String,
    /// Optional human-readable group description.
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertGroupToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// `UpsertGroupRequest` JSON body.
    pub payload: UpsertGroupPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateGroupToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Group UUID.
    pub group_id: String,
    /// `UpsertGroupRequest` JSON body.
    pub payload: UpsertGroupPayload,
}

// ============================================================================
// 7. extend_session (`ExtendSessionRequest`)
// ============================================================================

/// Request body for `POST /t/{tenant_slug}/admin/sessions/{session_id}/extend`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct ExtendSessionPayload {
    /// Number of seconds to extend the active session expiration by.
    pub extend_by_secs: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExtendSessionToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Active session UUID.
    pub session_id: String,
    /// `ExtendSessionRequest` JSON body.
    pub payload: ExtendSessionPayload,
}

// ============================================================================
// 8 & 9. upsert_contract / upsert_global_contract (`UpsertTokenContractRequest`)
// ============================================================================

/// Which JWT(s) a contract claim rule populates.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenTargetSchema {
    #[default]
    AccessToken,
    IdToken,
    Both,
}

/// Expected output type for a contract claim rule (enables save-time CEL type-checking).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTypeSchema {
    String,
    Bool,
    Int,
    StringList,
    #[default]
    Json,
}

/// How a contract claim value is produced from `AuthContext`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ClaimSourceSchema {
    /// Dot-separated lookup path into `AuthContext` (e.g. `user.attributes.dept`).
    Path(String),
    /// Constant JSON value.
    Static(Value),
    /// CEL expression evaluated against `AuthContext`.
    Cel(String),
}

/// Single claim mapping rule within a `TokenContract`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ContractClaimRuleSchema {
    /// Target JWT claim name.
    pub name: String,
    /// Target token(s): `access_token`, `id_token`, or `both`.
    #[serde(default)]
    pub target: TokenTargetSchema,
    /// Expected claim value type.
    #[serde(default)]
    pub claim_type: ClaimTypeSchema,
    /// Whether issuance fails if the claim resolves to null/missing.
    #[serde(default)]
    pub required: bool,
    /// Optional OAuth scope required before emitting this claim.
    #[serde(default)]
    pub required_scope: Option<String>,
    /// Claim value source (`path`, `static`, or `cel`).
    pub source: ClaimSourceSchema,
}

/// Request body for `PUT /t/{tenant_slug}/admin/contracts/{slug}` and
/// `PUT /t/{tenant_slug}/admin/global-contracts/{slug}`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpsertTokenContractPayload {
    /// Human-readable display name for the token contract.
    #[serde(default)]
    pub display_name: String,
    /// Optional parent contract reference (`global:<slug>` or `tenant:<slug>`).
    #[serde(default)]
    pub extends: Option<String>,
    /// Ordered claim mapping rules.
    #[serde(default)]
    pub claims: Vec<ContractClaimRuleSchema>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertContractToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Token contract slug.
    pub slug: String,
    /// `UpsertTokenContractRequest` JSON body.
    pub payload: UpsertTokenContractPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpsertGlobalContractToolInput {
    /// Target tenant slug used to route the admin call (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Global token contract slug.
    pub slug: String,
    /// `UpsertTokenContractRequest` JSON body.
    pub payload: UpsertTokenContractPayload,
}

// ============================================================================
// 10. update_tenant_settings (`TenantSettings` policy subset; merges onto current)
// ============================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScopeDefinitionSchema {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub standard: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDefaultAccessSchema {
    #[default]
    DenyByDefault,
    AllowByDefault,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TenantResourcePolicySchema {
    #[serde(default)]
    pub require_registered_resources: Option<bool>,
    #[serde(default)]
    pub default_client_access: Option<ResourceDefaultAccessSchema>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalResourceDefaultAccessSchema {
    #[default]
    DenyAll,
    AllowPolicyList,
    AllowAllTenantResources,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CimdResourcePolicySchema {
    #[serde(default)]
    pub default_access: ExternalResourceDefaultAccessSchema,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub blocked_resources: Vec<String>,
    #[serde(default)]
    pub honor_document_resources: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CimdPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_grants: Vec<GrantTypeSchema>,
    #[serde(default)]
    pub block_private_networks: Option<bool>,
    #[serde(default)]
    pub require_private_key_jwt_for_obo: Option<bool>,
    #[serde(default)]
    pub resource_policy: Option<CimdResourcePolicySchema>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TokenExchangePolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allow_impersonation: Option<bool>,
    #[serde(default)]
    pub require_actor_token: Option<bool>,
    #[serde(default)]
    pub require_scope_downscoping: Option<bool>,
    #[serde(default)]
    pub max_delegation_depth: Option<u8>,
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
    #[serde(default)]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DpopPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub require_dpop_for_public_clients: Option<bool>,
    #[serde(default)]
    pub require_nonce: Option<bool>,
    #[serde(default)]
    pub proof_max_age_secs: Option<u64>,
    #[serde(default)]
    pub allowed_algs: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ParPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub require_pushed_authorization_requests: Option<bool>,
    #[serde(default)]
    pub request_uri_ttl_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DcrResourcePolicySchema {
    #[serde(default)]
    pub default_access: ExternalResourceDefaultAccessSchema,
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    #[serde(default)]
    pub default_resources: Vec<String>,
    #[serde(default)]
    pub blocked_resources: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DynamicClientRegistrationPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub require_initial_access_token: Option<bool>,
    #[serde(default)]
    pub required_initial_access_scope: Option<String>,
    #[serde(default)]
    pub allowed_grants: Vec<GrantTypeSchema>,
    #[serde(default)]
    pub allowed_auth_methods: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub blocked_scopes: Vec<String>,
    #[serde(default)]
    pub resource_policy: Option<DcrResourcePolicySchema>,
    #[serde(default)]
    pub default_consent_required: Option<bool>,
    #[serde(default)]
    pub require_https_redirect_uris: Option<bool>,
    #[serde(default)]
    pub trusted_software_statement_jwks: Option<Value>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaProviderSchema {
    #[default]
    Builtin,
    Turnstile,
    Hcaptcha,
    Recaptcha,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CaptchaPolicySchema {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: CaptchaProviderSchema,
    #[serde(default)]
    pub site_key: Option<String>,
    /// Clears the existing CAPTCHA secret key when set to `null`; omitted keeps current.
    /// Setting a plaintext secret key string is rejected by `rciam-mcp` safety policy.
    #[serde(default)]
    pub secret_key: Option<()>,
    #[serde(default)]
    pub secret_key_configured: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BotDetectionPolicySchema {
    #[serde(default)]
    pub honeypot_enabled: Option<bool>,
    #[serde(default)]
    pub min_submit_secs: Option<u64>,
    #[serde(default)]
    pub block_suspicious_user_agents: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SelfRegistrationPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default)]
    pub blocked_email_domains: Vec<String>,
    #[serde(default)]
    pub allowed_ip_cidrs: Vec<String>,
    #[serde(default)]
    pub blocked_ip_cidrs: Vec<String>,
    #[serde(default)]
    pub require_email_verification: Option<bool>,
    #[serde(default)]
    pub verification_token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub default_groups: Vec<String>,
    #[serde(default)]
    pub rate_limit_max_requests: Option<u32>,
    #[serde(default)]
    pub rate_limit_window_secs: Option<u64>,
    #[serde(default)]
    pub captcha: Option<CaptchaPolicySchema>,
    #[serde(default)]
    pub bot_detection: Option<BotDetectionPolicySchema>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LockoutPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub max_failed_attempts: Option<u32>,
    #[serde(default)]
    pub base_lockout_secs: Option<u64>,
    #[serde(default)]
    pub max_lockout_secs: Option<u64>,
    #[serde(default)]
    pub exponential_backoff: Option<bool>,
    #[serde(default)]
    pub reset_window_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreachedPasswordModeSchema {
    #[default]
    Block,
    Warn,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BreachedPasswordPolicySchema {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<BreachedPasswordModeSchema>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub fail_open: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UnlockUserToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// User UUID to unlock.
    pub user_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PasswordPolicySchema {
    #[serde(default)]
    pub min_length: Option<usize>,
    #[serde(default)]
    pub max_length: Option<usize>,
    #[serde(default)]
    pub require_uppercase: Option<bool>,
    #[serde(default)]
    pub require_lowercase: Option<bool>,
    #[serde(default)]
    pub require_digit: Option<bool>,
    #[serde(default)]
    pub require_special: Option<bool>,
    #[serde(default)]
    pub disallow_email_substring: Option<bool>,
    #[serde(default)]
    pub forbidden_passwords: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionPolicySchema {
    #[serde(default)]
    pub max_ttl_secs: u64,
    #[serde(default)]
    pub inactivity_timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClientSecretRotationTenantPolicySchema {
    #[serde(default)]
    pub policy: ClientSecretRotationPolicySchema,
    #[serde(default)]
    pub grace_period_secs: Option<u64>,
    #[serde(default)]
    pub default_admin_email: Option<String>,
    #[serde(default)]
    pub default_webhook_url: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ThemePresetSchema {
    #[default]
    Modern,
    Minimal,
    Corporate,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ColorModeSchema {
    #[default]
    Auto,
    Light,
    Dark,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthLayoutSchema {
    #[default]
    Centered,
    SplitScreen,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BorderRadiusScaleSchema {
    Sharp,
    #[default]
    Rounded,
    Pill,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FontFamilySchema {
    #[default]
    System,
    Sans,
    Serif,
    Mono,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TenantBrandingSchema {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default)]
    pub logo_alt: Option<String>,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub tagline: Option<String>,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub privacy_url: Option<String>,
    #[serde(default)]
    pub terms_url: Option<String>,
    #[serde(default)]
    pub footer_text: Option<String>,
    #[serde(default)]
    pub preset: ThemePresetSchema,
    #[serde(default)]
    pub color_mode: ColorModeSchema,
    #[serde(default)]
    pub layout: AuthLayoutSchema,
    #[serde(default)]
    pub primary_color: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub background_color: Option<String>,
    #[serde(default)]
    pub surface_color: Option<String>,
    #[serde(default)]
    pub text_color: Option<String>,
    #[serde(default)]
    pub border_radius: BorderRadiusScaleSchema,
    #[serde(default)]
    pub font_family: FontFamilySchema,
}

/// Top-level `TenantSettings` policy fields accepted by `update_tenant_settings`.
///
/// Only caller-provided top-level keys are merged onto the tenant's existing settings from
/// `GET /admin/tenant/settings`, so omitted top-level keys are preserved intact.
/// `hooks` and `external_apis` are excluded by `rciam-mcp` safety policy.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpdateTenantSettingsPayload {
    #[serde(default)]
    pub access_token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub id_token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub refresh_token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub key_grace_period_secs: Option<u64>,
    #[serde(default)]
    pub default_signing_algorithm: Option<SigningAlgorithmSchema>,
    #[serde(default)]
    pub default_encryption_algorithm: Option<EncryptionAlgorithmSchema>,
    #[serde(default)]
    pub require_pkce_for_public_clients: Option<bool>,
    #[serde(default)]
    pub include_groups_in_access_token: Option<bool>,
    #[serde(default)]
    pub include_groups_in_id_token: Option<bool>,
    /// Per-tenant RBAC token emission settings.
    #[serde(default)]
    pub rbac: Option<RbacSettingsSchema>,
    #[serde(default)]
    pub allowed_grants: Option<Vec<GrantTypeSchema>>,
    #[serde(default)]
    pub supported_scopes: Option<Vec<ScopeDefinitionSchema>>,
    #[serde(default)]
    pub resource_policy: Option<TenantResourcePolicySchema>,
    #[serde(default)]
    pub cimd: Option<CimdPolicySchema>,
    #[serde(default)]
    pub token_exchange: Option<TokenExchangePolicySchema>,
    #[serde(default)]
    pub dpop: Option<DpopPolicySchema>,
    #[serde(default)]
    pub par: Option<ParPolicySchema>,
    #[serde(default)]
    pub dcr: Option<DynamicClientRegistrationPolicySchema>,
    #[serde(default)]
    pub self_registration: Option<SelfRegistrationPolicySchema>,
    #[serde(default)]
    pub password_policy: Option<PasswordPolicySchema>,
    #[serde(default)]
    pub lockout_policy: Option<LockoutPolicySchema>,
    #[serde(default)]
    pub breached_password_policy: Option<BreachedPasswordPolicySchema>,
    #[serde(default)]
    pub session_policy: Option<SessionPolicySchema>,
    #[serde(default)]
    pub client_secret_rotation: Option<ClientSecretRotationTenantPolicySchema>,
    #[serde(default)]
    pub branding: Option<TenantBrandingSchema>,
    #[serde(default)]
    pub default_token_contract: Option<String>,
    #[serde(default)]
    pub default_auth_flow_slug: Option<String>,
    #[serde(default)]
    pub attributes: Option<BTreeMap<String, Value>>,
    /// Unified authenticators, WebAuthn/passkey, Email OTP, and recovery policy.
    #[serde(default)]
    pub authenticators: Option<Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateTenantSettingsToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Full or partial `TenantSettings` policy object (merged onto existing settings;
    /// `hooks` and `external_apis` are forbidden by `rciam-mcp` safety policy).
    pub payload: UpdateTenantSettingsPayload,
}

// ============================================================================
// Organizations (`CreateOrganizationRequest`, `UpdateOrganizationRequest`, etc.)
// ============================================================================

/// Request body for `POST /t/{tenant_slug}/admin/organizations`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct CreateOrganizationPayload {
    /// Unique organization slug within the tenant (lowercase alphanumeric and hyphens).
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Verified email domains used for Home-Realm Discovery (HRD).
    #[serde(default)]
    pub verified_domains: Vec<String>,
    /// Optional partial branding override object applied on hosted login & consent screens.
    #[serde(default)]
    pub branding_override: Option<Value>,
    /// Optional arbitrary metadata JSON object exposed in `AuthContext.org.metadata`.
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, Value>>,
    /// Whether the organization is enabled (defaults to `true`).
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateOrganizationToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// `CreateOrganizationRequest` JSON body.
    pub payload: CreateOrganizationPayload,
}

/// Request body for `PUT /t/{tenant_slug}/admin/organizations/{org_id}`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpdateOrganizationPayload {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub verified_domains: Option<Vec<String>>,
    /// Pass `null` to clear an existing branding override, or omit to leave unchanged.
    #[serde(default)]
    pub branding_override: Option<Value>,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateOrganizationToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Organization UUID or slug.
    pub org_id: String,
    /// `UpdateOrganizationRequest` JSON body.
    pub payload: UpdateOrganizationPayload,
}

/// Request body for `POST /t/{tenant_slug}/admin/organizations/{org_id}/members`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct AddOrganizationMemberPayload {
    /// Local user UUID to add to the organization.
    pub user_id: String,
    /// Organization-scoped roles assigned to the member.
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddOrganizationMemberToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Organization UUID or slug.
    pub org_id: String,
    /// `AddOrganizationMemberRequest` JSON body.
    pub payload: AddOrganizationMemberPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RemoveOrganizationMemberToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Organization UUID or slug.
    pub org_id: String,
    /// Local user UUID to remove from the organization.
    pub user_id: String,
}

/// Request body for `POST /t/{tenant_slug}/admin/organizations/{org_id}/idps`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct BindOrganizationIdpPayload {
    /// Tenant upstream Identity Provider UUID to bind to this organization.
    pub idp_id: String,
    /// Automatically redirect matching organization/HRD logins to this IdP (at most one per org).
    #[serde(default)]
    pub auto_redirect: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BindOrganizationIdpToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Organization UUID or slug.
    pub org_id: String,
    /// `BindOrganizationIdpRequest` JSON body.
    pub payload: BindOrganizationIdpPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UnbindOrganizationIdpToolInput {
    /// Target tenant slug (defaults to `MCP_TENANT` when configured).
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Organization UUID or slug.
    pub org_id: String,
    /// Tenant upstream Identity Provider UUID to unbind from the organization.
    pub idp_id: String,
}

/// Per-tenant RBAC token emission settings.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RbacSettingsSchema {
    #[serde(default)]
    pub include_roles_in_access_token: Option<bool>,
    #[serde(default)]
    pub include_permissions_in_access_token: Option<bool>,
    #[serde(default)]
    pub include_roles_in_id_token: Option<bool>,
    #[serde(default)]
    pub include_permissions_in_id_token: Option<bool>,
    #[serde(default)]
    pub require_roles_scope: Option<bool>,
    #[serde(default)]
    pub intersect_permissions_with_scopes: Option<bool>,
    #[serde(default)]
    pub max_roles_per_token: Option<usize>,
    #[serde(default)]
    pub max_permissions_per_token: Option<usize>,
}

/// Request body for `POST /t/{tenant_slug}/admin/roles`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct CreateRolePayload {
    /// Role name (`^[a-z0-9][a-z0-9:._-]{1,63}$`).
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Optional client ID to create a client-scoped role.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateRoleToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub payload: CreateRolePayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct UpdateRolePayload {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateRoleToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Role UUID.
    pub role_id: String,
    pub payload: UpdateRolePayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct CreatePermissionPayload {
    /// Permission name (`^[a-z0-9][a-z0-9:._-]{0,127}$`).
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Optional RFC 8707 resource UUID binding this permission to an API.
    #[serde(default)]
    pub resource_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreatePermissionToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub payload: CreatePermissionPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct SetRolePermissionsPayload {
    pub permission_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetRolePermissionsToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub role_id: String,
    pub payload: SetRolePermissionsPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct AssignSubjectRolesPayload {
    pub role_ids: Vec<String>,
    /// Optional organization UUID scoping this assignment.
    #[serde(default)]
    pub organization_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AssignUserRolesToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub user_id: String,
    pub payload: AssignSubjectRolesPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AssignGroupRolesToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub group_id: String,
    pub payload: AssignSubjectRolesPayload,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct AssignClientRolesPayload {
    pub role_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AssignClientRolesToolInput {
    #[serde(default)]
    pub tenant_slug: Option<String>,
    pub client_id: String,
    pub payload: AssignClientRolesPayload,
}
