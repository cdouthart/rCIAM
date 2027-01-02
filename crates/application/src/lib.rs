//! Application layer: use cases, discovery builders, and flow orchestration.

pub mod admin;
pub mod admin_authenticators;
pub mod audit;
pub mod auth_flow;
pub mod auth_flow_engine;
pub mod bootstrap;
pub mod cache;
pub mod cel;
pub mod client_auth;
pub mod contracts;
pub mod dcr;
pub mod discovery;
pub mod email_otp;
pub mod federation;
pub mod grants;
pub mod hooks;
pub mod keys;
pub mod mfa;
pub mod organization;
pub mod rbac;
pub mod recovery;
pub mod registration;
pub mod resources;
pub mod secret_rotation;
pub mod self_service;
pub mod session;
pub mod tenant;
pub mod threat_protection;
pub mod user_stores;
pub mod webauthn;
pub mod webhook;

pub use admin::{AdminService, AdminSessionInfo, GlobalSettingsView, SERVER_BASE_URL_SETTING_KEY};
pub use admin_authenticators::{
    AdminAuthenticatorService, AdminAuthenticatorSummary, AdminRevokeOutcome, BulkActionKind,
    BulkExecuteItem, BulkExecuteOutcome, BulkPreviewOutcome, MAX_BULK_AUTHENTICATOR_USERS,
};
pub use auth_flow::{
    AuthService, AuthorizeInput, AuthorizeOutcome, ConsentPrompt, PushAuthRequestInput,
    PushAuthRequestOutcome, RpInitiatedLogoutInput, RpInitiatedLogoutOutcome,
};
pub use auth_flow_engine::{
    AuthFlowEngine, BUILTIN_BROWSER_DEFAULT, BUILTIN_FEDERATED_ONLY, BUILTIN_IDENTIFIER_FIRST_HRD,
    BUILTIN_LOCAL_MFA_REQUIRED, FlowPrompt, FlowStepOutcome, IdpSummary, MfaEnrollmentSubmission,
    PromptOption, StartFlowInput, StepSubmission, append_org_to_authorize_return_to, builtin_flow,
    list_builtin_flows,
};
pub use bootstrap::{
    BootstrapClient, BootstrapGroup, BootstrapIdp, BootstrapImportSummary, BootstrapManifest,
    BootstrapOidcIdpConfig, BootstrapTenant, BootstrapTenantSettings, BootstrapTokenContract,
    BootstrapUser,
};
pub use cache::TtlCache;
pub use contracts::{EvaluatedContractClaims, TokenContractService};
pub use dcr::{DcrInput, DcrResult, DynamicClientRegistrationService};
pub use discovery::{
    DiscoveryDocument, build_oidc_discovery, build_oidc_discovery_with_acr_values,
    build_oidc_discovery_with_global_scopes,
};
pub use email_otp::{
    EmailOtpService, InMemoryOtpRateLimitStore, compute_otp_hmac, constant_time_eq,
    generate_numeric_otp,
};
pub use federation::{
    FederationCallbackOutcome, FederationCallbackResult, FederationService, LinkableIdpSummary,
    OidcCallbackInput, PendingLinkView, SelfServiceIdentitiesSummary,
};
pub use grants::assertion::{JwtBearerGrantHandler, Saml2BearerGrantHandler};
pub use grants::authorization_code::AuthorizationCodeGrantHandler;
pub use grants::client_credentials::ClientCredentialsGrantHandler;
pub use grants::device_code::{
    DeviceAuthorizationResponse, DeviceAuthorizationService, DeviceCodeGrantHandler,
    DeviceConsentOutcome,
};
pub use grants::refresh_token::RefreshTokenGrantHandler;
pub use grants::token_exchange::TokenExchangeGrantHandler;
pub use grants::{GrantHandler, GrantRegistry, TokenRequestInput, TokenResponse, TokenService};
pub use hooks::HookPipeline;
pub use organization::{
    CreateInvitationInput, CreateOrganizationInput, CreatedInvitation, InvitationPreview,
    OrganizationService, UpdateOrganizationInput,
};
pub use rbac::{
    CreatePermissionInput, CreateRoleInput, PERM_RBAC_READ, PERM_RBAC_WRITE, RbacPrincipal,
    RbacService, RbacTarget, RbacTokenKind, UpdateRoleInput, apply_rbac_claims, compute_effective,
};
pub use self_service::{
    AuthenticatorSummary, RemoveAuthenticatorOutcome, SelfServiceAuthenticatorService,
};
pub use webauthn::{
    WebAuthnService, hash_browser_binding, is_counter_regression, resolve_rp_config,
};
pub use webhook::{
    CreateWebhookInput, UpdateWebhookInput, WebhookAuditConsumer, WebhookDirectEnqueueTee,
    WebhookService, build_event_payload, build_test_payload, compute_retry_backoff,
    generate_signing_secret,
};

/// Filters `required_tags` to only keys defined on at least one user or identity provider
/// in the tenant. Parameters whose key is not defined on any user or IdP are ignored.
pub async fn filter_to_defined_tags(
    tenant_id: rciam_domain::values::ids::TenantId,
    users: &dyn rciam_domain::ports::repositories::UserRepository,
    federation: Option<&dyn rciam_domain::ports::repositories::FederationRepository>,
    required_tags: &std::collections::BTreeMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>, rciam_domain::error::DomainError> {
    if required_tags.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let idps = match federation {
        Some(fed) => fed.list_idps(tenant_id).await?,
        None => Vec::new(),
    };
    filter_to_defined_tags_with_idps(tenant_id, users, &idps, required_tags).await
}

/// Variant of [`filter_to_defined_tags`] that reuses an already-loaded slice of tenant IdPs
/// and only queries `users.list_tag_keys_for_tenant` when unresolved tag keys remain.
pub async fn filter_to_defined_tags_with_idps(
    tenant_id: rciam_domain::values::ids::TenantId,
    users: &dyn rciam_domain::ports::repositories::UserRepository,
    idps: &[rciam_domain::models::federation::IdentityProvider],
    required_tags: &std::collections::BTreeMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>, rciam_domain::error::DomainError> {
    if required_tags.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let mut defined_keys: std::collections::BTreeSet<String> = idps
        .iter()
        .flat_map(|idp| idp.tags.keys().cloned())
        .collect();
    if required_tags.keys().any(|k| !defined_keys.contains(k)) {
        defined_keys.extend(users.list_tag_keys_for_tenant(tenant_id).await?);
    }
    Ok(required_tags
        .iter()
        .filter(|(k, _)| defined_keys.contains(*k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect())
}
pub use keys::{JwksDocument, KeyManagerService};
pub use mfa::{LoginOutcome, MfaService};
pub use recovery::AccountRecoveryService;
pub use registration::{
    RegisterOutcome, RegisterUserInput, RegistrationChallenge, RegistrationService,
};
pub use resources::{ResourcePolicyService, ValidatedResources};
pub use secret_rotation::{
    ClientSecretRotationService, RotationSweepSummary, SecretRotationResult, WARNING_LEAD_DAYS,
    WEBHOOK_EVENT_SECRET_ROTATED, compute_next_rotation_at, effective_rotation_policy,
    generate_client_secret, supports_secret_rotation,
};
pub use session::{new_session, revoke_session_and_tokens, validate_and_touch_session};
pub use tenant::{BaseUrlTenantRepository, TenantService};
pub use user_stores::UserStoreService;
