//! Application layer: use cases, discovery builders, and flow orchestration.

pub mod admin;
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
pub mod federation;
pub mod grants;
pub mod hooks;
pub mod keys;
pub mod mfa;
pub mod registration;
pub mod resources;
pub mod secret_rotation;
pub mod session;
pub mod tenant;

pub use admin::{AdminService, AdminSessionInfo, GlobalSettingsView, SERVER_BASE_URL_SETTING_KEY};
pub use auth_flow::{
    AuthService, AuthorizeInput, AuthorizeOutcome, ConsentPrompt, PushAuthRequestInput,
    PushAuthRequestOutcome,
};
pub use auth_flow_engine::{
    AuthFlowEngine, BUILTIN_BROWSER_DEFAULT, BUILTIN_FEDERATED_ONLY, BUILTIN_LOCAL_MFA_REQUIRED,
    FlowPrompt, FlowStepOutcome, IdpSummary, MfaEnrollmentSubmission, PromptOption, StartFlowInput,
    StepSubmission, builtin_flow, list_builtin_flows,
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
pub use federation::{
    FederationCallbackOutcome, FederationCallbackResult, FederationService, OidcCallbackInput,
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
pub use keys::{JwksDocument, KeyManagerService};
pub use mfa::{LoginOutcome, MfaService};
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
