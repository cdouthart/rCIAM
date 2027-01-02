use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::extract::FromRef;
use axum::http::header::HeaderName;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use rciam_application::{
    AccountRecoveryService, AdminAuthenticatorService, AdminService, AuthFlowEngine, AuthService,
    DeviceAuthorizationService, DynamicClientRegistrationService, EmailOtpService,
    FederationService, KeyManagerService, MfaService, OrganizationService, RbacService,
    RegistrationService, SelfServiceAuthenticatorService, TenantService, TokenService,
    UserStoreService, WebAuthnService, WebhookService,
};
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};

use crate::dto::{
    DeviceAuthorizationResponseDto, DiscoveryResponse, HealthResponse, JwksResponse,
    ParResponseDto, ProtectedResourceMetadataResponse, TokenResponseDto,
};
use crate::error::ErrorResponseBody;
use crate::handlers::admin::{
    AuthFlowDto, BootstrapImportSummaryDto, ClientAssignmentsDto, ClientSecretRotationStatusDto,
    ClientSummaryDto, CreateUserRequest, EffectiveScopesDto, ExtendSessionRequest,
    GlobalSettingsDto, GroupMembersResponseDto, GroupSummaryDto, IdpDryRunSessionDto,
    IdpSummaryDto, KeyOperationRequestDto, KeySummaryDto, OidcDiscoverRequest,
    OidcDiscoveryMetadataDto, OidcIdpSummaryDto, PatchGroupMembersRequest,
    RotateClientSecretResponse, SessionSummaryDto, SetGroupMembersRequest, SetUserGroupsRequest,
    SetUserTagsRequest, TenantSummaryDto, TestTokenContractRequest, TestTokenContractResponse,
    TokenContractDto, UpdateClientSecretRotationRequest, UpdateGlobalSettingsRequest,
    UpdateUserRequest, UpsertAuthFlowRequest, UpsertClientRequest, UpsertGlobalScopeRequest,
    UpsertGroupRequest, UpsertIdpRequest, UpsertTenantRequest, UpsertTokenContractRequest,
    UserSummaryDto,
};
use crate::handlers::admin_authenticators::{
    AdminAuthenticatorDto, AdminEmailChangeRequest, AdminReasonRequest, AdminRenameRequest,
    AdminRevokeRequest, AdminRevokeResponse, BulkExecuteItemDto, BulkExecuteRequest,
    BulkExecuteResponse, BulkPreviewRequest, BulkPreviewResponse, EnrollmentInvitationResponse,
};
use crate::handlers::auth_flow::{
    FlowOutcomeResponse, FlowStepRequest, MfaEnrollmentActionDto, StartFlowRequest,
    StepSubmissionDto,
};
use crate::handlers::auth_ui::{LoginRequest, LoginResponse};
use crate::handlers::discovery::WebAuthnRelatedOriginsResponse;
use crate::handlers::email_otp::{
    SendEmailOtpRequest, SendEmailOtpResponse, VerifyEmailOtpRequest, VerifyEmailOtpResponse,
};
use crate::handlers::oauth::{
    AuthorizeFormRequest, DeviceAuthFormRequest, DynamicClientRegistrationRequest,
    DynamicClientRegistrationResponse, IntrospectFormRequest, IntrospectionResponseDto,
    LogoutParams, ParFormRequest, RevokeFormRequest, TokenFormRequest, UserinfoFormRequest,
};
use crate::handlers::registration::{
    RegisterApiRequest, RegisterApiResponse, VerifyEmailApiRequest, VerifyEmailApiResponse,
};
use crate::handlers::self_service::{
    AuthenticatorSummaryDto, EmailChangeStartRequest, EmailChangeVerifyRequest,
    RemoveAuthenticatorResponse, RenameAuthenticatorRequest, SelfRegStartRequest,
    SelfRegStartResponse, SelfRegVerifyRequest, SelfRegVerifyResponse, TotpEnrollStartResponse,
    TotpEnrollVerifyRequest, WebAuthnEnrollOptionsRequest, WebAuthnEnrollOptionsResponse,
    WebAuthnEnrollVerifyRequest,
};
use crate::handlers::webauthn::{
    WebAuthnAuthOptionsResponse, WebAuthnAuthVerifyRequest, WebAuthnAuthVerifyResponse,
};
use crate::handlers::{
    admin, admin_authenticators, auth_flow, auth_ui, discovery, email_otp, federation, health,
    jwks, oauth, organizations, rbac, recovery, registration, self_service, user_stores, webauthn,
    webhooks,
};
use crate::templates::TemplateEngine;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "rCIAM API",
        version = "0.1.0",
        description = "Multi-tenant Customer Identity and Access Management (CIAM) Platform"
    ),
    modifiers(&SecurityAddon),
    paths(
        health::healthz,
        health::readyz,
        discovery::openid_configuration,
        discovery::oauth_authorization_server,
        discovery::oauth_protected_resource,
        discovery::webauthn_related_origins,
        discovery::apple_app_site_association,
        discovery::android_asset_links,
        jwks::jwks,
        auth_ui::login,
        auth_ui::logout,
        auth_flow::start_flow,
        auth_flow::get_flow_prompt,
        auth_flow::submit_flow_step,
        registration::register_api,
        registration::verify_email_api,
        email_otp::send_email_otp,
        email_otp::verify_email_otp,
        webauthn::authenticate_options,
        webauthn::authenticate_verify,
        self_service::register_start,
        self_service::register_verify,
        self_service::list_authenticators,
        self_service::rename_authenticator,
        self_service::remove_authenticator,
        self_service::totp_enroll_start,
        self_service::totp_enroll_verify,
        self_service::webauthn_enroll_options,
        self_service::webauthn_enroll_verify,
        self_service::email_change_start,
        self_service::email_change_verify,
        oauth::authorize,
        oauth::authorize_post,
        oauth::par,
        oauth::device_authorization,
        oauth::token,
        oauth::revoke,
        oauth::introspect,
        oauth::userinfo,
        oauth::userinfo_post,
        oauth::end_session_get,
        oauth::end_session_post,
        oauth::register_client,
        admin::list_clients,
        admin::upsert_client,
        admin::get_client_secret_rotation,
        admin::update_client_secret_rotation,
        admin::rotate_client_secret,
        admin::delete_client_secret_webhook,
        admin::get_client_assignments,
        admin::set_client_assignments,
        admin::list_users,
        admin::create_user,
        admin::get_user,
        admin::update_user,
        admin::unlock_user,
        admin::list_sessions,
        admin::revoke_session,
        admin::extend_session,
        admin::set_user_groups,
        admin::set_user_tags,
        admin::list_groups,
        admin::upsert_group,
        admin::update_group,
        admin::get_group_members,
        admin::patch_group_members,
        admin::set_group_members,
        admin::list_keys,
        admin::generate_key,
        admin::deactivate_key,
        admin::rotate_key,
        admin::list_idps,
        admin::upsert_idp,
        admin::discover_oidc_idp,
        admin::start_idp_dry_run,
        admin::get_idp_dry_run,
        admin::get_hooks,
        admin::update_hooks,
        admin::list_tenants,
        admin::upsert_tenant,
        admin::get_tenant_settings,
        admin::update_tenant_settings,
        admin::list_audit_events,
        admin::export_audit_events,
        admin::verify_audit_chain,
        admin_authenticators::list_user_authenticators,
        admin_authenticators::rename_user_authenticator,
        admin_authenticators::suspend_user_authenticator,
        admin_authenticators::reactivate_user_authenticator,
        admin_authenticators::revoke_user_authenticator,
        admin_authenticators::revoke_all_user_authenticators,
        admin_authenticators::require_user_reenrollment,
        admin_authenticators::admin_change_email_otp,
        admin_authenticators::issue_enrollment_invitation,
        admin_authenticators::bulk_preview,
        admin_authenticators::bulk_execute,
        admin::list_effective_scopes,
        admin::list_global_scopes,
        admin::upsert_global_scope,
        admin::delete_global_scope,
        admin::import_config,
        admin::export_config,
        admin::get_global_settings,
        admin::update_global_settings,
        admin::list_contracts,
        admin::list_global_contracts,
        admin::upsert_contract,
        admin::upsert_global_contract,
        admin::delete_global_contract,
        admin::delete_contract,
        admin::test_contract,
        admin::list_resources,
        admin::upsert_resource,
        admin::delete_resource,
        admin::list_auth_flows,
        admin::create_auth_flow,
        admin::get_auth_flow,
        admin::update_auth_flow,
        admin::delete_auth_flow,
        user_stores::list_user_stores,
        user_stores::create_user_store,
        user_stores::get_user_store,
        user_stores::update_user_store,
        user_stores::delete_user_store,
        user_stores::test_user_store,
        webhooks::list_webhook_event_types,
        webhooks::list_webhooks,
        webhooks::create_webhook,
        webhooks::get_webhook,
        webhooks::update_webhook,
        webhooks::delete_webhook,
        webhooks::test_webhook,
        webhooks::list_webhook_deliveries,
        webhooks::redrive_webhook_delivery,
        organizations::list_organizations,
        organizations::create_organization,
        organizations::get_organization,
        organizations::update_organization,
        organizations::delete_organization,
        organizations::list_organization_members,
        organizations::add_organization_member,
        organizations::update_organization_member,
        organizations::remove_organization_member,
        organizations::list_organization_idps,
        organizations::bind_organization_idp,
        organizations::unbind_organization_idp,
        organizations::list_organization_invitations,
        organizations::create_organization_invitation,
        organizations::revoke_organization_invitation,
        rbac::list_roles,
        rbac::create_role,
        rbac::get_role,
        rbac::update_role,
        rbac::delete_role,
        rbac::list_role_permissions,
        rbac::set_role_permissions,
        rbac::list_permissions,
        rbac::create_permission,
        rbac::delete_permission,
        rbac::list_user_roles,
        rbac::set_user_roles,
        rbac::get_user_effective_access,
        rbac::list_group_roles,
        rbac::set_group_roles,
        rbac::list_client_roles,
        rbac::set_client_roles,
        federation::list_self_service_identities,
        federation::unlink_self_service_identity,
        federation::admin_list_user_identities,
        federation::admin_unlink_user_identity,
        recovery::password_reset_api,
        recovery::password_reset_confirm_api,
        recovery::forgot_username_api,
        recovery::regenerate_recovery_codes,
    ),
    components(schemas(
        HealthResponse,
        DiscoveryResponse,
        ProtectedResourceMetadataResponse,
        WebAuthnRelatedOriginsResponse,
        JwksResponse,
        AuthorizeFormRequest,
        UserinfoFormRequest,
        LogoutParams,
        DeviceAuthFormRequest,
        DeviceAuthorizationResponseDto,
        ParFormRequest,
        ParResponseDto,
        LoginRequest,
        LoginResponse,
        StartFlowRequest,
        FlowStepRequest,
        StepSubmissionDto,
        MfaEnrollmentActionDto,
        FlowOutcomeResponse,
        AuthFlowDto,
        UpsertAuthFlowRequest,
        RegisterApiRequest,
        RegisterApiResponse,
        VerifyEmailApiRequest,
        VerifyEmailApiResponse,
        SendEmailOtpRequest,
        SendEmailOtpResponse,
        VerifyEmailOtpRequest,
        VerifyEmailOtpResponse,
        WebAuthnAuthOptionsResponse,
        WebAuthnAuthVerifyRequest,
        WebAuthnAuthVerifyResponse,
        SelfRegStartRequest,
        SelfRegStartResponse,
        SelfRegVerifyRequest,
        SelfRegVerifyResponse,
        AuthenticatorSummaryDto,
        RenameAuthenticatorRequest,
        RemoveAuthenticatorResponse,
        TotpEnrollStartResponse,
        TotpEnrollVerifyRequest,
        WebAuthnEnrollOptionsRequest,
        WebAuthnEnrollOptionsResponse,
        WebAuthnEnrollVerifyRequest,
        EmailChangeStartRequest,
        EmailChangeVerifyRequest,
        TokenFormRequest,
        RevokeFormRequest,
        IntrospectFormRequest,
        IntrospectionResponseDto,
        DynamicClientRegistrationRequest,
        DynamicClientRegistrationResponse,
        TokenResponseDto,
        ErrorResponseBody,
        ClientAssignmentsDto,
        ClientSummaryDto,
        UpsertClientRequest,
        ClientSecretRotationStatusDto,
        UpdateClientSecretRotationRequest,
        RotateClientSecretResponse,
        UserSummaryDto,
        CreateUserRequest,
        UpdateUserRequest,
        SessionSummaryDto,
        ExtendSessionRequest,
        SetUserGroupsRequest,
        SetGroupMembersRequest,
        PatchGroupMembersRequest,
        GroupMembersResponseDto,
        SetUserTagsRequest,
        GroupSummaryDto,
        UpsertGroupRequest,
        KeyOperationRequestDto,
        KeySummaryDto,
        OidcIdpSummaryDto,
        OidcDiscoverRequest,
        OidcDiscoveryMetadataDto,
        IdpDryRunSessionDto,
        IdpSummaryDto,
        UpsertIdpRequest,
        TenantSummaryDto,
        UpsertTenantRequest,
        UpsertGlobalScopeRequest,
        EffectiveScopesDto,
        BootstrapImportSummaryDto,
        GlobalSettingsDto,
        UpdateGlobalSettingsRequest,
        TokenContractDto,
        UpsertTokenContractRequest,
        TestTokenContractRequest,
        TestTokenContractResponse,
        admin::ResourceDto,
        admin::UpsertResourceRequest,
        admin::StoredAuditEventDto,
        admin::AuditChainVerificationDto,
        AdminAuthenticatorDto,
        AdminRenameRequest,
        AdminReasonRequest,
        AdminRevokeRequest,
        AdminRevokeResponse,
        AdminEmailChangeRequest,
        EnrollmentInvitationResponse,
        BulkPreviewRequest,
        BulkPreviewResponse,
        BulkExecuteRequest,
        BulkExecuteItemDto,
        BulkExecuteResponse,
        user_stores::AttributeMappingRuleDto,
        user_stores::LdapUserStoreConfigDto,
        user_stores::LdapUserStoreConfigInput,
        user_stores::ExternalPostgresUserStoreConfigDto,
        user_stores::ExternalPostgresUserStoreConfigInput,
        user_stores::UserStoreDto,
        user_stores::UpsertUserStoreRequest,
        user_stores::TestUserStoreRequest,
        user_stores::UserStoreTestResponseDto,
        webhooks::WebhookSubscriptionDto,
        federation::UserFederatedIdentityDto,
        federation::LinkableIdpDto,
        federation::SelfServiceIdentitiesDto,
        webhooks::CreateWebhookRequest,
        webhooks::WebhookSubscriptionCreatedDto,
        webhooks::UpdateWebhookRequest,
        webhooks::WebhookSubscriptionUpdatedDto,
        webhooks::WebhookDeliveryDto,
        webhooks::WebhookDeliveriesPageDto,
        webhooks::WebhookEventTypesDto,
        organizations::OrganizationDto,
        organizations::CreateOrganizationRequest,
        organizations::UpdateOrganizationRequest,
        organizations::OrganizationMemberDto,
        organizations::OrganizationMemberDetailDto,
        organizations::OrganizationMembersPageDto,
        organizations::AddOrganizationMemberRequest,
        organizations::UpdateOrganizationMemberRequest,
        organizations::OrganizationIdpBindingDto,
        organizations::BindOrganizationIdpRequest,
        organizations::OrganizationInvitationDto,
        organizations::CreateOrganizationInvitationRequest,
        organizations::OrganizationInvitationCreatedDto,
        organizations::AcceptedInvitationDto,
        rbac::RoleDto,
        rbac::PermissionDto,
        rbac::RoleDetailDto,
        rbac::RoleAssignmentDto,
        rbac::EffectiveRbacDto,
        rbac::CreateRoleRequest,
        rbac::UpdateRoleRequest,
        rbac::CreatePermissionRequest,
        rbac::SetRolePermissionsRequest,
        rbac::SetSubjectRolesRequest,
        rbac::SetClientRolesRequest,
        recovery::PasswordResetRequestBody,
        recovery::PasswordResetConfirmBody,
        recovery::ForgotUsernameBody,
        recovery::GenericAckResponse,
        recovery::RecoveryCodesResponse
    ))
)]
pub struct ApiDoc;

/// Serializes the OpenAPI 3.1 specification as pretty-printed JSON.
pub fn openapi_json_pretty() -> serde_json::Result<String> {
    serde_json::to_string_pretty(&ApiDoc::openapi())
}

/// Configuration options for [`build_router_with_options`].
#[derive(Clone)]
pub struct RouterOptions {
    pub audit_publisher: Option<Arc<dyn AuditPublisher>>,
    pub pii_hasher: Option<Arc<dyn PiiHasher>>,
    pub trusted_proxies: Vec<String>,
    pub rate_limit_max_requests: u32,
    pub rate_limit_window: Duration,
    pub rate_limit_store: Option<Arc<dyn rciam_domain::ports::repositories::RateLimitStore>>,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            audit_publisher: None,
            pii_hasher: None,
            trusted_proxies: Vec::new(),
            rate_limit_max_requests: 120,
            rate_limit_window: Duration::from_secs(60),
            rate_limit_store: None,
        }
    }
}

/// Builds the Axum HTTP router with OpenAPI 3.1 spec at `/openapi.json`.
pub fn build_router<S>(state: S) -> Router
where
    S: Clone + Send + Sync + 'static,
    TenantService: FromRef<S>,
    KeyManagerService: FromRef<S>,
    TokenService: FromRef<S>,
    AuthService: FromRef<S>,
    MfaService: FromRef<S>,
    EmailOtpService: FromRef<S>,
    WebAuthnService: FromRef<S>,
    SelfServiceAuthenticatorService: FromRef<S>,
    DeviceAuthorizationService: FromRef<S>,
    FederationService: FromRef<S>,
    AuthFlowEngine: FromRef<S>,
    AdminService: FromRef<S>,
    AdminAuthenticatorService: FromRef<S>,
    DynamicClientRegistrationService: FromRef<S>,
    RegistrationService: FromRef<S>,
    UserStoreService: FromRef<S>,
    AccountRecoveryService: FromRef<S>,
    OrganizationService: FromRef<S>,
    RbacService: FromRef<S>,
    WebhookService: FromRef<S>,
    TemplateEngine: FromRef<S>,
{
    build_router_with_options(state, RouterOptions::default())
}

/// Builds the Axum HTTP router with explicit rate-limiting, audit, and trusted-proxy options.
pub fn build_router_with_options<S>(state: S, options: RouterOptions) -> Router
where
    S: Clone + Send + Sync + 'static,
    TenantService: FromRef<S>,
    KeyManagerService: FromRef<S>,
    TokenService: FromRef<S>,
    AuthService: FromRef<S>,
    MfaService: FromRef<S>,
    EmailOtpService: FromRef<S>,
    WebAuthnService: FromRef<S>,
    SelfServiceAuthenticatorService: FromRef<S>,
    DeviceAuthorizationService: FromRef<S>,
    FederationService: FromRef<S>,
    AuthFlowEngine: FromRef<S>,
    AdminService: FromRef<S>,
    AdminAuthenticatorService: FromRef<S>,
    DynamicClientRegistrationService: FromRef<S>,
    RegistrationService: FromRef<S>,
    UserStoreService: FromRef<S>,
    AccountRecoveryService: FromRef<S>,
    OrganizationService: FromRef<S>,
    RbacService: FromRef<S>,
    WebhookService: FromRef<S>,
    TemplateEngine: FromRef<S>,
{
    let trusted_proxies: Arc<[String]> = options.trusted_proxies.into();
    let mut rate_limiter = crate::rate_limit::RateLimiter::new(
        options.rate_limit_max_requests,
        options.rate_limit_window,
    )
    .with_trusted_proxies(trusted_proxies.iter().cloned());
    if let Some(store) = options.rate_limit_store {
        rate_limiter = rate_limiter.with_store(store);
    }
    if let (Some(audit), Some(pii_hasher)) = (options.audit_publisher, options.pii_hasher) {
        rate_limiter = rate_limiter.with_audit(audit, pii_hasher);
    }

    let rate_limited_routes = Router::new()
        .route("/auth/login", get(auth_ui::login_page).post(auth_ui::login))
        .route("/auth/login/form", post(auth_ui::login_form))
        .route("/auth/mfa/verify", post(auth_ui::mfa_verify_form))
        .route("/auth/mfa/enroll", post(auth_ui::mfa_enroll_form))
        .route("/auth/flow/custom", post(auth_ui::custom_step_form))
        .route("/auth/flow/start", post(auth_flow::start_flow))
        .route(
            "/auth/flow/{flow_session_id}",
            get(auth_flow::get_flow_prompt),
        )
        .route(
            "/auth/flow/{flow_session_id}/step",
            post(auth_flow::submit_flow_step),
        )
        .route("/auth/passkey/start", post(auth_ui::passkey_login_start))
        .route("/auth/passkey/finish", post(auth_ui::passkey_login_finish))
        .route("/auth/otp/email/send", post(email_otp::send_email_otp))
        .route("/auth/otp/email/verify", post(email_otp::verify_email_otp))
        .route(
            "/auth/webauthn/authenticate/options",
            post(webauthn::authenticate_options),
        )
        .route(
            "/auth/webauthn/authenticate/verify",
            post(webauthn::authenticate_verify),
        )
        .route("/auth/register/start", post(self_service::register_start))
        .route("/auth/register/verify", post(self_service::register_verify))
        .route(
            "/account/authenticators",
            get(self_service::list_authenticators),
        )
        .route(
            "/account/authenticators/totp/start",
            post(self_service::totp_enroll_start),
        )
        .route(
            "/account/authenticators/totp/verify",
            post(self_service::totp_enroll_verify),
        )
        .route(
            "/account/authenticators/webauthn/options",
            post(self_service::webauthn_enroll_options),
        )
        .route(
            "/account/authenticators/webauthn/verify",
            post(self_service::webauthn_enroll_verify),
        )
        .route(
            "/account/authenticators/{id}",
            axum::routing::patch(self_service::rename_authenticator)
                .delete(self_service::remove_authenticator),
        )
        .route(
            "/account/email/change/start",
            post(self_service::email_change_start),
        )
        .route(
            "/account/email/change/verify",
            post(self_service::email_change_verify),
        )
        .route(
            "/account/password",
            get(auth_ui::password_page).post(auth_ui::password_change),
        )
        .route("/account/mfa/totp/confirm", post(auth_ui::totp_confirm))
        .route(
            "/auth/register",
            get(registration::register_page).post(registration::register_api),
        )
        .route("/auth/register/form", post(registration::register_form))
        .route(
            "/auth/verify-email",
            get(registration::verify_email_page).post(registration::verify_email_api),
        )
        .route(
            "/auth/verify-email/resend",
            post(registration::resend_verification_form),
        )
        .route(
            "/auth/invitations/accept",
            get(organizations::accept_invitation_page)
                .post(organizations::accept_invitation_submit),
        )
        .route(
            "/auth/password-reset",
            get(recovery::password_reset_page).post(recovery::password_reset_api),
        )
        .route(
            "/auth/password-reset/form",
            post(recovery::password_reset_form),
        )
        .route(
            "/auth/password-reset/confirm",
            get(recovery::password_reset_confirm_page).post(recovery::password_reset_confirm_api),
        )
        .route(
            "/auth/password-reset/confirm/form",
            post(recovery::password_reset_confirm_form),
        )
        .route(
            "/auth/forgot-username",
            get(recovery::forgot_username_page).post(recovery::forgot_username_api),
        )
        .route(
            "/auth/forgot-username/form",
            post(recovery::forgot_username_form),
        )
        .route(
            "/auth/account/recovery-codes/regenerate",
            post(recovery::regenerate_recovery_codes),
        )
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/par", post(oauth::par))
        .route(
            "/oauth/device_authorization",
            post(oauth::device_authorization),
        )
        .route(
            "/oauth/device",
            get(oauth::device_page).post(oauth::device_verify),
        )
        .route("/oauth/revoke", post(oauth::revoke))
        .route("/oauth/introspect", post(oauth::introspect))
        .route("/oauth/register", post(oauth::register_client))
        .route(
            "/t/{tenant_slug}/auth/login",
            get(auth_ui::login_page).post(auth_ui::login),
        )
        .route(
            "/t/{tenant_slug}/auth/login/form",
            post(auth_ui::login_form),
        )
        .route(
            "/t/{tenant_slug}/auth/mfa/verify",
            post(auth_ui::mfa_verify_form),
        )
        .route(
            "/t/{tenant_slug}/auth/mfa/enroll",
            post(auth_ui::mfa_enroll_form),
        )
        .route(
            "/t/{tenant_slug}/auth/flow/custom",
            post(auth_ui::custom_step_form),
        )
        .route(
            "/t/{tenant_slug}/auth/flow/start",
            post(auth_flow::start_flow),
        )
        .route(
            "/t/{tenant_slug}/auth/flow/{flow_session_id}",
            get(auth_flow::get_flow_prompt),
        )
        .route(
            "/t/{tenant_slug}/auth/flow/{flow_session_id}/step",
            post(auth_flow::submit_flow_step),
        )
        .route(
            "/t/{tenant_slug}/auth/passkey/start",
            post(auth_ui::passkey_login_start),
        )
        .route(
            "/t/{tenant_slug}/auth/passkey/finish",
            post(auth_ui::passkey_login_finish),
        )
        .route(
            "/t/{tenant_slug}/auth/otp/email/send",
            post(email_otp::send_email_otp),
        )
        .route(
            "/t/{tenant_slug}/auth/otp/email/verify",
            post(email_otp::verify_email_otp),
        )
        .route(
            "/t/{tenant_slug}/auth/webauthn/authenticate/options",
            post(webauthn::authenticate_options),
        )
        .route(
            "/t/{tenant_slug}/auth/webauthn/authenticate/verify",
            post(webauthn::authenticate_verify),
        )
        .route(
            "/t/{tenant_slug}/auth/register/start",
            post(self_service::register_start),
        )
        .route(
            "/t/{tenant_slug}/auth/register/verify",
            post(self_service::register_verify),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators",
            get(self_service::list_authenticators),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators/totp/start",
            post(self_service::totp_enroll_start),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators/totp/verify",
            post(self_service::totp_enroll_verify),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators/webauthn/options",
            post(self_service::webauthn_enroll_options),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators/webauthn/verify",
            post(self_service::webauthn_enroll_verify),
        )
        .route(
            "/t/{tenant_slug}/account/authenticators/{id}",
            axum::routing::patch(self_service::rename_authenticator)
                .delete(self_service::remove_authenticator),
        )
        .route(
            "/t/{tenant_slug}/account/email/change/start",
            post(self_service::email_change_start),
        )
        .route(
            "/t/{tenant_slug}/account/email/change/verify",
            post(self_service::email_change_verify),
        )
        .route(
            "/t/{tenant_slug}/account/password",
            get(auth_ui::password_page).post(auth_ui::password_change),
        )
        .route(
            "/t/{tenant_slug}/account/mfa/totp/confirm",
            post(auth_ui::totp_confirm),
        )
        .route(
            "/t/{tenant_slug}/auth/register",
            get(registration::register_page).post(registration::register_api),
        )
        .route(
            "/t/{tenant_slug}/auth/register/form",
            post(registration::register_form),
        )
        .route(
            "/t/{tenant_slug}/auth/verify-email",
            get(registration::verify_email_page).post(registration::verify_email_api),
        )
        .route(
            "/t/{tenant_slug}/auth/verify-email/resend",
            post(registration::resend_verification_form),
        )
        .route(
            "/t/{tenant_slug}/auth/invitations/accept",
            get(organizations::accept_invitation_page)
                .post(organizations::accept_invitation_submit),
        )
        .route(
            "/t/{tenant_slug}/auth/password-reset",
            get(recovery::password_reset_page).post(recovery::password_reset_api),
        )
        .route(
            "/t/{tenant_slug}/auth/password-reset/form",
            post(recovery::password_reset_form),
        )
        .route(
            "/t/{tenant_slug}/auth/password-reset/confirm",
            get(recovery::password_reset_confirm_page).post(recovery::password_reset_confirm_api),
        )
        .route(
            "/t/{tenant_slug}/auth/password-reset/confirm/form",
            post(recovery::password_reset_confirm_form),
        )
        .route(
            "/t/{tenant_slug}/auth/forgot-username",
            get(recovery::forgot_username_page).post(recovery::forgot_username_api),
        )
        .route(
            "/t/{tenant_slug}/auth/forgot-username/form",
            post(recovery::forgot_username_form),
        )
        .route(
            "/t/{tenant_slug}/auth/account/recovery-codes/regenerate",
            post(recovery::regenerate_recovery_codes),
        )
        .route("/t/{tenant_slug}/oauth/token", post(oauth::token))
        .route("/t/{tenant_slug}/oauth/par", post(oauth::par))
        .route(
            "/t/{tenant_slug}/oauth/device_authorization",
            post(oauth::device_authorization),
        )
        .route(
            "/t/{tenant_slug}/oauth/device",
            get(oauth::device_page).post(oauth::device_verify),
        )
        .route("/t/{tenant_slug}/oauth/revoke", post(oauth::revoke))
        .route("/t/{tenant_slug}/oauth/introspect", post(oauth::introspect))
        .route(
            "/t/{tenant_slug}/oauth/register",
            post(oauth::register_client),
        )
        .layer(axum::middleware::from_fn_with_state(
            rate_limiter,
            crate::rate_limit::rate_limit_middleware,
        ));

    Router::new()
        .merge(rate_limited_routes)
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery::oauth_authorization_server),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(discovery::oauth_protected_resource),
        )
        .route(
            "/.well-known/webauthn",
            get(discovery::webauthn_related_origins),
        )
        .route(
            "/.well-known/apple-app-site-association",
            get(discovery::apple_app_site_association),
        )
        .route(
            "/.well-known/assetlinks.json",
            get(discovery::android_asset_links),
        )
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .route(
            "/auth/logout",
            get(auth_ui::logout_redirect).post(auth_ui::logout),
        )
        .route("/account/security", get(auth_ui::security_page))
        .route("/account/mfa/totp/start", post(auth_ui::totp_start))
        .route(
            "/account/passkeys/register/start",
            post(auth_ui::passkey_reg_start),
        )
        .route(
            "/account/passkeys/register/finish",
            post(auth_ui::passkey_reg_finish),
        )
        .route(
            "/oauth/authorize",
            get(oauth::authorize).post(oauth::authorize_post),
        )
        .route("/oauth/consent", post(oauth::consent_submit))
        .route(
            "/oauth/userinfo",
            get(oauth::userinfo).post(oauth::userinfo_post),
        )
        .route(
            "/oauth/logout",
            get(oauth::end_session_get).post(oauth::end_session_post),
        )
        .route(
            "/federation/oidc/{idp_slug}/login",
            get(federation::oidc_login),
        )
        .route(
            "/federation/oidc/{idp_slug}/callback",
            get(federation::oidc_callback),
        )
        .route(
            "/federation/link/confirm",
            post(federation::confirm_pending_link),
        )
        .route(
            "/account/identities",
            get(federation::list_self_service_identities),
        )
        .route(
            "/account/identities/{identity_id}",
            axum::routing::delete(federation::unlink_self_service_identity),
        )
        .route(
            "/account/identities/link/{idp_slug}",
            get(federation::start_self_service_link),
        )
        .route(
            "/federation/oidc/{idp_slug}/backchannel-logout",
            post(federation::oidc_backchannel_logout),
        )
        .route(
            "/federation/oidc/{idp_slug}/frontchannel-logout",
            get(federation::oidc_frontchannel_logout),
        )
        .route(
            "/federation/saml/{idp_slug}/login",
            get(federation::saml_login),
        )
        .route(
            "/federation/saml/{idp_slug}/acs",
            post(federation::saml_acs),
        )
        .route(
            "/federation/saml/{idp_slug}/slo",
            get(federation::saml_slo_get).post(federation::saml_slo_post),
        )
        .route(
            "/federation/saml/{idp_slug}/metadata",
            get(federation::saml_metadata),
        )
        .route(
            "/admin/clients",
            get(admin::list_clients).post(admin::upsert_client),
        )
        .route(
            "/admin/clients/{client_id}/secret-rotation",
            get(admin::get_client_secret_rotation).put(admin::update_client_secret_rotation),
        )
        .route(
            "/admin/clients/{client_id}/secret-rotation/webhook",
            axum::routing::delete(admin::delete_client_secret_webhook),
        )
        .route(
            "/admin/clients/{client_id}/rotate-secret",
            post(admin::rotate_client_secret),
        )
        .route(
            "/admin/clients/{client_id}/assignments",
            get(admin::get_client_assignments).put(admin::set_client_assignments),
        )
        .route(
            "/admin/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/admin/users/{user_id}",
            get(admin::get_user).put(admin::update_user),
        )
        .route("/admin/users/{user_id}/unlock", post(admin::unlock_user))
        .route(
            "/admin/users/{user_id}/groups",
            axum::routing::put(admin::set_user_groups),
        )
        .route(
            "/admin/users/{user_id}/tags",
            axum::routing::put(admin::set_user_tags),
        )
        .route("/admin/sessions", get(admin::list_sessions))
        .route(
            "/admin/sessions/{session_id}",
            axum::routing::delete(admin::revoke_session),
        )
        .route(
            "/admin/sessions/{session_id}/extend",
            post(admin::extend_session),
        )
        .route(
            "/admin/groups",
            get(admin::list_groups).post(admin::upsert_group),
        )
        .route(
            "/admin/groups/{group_id}",
            axum::routing::put(admin::update_group),
        )
        .route(
            "/admin/groups/{group_id}/members",
            get(admin::get_group_members)
                .patch(admin::patch_group_members)
                .put(admin::set_group_members),
        )
        .route("/admin/keys", get(admin::list_keys))
        .route("/admin/keys/generate", post(admin::generate_key))
        .route(
            "/admin/keys/{key_id}/deactivate",
            post(admin::deactivate_key),
        )
        .route("/admin/keys/rotate", post(admin::rotate_key))
        .route("/admin/idps", get(admin::list_idps).post(admin::upsert_idp))
        .route("/admin/idps/oidc/discover", post(admin::discover_oidc_idp))
        .route(
            "/admin/idps/{idp_slug}/dry-run",
            post(admin::start_idp_dry_run),
        )
        .route(
            "/admin/idps/{idp_slug}/dry-run/{dry_run_id}",
            get(admin::get_idp_dry_run),
        )
        .route(
            "/admin/user-stores",
            get(user_stores::list_user_stores).post(user_stores::create_user_store),
        )
        .route(
            "/admin/user-stores/{slug}",
            get(user_stores::get_user_store)
                .put(user_stores::update_user_store)
                .delete(user_stores::delete_user_store),
        )
        .route(
            "/admin/user-stores/{slug}/test",
            post(user_stores::test_user_store),
        )
        .route(
            "/admin/webhooks/event-types",
            get(webhooks::list_webhook_event_types),
        )
        .route(
            "/admin/webhooks",
            get(webhooks::list_webhooks).post(webhooks::create_webhook),
        )
        .route(
            "/admin/webhooks/{webhook_id}",
            get(webhooks::get_webhook)
                .put(webhooks::update_webhook)
                .delete(webhooks::delete_webhook),
        )
        .route(
            "/admin/webhooks/{webhook_id}/test",
            post(webhooks::test_webhook),
        )
        .route(
            "/admin/webhooks/{webhook_id}/deliveries",
            get(webhooks::list_webhook_deliveries),
        )
        .route(
            "/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/redrive",
            post(webhooks::redrive_webhook_delivery),
        )
        .route(
            "/admin/organizations",
            get(organizations::list_organizations).post(organizations::create_organization),
        )
        .route(
            "/admin/roles",
            get(rbac::list_roles).post(rbac::create_role),
        )
        .route(
            "/admin/roles/{role_id}",
            get(rbac::get_role)
                .patch(rbac::update_role)
                .delete(rbac::delete_role),
        )
        .route(
            "/admin/roles/{role_id}/permissions",
            get(rbac::list_role_permissions).put(rbac::set_role_permissions),
        )
        .route(
            "/admin/permissions",
            get(rbac::list_permissions).post(rbac::create_permission),
        )
        .route(
            "/admin/permissions/{permission_id}",
            axum::routing::delete(rbac::delete_permission),
        )
        .route(
            "/admin/users/{user_id}/roles",
            get(rbac::list_user_roles).put(rbac::set_user_roles),
        )
        .route(
            "/admin/users/{user_id}/effective-access",
            get(rbac::get_user_effective_access),
        )
        .route(
            "/admin/users/{user_id}/identities",
            get(federation::admin_list_user_identities),
        )
        .route(
            "/admin/users/{user_id}/identities/{identity_id}",
            axum::routing::delete(federation::admin_unlink_user_identity),
        )
        .route(
            "/admin/groups/{group_id}/roles",
            get(rbac::list_group_roles).put(rbac::set_group_roles),
        )
        .route(
            "/admin/clients/{client_id}/roles",
            get(rbac::list_client_roles).put(rbac::set_client_roles),
        )
        .route(
            "/admin/organizations/{org_id}",
            get(organizations::get_organization)
                .put(organizations::update_organization)
                .delete(organizations::delete_organization),
        )
        .route(
            "/admin/organizations/{org_id}/members",
            get(organizations::list_organization_members)
                .post(organizations::add_organization_member),
        )
        .route(
            "/admin/organizations/{org_id}/members/{user_id}",
            axum::routing::put(organizations::update_organization_member)
                .delete(organizations::remove_organization_member),
        )
        .route(
            "/admin/organizations/{org_id}/idps",
            get(organizations::list_organization_idps).post(organizations::bind_organization_idp),
        )
        .route(
            "/admin/organizations/{org_id}/idps/{idp_id}",
            axum::routing::delete(organizations::unbind_organization_idp),
        )
        .route(
            "/admin/organizations/{org_id}/invitations",
            get(organizations::list_organization_invitations)
                .post(organizations::create_organization_invitation),
        )
        .route(
            "/admin/organizations/{org_id}/invitations/{invitation_id}",
            axum::routing::delete(organizations::revoke_organization_invitation),
        )
        .route(
            "/admin/hooks",
            get(admin::get_hooks).put(admin::update_hooks),
        )
        .route(
            "/admin/tenants",
            get(admin::list_tenants).post(admin::upsert_tenant),
        )
        .route(
            "/admin/tenant/settings",
            get(admin::get_tenant_settings).put(admin::update_tenant_settings),
        )
        .route("/admin/audit/events", get(admin::list_audit_events))
        .route(
            "/admin/audit/events/export",
            get(admin::export_audit_events),
        )
        .route("/admin/audit/verify-chain", get(admin::verify_audit_chain))
        .route(
            "/admin/users/{user_id}/authenticators",
            get(admin_authenticators::list_user_authenticators),
        )
        .route(
            "/admin/users/{user_id}/authenticators/{id}",
            axum::routing::patch(admin_authenticators::rename_user_authenticator),
        )
        .route(
            "/admin/users/{user_id}/authenticators/{id}/suspend",
            post(admin_authenticators::suspend_user_authenticator),
        )
        .route(
            "/admin/users/{user_id}/authenticators/{id}/reactivate",
            post(admin_authenticators::reactivate_user_authenticator),
        )
        .route(
            "/admin/users/{user_id}/authenticators/{id}/revoke",
            post(admin_authenticators::revoke_user_authenticator),
        )
        .route(
            "/admin/users/{user_id}/authenticators/revoke-all",
            post(admin_authenticators::revoke_all_user_authenticators),
        )
        .route(
            "/admin/users/{user_id}/authenticators/require-reenrollment",
            post(admin_authenticators::require_user_reenrollment),
        )
        .route(
            "/admin/users/{user_id}/email-otp/change",
            post(admin_authenticators::admin_change_email_otp),
        )
        .route(
            "/admin/users/{user_id}/enrollment-invitations",
            post(admin_authenticators::issue_enrollment_invitation),
        )
        .route(
            "/admin/authenticators/bulk/preview",
            post(admin_authenticators::bulk_preview),
        )
        .route(
            "/admin/authenticators/bulk/execute",
            post(admin_authenticators::bulk_execute),
        )
        .route("/admin/scopes", get(admin::list_effective_scopes))
        .route(
            "/admin/scopes/global",
            get(admin::list_global_scopes).post(admin::upsert_global_scope),
        )
        .route(
            "/admin/scopes/global/{name}",
            axum::routing::delete(admin::delete_global_scope),
        )
        .route("/admin/config/import", post(admin::import_config))
        .route("/admin/config/export", get(admin::export_config))
        .route(
            "/admin/settings",
            get(admin::get_global_settings).put(admin::update_global_settings),
        )
        .route("/admin/contracts", get(admin::list_contracts))
        .route(
            "/admin/contracts/{slug}",
            axum::routing::put(admin::upsert_contract).delete(admin::delete_contract),
        )
        .route("/admin/contracts/{slug}/test", post(admin::test_contract))
        .route("/admin/global-contracts", get(admin::list_global_contracts))
        .route(
            "/admin/global-contracts/{slug}",
            axum::routing::put(admin::upsert_global_contract).delete(admin::delete_global_contract),
        )
        .route(
            "/admin/resources",
            get(admin::list_resources).post(admin::upsert_resource),
        )
        .route(
            "/admin/resources/{id}",
            axum::routing::delete(admin::delete_resource),
        )
        .route(
            "/admin/auth-flows",
            get(admin::list_auth_flows).post(admin::create_auth_flow),
        )
        .route(
            "/admin/auth-flows/{slug}",
            get(admin::get_auth_flow)
                .put(admin::update_auth_flow)
                .delete(admin::delete_auth_flow),
        )
        .route(
            "/t/{tenant_slug}/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route(
            "/t/{tenant_slug}/.well-known/oauth-authorization-server",
            get(discovery::oauth_authorization_server),
        )
        .route(
            "/t/{tenant_slug}/.well-known/oauth-protected-resource",
            get(discovery::oauth_protected_resource),
        )
        .route(
            "/t/{tenant_slug}/.well-known/webauthn",
            get(discovery::webauthn_related_origins),
        )
        .route(
            "/t/{tenant_slug}/.well-known/apple-app-site-association",
            get(discovery::apple_app_site_association),
        )
        .route(
            "/t/{tenant_slug}/.well-known/assetlinks.json",
            get(discovery::android_asset_links),
        )
        .route("/t/{tenant_slug}/.well-known/jwks.json", get(jwks::jwks))
        .route(
            "/t/{tenant_slug}/auth/logout",
            get(auth_ui::logout_redirect).post(auth_ui::logout),
        )
        .route(
            "/t/{tenant_slug}/account/security",
            get(auth_ui::security_page),
        )
        .route(
            "/t/{tenant_slug}/account/mfa/totp/start",
            post(auth_ui::totp_start),
        )
        .route(
            "/t/{tenant_slug}/account/passkeys/register/start",
            post(auth_ui::passkey_reg_start),
        )
        .route(
            "/t/{tenant_slug}/account/passkeys/register/finish",
            post(auth_ui::passkey_reg_finish),
        )
        .route(
            "/t/{tenant_slug}/oauth/authorize",
            get(oauth::authorize).post(oauth::authorize_post),
        )
        .route(
            "/t/{tenant_slug}/oauth/consent",
            post(oauth::consent_submit),
        )
        .route(
            "/t/{tenant_slug}/oauth/userinfo",
            get(oauth::userinfo).post(oauth::userinfo_post),
        )
        .route(
            "/t/{tenant_slug}/oauth/logout",
            get(oauth::end_session_get).post(oauth::end_session_post),
        )
        .route(
            "/t/{tenant_slug}/federation/oidc/{idp_slug}/login",
            get(federation::oidc_login),
        )
        .route(
            "/t/{tenant_slug}/federation/oidc/{idp_slug}/callback",
            get(federation::oidc_callback),
        )
        .route(
            "/t/{tenant_slug}/federation/link/confirm",
            post(federation::confirm_pending_link),
        )
        .route(
            "/t/{tenant_slug}/account/identities",
            get(federation::list_self_service_identities),
        )
        .route(
            "/t/{tenant_slug}/account/identities/{identity_id}",
            axum::routing::delete(federation::unlink_self_service_identity),
        )
        .route(
            "/t/{tenant_slug}/account/identities/link/{idp_slug}",
            get(federation::start_self_service_link),
        )
        .route(
            "/t/{tenant_slug}/federation/oidc/{idp_slug}/backchannel-logout",
            post(federation::oidc_backchannel_logout),
        )
        .route(
            "/t/{tenant_slug}/federation/oidc/{idp_slug}/frontchannel-logout",
            get(federation::oidc_frontchannel_logout),
        )
        .route(
            "/t/{tenant_slug}/federation/saml/{idp_slug}/login",
            get(federation::saml_login),
        )
        .route(
            "/t/{tenant_slug}/federation/saml/{idp_slug}/acs",
            post(federation::saml_acs),
        )
        .route(
            "/t/{tenant_slug}/federation/saml/{idp_slug}/slo",
            get(federation::saml_slo_get).post(federation::saml_slo_post),
        )
        .route(
            "/t/{tenant_slug}/federation/saml/{idp_slug}/metadata",
            get(federation::saml_metadata),
        )
        .route(
            "/t/{tenant_slug}/admin/clients",
            get(admin::list_clients).post(admin::upsert_client),
        )
        .route(
            "/t/{tenant_slug}/admin/clients/{client_id}/secret-rotation",
            get(admin::get_client_secret_rotation).put(admin::update_client_secret_rotation),
        )
        .route(
            "/t/{tenant_slug}/admin/clients/{client_id}/secret-rotation/webhook",
            axum::routing::delete(admin::delete_client_secret_webhook),
        )
        .route(
            "/t/{tenant_slug}/admin/clients/{client_id}/rotate-secret",
            post(admin::rotate_client_secret),
        )
        .route(
            "/t/{tenant_slug}/admin/clients/{client_id}/assignments",
            get(admin::get_client_assignments).put(admin::set_client_assignments),
        )
        .route(
            "/t/{tenant_slug}/admin/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}",
            get(admin::get_user).put(admin::update_user),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/unlock",
            post(admin::unlock_user),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/groups",
            axum::routing::put(admin::set_user_groups),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/tags",
            axum::routing::put(admin::set_user_tags),
        )
        .route("/t/{tenant_slug}/admin/sessions", get(admin::list_sessions))
        .route(
            "/t/{tenant_slug}/admin/sessions/{session_id}",
            axum::routing::delete(admin::revoke_session),
        )
        .route(
            "/t/{tenant_slug}/admin/sessions/{session_id}/extend",
            post(admin::extend_session),
        )
        .route(
            "/t/{tenant_slug}/admin/groups",
            get(admin::list_groups).post(admin::upsert_group),
        )
        .route(
            "/t/{tenant_slug}/admin/groups/{group_id}",
            axum::routing::put(admin::update_group),
        )
        .route(
            "/t/{tenant_slug}/admin/groups/{group_id}/members",
            get(admin::get_group_members)
                .patch(admin::patch_group_members)
                .put(admin::set_group_members),
        )
        .route("/t/{tenant_slug}/admin/keys", get(admin::list_keys))
        .route(
            "/t/{tenant_slug}/admin/keys/generate",
            post(admin::generate_key),
        )
        .route(
            "/t/{tenant_slug}/admin/keys/{key_id}/deactivate",
            post(admin::deactivate_key),
        )
        .route(
            "/t/{tenant_slug}/admin/keys/rotate",
            post(admin::rotate_key),
        )
        .route(
            "/t/{tenant_slug}/admin/idps",
            get(admin::list_idps).post(admin::upsert_idp),
        )
        .route(
            "/t/{tenant_slug}/admin/idps/oidc/discover",
            post(admin::discover_oidc_idp),
        )
        .route(
            "/t/{tenant_slug}/admin/idps/{idp_slug}/dry-run",
            post(admin::start_idp_dry_run),
        )
        .route(
            "/t/{tenant_slug}/admin/idps/{idp_slug}/dry-run/{dry_run_id}",
            get(admin::get_idp_dry_run),
        )
        .route(
            "/t/{tenant_slug}/admin/user-stores",
            get(user_stores::list_user_stores).post(user_stores::create_user_store),
        )
        .route(
            "/t/{tenant_slug}/admin/user-stores/{slug}",
            get(user_stores::get_user_store)
                .put(user_stores::update_user_store)
                .delete(user_stores::delete_user_store),
        )
        .route(
            "/t/{tenant_slug}/admin/user-stores/{slug}/test",
            post(user_stores::test_user_store),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks/event-types",
            get(webhooks::list_webhook_event_types),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks",
            get(webhooks::list_webhooks).post(webhooks::create_webhook),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks/{webhook_id}",
            get(webhooks::get_webhook)
                .put(webhooks::update_webhook)
                .delete(webhooks::delete_webhook),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks/{webhook_id}/test",
            post(webhooks::test_webhook),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries",
            get(webhooks::list_webhook_deliveries),
        )
        .route(
            "/t/{tenant_slug}/admin/webhooks/{webhook_id}/deliveries/{delivery_id}/redrive",
            post(webhooks::redrive_webhook_delivery),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations",
            get(organizations::list_organizations).post(organizations::create_organization),
        )
        .route(
            "/t/{tenant_slug}/admin/roles",
            get(rbac::list_roles).post(rbac::create_role),
        )
        .route(
            "/t/{tenant_slug}/admin/roles/{role_id}",
            get(rbac::get_role)
                .patch(rbac::update_role)
                .delete(rbac::delete_role),
        )
        .route(
            "/t/{tenant_slug}/admin/roles/{role_id}/permissions",
            get(rbac::list_role_permissions).put(rbac::set_role_permissions),
        )
        .route(
            "/t/{tenant_slug}/admin/permissions",
            get(rbac::list_permissions).post(rbac::create_permission),
        )
        .route(
            "/t/{tenant_slug}/admin/permissions/{permission_id}",
            axum::routing::delete(rbac::delete_permission),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/roles",
            get(rbac::list_user_roles).put(rbac::set_user_roles),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/effective-access",
            get(rbac::get_user_effective_access),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/identities",
            get(federation::admin_list_user_identities),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/identities/{identity_id}",
            axum::routing::delete(federation::admin_unlink_user_identity),
        )
        .route(
            "/t/{tenant_slug}/admin/groups/{group_id}/roles",
            get(rbac::list_group_roles).put(rbac::set_group_roles),
        )
        .route(
            "/t/{tenant_slug}/admin/clients/{client_id}/roles",
            get(rbac::list_client_roles).put(rbac::set_client_roles),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}",
            get(organizations::get_organization)
                .put(organizations::update_organization)
                .delete(organizations::delete_organization),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/members",
            get(organizations::list_organization_members)
                .post(organizations::add_organization_member),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/members/{user_id}",
            axum::routing::put(organizations::update_organization_member)
                .delete(organizations::remove_organization_member),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/idps",
            get(organizations::list_organization_idps).post(organizations::bind_organization_idp),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/idps/{idp_id}",
            axum::routing::delete(organizations::unbind_organization_idp),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/invitations",
            get(organizations::list_organization_invitations)
                .post(organizations::create_organization_invitation),
        )
        .route(
            "/t/{tenant_slug}/admin/organizations/{org_id}/invitations/{invitation_id}",
            axum::routing::delete(organizations::revoke_organization_invitation),
        )
        .route(
            "/t/{tenant_slug}/admin/hooks",
            get(admin::get_hooks).put(admin::update_hooks),
        )
        .route(
            "/t/{tenant_slug}/admin/contracts",
            get(admin::list_contracts),
        )
        .route(
            "/t/{tenant_slug}/admin/contracts/{slug}",
            axum::routing::put(admin::upsert_contract).delete(admin::delete_contract),
        )
        .route(
            "/t/{tenant_slug}/admin/contracts/{slug}/test",
            post(admin::test_contract),
        )
        .route(
            "/t/{tenant_slug}/admin/global-contracts",
            get(admin::list_global_contracts),
        )
        .route(
            "/t/{tenant_slug}/admin/global-contracts/{slug}",
            axum::routing::put(admin::upsert_global_contract).delete(admin::delete_global_contract),
        )
        .route(
            "/t/{tenant_slug}/admin/resources",
            get(admin::list_resources).post(admin::upsert_resource),
        )
        .route(
            "/t/{tenant_slug}/admin/resources/{id}",
            axum::routing::delete(admin::delete_resource),
        )
        .route(
            "/t/{tenant_slug}/admin/tenants",
            get(admin::list_tenants).post(admin::upsert_tenant),
        )
        .route(
            "/t/{tenant_slug}/admin/tenant/settings",
            get(admin::get_tenant_settings).put(admin::update_tenant_settings),
        )
        .route(
            "/t/{tenant_slug}/admin/audit/events",
            get(admin::list_audit_events),
        )
        .route(
            "/t/{tenant_slug}/admin/audit/events/export",
            get(admin::export_audit_events),
        )
        .route(
            "/t/{tenant_slug}/admin/audit/verify-chain",
            get(admin::verify_audit_chain),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators",
            get(admin_authenticators::list_user_authenticators),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}",
            axum::routing::patch(admin_authenticators::rename_user_authenticator),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/suspend",
            post(admin_authenticators::suspend_user_authenticator),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/reactivate",
            post(admin_authenticators::reactivate_user_authenticator),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/revoke",
            post(admin_authenticators::revoke_user_authenticator),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/revoke-all",
            post(admin_authenticators::revoke_all_user_authenticators),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/authenticators/require-reenrollment",
            post(admin_authenticators::require_user_reenrollment),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/email-otp/change",
            post(admin_authenticators::admin_change_email_otp),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/enrollment-invitations",
            post(admin_authenticators::issue_enrollment_invitation),
        )
        .route(
            "/t/{tenant_slug}/admin/authenticators/bulk/preview",
            post(admin_authenticators::bulk_preview),
        )
        .route(
            "/t/{tenant_slug}/admin/authenticators/bulk/execute",
            post(admin_authenticators::bulk_execute),
        )
        .route(
            "/t/{tenant_slug}/admin/scopes",
            get(admin::list_effective_scopes),
        )
        .route(
            "/t/{tenant_slug}/admin/scopes/global",
            get(admin::list_global_scopes).post(admin::upsert_global_scope),
        )
        .route(
            "/t/{tenant_slug}/admin/scopes/global/{name}",
            axum::routing::delete(admin::delete_global_scope),
        )
        .route(
            "/t/{tenant_slug}/admin/config/import",
            post(admin::import_config),
        )
        .route(
            "/t/{tenant_slug}/admin/config/export",
            get(admin::export_config),
        )
        .route(
            "/t/{tenant_slug}/admin/settings",
            get(admin::get_global_settings).put(admin::update_global_settings),
        )
        .route(
            "/t/{tenant_slug}/admin/auth-flows",
            get(admin::list_auth_flows).post(admin::create_auth_flow),
        )
        .route(
            "/t/{tenant_slug}/admin/auth-flows/{slug}",
            get(admin::get_auth_flow)
                .put(admin::update_auth_flow)
                .delete(admin::delete_auth_flow),
        )
        .route("/openapi.json", get(|| async { Json(ApiDoc::openapi()) }))
        .route("/openapi.yaml", get(openapi_yaml))
        .route("/rapidoc", get(rapidoc_ui))
        .with_state(state)
        .route_layer(axum::middleware::from_fn(
            crate::metrics::http_metrics_middleware,
        ))
        .layer(Extension(crate::rate_limit::TrustedProxies(
            trusted_proxies,
        )))
        .layer(axum::middleware::from_fn(
            crate::correlation::correlation_middleware,
        ))
}

async fn openapi_yaml() -> impl axum::response::IntoResponse {
    match serde_yaml::to_string(&ApiDoc::openapi()) {
        Ok(yaml) => (
            axum::http::StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/yaml; charset=utf-8",
            )],
            yaml,
        )
            .into_response(),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to serialize OpenAPI YAML: {e}"),
        )
            .into_response(),
    }
}

async fn rapidoc_ui() -> impl axum::response::IntoResponse {
    (
        [
            (
                HeaderName::from_static("content-security-policy"),
                "default-src 'none'; script-src https://unpkg.com/rapidoc@9.3.8/dist/rapidoc-min.js; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self' data:",
            ),
            (HeaderName::from_static("x-frame-options"), "DENY"),
        ],
        axum::response::Html(
            r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>rCIAM API Reference — RapiDoc</title>
    <script type="module" src="https://unpkg.com/rapidoc@9.3.8/dist/rapidoc-min.js" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
  </head>
  <body>
    <rapi-doc
      spec-url="/openapi.yaml"
      theme="dark"
      render-style="read"
      show-header="false"
      allow-spec-url-load="false"
      allow-spec-file-load="false"
    ></rapi-doc>
  </body>
</html>
"#,
        ),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::header::{
        ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, WWW_AUTHENTICATE,
    };
    use axum::http::{Request, StatusCode};
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use chrono::{DateTime, Utc};
    use rciam_adapters_outbound::{
        CryptoProvider, HttpOidcFederationClient, HttpRestHookClient, QuickJsScriptEngine,
        Saml2SpClient, TotpAdapter, WebAuthnPasskeyProvider,
    };
    use rciam_application::{
        AuthorizationCodeGrantHandler, ClientCredentialsGrantHandler, DeviceCodeGrantHandler,
        GrantHandler, GrantRegistry, HookPipeline, JwtBearerGrantHandler, RefreshTokenGrantHandler,
        Saml2BearerGrantHandler, TokenExchangeGrantHandler,
    };
    use rciam_domain::error::DomainError;
    use rciam_domain::models::auth_flow::{AuthFlow, AuthFlowSession};
    use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind};
    use rciam_domain::models::federation::{
        AttributeMappingRule, FederationAuthState, FederationDryRunResult, FederationDryRunSession,
        FederationDryRunStatus, FederationProtocol, IdentityProvider, SamlIdpConfig,
    };
    use rciam_domain::models::key::{EncryptionKey, KeyStatus, SigningAlgorithm, SigningKey};
    use rciam_domain::models::mfa::{
        EmailOtpChallenge, MfaPendingSession, PasskeyCredential, TotpEnrollment,
        WebAuthnCeremonyState,
    };
    use rciam_domain::models::resource::{ClientResourcePolicy, Resource};
    use rciam_domain::models::session::Session;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, DeviceCodeStatus, PushedAuthorizationRequest,
        RefreshTokenRecord,
    };
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
    use rciam_domain::ports::repositories::{
        AuthFlowRepository, AuthFlowSessionRepository, CacheInvalidator, CacheTopic, CimdResolver,
        ClientRepository, FederationRepository, GlobalSettingsRepository, KeyRepository,
        MfaRepository, PasskeyRepository, ResourceRepository, SessionRepository, TenantRepository,
        TokenRepository, UserRepository,
    };
    use rciam_domain::values::ids::{ClientId, GroupId, KeyId, SessionId, TenantId, UserId};
    use rciam_domain::values::oauth::{GrantType, Scope, ScopeSet};
    use rciam_domain::values::web::{EmailAddress, IssuerUrl, RedirectUri, TenantSlug};
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};
    use tokio::sync::RwLock;
    use tower::ServiceExt;
    use url::Url;
    use uuid::Uuid;

    use super::*;

    #[derive(Clone, FromRef)]
    struct TestState {
        tenants: TenantService,
        keys: KeyManagerService,
        tokens: TokenService,
        auth: AuthService,
        mfa: MfaService,
        email_otp: EmailOtpService,
        webauthn: WebAuthnService,
        self_service: SelfServiceAuthenticatorService,
        device: DeviceAuthorizationService,
        federation: FederationService,
        auth_flow_engine: AuthFlowEngine,
        admin: AdminService,
        admin_authenticators: AdminAuthenticatorService,
        dcr: DynamicClientRegistrationService,
        registration: RegistrationService,
        user_store_service: UserStoreService,
        recovery_service: AccountRecoveryService,
        organization_service: OrganizationService,
        rbac_service: RbacService,
        webhook_service: WebhookService,
        templates: TemplateEngine,
    }

    struct NoopRbacRepo;

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::RbacRepository for NoopRbacRepo {
        async fn list_roles(
            &self,
            _: TenantId,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_role(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn find_role_by_name(
            &self,
            _: TenantId,
            _: Option<&str>,
            _: &str,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn count_roles(&self, _: TenantId) -> Result<i64, DomainError> {
            Ok(0)
        }
        async fn create_role(
            &self,
            r: &rciam_domain::models::rbac::Role,
        ) -> Result<rciam_domain::models::rbac::Role, DomainError> {
            Ok(r.clone())
        }
        async fn update_role(
            &self,
            _: &rciam_domain::models::rbac::Role,
        ) -> Result<Option<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(None)
        }
        async fn delete_role(&self, _: TenantId, _: Uuid) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn list_permissions(
            &self,
            _: TenantId,
            _: Option<Uuid>,
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_permission(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Option<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(None)
        }
        async fn count_permissions(&self, _: TenantId) -> Result<i64, DomainError> {
            Ok(0)
        }
        async fn create_permission(
            &self,
            p: &rciam_domain::models::rbac::Permission,
        ) -> Result<rciam_domain::models::rbac::Permission, DomainError> {
            Ok(p.clone())
        }
        async fn delete_permission(&self, _: TenantId, _: Uuid) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn list_role_permissions(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_role_permissions(
            &self,
            _: TenantId,
            _: Uuid,
            _: &[Uuid],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_user_roles(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<rciam_domain::models::rbac::RoleAssignment>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_user_roles(
            &self,
            _: TenantId,
            _: UserId,
            _: Option<rciam_domain::values::ids::OrganizationId>,
            _: &[Uuid],
            _: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_group_roles(
            &self,
            _: TenantId,
            _: GroupId,
        ) -> Result<Vec<rciam_domain::models::rbac::RoleAssignment>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_group_roles(
            &self,
            _: TenantId,
            _: GroupId,
            _: Option<rciam_domain::values::ids::OrganizationId>,
            _: &[Uuid],
            _: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_client_roles(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn set_client_roles(
            &self,
            _: TenantId,
            _: &str,
            _: &[Uuid],
            _: Option<&str>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn resolve_roles(
            &self,
            _: &rciam_domain::models::rbac::RoleResolutionQuery,
        ) -> Result<Vec<rciam_domain::models::rbac::Role>, DomainError> {
            Ok(Vec::new())
        }
        async fn permissions_for_roles(
            &self,
            _: TenantId,
            _: &[Uuid],
        ) -> Result<Vec<rciam_domain::models::rbac::Permission>, DomainError> {
            Ok(Vec::new())
        }
    }

    struct NoopIntentRepo;

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::RegistrationIntentRepository for NoopIntentRepo {
        async fn upsert_intent(
            &self,
            _: &rciam_domain::models::mfa::RegistrationIntent,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_intent(
            &self,
            _: TenantId,
            _: &str,
            _: chrono::DateTime<chrono::Utc>,
        ) -> Result<Option<rciam_domain::models::mfa::RegistrationIntent>, DomainError> {
            Ok(None)
        }
        async fn mark_intent_verified(
            &self,
            _: TenantId,
            _: Uuid,
            _: chrono::DateTime<chrono::Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    struct NoopAuthenticatorRepo;

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::AuthenticatorRepository for NoopAuthenticatorRepo {
        async fn create(
            &self,
            _: &rciam_domain::models::mfa::Authenticator,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_by_id(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn list_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(Vec::new())
        }
        async fn count_active_by_kind(
            &self,
            _: TenantId,
            _: UserId,
            _: rciam_domain::models::mfa::AuthenticatorKind,
        ) -> Result<u32, DomainError> {
            Ok(0)
        }
        async fn rename(
            &self,
            _: TenantId,
            _: Uuid,
            _: &str,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn update_status(
            &self,
            _: TenantId,
            _: Uuid,
            _: rciam_domain::models::mfa::AuthenticatorStatus,
            _: &str,
            _: Option<&str>,
            _: chrono::DateTime<chrono::Utc>,
        ) -> Result<Option<rciam_domain::models::mfa::Authenticator>, DomainError> {
            Ok(None)
        }
        async fn touch_last_used(
            &self,
            _: TenantId,
            _: Uuid,
            _: chrono::DateTime<chrono::Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_webauthn_credential(
            &self,
            _: &rciam_domain::models::mfa::WebAuthnCredential,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_webauthn_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
            _: &[u8],
        ) -> Result<Option<rciam_domain::models::mfa::WebAuthnCredential>, DomainError> {
            Ok(None)
        }
        async fn list_webauthn_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<rciam_domain::models::mfa::WebAuthnCredential>, DomainError> {
            Ok(Vec::new())
        }
        async fn update_webauthn_counter_and_backup(
            &self,
            _: TenantId,
            _: Uuid,
            _: i64,
            _: bool,
            _: &serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct NoopUserStoreRepo;
    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::UserStoreRepository for NoopUserStoreRepo {
        async fn find_by_id(
            &self,
            _tenant_id: TenantId,
            _id: Uuid,
        ) -> Result<Option<rciam_domain::models::user_store::UserStore>, DomainError> {
            Ok(None)
        }
        async fn find_by_slug(
            &self,
            _tenant_id: TenantId,
            _slug: &str,
        ) -> Result<Option<rciam_domain::models::user_store::UserStore>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Vec<rciam_domain::models::user_store::UserStore>, DomainError> {
            Ok(Vec::new())
        }
        async fn upsert(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn delete(&self, _tenant_id: TenantId, _slug: &str) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    struct NoopPasswordResetRepo;
    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::PasswordResetRepository for NoopPasswordResetRepo {
        async fn save(
            &self,
            _token: &rciam_domain::models::user::PasswordResetToken,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_by_hash(
            &self,
            _tenant_id: TenantId,
            _token_hash: &str,
            _now: UtcDateTime,
        ) -> Result<Option<rciam_domain::models::user::PasswordResetToken>, DomainError> {
            Ok(None)
        }
        async fn consume(
            &self,
            _tenant_id: TenantId,
            _token_hash: &str,
            _now: UtcDateTime,
        ) -> Result<Option<rciam_domain::models::user::PasswordResetToken>, DomainError> {
            Ok(None)
        }
        async fn invalidate_for_user(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct NoopRecoveryCodeRepo;
    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::MfaRecoveryCodeRepository for NoopRecoveryCodeRepo {
        async fn replace_for_user(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
            _codes: &[rciam_domain::models::user::MfaRecoveryCode],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn count_unused(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
        ) -> Result<usize, DomainError> {
            Ok(0)
        }
        async fn consume(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
            _code_hash: &str,
            _now: UtcDateTime,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
    }

    struct NoopUserStoreProvider;
    #[async_trait::async_trait]
    impl rciam_domain::ports::user_store::UserStoreProvider for NoopUserStoreProvider {
        async fn authenticate(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
            _identifier: &str,
            _password: &secrecy::SecretString,
        ) -> Result<Option<rciam_domain::models::user_store::AuthenticatedStoreUser>, DomainError>
        {
            Ok(None)
        }
        async fn lookup_user(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
            _identifier: &str,
        ) -> Result<Option<rciam_domain::models::user_store::AuthenticatedStoreUser>, DomainError>
        {
            Ok(None)
        }
        fn password_reset_capability(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
        ) -> rciam_domain::models::user_store::PasswordResetCapability {
            rciam_domain::models::user_store::PasswordResetCapability::Unsupported
        }
        async fn reset_password(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
            _external_id: &str,
            _username: Option<&str>,
            _new_password: &secrecy::SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn test_connection(
            &self,
            _store: &rciam_domain::models::user_store::UserStore,
            _test_identifier: Option<&str>,
        ) -> Result<rciam_domain::models::user_store::UserStoreTestResult, DomainError> {
            Ok(rciam_domain::models::user_store::UserStoreTestResult {
                success: true,
                latency_ms: 0,
                message: "noop".into(),
                sample_user: None,
                resolved_dn: None,
            })
        }
    }

    type UtcDateTime = chrono::DateTime<chrono::Utc>;

    struct InMemoryTenantRepo(RwLock<Vec<Tenant>>);

    #[derive(Default)]
    struct InMemoryAuthFlowRepo(RwLock<Vec<AuthFlow>>);

    #[async_trait::async_trait]
    impl AuthFlowRepository for InMemoryAuthFlowRepo {
        async fn create(&self, flow: &AuthFlow) -> Result<(), DomainError> {
            let mut guard = self.0.write().await;
            if guard
                .iter()
                .any(|f| f.tenant_id == flow.tenant_id && f.slug == flow.slug)
            {
                return Err(DomainError::Validation(format!(
                    "auth flow '{}' already exists",
                    flow.slug
                )));
            }
            guard.push(flow.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<AuthFlow>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|f| f.tenant_id == tenant_id && f.id == id)
                .cloned())
        }
        async fn find_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<AuthFlow>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|f| f.tenant_id == tenant_id && f.slug == slug)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<AuthFlow>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .filter(|f| f.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn update(&self, flow: &AuthFlow) -> Result<(), DomainError> {
            let mut guard = self.0.write().await;
            if let Some(existing) = guard
                .iter_mut()
                .find(|f| f.tenant_id == flow.tenant_id && f.id == flow.id)
            {
                *existing = flow.clone();
                Ok(())
            } else {
                Err(DomainError::Validation("auth flow not found".into()))
            }
        }
        async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
            let mut guard = self.0.write().await;
            let len_before = guard.len();
            guard.retain(|f| !(f.tenant_id == tenant_id && f.id == id));
            Ok(guard.len() < len_before)
        }
    }

    #[derive(Default)]
    struct InMemoryAuthFlowSessionRepo(RwLock<Vec<AuthFlowSession>>);

    #[async_trait::async_trait]
    impl AuthFlowSessionRepository for InMemoryAuthFlowSessionRepo {
        async fn create(&self, session: &AuthFlowSession) -> Result<(), DomainError> {
            self.0.write().await.push(session.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<AuthFlowSession>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id)
                .cloned())
        }
        async fn update(&self, session: &AuthFlowSession) -> Result<(), DomainError> {
            let mut guard = self.0.write().await;
            if let Some(existing) = guard
                .iter_mut()
                .find(|s| s.tenant_id == session.tenant_id && s.id == session.id)
            {
                *existing = session.clone();
                Ok(())
            } else {
                Err(DomainError::Validation(
                    "auth flow session not found".into(),
                ))
            }
        }
        async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
            let mut guard = self.0.write().await;
            let len_before = guard.len();
            guard.retain(|s| !(s.tenant_id == tenant_id && s.id == id));
            Ok(guard.len() < len_before)
        }
        async fn cleanup_expired(&self, before: DateTime<Utc>) -> Result<u64, DomainError> {
            let mut guard = self.0.write().await;
            let len_before = guard.len();
            guard.retain(|s| s.expires_at > before);
            Ok((len_before - guard.len()) as u64)
        }
    }

    #[derive(Default)]
    struct InMemoryTokenContractRepo(
        RwLock<Vec<rciam_domain::models::token_contract::TokenContract>>,
    );

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::TokenContractRepository for InMemoryTokenContractRepo {
        async fn find_by_slug(
            &self,
            tenant_id: Option<TenantId>,
            slug: &str,
        ) -> Result<Option<rciam_domain::models::token_contract::TokenContract>, DomainError>
        {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|c| c.tenant_id == tenant_id && c.slug == slug)
                .cloned())
        }
        async fn list_global(
            &self,
        ) -> Result<Vec<rciam_domain::models::token_contract::TokenContract>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .filter(|c| c.tenant_id.is_none())
                .cloned()
                .collect())
        }
        async fn list_for_tenant(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<rciam_domain::models::token_contract::TokenContract>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .filter(|c| c.tenant_id == Some(tenant_id))
                .cloned()
                .collect())
        }
        async fn upsert(
            &self,
            contract: &rciam_domain::models::token_contract::TokenContract,
        ) -> Result<rciam_domain::models::token_contract::TokenContract, DomainError> {
            let mut guard = self.0.write().await;
            if let Some(pos) = guard
                .iter()
                .position(|c| c.tenant_id == contract.tenant_id && c.slug == contract.slug)
            {
                guard[pos] = contract.clone();
            } else {
                guard.push(contract.clone());
            }
            Ok(contract.clone())
        }
        async fn delete(
            &self,
            tenant_id: Option<TenantId>,
            slug: &str,
        ) -> Result<bool, DomainError> {
            let mut guard = self.0.write().await;
            let before = guard.len();
            guard.retain(|c| !(c.tenant_id == tenant_id && c.slug == slug));
            Ok(guard.len() < before)
        }
    }

    #[derive(Default)]
    struct InMemoryResourceRepo(RwLock<Vec<Resource>>);

    #[async_trait::async_trait]
    impl ResourceRepository for InMemoryResourceRepo {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<Resource>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|r| r.tenant_id == tenant_id && r.id == id)
                .cloned())
        }
        async fn find_by_identifier(
            &self,
            tenant_id: TenantId,
            identifier: &str,
        ) -> Result<Option<Resource>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|r| r.tenant_id == tenant_id && r.identifier.as_str() == identifier)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Resource>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .filter(|r| r.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, resource: &Resource) -> Result<Resource, DomainError> {
            let mut guard = self.0.write().await;
            if let Some(existing) = guard
                .iter_mut()
                .find(|r| r.tenant_id == resource.tenant_id && r.identifier == resource.identifier)
            {
                let mut updated = resource.clone();
                updated.id = existing.id;
                updated.created_at = existing.created_at;
                *existing = updated.clone();
                return Ok(updated);
            }
            guard.push(resource.clone());
            Ok(resource.clone())
        }
        async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
            let mut guard = self.0.write().await;
            let before = guard.len();
            guard.retain(|r| !(r.tenant_id == tenant_id && r.id == id));
            Ok(guard.len() < before)
        }
    }

    #[derive(Default)]
    struct InMemoryGlobalSettingsRepo(RwLock<HashMap<String, serde_json::Value>>);

    #[async_trait::async_trait]
    impl GlobalSettingsRepository for InMemoryGlobalSettingsRepo {
        async fn get(&self, key: &str) -> Result<Option<serde_json::Value>, DomainError> {
            Ok(self.0.read().await.get(key).cloned())
        }
        async fn set(&self, key: &str, value: &serde_json::Value) -> Result<(), DomainError> {
            self.0.write().await.insert(key.to_owned(), value.clone());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<bool, DomainError> {
            Ok(self.0.write().await.remove(key).is_some())
        }
    }

    #[async_trait::async_trait]
    impl TenantRepository for InMemoryTenantRepo {
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(self.0.read().await.iter().find(|t| t.id == id).cloned())
        }
        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|t| &t.slug == slug)
                .cloned())
        }
        async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|t| &t.issuer == issuer)
                .cloned())
        }
        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(self.0.read().await.clone())
        }
        async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
            let mut guard = self.0.write().await;
            if let Some(existing) = guard
                .iter_mut()
                .find(|t| t.id == tenant.id || t.slug == tenant.slug)
            {
                *existing = tenant.clone();
            } else {
                guard.push(tenant.clone());
            }
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct InMemoryClientRepo {
        clients: RwLock<HashMap<(TenantId, String), Client>>,
        assignments:
            RwLock<HashMap<(TenantId, String), rciam_domain::models::client::ClientAssignments>>,
    }

    #[async_trait::async_trait]
    impl ClientRepository for InMemoryClientRepo {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .clients
                .read()
                .await
                .get(&(tenant_id, client_id.as_str().to_owned()))
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self
                .clients
                .read()
                .await
                .values()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            self.clients.write().await.insert(
                (client.tenant_id, client.id.as_str().to_owned()),
                client.clone(),
            );
            Ok(())
        }
        async fn get_assignments(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<rciam_domain::models::client::ClientAssignments, DomainError> {
            Ok(self
                .assignments
                .read()
                .await
                .get(&(tenant_id, client_id.as_str().to_owned()))
                .cloned()
                .unwrap_or_default())
        }
        async fn set_assignments(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
            assignments: &rciam_domain::models::client::ClientAssignments,
        ) -> Result<(), DomainError> {
            self.assignments.write().await.insert(
                (tenant_id, client_id.as_str().to_owned()),
                assignments.clone(),
            );
            Ok(())
        }
    }

    #[derive(Default)]
    struct InMemoryKeyRepo {
        signing: RwLock<Vec<SigningKey>>,
        encryption: RwLock<Vec<EncryptionKey>>,
    }

    #[async_trait::async_trait]
    impl KeyRepository for InMemoryKeyRepo {
        async fn list_valid(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            let now = Utc::now();
            Ok(self
                .signing
                .read()
                .await
                .iter()
                .filter(|k| {
                    k.tenant_id == tenant_id
                        && (k.status == KeyStatus::Active
                            || (k.status == KeyStatus::Retiring
                                && k.retires_at.is_none_or(|t| t > now)))
                })
                .cloned()
                .collect())
        }
        async fn list_active(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError> {
            Ok(self
                .signing
                .read()
                .await
                .iter()
                .filter(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned()
                .collect())
        }
        async fn get_active(&self, tenant_id: TenantId) -> Result<Option<SigningKey>, DomainError> {
            Ok(self
                .signing
                .read()
                .await
                .iter()
                .find(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned())
        }
        async fn save(&self, key: &SigningKey) -> Result<(), DomainError> {
            self.signing.write().await.push(key.clone());
            Ok(())
        }
        async fn deactivate(
            &self,
            tenant_id: TenantId,
            key_id: &KeyId,
            retires_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut found = false;
            for k in self.signing.write().await.iter_mut() {
                if k.tenant_id == tenant_id && &k.id == key_id && k.status == KeyStatus::Active {
                    k.status = KeyStatus::Retiring;
                    k.retires_at = Some(retires_at);
                    found = true;
                }
            }
            Ok(found)
        }
        async fn update_status(
            &self,
            tenant_id: TenantId,
            key_id: &KeyId,
            status: KeyStatus,
        ) -> Result<(), DomainError> {
            for k in self.signing.write().await.iter_mut() {
                if k.tenant_id == tenant_id && &k.id == key_id {
                    k.status = status;
                }
            }
            Ok(())
        }
        async fn list_valid_encryption_keys(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            let now = Utc::now();
            Ok(self
                .encryption
                .read()
                .await
                .iter()
                .filter(|k| {
                    k.tenant_id == tenant_id
                        && (k.status == KeyStatus::Active
                            || (k.status == KeyStatus::Retiring
                                && k.retires_at.is_none_or(|t| t > now)))
                })
                .cloned()
                .collect())
        }
        async fn list_active_encryption_keys(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<EncryptionKey>, DomainError> {
            Ok(self
                .encryption
                .read()
                .await
                .iter()
                .filter(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned()
                .collect())
        }
        async fn get_active_encryption_key(
            &self,
            tenant_id: TenantId,
        ) -> Result<Option<EncryptionKey>, DomainError> {
            Ok(self
                .encryption
                .read()
                .await
                .iter()
                .find(|k| k.tenant_id == tenant_id && k.status == KeyStatus::Active)
                .cloned())
        }
        async fn save_encryption_key(&self, key: &EncryptionKey) -> Result<(), DomainError> {
            self.encryption.write().await.push(key.clone());
            Ok(())
        }
        async fn deactivate_encryption_key(
            &self,
            tenant_id: TenantId,
            key_id: &KeyId,
            retires_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut found = false;
            for k in self.encryption.write().await.iter_mut() {
                if k.tenant_id == tenant_id && &k.id == key_id && k.status == KeyStatus::Active {
                    k.status = KeyStatus::Retiring;
                    k.retires_at = Some(retires_at);
                    found = true;
                }
            }
            Ok(found)
        }
    }

    #[derive(Default)]
    struct InMemoryUserRepo {
        users: RwLock<Vec<User>>,
        groups: RwLock<Vec<Group>>,
        memberships: RwLock<HashMap<(TenantId, UserId), Vec<GroupId>>>,
    }

    #[async_trait::async_trait]
    impl UserRepository for InMemoryUserRepo {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .read()
                .await
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.id == user_id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            tenant_id: TenantId,
            email: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .read()
                .await
                .iter()
                .find(|u| u.tenant_id == tenant_id && &u.email == email)
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self
                .users
                .read()
                .await
                .iter()
                .filter(|u| u.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            self.users.write().await.push(user.clone());
            Ok(())
        }
        async fn update_user(&self, user: &User) -> Result<(), DomainError> {
            for u in self.users.write().await.iter_mut() {
                if u.tenant_id == user.tenant_id && u.id == user.id {
                    *u = user.clone();
                    return Ok(());
                }
            }
            Ok(())
        }
        async fn update_password(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            password_hash: SecretString,
        ) -> Result<(), DomainError> {
            for u in self.users.write().await.iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.password_hash = Some(password_hash.clone());
                }
            }
            Ok(())
        }
        async fn mark_email_verified(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            for u in self.users.write().await.iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.email_verified = true;
                }
            }
            Ok(())
        }
        async fn record_failed_login(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            policy: &rciam_domain::models::tenant::LockoutPolicy,
            now: chrono::DateTime<chrono::Utc>,
        ) -> Result<rciam_domain::models::user::FailedLoginResult, DomainError> {
            let mut users = self.users.write().await;
            let Some(u) = users
                .iter_mut()
                .find(|u| u.tenant_id == tenant_id && u.id == user_id)
            else {
                return Ok(rciam_domain::models::user::FailedLoginResult {
                    failed_login_attempts: 0,
                    locked_until: None,
                    newly_locked: false,
                });
            };
            let reset_cutoff = now
                - chrono::Duration::seconds(
                    i64::try_from(policy.reset_window_secs).unwrap_or(i64::MAX),
                );
            let next_attempts = match u.last_failed_login_at {
                Some(last) if last >= reset_cutoff => u.failed_login_attempts.saturating_add(1),
                _ => 1,
            };
            let prev_locked_until = u.locked_until;
            u.failed_login_attempts = next_attempts;
            u.last_failed_login_at = Some(now);
            if let Some(dur) = policy.lockout_duration_for_attempt(next_attempts) {
                let candidate = now + dur;
                u.locked_until = Some(match u.locked_until {
                    Some(existing) if existing > candidate => existing,
                    _ => candidate,
                });
            }
            let newly_locked = u.locked_until.is_some_and(|until| until > now)
                && !prev_locked_until.is_some_and(|prev| prev > now);
            Ok(rciam_domain::models::user::FailedLoginResult {
                failed_login_attempts: next_attempts,
                locked_until: u.locked_until,
                newly_locked,
            })
        }
        async fn reset_failed_logins(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            for u in self.users.write().await.iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.failed_login_attempts = 0;
                    u.last_failed_login_at = None;
                    u.locked_until = None;
                }
            }
            Ok(())
        }
        async fn unlock_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<User>, DomainError> {
            for u in self.users.write().await.iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.failed_login_attempts = 0;
                    u.last_failed_login_at = None;
                    u.locked_until = None;
                    return Ok(Some(u.clone()));
                }
            }
            Ok(None)
        }
        async fn list_groups_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Vec<Group>, DomainError> {
            let ids = self
                .memberships
                .read()
                .await
                .get(&(tenant_id, user_id))
                .cloned()
                .unwrap_or_default();
            Ok(self
                .groups
                .read()
                .await
                .iter()
                .filter(|g| g.tenant_id == tenant_id && ids.contains(&g.id))
                .cloned()
                .collect())
        }
        async fn list_groups_for_users(
            &self,
            tenant_id: TenantId,
            user_ids: &[UserId],
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            let memberships = self.memberships.read().await;
            let groups = self.groups.read().await;
            let mut out: HashMap<UserId, Vec<Group>> = HashMap::new();
            for &user_id in user_ids {
                if let Some(ids) = memberships.get(&(tenant_id, user_id)) {
                    let mut user_groups: Vec<Group> = groups
                        .iter()
                        .filter(|g| g.tenant_id == tenant_id && ids.contains(&g.id))
                        .cloned()
                        .collect();
                    user_groups.sort_by(|a, b| a.name.cmp(&b.name));
                    if !user_groups.is_empty() {
                        out.insert(user_id, user_groups);
                    }
                }
            }
            Ok(out)
        }
        async fn list_groups(&self, tenant_id: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(self
                .groups
                .read()
                .await
                .iter()
                .filter(|g| g.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn count_group_members(
            &self,
            tenant_id: TenantId,
        ) -> Result<HashMap<GroupId, usize>, DomainError> {
            let mut counts: HashMap<GroupId, usize> = HashMap::new();
            for ((tid, _uid), gids) in self.memberships.read().await.iter() {
                if *tid == tenant_id {
                    for gid in gids {
                        *counts.entry(*gid).or_insert(0) += 1;
                    }
                }
            }
            Ok(counts)
        }
        async fn upsert_group(&self, group: &Group) -> Result<(), DomainError> {
            let mut guard = self.groups.write().await;
            guard.retain(|g| !(g.tenant_id == group.tenant_id && g.name == group.name));
            guard.push(group.clone());
            Ok(())
        }
        async fn update_group(&self, group: &Group) -> Result<bool, DomainError> {
            let mut guard = self.groups.write().await;
            if guard
                .iter()
                .any(|g| g.tenant_id == group.tenant_id && g.id != group.id && g.name == group.name)
            {
                return Err(DomainError::Conflict(format!(
                    "group '{}' already exists",
                    group.name
                )));
            }
            for g in guard.iter_mut() {
                if g.tenant_id == group.tenant_id && g.id == group.id {
                    g.name.clone_from(&group.name);
                    g.description.clone_from(&group.description);
                    return Ok(true);
                }
            }
            Ok(false)
        }
        async fn list_group_members(
            &self,
            tenant_id: TenantId,
            group_id: GroupId,
        ) -> Result<Vec<User>, DomainError> {
            let memberships = self.memberships.read().await;
            let member_ids: std::collections::HashSet<UserId> = memberships
                .iter()
                .filter(|((tid, _uid), gids)| *tid == tenant_id && gids.contains(&group_id))
                .map(|((_tid, uid), _gids)| *uid)
                .collect();
            drop(memberships);
            let mut out: Vec<User> = self
                .users
                .read()
                .await
                .iter()
                .filter(|u| u.tenant_id == tenant_id && member_ids.contains(&u.id))
                .cloned()
                .collect();
            out.sort_by(|a, b| a.email.as_str().cmp(b.email.as_str()));
            Ok(out)
        }
        async fn patch_group_members(
            &self,
            tenant_id: TenantId,
            group_id: GroupId,
            add_user_ids: &[UserId],
            remove_user_ids: &[UserId],
        ) -> Result<(), DomainError> {
            let mut memberships = self.memberships.write().await;
            for uid in remove_user_ids {
                if let Some(gids) = memberships.get_mut(&(tenant_id, *uid)) {
                    gids.retain(|g| *g != group_id);
                }
            }
            for uid in add_user_ids {
                let entry = memberships.entry((tenant_id, *uid)).or_default();
                if !entry.contains(&group_id) {
                    entry.push(group_id);
                }
            }
            Ok(())
        }
        async fn set_user_groups(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            group_ids: &[GroupId],
        ) -> Result<(), DomainError> {
            self.memberships
                .write()
                .await
                .insert((tenant_id, user_id), group_ids.to_vec());
            Ok(())
        }
        async fn set_group_members(
            &self,
            tenant_id: TenantId,
            group_id: GroupId,
            user_ids: &[UserId],
        ) -> Result<(), DomainError> {
            let target_users: std::collections::HashSet<UserId> =
                user_ids.iter().copied().collect();
            let mut memberships = self.memberships.write().await;
            for ((tid, _uid), gids) in memberships.iter_mut() {
                if *tid == tenant_id {
                    gids.retain(|g| *g != group_id);
                }
            }
            for uid in target_users {
                let entry = memberships.entry((tenant_id, uid)).or_default();
                if !entry.contains(&group_id) {
                    entry.push(group_id);
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct InMemorySessionRepo {
        sessions: RwLock<HashMap<SessionId, Session>>,
        participants: RwLock<Vec<rciam_domain::models::session::SessionClientParticipant>>,
    }

    #[async_trait::async_trait]
    impl SessionRepository for InMemorySessionRepo {
        async fn create(&self, session: &Session) -> Result<(), DomainError> {
            self.sessions
                .write()
                .await
                .insert(session.id, session.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .sessions
                .read()
                .await
                .get(&session_id)
                .filter(|s| {
                    s.tenant_id == tenant_id && s.revoked_at.is_none() && s.expires_at > Utc::now()
                })
                .cloned())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .sessions
                .read()
                .await
                .get(&session_id)
                .filter(|s| s.tenant_id == tenant_id)
                .cloned())
        }
        async fn list_active_for_tenant(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<Session>, DomainError> {
            let now = Utc::now();
            let mut list: Vec<Session> = self
                .sessions
                .read()
                .await
                .values()
                .filter(|s| {
                    s.tenant_id == tenant_id && s.revoked_at.is_none() && s.expires_at > now
                })
                .cloned()
                .collect();
            list.sort_by_key(|a| std::cmp::Reverse(a.last_activity_at));
            Ok(list)
        }
        async fn find_active_by_upstream(
            &self,
            tenant_id: TenantId,
            idp_slug: &str,
            upstream_sid: Option<&str>,
            upstream_subject: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            let now = Utc::now();
            Ok(self
                .sessions
                .read()
                .await
                .values()
                .filter(|s| {
                    s.tenant_id == tenant_id
                        && s.revoked_at.is_none()
                        && s.expires_at > now
                        && s.upstream_idp_slug.as_deref() == Some(idp_slug)
                        && (upstream_sid.is_some_and(|sid| s.upstream_sid.as_deref() == Some(sid))
                            || (upstream_sid.is_none()
                                && upstream_subject
                                    .is_some_and(|sub| s.upstream_subject.as_deref() == Some(sub))))
                })
                .cloned()
                .collect())
        }
        async fn touch_activity(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
            at: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            if let Some(s) = self.sessions.write().await.get_mut(&session_id)
                && s.tenant_id == tenant_id
                && s.revoked_at.is_none()
            {
                s.last_activity_at = at;
            }
            Ok(())
        }
        async fn extend(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
            new_expires_at: DateTime<Utc>,
            activity_at: DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            if let Some(s) = self.sessions.write().await.get_mut(&session_id)
                && s.tenant_id == tenant_id
                && s.revoked_at.is_none()
            {
                s.expires_at = new_expires_at;
                s.last_activity_at = activity_at;
                return Ok(Some(s.clone()));
            }
            Ok(None)
        }
        async fn revoke(
            &self,
            _tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<(), DomainError> {
            if let Some(s) = self.sessions.write().await.get_mut(&session_id) {
                s.revoked_at = Some(Utc::now());
            }
            Ok(())
        }
        async fn revoke_all_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            for s in self.sessions.write().await.values_mut() {
                if s.tenant_id == tenant_id && s.user_id == Some(user_id) && s.revoked_at.is_none()
                {
                    s.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn record_client_participation(
            &self,
            participant: &rciam_domain::models::session::SessionClientParticipant,
        ) -> Result<(), DomainError> {
            let mut list = self.participants.write().await;
            if let Some(existing) = list.iter_mut().find(|p| {
                p.tenant_id == participant.tenant_id
                    && p.session_id == participant.session_id
                    && p.client_id == participant.client_id
            }) {
                existing.subject.clone_from(&participant.subject);
                existing.logged_out_at = None;
            } else {
                list.push(participant.clone());
            }
            Ok(())
        }
        async fn list_client_participants(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Vec<rciam_domain::models::session::SessionClientParticipant>, DomainError>
        {
            Ok(self
                .participants
                .read()
                .await
                .iter()
                .filter(|p| p.tenant_id == tenant_id && p.session_id == session_id)
                .cloned()
                .collect())
        }
        async fn mark_client_logged_out(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
            client_id: &ClientId,
        ) -> Result<(), DomainError> {
            if let Some(p) = self.participants.write().await.iter_mut().find(|p| {
                p.tenant_id == tenant_id && p.session_id == session_id && &p.client_id == client_id
            }) {
                p.logged_out_at = Some(Utc::now());
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct InMemoryTokenRepo {
        codes: RwLock<HashMap<String, AuthorizationCode>>,
        refresh_tokens: RwLock<Vec<RefreshTokenRecord>>,
        device_codes: RwLock<Vec<DeviceCodeRecord>>,
        dpop_jtis: RwLock<Vec<(TenantId, String, DateTime<Utc>)>>,
        par_requests: RwLock<HashMap<String, PushedAuthorizationRequest>>,
    }

    #[async_trait::async_trait]
    impl TokenRepository for InMemoryTokenRepo {
        async fn save_auth_code(&self, code: &AuthorizationCode) -> Result<(), DomainError> {
            self.codes
                .write()
                .await
                .insert(code.code_hash.clone(), code.clone());
            Ok(())
        }
        async fn consume_auth_code(
            &self,
            tenant_id: TenantId,
            code_hash: &str,
        ) -> Result<Option<AuthorizationCode>, DomainError> {
            let mut map = self.codes.write().await;
            if let Some(code) = map.get_mut(code_hash)
                && code.tenant_id == tenant_id
                && code.consumed_at.is_none()
                && code.expires_at > Utc::now()
            {
                code.consumed_at = Some(Utc::now());
                return Ok(Some(code.clone()));
            }
            Ok(None)
        }
        async fn save_refresh_token(&self, token: &RefreshTokenRecord) -> Result<(), DomainError> {
            self.refresh_tokens.write().await.push(token.clone());
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<RefreshTokenRecord>, DomainError> {
            Ok(self
                .refresh_tokens
                .read()
                .await
                .iter()
                .find(|t| t.tenant_id == tenant_id && t.token_hash == token_hash)
                .cloned())
        }
        async fn consume_refresh_token(
            &self,
            tenant_id: TenantId,
            id: Uuid,
            used_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            for t in self.refresh_tokens.write().await.iter_mut() {
                if t.tenant_id == tenant_id && t.id == id {
                    if t.used_at.is_none() && t.revoked_at.is_none() && t.expires_at > used_at {
                        t.used_at = Some(used_at);
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
            Ok(false)
        }
        async fn revoke_refresh_token_family(
            &self,
            tenant_id: TenantId,
            family_id: Uuid,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            for t in self.refresh_tokens.write().await.iter_mut() {
                if t.tenant_id == tenant_id && t.family_id == family_id && t.revoked_at.is_none() {
                    t.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn revoke_refresh_token_by_hash(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            for t in self.refresh_tokens.write().await.iter_mut() {
                if t.tenant_id == tenant_id && t.token_hash == token_hash && t.revoked_at.is_none()
                {
                    t.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn revoke_refresh_token_families_by_session(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            let mut guard = self.refresh_tokens.write().await;
            let families: std::collections::HashSet<Uuid> = guard
                .iter()
                .filter(|t| t.tenant_id == tenant_id && t.session_id == Some(session_id))
                .map(|t| t.family_id)
                .collect();
            for t in guard.iter_mut() {
                if t.tenant_id == tenant_id
                    && families.contains(&t.family_id)
                    && t.revoked_at.is_none()
                {
                    t.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn revoke_refresh_token_families_by_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            let mut guard = self.refresh_tokens.write().await;
            let families: std::collections::HashSet<Uuid> = guard
                .iter()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == Some(user_id))
                .map(|t| t.family_id)
                .collect();
            for t in guard.iter_mut() {
                if t.tenant_id == tenant_id
                    && families.contains(&t.family_id)
                    && t.revoked_at.is_none()
                {
                    t.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn save_device_code(&self, record: &DeviceCodeRecord) -> Result<(), DomainError> {
            self.device_codes.write().await.push(record.clone());
            Ok(())
        }
        async fn find_device_code_by_hash(
            &self,
            tenant_id: TenantId,
            device_code_hash: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(self
                .device_codes
                .read()
                .await
                .iter()
                .find(|d| d.tenant_id == tenant_id && d.device_code_hash == device_code_hash)
                .cloned())
        }
        async fn find_device_code_by_user_code(
            &self,
            tenant_id: TenantId,
            user_code: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(self
                .device_codes
                .read()
                .await
                .iter()
                .find(|d| d.tenant_id == tenant_id && d.user_code == user_code)
                .cloned())
        }
        async fn consume_approved_device_code(
            &self,
            tenant_id: TenantId,
            device_code_hash: &str,
            now: DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            for d in self.device_codes.write().await.iter_mut() {
                if d.tenant_id == tenant_id
                    && d.device_code_hash == device_code_hash
                    && d.status == DeviceCodeStatus::Approved
                    && d.consumed_at.is_none()
                    && d.expires_at > now
                {
                    d.consumed_at = Some(now);
                    return Ok(Some(d.clone()));
                }
            }
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            id: Uuid,
            polled_at: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            for d in self.device_codes.write().await.iter_mut() {
                if d.id == id {
                    d.last_polled_at = Some(polled_at);
                }
            }
            Ok(())
        }
        async fn authorize_device_code(
            &self,
            tenant_id: TenantId,
            user_code: &str,
            user_id: Option<UserId>,
            session_id: Option<SessionId>,
            approved: bool,
        ) -> Result<bool, DomainError> {
            for d in self.device_codes.write().await.iter_mut() {
                if d.tenant_id == tenant_id
                    && d.user_code == user_code
                    && d.status == DeviceCodeStatus::Pending
                {
                    d.status = if approved {
                        DeviceCodeStatus::Approved
                    } else {
                        DeviceCodeStatus::Denied
                    };
                    d.user_id = user_id;
                    d.session_id = session_id;
                    return Ok(true);
                }
            }
            Ok(false)
        }
        async fn consume_dpop_jti(
            &self,
            tenant_id: TenantId,
            jti: &str,
            expires_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let now = Utc::now();
            let mut guard = self.dpop_jtis.write().await;
            guard.retain(|(_, _, exp)| *exp > now);
            if guard
                .iter()
                .any(|(tid, id, _)| *tid == tenant_id && id == jti)
            {
                return Ok(false);
            }
            guard.push((tenant_id, jti.to_owned(), expires_at));
            Ok(true)
        }
        async fn save_par(&self, par: &PushedAuthorizationRequest) -> Result<(), DomainError> {
            self.par_requests
                .write()
                .await
                .insert(par.request_uri_hash.clone(), par.clone());
            Ok(())
        }
        async fn find_active_par(
            &self,
            tenant_id: TenantId,
            request_uri_hash: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            let now = Utc::now();
            Ok(self
                .par_requests
                .read()
                .await
                .get(request_uri_hash)
                .filter(|p| {
                    p.tenant_id == tenant_id && p.consumed_at.is_none() && p.expires_at > now
                })
                .cloned())
        }
        async fn consume_par(
            &self,
            tenant_id: TenantId,
            request_uri_hash: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            let now = Utc::now();
            let mut map = self.par_requests.write().await;
            if let Some(par) = map.get_mut(request_uri_hash)
                && par.tenant_id == tenant_id
                && par.consumed_at.is_none()
                && par.expires_at > now
            {
                par.consumed_at = Some(now);
                return Ok(Some(par.clone()));
            }
            Ok(None)
        }
    }

    #[derive(Default)]
    struct InMemoryConsentRepo(RwLock<Vec<rciam_domain::models::consent::UserConsent>>);

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::ConsentRepository for InMemoryConsentRepo {
        async fn find_by_user_and_client(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            client_id: &ClientId,
        ) -> Result<Option<rciam_domain::models::consent::UserConsent>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .iter()
                .find(|c| {
                    c.tenant_id == tenant_id && c.user_id == user_id && &c.client_id == client_id
                })
                .cloned())
        }

        async fn record(
            &self,
            consent: &rciam_domain::models::consent::UserConsent,
        ) -> Result<(), DomainError> {
            let mut guard = self.0.write().await;
            if let Some(existing) = guard.iter_mut().find(|c| {
                c.tenant_id == consent.tenant_id
                    && c.user_id == consent.user_id
                    && c.client_id == consent.client_id
            }) {
                *existing = consent.clone();
            } else {
                guard.push(consent.clone());
            }
            Ok(())
        }
    }

    struct NoopCimdResolver;

    #[async_trait::async_trait]
    impl CimdResolver for NoopCimdResolver {
        async fn resolve(
            &self,
            _tenant: &Tenant,
            _client_id: &ClientId,
        ) -> Result<Client, DomainError> {
            Err(DomainError::ClientNotFound)
        }
    }

    #[derive(Default)]
    struct InMemoryMfaRepo {
        totp: RwLock<Vec<TotpEnrollment>>,
        otps: RwLock<Vec<EmailOtpChallenge>>,
        pending: RwLock<Vec<MfaPendingSession>>,
        passkeys: RwLock<Vec<PasskeyCredential>>,
        ceremonies: RwLock<Vec<WebAuthnCeremonyState>>,
    }

    #[async_trait::async_trait]
    impl MfaRepository for InMemoryMfaRepo {
        async fn save_totp(&self, enrollment: &TotpEnrollment) -> Result<(), DomainError> {
            let mut guard = self.totp.write().await;
            guard.retain(|t| {
                !(t.tenant_id == enrollment.tenant_id && t.user_id == enrollment.user_id)
            });
            guard.push(enrollment.clone());
            Ok(())
        }
        async fn find_totp_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<TotpEnrollment>, DomainError> {
            Ok(self
                .totp
                .read()
                .await
                .iter()
                .find(|t| t.tenant_id == tenant_id && t.user_id == user_id)
                .cloned())
        }
        async fn mark_totp_verified(
            &self,
            _tenant_id: TenantId,
            id: Uuid,
        ) -> Result<(), DomainError> {
            for t in self.totp.write().await.iter_mut() {
                if t.id == id {
                    t.verified = true;
                }
            }
            Ok(())
        }
        async fn save_email_otp(&self, challenge: &EmailOtpChallenge) -> Result<(), DomainError> {
            self.otps.write().await.push(challenge.clone());
            Ok(())
        }
        async fn consume_email_otp(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            code_hash: &str,
        ) -> Result<Option<EmailOtpChallenge>, DomainError> {
            for o in self.otps.write().await.iter_mut() {
                if o.tenant_id == tenant_id
                    && o.user_id == user_id
                    && o.code_hash == code_hash
                    && o.consumed_at.is_none()
                    && o.expires_at > Utc::now()
                {
                    o.consumed_at = Some(Utc::now());
                    return Ok(Some(o.clone()));
                }
            }
            Ok(None)
        }
        async fn save_pending_mfa(&self, pending: &MfaPendingSession) -> Result<(), DomainError> {
            self.pending.write().await.push(pending.clone());
            Ok(())
        }
        async fn consume_pending_mfa(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<MfaPendingSession>, DomainError> {
            let mut guard = self.pending.write().await;
            if let Some(pos) = guard
                .iter()
                .position(|p| p.tenant_id == tenant_id && p.id == id && p.expires_at > Utc::now())
            {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
    }

    #[async_trait::async_trait]
    impl PasskeyRepository for InMemoryMfaRepo {
        async fn save_passkey(&self, cred: &PasskeyCredential) -> Result<(), DomainError> {
            self.passkeys.write().await.push(cred.clone());
            Ok(())
        }
        async fn list_passkeys_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Vec<PasskeyCredential>, DomainError> {
            Ok(self
                .passkeys
                .read()
                .await
                .iter()
                .filter(|p| p.tenant_id == tenant_id && p.user_id == user_id)
                .cloned()
                .collect())
        }
        async fn find_user_by_credential_id(
            &self,
            tenant_id: TenantId,
            credential_id: &str,
        ) -> Result<Option<UserId>, DomainError> {
            Ok(self
                .passkeys
                .read()
                .await
                .iter()
                .find(|p| p.tenant_id == tenant_id && p.credential_id == credential_id)
                .map(|p| p.user_id))
        }
        async fn save_ceremony(&self, state: &WebAuthnCeremonyState) -> Result<(), DomainError> {
            self.ceremonies.write().await.push(state.clone());
            Ok(())
        }
        async fn consume_ceremony(
            &self,
            tenant_id: TenantId,
            id: Uuid,
            kind: &str,
        ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
            let mut guard = self.ceremonies.write().await;
            if let Some(pos) = guard.iter().position(|c| {
                c.tenant_id == tenant_id
                    && c.id == id
                    && c.kind == kind
                    && c.expires_at > Utc::now()
            }) {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
    }

    #[derive(Default)]
    struct InMemoryFederationRepo {
        idps: RwLock<Vec<IdentityProvider>>,
        states: RwLock<Vec<FederationAuthState>>,
        dry_runs: RwLock<HashMap<(TenantId, Uuid), FederationDryRunSession>>,
    }

    #[async_trait::async_trait]
    impl FederationRepository for InMemoryFederationRepo {
        async fn find_idp_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<IdentityProvider>, DomainError> {
            Ok(self
                .idps
                .read()
                .await
                .iter()
                .find(|i| i.tenant_id == tenant_id && i.slug == slug)
                .cloned())
        }
        async fn list_idps(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<IdentityProvider>, DomainError> {
            Ok(self
                .idps
                .read()
                .await
                .iter()
                .filter(|i| i.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
            let mut guard = self.idps.write().await;
            if let Some(existing) = guard
                .iter_mut()
                .find(|i| i.tenant_id == idp.tenant_id && i.slug == idp.slug)
            {
                *existing = idp.clone();
            } else {
                guard.push(idp.clone());
            }
            Ok(())
        }
        async fn save_state(&self, state: &FederationAuthState) -> Result<(), DomainError> {
            self.states.write().await.push(state.clone());
            Ok(())
        }
        async fn consume_state(
            &self,
            tenant_id: TenantId,
            state: &str,
        ) -> Result<Option<FederationAuthState>, DomainError> {
            let mut guard = self.states.write().await;
            if let Some(pos) = guard.iter().position(|s| {
                s.tenant_id == tenant_id && s.state == state && s.expires_at > Utc::now()
            }) {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
        async fn save_dry_run(&self, session: &FederationDryRunSession) -> Result<(), DomainError> {
            self.dry_runs
                .write()
                .await
                .insert((session.tenant_id, session.id), session.clone());
            Ok(())
        }
        async fn find_dry_run(
            &self,
            tenant_id: TenantId,
            dry_run_id: Uuid,
        ) -> Result<Option<FederationDryRunSession>, DomainError> {
            Ok(self
                .dry_runs
                .read()
                .await
                .get(&(tenant_id, dry_run_id))
                .filter(|s| s.expires_at > Utc::now())
                .cloned())
        }
        async fn complete_dry_run(
            &self,
            tenant_id: TenantId,
            dry_run_id: Uuid,
            status: FederationDryRunStatus,
            result: &FederationDryRunResult,
            completed_at: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            if let Some(entry) = self
                .dry_runs
                .write()
                .await
                .get_mut(&(tenant_id, dry_run_id))
            {
                entry.status = status;
                entry.result = Some(result.clone());
                entry.completed_at = Some(completed_at);
            }
            Ok(())
        }
    }

    struct NoopCacheInvalidator;

    #[async_trait::async_trait]
    impl CacheInvalidator for NoopCacheInvalidator {
        async fn notify(
            &self,
            _topic: CacheTopic,
            _tenant_id: TenantId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct InMemoryEmailVerificationRepo(
        RwLock<Vec<rciam_domain::models::user::EmailVerificationToken>>,
    );

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::EmailVerificationRepository
        for InMemoryEmailVerificationRepo
    {
        async fn save(
            &self,
            token: &rciam_domain::models::user::EmailVerificationToken,
        ) -> Result<(), DomainError> {
            self.0.write().await.push(token.clone());
            Ok(())
        }
        async fn consume(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
            now: DateTime<Utc>,
        ) -> Result<Option<rciam_domain::models::user::EmailVerificationToken>, DomainError>
        {
            let mut guard = self.0.write().await;
            if let Some(rec) = guard.iter_mut().find(|r| {
                r.tenant_id == tenant_id
                    && r.token_hash == token_hash
                    && r.consumed_at.is_none()
                    && r.expires_at > now
            }) {
                rec.consumed_at = Some(now);
                return Ok(Some(rec.clone()));
            }
            Ok(None)
        }
        async fn invalidate_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            let now = Utc::now();
            let mut guard = self.0.write().await;
            for r in guard.iter_mut() {
                if r.tenant_id == tenant_id && r.user_id == user_id && r.consumed_at.is_none() {
                    r.consumed_at = Some(now);
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct CapturingEmailSender {
        verification_tokens: RwLock<Vec<(String, String, String)>>,
    }

    #[async_trait::async_trait]
    impl rciam_domain::ports::mfa::EmailSender for CapturingEmailSender {
        async fn send_otp(
            &self,
            _to: &EmailAddress,
            _tenant_name: &str,
            _code: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn send_verification_email(
            &self,
            to: &EmailAddress,
            _tenant_name: &str,
            verify_url: &str,
            token: &str,
        ) -> Result<(), DomainError> {
            self.verification_tokens.write().await.push((
                to.as_str().to_owned(),
                verify_url.to_owned(),
                token.to_owned(),
            ));
            Ok(())
        }
    }

    async fn setup_app() -> (Router, Tenant, Arc<CryptoProvider>, Arc<InMemoryClientRepo>) {
        let (app, tenant, crypto, client_repo, _emails) = setup_app_with_email_capture().await;
        (app, tenant, crypto, client_repo)
    }

    async fn setup_app_with_options(
        options: RouterOptions,
    ) -> (Router, Tenant, Arc<CryptoProvider>, Arc<InMemoryClientRepo>) {
        let (state, tenant, crypto, client_repo, _emails) =
            setup_test_state_with_email_capture().await;
        let app = build_router_with_options(state, options);
        (app, tenant, crypto, client_repo)
    }

    async fn setup_app_with_email_capture() -> (
        Router,
        Tenant,
        Arc<CryptoProvider>,
        Arc<InMemoryClientRepo>,
        Arc<CapturingEmailSender>,
    ) {
        let (state, tenant, crypto, client_repo, email_sender) =
            setup_test_state_with_email_capture().await;
        let app = build_router(state);
        (app, tenant, crypto, client_repo, email_sender)
    }

    async fn setup_test_state_with_email_capture() -> (
        TestState,
        Tenant,
        Arc<CryptoProvider>,
        Arc<InMemoryClientRepo>,
        Arc<CapturingEmailSender>,
    ) {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };

        let crypto = Arc::new(CryptoProvider::new());
        let client_repo = Arc::new(InMemoryClientRepo::default());
        let key_repo = Arc::new(InMemoryKeyRepo::default());
        let user_repo = Arc::new(InMemoryUserRepo::default());
        let session_repo = Arc::new(InMemorySessionRepo::default());
        let token_repo = Arc::new(InMemoryTokenRepo::default());
        let cimd = Arc::new(NoopCimdResolver);

        let secret_hash = crypto
            .hash_secret(&SecretString::from("dev-secret".to_owned()))
            .await
            .unwrap();

        let mut cc_grants = BTreeSet::new();
        cc_grants.insert(GrantType::ClientCredentials);
        cc_grants.insert(GrantType::TokenExchange);
        cc_grants.insert(GrantType::JwtBearer);
        cc_grants.insert(GrantType::Saml2Bearer);

        let basic_client = Client {
            id: ClientId::parse("dev-confidential").unwrap(),
            tenant_id: tenant.id,
            name: "Dev Confidential".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(secret_hash),
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: cc_grants,
            allowed_scopes: ScopeSet::from_scopes([
                Scope::parse("read:users").unwrap(),
                Scope::parse("rciam:admin").unwrap(),
                Scope::parse("rciam:admin:global").unwrap(),
            ]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: true,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        client_repo.upsert(&basic_client).await.unwrap();

        let mut spa_grants = BTreeSet::new();
        spa_grants.insert(GrantType::AuthorizationCode);
        spa_grants.insert(GrantType::RefreshToken);
        spa_grants.insert(GrantType::DeviceCode);

        let spa_client = Client {
            id: ClientId::parse("dev-spa").unwrap(),
            tenant_id: tenant.id,
            name: "Dev SPA".into(),
            kind: ClientKind::Public,
            auth_method: ClientAuthMethod::None,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![RedirectUri::parse("http://localhost:3000/callback").unwrap()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: spa_grants,
            allowed_scopes: ScopeSet::from_scopes([
                Scope::parse("openid").unwrap(),
                Scope::parse("profile").unwrap(),
                Scope::parse("email").unwrap(),
                Scope::parse("offline_access").unwrap(),
            ]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        client_repo.upsert(&spa_client).await.unwrap();

        let pw_hash = crypto
            .hash_secret(&SecretString::from("password123".to_owned()))
            .await
            .unwrap();
        let alice = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some(pw_hash),
            attributes: serde_json::Map::new(),
            tags: std::collections::BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        user_repo.upsert(&alice).await.unwrap();

        let keys = KeyManagerService::new(key_repo.clone(), crypto.clone());
        keys.ensure_active_key(tenant.id).await.unwrap();
        let hooks = HookPipeline::new(Arc::new(
            QuickJsScriptEngine::new().with_allow_localhost(true),
        ))
        .with_rest_client(Arc::new(
            HttpRestHookClient::new().with_allow_localhost(true),
        ))
        .with_token_issuer(keys.clone(), crypto.clone());

        let mut registry = GrantRegistry::new();
        registry.register(Arc::new(ClientCredentialsGrantHandler::new(
            keys.clone(),
            crypto.clone(),
        )));
        registry.register(Arc::new(
            AuthorizationCodeGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                keys.clone(),
                crypto.clone(),
                hooks.clone(),
            )
            .with_sessions(session_repo.clone()),
        ));
        registry.register(Arc::new(
            RefreshTokenGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                keys.clone(),
                crypto.clone(),
            )
            .with_sessions(session_repo.clone()),
        ));
        registry.register(Arc::new(DeviceCodeGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
        )));
        registry.register(Arc::new(TokenExchangeGrantHandler::new(
            keys.clone(),
            crypto.clone(),
        )));
        registry.register(Arc::new(JwtBearerGrantHandler::new(
            keys.clone(),
            crypto.clone(),
        )));
        let fed_repo = Arc::new(InMemoryFederationRepo::default());
        let saml_fed_client = Arc::new(Saml2SpClient::new());
        registry.register(Arc::new(
            Saml2BearerGrantHandler::new(keys.clone(), crypto.clone())
                .with_saml_verifier(saml_fed_client.clone())
                .with_federation_repo(fed_repo.clone()),
        ));

        let resource_repo = Arc::new(InMemoryResourceRepo::default());
        let tokens = TokenService::new(
            client_repo.clone(),
            cimd.clone(),
            token_repo.clone(),
            crypto.clone(),
            crypto.clone(),
            registry,
        )
        .with_sessions(session_repo.clone())
        .with_keys(keys.clone())
        .with_resources(resource_repo.clone());
        let consent_repo = Arc::new(InMemoryConsentRepo::default());
        let org_service = OrganizationService::new(
            Arc::new(InMemoryOrganizationRepo::default()),
            user_repo.clone(),
            fed_repo.clone(),
        );
        let auth = AuthService::new(
            user_repo.clone(),
            session_repo.clone(),
            client_repo.clone(),
            cimd,
            token_repo.clone(),
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            hooks.clone(),
        )
        .with_consents(consent_repo.clone())
        .with_resources(resource_repo.clone())
        .with_organizations(org_service.clone());
        let device = DeviceAuthorizationService::new(
            client_repo.clone(),
            session_repo.clone(),
            token_repo.clone(),
            crypto.clone(),
        )
        .with_users(user_repo.clone())
        .with_consents(consent_repo)
        .with_resources(resource_repo.clone());
        let raw_tenant_repo = Arc::new(InMemoryTenantRepo(RwLock::new(vec![tenant.clone()])));
        let base_url_repo = rciam_application::BaseUrlTenantRepository::new(raw_tenant_repo, None);
        let tenant_repo: Arc<dyn TenantRepository> = Arc::new(base_url_repo.clone());
        let mfa_repo = Arc::new(InMemoryMfaRepo::default());
        let totp_adapter = Arc::new(TotpAdapter::new());
        let passkey_provider = Arc::new(WebAuthnPasskeyProvider::new());
        let email_sender = Arc::new(CapturingEmailSender::default());
        let mfa = MfaService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            totp_adapter.clone(),
            email_sender.clone(),
            passkey_provider.clone(),
            crypto.clone(),
            crypto.clone(),
        )
        .with_clients(client_repo.clone())
        .with_tenants(tenant_repo.clone())
        .with_federation(fed_repo.clone());
        let test_saml_cert_pem =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer()
                .cert_pem()
                .to_owned();
        fed_repo
            .upsert_idp(&IdentityProvider {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                slug: "corp-saml".into(),
                display_name: "Corp SAML".into(),
                protocol: FederationProtocol::Saml2,
                oidc: None,
                saml: Some(SamlIdpConfig {
                    entity_id: "https://idp.corp.example.com".into(),
                    sso_url: "https://idp.corp.example.com/sso".into(),
                    slo_url: None,
                    idp_certificate_pem: test_saml_cert_pem,
                }),
                attribute_mapping: vec![AttributeMappingRule {
                    source_claim: "department".into(),
                    target_attribute: "dept".into(),
                }],
                rbac_mapping: Default::default(),
                provisioning_mode: Default::default(),
                email_linking_policy: Default::default(),
                tags: std::collections::BTreeMap::new(),
                enabled: true,
                created_at: now,
            })
            .await
            .unwrap();
        let global_settings_repo = Arc::new(InMemoryGlobalSettingsRepo::default());
        let auth_flow_repo = Arc::new(InMemoryAuthFlowRepo::default());
        let auth_flow_session_repo = Arc::new(InMemoryAuthFlowSessionRepo::default());
        let oidc_fed_client = Arc::new(HttpOidcFederationClient::new().with_allow_localhost(true));
        let federation = FederationService::new(
            fed_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            oidc_fed_client.clone(),
            saml_fed_client,
            hooks.clone(),
        )
        .with_tokens(token_repo.clone());
        let auth_flow_engine = AuthFlowEngine::new(
            auth_flow_repo.clone(),
            auth_flow_session_repo,
            client_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            federation.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            totp_adapter,
            email_sender.clone(),
            passkey_provider,
            crypto.clone(),
            crypto.clone(),
            hooks,
        );
        let tenants = TenantService::new(tenant_repo.clone());
        let contract_repo = Arc::new(InMemoryTokenContractRepo::default());
        let contract_service = rciam_application::TokenContractService::new(contract_repo.clone());
        let admin = AdminService::new(
            tenant_repo.clone(),
            client_repo.clone(),
            user_repo.clone(),
            key_repo,
            fed_repo,
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            Arc::new(NoopCacheInvalidator),
        )
        .with_tenant_service(tenants.clone())
        .with_global_settings(global_settings_repo, base_url_repo)
        .with_global_admin_tenant(tenant.slug.clone())
        .with_token_contracts(contract_repo, contract_service)
        .with_resources(resource_repo.clone())
        .with_session_repos(session_repo.clone(), token_repo.clone())
        .with_oidc_client(oidc_fed_client)
        .with_auth_flows(auth_flow_repo);
        let registration = RegistrationService::new(
            user_repo.clone(),
            Arc::new(InMemoryEmailVerificationRepo::default()),
            crypto.clone(),
            email_sender.clone(),
            Arc::new(rciam_adapters_outbound::HttpCaptchaVerifier::new()),
        );
        let dcr = DynamicClientRegistrationService::new(
            tenant_repo,
            client_repo.clone(),
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            Arc::new(NoopCacheInvalidator),
        )
        .with_resources(resource_repo);

        let user_store_service = UserStoreService::new(
            Arc::new(NoopUserStoreRepo),
            user_repo.clone(),
            Arc::new(NoopUserStoreProvider),
            crypto.clone(),
        );
        let recovery_service = AccountRecoveryService::new(
            user_repo.clone(),
            Arc::new(NoopPasswordResetRepo),
            Arc::new(NoopRecoveryCodeRepo),
            user_store_service.clone(),
            session_repo.clone(),
            token_repo.clone(),
            email_sender.clone(),
            crypto.clone(),
        );
        let email_otp = EmailOtpService::new(
            user_repo.clone(),
            mfa_repo.clone(),
            email_sender.clone(),
            Arc::new(rciam_application::InMemoryOtpRateLimitStore::new()),
            [9_u8; 32],
        );
        let webauthn = WebAuthnService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            Arc::new(rciam_adapters_outbound::WebAuthnPasskeyProvider::new()),
        );
        let self_service = SelfServiceAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            Arc::new(NoopIntentRepo),
            Arc::new(rciam_adapters_outbound::TotpAdapter::new()),
            Arc::new(rciam_adapters_outbound::WebAuthnPasskeyProvider::new()),
            email_sender.clone(),
            [9_u8; 32],
        );
        let admin_authenticators = AdminAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            email_sender.clone(),
            [9_u8; 32],
        );
        let state = TestState {
            tenants,
            keys,
            tokens,
            auth,
            mfa,
            email_otp: email_otp.clone(),
            webauthn: webauthn.clone(),
            self_service: self_service.clone(),
            admin_authenticators: admin_authenticators.clone(),
            organization_service: org_service.clone(),
            rbac_service: RbacService::new(Arc::new(NoopRbacRepo)),
            device,
            federation,
            auth_flow_engine,
            admin,
            dcr,
            registration,
            user_store_service,
            recovery_service,
            webhook_service: new_test_webhook_service(),
            templates: TemplateEngine::new(None),
        };
        (state, tenant, crypto, client_repo, email_sender)
    }

    #[tokio::test]
    async fn healthz_discovery_jwks_and_client_credentials_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read:users"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let bad_auth = format!("Basic {}", STANDARD.encode("dev-confidential:wrong"));
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, bad_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn private_key_jwt_client_credentials_works() {
        let (app, tenant, crypto, client_repo) = setup_app().await;

        let client_key = crypto
            .generate_signing_key(
                tenant.id,
                KeyId::parse("client-k1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();

        let mut grants = BTreeSet::new();
        grants.insert(GrantType::ClientCredentials);

        let now = Utc::now();
        let jwt_client = Client {
            id: ClientId::parse("svc-jwt-client").unwrap(),
            tenant_id: tenant.id,
            name: "JWT Auth Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            secret_hash: None,
            jwks: Some(serde_json::json!({ "keys": [client_key.public_jwk.clone()] })),
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: grants,
            allowed_scopes: ScopeSet::from_scopes([Scope::parse("read:users").unwrap()]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: true,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        client_repo.upsert(&jwt_client).await.unwrap();

        let ts = Utc::now().timestamp();
        let assertion = crypto
            .sign_jwt(
                &client_key,
                &serde_json::json!({
                    "iss": "svc-jwt-client",
                    "sub": "svc-jwt-client",
                    "aud": "http://localhost:8080/t/dev/oauth/token",
                    "iat": ts,
                    "exp": ts + 60,
                    "jti": Uuid::new_v4().to_string(),
                }),
            )
            .await
            .unwrap();

        let body = format!(
            "grant_type=client_credentials&client_id=svc-jwt-client&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
        );
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_code_pkce_userinfo_and_refresh_replay_detection() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. Login with email/password -> receive HttpOnly session cookie
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let set_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        let sid_cookie = set_cookie.split(';').next().unwrap().to_owned();

        // 2. /oauth/authorize with PKCE S256
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_uri = format!(
            "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email%20offline_access&state=xyz&nonce=n123&code_challenge={challenge}&code_challenge_method=S256"
        );
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_res.status(), StatusCode::SEE_OTHER);
        let location = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let redirect_url = Url::parse(location).unwrap();
        let code = redirect_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        // 3. Exchange authorization code + PKCE verifier
        let token_body = format!(
            "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
        );
        let token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(token_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::OK);
        let token_bytes = axum::body::to_bytes(token_res.into_body(), 16_384)
            .await
            .unwrap();
        let token_json: serde_json::Value = serde_json::from_slice(&token_bytes).unwrap();
        let access_token = token_json["access_token"].as_str().unwrap().to_owned();
        let rt1 = token_json["refresh_token"].as_str().unwrap().to_owned();
        assert!(token_json["id_token"].as_str().is_some());

        // 4. Call /oauth/userinfo with Bearer access_token
        let ui_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_res.status(), StatusCode::OK);

        // 5. Rotate refresh_token rt1 -> rt2
        let rot_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={rt1}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_res.status(), StatusCode::OK);
        let rot_bytes = axum::body::to_bytes(rot_res.into_body(), 16_384)
            .await
            .unwrap();
        let rot_json: serde_json::Value = serde_json::from_slice(&rot_bytes).unwrap();
        let rt2 = rot_json["refresh_token"].as_str().unwrap().to_owned();

        // 6. Replay rt1 -> triggers replay detection & revokes family (rt2 becomes invalid too!)
        let replay_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={rt1}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);

        let revoked_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={rt2}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn interactive_login_page_and_password_change_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let page_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page_res.status(), StatusCode::OK);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let pw_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/account/password")
                    .header(COOKIE, &sid_cookie)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "current_password=password123&new_password=NewPassword456%21",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pw_res.status(), StatusCode::OK);

        let relogin_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"NewPassword456!"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(relogin_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn device_flow_token_exchange_and_saml_bearer_work() {
        let (app, tenant, crypto, _clients) = setup_app().await;

        // 1. Start device authorization
        let dev_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device_authorization")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client_id=dev-spa&scope=openid"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_res.status(), StatusCode::OK);
        let dev_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dev_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let device_code = dev_json["device_code"].as_str().unwrap().to_owned();
        let user_code = dev_json["user_code"].as_str().unwrap().to_owned();

        // 2. Poll before approval -> authorization_pending
        let pending_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=dev-spa&device_code={device_code}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pending_res.status(), StatusCode::BAD_REQUEST);

        // 3. Login + approve device code
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let approve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device")
                    .header(COOKIE, &sid_cookie)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "user_code={user_code}&decision=approve"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_res.status(), StatusCode::OK);

        // 4. Token exchange using a client_credentials access token as subject_token
        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let cc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read:users"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(cc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let subject_token = cc_json["access_token"].as_str().unwrap();

        let ex_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={subject_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ex_res.status(), StatusCode::OK);

        // 5. SAML 2.0 Bearer assertion grant (unsigned must fail closed; signed must succeed)
        let saml_signer =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer();
        let unsigned_saml_xml = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_bearer_assert_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:Subject><saml:NameID>saml-user@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev/oauth/token</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#,
            (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339()
        );
        let unsigned_b64 = URL_SAFE_NO_PAD.encode(unsigned_saml_xml.as_bytes());
        let unsigned_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&assertion={unsigned_b64}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unsigned_res.status(), StatusCode::BAD_REQUEST);

        let signed_saml_xml = saml_signer
            .sign_enveloped_default(&unsigned_saml_xml, "_bearer_assert_1")
            .unwrap();
        let saml_b64 = URL_SAFE_NO_PAD.encode(signed_saml_xml.as_bytes());
        let saml_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&assertion={saml_b64}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(saml_res.status(), StatusCode::OK);

        // Replaying the exact same SAML bearer assertion ID must fail closed
        let replay_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer&assertion={saml_b64}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);
        let _ = (tenant, crypto);
    }

    fn extract_saml_request_id(redirect_url: &str) -> String {
        let url = Url::parse(redirect_url).unwrap();
        let saml_req_b64 = url
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap()
            .1;
        let xml = String::from_utf8(STANDARD.decode(saml_req_b64.as_ref()).unwrap()).unwrap();
        let doc = rciam_adapters_outbound::federation::xmldsig::parse_xml(&xml).unwrap();
        doc.root.attr("ID").unwrap().to_owned()
    }

    #[tokio::test]
    async fn saml_federation_login_acs_and_metadata_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let saml_signer =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer();

        let meta_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/saml/corp-saml/metadata")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(meta_res.status(), StatusCode::OK);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/saml/corp-saml/login?return_to=/t/dev/account/security")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
        let loc = login_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let req_id = extract_saml_request_id(loc);
        let url = Url::parse(loc).unwrap();
        let relay_state = url
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();

        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let unsigned_resp_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_fed_bob" InResponseTo="{req_id}" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/corp-saml/acs"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_fed_bob" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:Subject><saml:NameID>fed-bob@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>platform</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        );
        let resp_xml = saml_signer
            .sign_enveloped_default(&unsigned_resp_xml, "_assert_fed_bob")
            .unwrap();
        let saml_b64 = STANDARD.encode(resp_xml.as_bytes());
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &saml_b64)
            .append_pair("RelayState", &relay_state)
            .finish();

        let acs_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/federation/saml/corp-saml/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acs_res.status(), StatusCode::SEE_OTHER);
        assert!(acs_res.headers().get(SET_COOKIE).is_some());
    }

    #[tokio::test]
    async fn admin_api_bearer_auth_and_key_rotation_work() {
        let (app, tenant, _crypto, _clients) = setup_app().await;

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth.headers().get(WWW_AUTHENTICATE).is_some());

        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read:users"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let non_admin_bearer = tok_json["access_token"].as_str().unwrap();

        let missing_scope = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {non_admin_bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_scope.status(), StatusCode::FORBIDDEN);

        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = admin_tok_json["access_token"].as_str().unwrap();
        let payload_b64 = bearer.split('.').nth(1).unwrap();
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(
            payload["tenant_id"].as_str(),
            Some(tenant.id.as_uuid().to_string().as_str())
        );
        assert_eq!(payload["tenant_slug"].as_str(), Some(tenant.slug.as_str()));
        let payload_b64 = bearer.split('.').nth(1).unwrap();
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(
            payload["tenant_id"].as_str(),
            Some(tenant.id.as_uuid().to_string().as_str())
        );
        assert_eq!(payload["tenant_slug"].as_str(), Some(tenant.slug.as_str()));

        let clients_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clients_res.status(), StatusCode::OK);

        let rot_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/rotate")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_res.status(), StatusCode::OK);

        // Tenant-only `rciam:admin` token must be rejected on global admin endpoints.
        for global_uri in ["/t/dev/admin/tenants", "/t/dev/admin/scopes/global"] {
            let denied = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(global_uri)
                        .header(AUTHORIZATION, format!("Bearer {bearer}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }

        // Obtain a token with `rciam:admin:global`.
        let global_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(
                        AUTHORIZATION,
                        format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret")),
                    )
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let global_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(global_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let global_bearer = global_tok_json["access_token"].as_str().unwrap();

        let list_tenants_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {global_bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_tenants_ok.status(), StatusCode::OK);

        // Create a second tenant with `rciam:admin:global` and verify:
        // - `dev`-scoped `rciam:admin` token is rejected on `/t/other/admin/clients`
        // - `rciam:admin:global` token (issued by `dev`) is allowed on `/t/other/admin/clients` without tenant_slug matching
        let create_other = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {global_bearer}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "other",
                            "display_name": "Other Tenant",
                            "issuer": "http://localhost:8080/t/other",
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_other.status(), StatusCode::CREATED);

        let cross_tenant_denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/other/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_tenant_denied.status(), StatusCode::FORBIDDEN);

        let cross_tenant_global_ok = app
            .oneshot(
                Request::builder()
                    .uri("/t/other/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {global_bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_tenant_global_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn browser_authorize_without_cookie_redirects_to_login() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback")
                    .header(ACCEPT, "text/html,application/xhtml+xml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let loc = res.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert!(loc.starts_with("/t/dev/auth/login?return_to="));
    }

    #[tokio::test]
    async fn multi_active_keys_and_grace_period_deactivation_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read:users"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let non_admin_bearer = tok_json["access_token"].as_str().unwrap();

        let missing_scope = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {non_admin_bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_scope.status(), StatusCode::FORBIDDEN);

        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = admin_tok_json["access_token"].as_str().unwrap();

        // Generate a second active key -> JWKS should now contain 2 active keys
        let gen_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/generate")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gen_res.status(), StatusCode::CREATED);
        let gen_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gen_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let kid2 = gen_json["id"].as_str().unwrap().to_owned();

        let jwks_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let jwks_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(jwks_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(jwks_json["keys"].as_array().unwrap().len(), 2);

        // Deactivate second key -> status becomes retiring with retires_at, still published in JWKS
        let deact_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/dev/admin/keys/{kid2}/deactivate"))
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deact_res.status(), StatusCode::NO_CONTENT);

        let jwks_after = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let jwks_after_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(jwks_after.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(jwks_after_json["keys"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn tenant_groups_membership_and_token_claims_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read:users"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let non_admin_bearer = tok_json["access_token"].as_str().unwrap();

        let missing_scope = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {non_admin_bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_scope.status(), StatusCode::FORBIDDEN);

        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = admin_tok_json["access_token"].as_str().unwrap();

        // 1. Create a group
        let grp_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/groups")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"name":"platform-admins","description":"Platform Admins"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(grp_res.status(), StatusCode::CREATED);
        let grp_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(grp_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let group_id = grp_json["id"].as_str().unwrap();

        // 2. Find alice user_id and assign her to platform-admins
        let users_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/users")
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let users_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(users_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let alice_id = users_json[0]["id"].as_str().unwrap();

        let assign_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/users/{alice_id}/groups"))
                    .header(AUTHORIZATION, format!("Bearer {bearer}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"group_ids":["{group_id}"]}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(assign_res.status(), StatusCode::NO_CONTENT);

        // 3. Login + auth_code + PKCE -> verify `groups` claim in JWT access_token
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let code = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let ex_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let ex_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ex_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let access_jwt = ex_json["access_token"].as_str().unwrap();
        let payload_b64 = access_jwt.split('.').nth(1).unwrap();
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(claims["groups"], serde_json::json!(["platform-admins"]));
    }

    #[tokio::test]
    async fn external_rest_hooks_and_js_api_helpers_with_auth_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);

        tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 16_384];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                    let _ = tx.send(req_str.clone()).await;

                    let body = if req_str.starts_with("POST /post-auth ") {
                        r#"{"groups":["devs"]}"#
                    } else if req_str.starts_with("POST /pre-token ") {
                        r#"{"access_token_claims":{"pre_token_source":"rest-webhook"}}"#
                    } else {
                        r#"{"plan":"enterprise"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });

        let base_url = format!("http://{addr}");
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let admin_token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_token_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!("Bearer {}", admin_json["access_token"].as_str().unwrap());

        let settings_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header("authorization", &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "access_token_ttl_secs": 900,
                            "id_token_ttl_secs": 900,
                            "refresh_token_ttl_secs": 2592000,
                            "require_pkce_for_public_clients": true,
                            "allowed_grants": ["authorization_code", "client_credentials", "refresh_token"],
                            "attributes": { "customerId": "cust-999" },
                            "external_apis": [
                                {
                                    "name": "cc-webhook-api",
                                    "base_url": base_url,
                                    "timeout_ms": 2000,
                                    "auth": {
                                        "type": "client_credentials",
                                        "client_id": "hook-service-client",
                                        "audience": "https://hooks.internal/api",
                                        "scopes": ["hooks:write"],
                                        "ttl_secs": 120
                                    }
                                },
                                {
                                    "name": "profile-api",
                                    "base_url": base_url,
                                    "timeout_ms": 2000,
                                    "auth": {
                                        "type": "api_key",
                                        "header_name": "X-API-Key",
                                        "api_key": "secret-key-123"
                                    }
                                }
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(settings_res.status(), StatusCode::OK);

        let hooks_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/hooks")
                    .header("authorization", &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "post_auth_rest": {
                                "url": "/post-auth",
                                "api_name": "cc-webhook-api",
                                "timeout_ms": 2000,
                                "fail_open": false
                            },
                            "pre_token_issue_rest": {
                                "url": "/pre-token",
                                "api_name": "cc-webhook-api",
                                "timeout_ms": 2000,
                                "fail_open": false
                            },
                            "pre_token_issue": "const p = rciam.api.get('profile-api', '/extra').json(); ctx.id_token_claims.plan = p.plan; ctx.access_token_claims.customer_id = ctx.tenant.attributes.customerId;"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hooks_res.status(), StatusCode::OK);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let code = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let ex_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ex_res.status(), StatusCode::OK);
        let ex_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ex_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();

        let access_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    ex_json["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(access_payload["pre_token_source"], "rest-webhook");
        assert_eq!(access_payload["customer_id"], "cust-999");

        let id_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    ex_json["id_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(id_payload["plan"], "enterprise");

        let req1 = rx.recv().await.unwrap();
        assert!(req1.starts_with("POST /post-auth "));
        let bearer_line = req1
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "))
            .unwrap();
        let minted_jwt = bearer_line[22..].trim();
        let minted_claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(minted_jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(minted_claims["sub"], "hook-service-client");
        assert_eq!(minted_claims["aud"], "https://hooks.internal/api");
        assert_eq!(minted_claims["scope"], "hooks:write");

        let req2 = rx.recv().await.unwrap();
        assert!(req2.starts_with("POST /pre-token "));
        assert!(req2.to_ascii_lowercase().contains("authorization: bearer "));

        let req3 = rx.recv().await.unwrap();
        assert!(req3.starts_with("GET /extra "));
        assert!(
            req3.to_ascii_lowercase()
                .contains("x-api-key: secret-key-123")
        );
    }

    #[tokio::test]
    async fn runtime_tags_filter_idp_and_local_user_login_and_authorize() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin%20rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = format!("Bearer {}", tok_json["access_token"].as_str().unwrap());

        // 1. Register two IdPs: one tagged siteId=["site1","site2"], one untagged/site3
        let idp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "site1-oidc",
                            "display_name": "Site 1 & 2 OIDC",
                            "protocol": "oidc",
                            "tags": { "siteId": ["site1", "site2"] },
                            "oidc": {
                                "issuer_url": "https://idp1.example.com",
                                "client_id": "cid1",
                                "auth_method": "client_secret_post",
                                "client_secret": "sec1",
                                "authorization_endpoint": "https://idp1.example.com/auth",
                                "token_endpoint": "https://idp1.example.com/token",
                                "jwks_uri": "https://idp1.example.com/jwks",
                                "scopes": "openid"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(idp1.status(), StatusCode::CREATED);

        let idp3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "site3-oidc",
                            "display_name": "Site 3 OIDC",
                            "protocol": "oidc",
                            "tags": { "siteId": ["site3"] },
                            "oidc": {
                                "issuer_url": "https://idp3.example.com",
                                "client_id": "cid3",
                                "auth_method": "client_secret_post",
                                "client_secret": "sec3",
                                "authorization_endpoint": "https://idp3.example.com/auth",
                                "token_endpoint": "https://idp3.example.com/token",
                                "jwks_uri": "https://idp3.example.com/jwks",
                                "scopes": "openid"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(idp3.status(), StatusCode::CREATED);

        // 2. Login page with siteId=site1 in return_to shows site1-oidc, hides site3-oidc
        let login_html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?return_to=%2Ft%2Fdev%2Foauth%2Fauthorize%3Fclient_id%3Ddev-spa%26siteId%3Dsite1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_html_res.status(), StatusCode::OK);
        let login_html = String::from_utf8(
            axum::body::to_bytes(login_html_res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(login_html.contains("Site 1 &amp; 2 OIDC") || login_html.contains("site1-oidc"));
        assert!(!login_html.contains("site3-oidc"));

        // 3. Direct federation start for site3-oidc with siteId=site1 is rejected, site1-oidc succeeds
        let fed_deny = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/oidc/site3-oidc/login?siteId=site1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fed_deny.status(), StatusCode::FORBIDDEN);

        let fed_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/oidc/site1-oidc/login?siteId=site1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fed_ok.status(), StatusCode::SEE_OTHER);

        // 4. Unknown tag params are ignored; defined tag enforcement still rejects untagged alice and allows tagged bob
        let alice_unknown_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123","tags":{"nonexistent_param":"abc"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_unknown_ok.status(), StatusCode::OK);

        let alice_deny = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123","tags":{"siteId":"site1"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_deny.status(), StatusCode::FORBIDDEN);

        let create_bob = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/users")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "bob@example.com",
                            "display_name": "Bob",
                            "password": "password123",
                            "tags": { "siteId": ["site1", "site2"] }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_bob.status(), StatusCode::CREATED);

        let bob_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"bob@example.com","password":"password123","tags":{"siteId":"site1"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_ok.status(), StatusCode::OK);
        let bob_cookie = bob_ok
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // 5. Bob's session succeeds for /oauth/authorize?siteId=site2, but is denied for siteId=site9
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ));
        let auth_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256&siteId=site2"
                    ))
                    .header(COOKIE, &bob_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_ok.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn global_and_tenant_scopes_merge_and_publish_in_discovery() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin%20rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = format!("Bearer {}", tok_json["access_token"].as_str().unwrap());

        // 1. Standard OpenID scopes are globally available by default
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let scopes: Vec<String> = disc_json["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        for std_scope in [
            "openid",
            "profile",
            "email",
            "address",
            "phone",
            "offline_access",
        ] {
            assert!(scopes.contains(&std_scope.to_owned()));
        }

        // 2. Standard OpenID scopes cannot be deleted globally
        let del_std = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/scopes/global/openid")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_std.status(), StatusCode::BAD_REQUEST);

        // 3. Add a tenant-only custom scope and verify it appears in effective scopes & discovery
        let put_settings = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "access_token_ttl_secs": 900,
                            "id_token_ttl_secs": 900,
                            "refresh_token_ttl_secs": 2592000,
                            "require_pkce_for_public_clients": true,
                            "allowed_grants": ["authorization_code", "client_credentials", "refresh_token"],
                            "supported_scopes": [
                                { "name": "tenant:orders", "description": "Tenant-only scope", "standard": false }
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_settings.status(), StatusCode::OK);

        let eff_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/scopes")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eff_res.status(), StatusCode::OK);
        let eff_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(eff_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            eff_json["effective"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["name"] == "tenant:orders")
        );
        assert!(
            eff_json["effective"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["name"] == "openid")
        );

        let disc2_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let disc2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc2_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            disc2_json["scopes_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "tenant:orders")
        );
    }

    #[tokio::test]
    async fn openapi_yaml_and_rapidoc_view_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let yaml_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.yaml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(yaml_res.status(), StatusCode::OK);
        assert!(
            yaml_res
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/yaml")
        );
        let yaml_body = String::from_utf8(
            axum::body::to_bytes(yaml_res.into_body(), 262_144)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(yaml_body.contains("openapi: 3.1"));
        assert!(yaml_body.contains("title: rCIAM API"));
        assert!(yaml_body.contains("/t/{tenant_slug}/admin/clients:"));
        assert!(yaml_body.contains("/t/{tenant_slug}/admin/users:"));
        assert!(yaml_body.contains("/t/{tenant_slug}/admin/scopes/global:"));
        assert!(yaml_body.contains("bearer_auth:"));

        let rapidoc_res = app
            .oneshot(
                Request::builder()
                    .uri("/rapidoc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rapidoc_res.status(), StatusCode::OK);
        let rapidoc_html = String::from_utf8(
            axum::body::to_bytes(rapidoc_res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(rapidoc_html.contains("<rapi-doc"));
        assert!(rapidoc_html.contains("spec-url=\"/openapi.yaml\""));
        assert!(rapidoc_html.contains("rapidoc-min.js"));
    }

    #[tokio::test]
    async fn oauth_interactive_consent_flow_works() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!("Bearer {}", tok_json["access_token"].as_str().unwrap());

        // 1. Register a new client without specifying consent_required -> defaults to true.
        let reg_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "consent-app",
                            "name": "Consent Demo App",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["http://localhost:3000/callback"],
                            "allowed_grants": ["authorization_code"],
                            "allowed_scopes": "openid profile email"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);

        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let clients_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let registered = clients_json
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "consent-app")
            .unwrap();
        assert_eq!(registered["consent_required"], serde_json::json!(true));

        // 2. Authenticate alice to get a session cookie.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ));

        // 3. Initial /oauth/authorize prompts for consent (200 HTML).
        let prompt_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=consent-app&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile&state=st1&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &cookie)
                    .header(ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prompt_res.status(), StatusCode::OK);
        let prompt_html = String::from_utf8(
            axum::body::to_bytes(prompt_res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(prompt_html.contains("Authorize Consent Demo App"));
        assert!(prompt_html.contains("openid"));
        assert!(prompt_html.contains("profile"));

        // 4. Denying consent records denial and redirects with access_denied.
        let deny_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "consent-app")
            .append_pair("redirect_uri", "http://localhost:3000/callback")
            .append_pair("scope", "openid profile")
            .append_pair("state", "st1")
            .append_pair("code_challenge", &challenge)
            .append_pair("decision", "deny")
            .finish();
        let deny_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/consent")
                    .header(COOKIE, &cookie)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(deny_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_res.status(), StatusCode::SEE_OTHER);
        let deny_loc = deny_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(deny_loc.contains("error=access_denied"));
        assert!(deny_loc.contains("state=st1"));

        // 5. Approving consent records approval and issues an authorization code.
        let approve_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "consent-app")
            .append_pair("redirect_uri", "http://localhost:3000/callback")
            .append_pair("scope", "openid profile")
            .append_pair("state", "st2")
            .append_pair("code_challenge", &challenge)
            .append_pair("decision", "approve")
            .finish();
        let approve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/consent")
                    .header(COOKIE, &cookie)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(approve_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_res.status(), StatusCode::SEE_OTHER);
        let approve_loc = approve_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(approve_loc.contains("code="));
        assert!(approve_loc.contains("state=st2"));

        // 6. Subsequent /oauth/authorize for already-consented scopes skips the consent screen.
        let skip_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=consent-app&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile&state=st3&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &cookie)
                    .header(ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(skip_res.status(), StatusCode::SEE_OTHER);
        assert!(
            skip_res
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("code=")
        );

        // 7. Requesting an additional unconsented scope (`email`) prompts for consent again.
        let extra_scope_res = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=consent-app&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&state=st4&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &cookie)
                    .header(ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(extra_scope_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn agentic_obo_token_exchange_guardrails_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!("Bearer {}", tok_json["access_token"].as_str().unwrap());

        // Register two confidential agents with OBO policies.
        for (id, allowed_subj, allowed_auds) in [
            ("agent-a", vec!["dev-spa"], vec!["https://api-a.internal"]),
            ("agent-b", vec!["agent-a"], vec!["https://api-b.internal"]),
        ] {
            let reg = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/admin/clients")
                        .header(AUTHORIZATION, &admin_bearer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "id": id,
                                "name": id,
                                "kind": "confidential",
                                "auth_method": "client_secret_basic",
                                "secret": "agent-secret",
                                "allowed_grants": ["urn:ietf:params:oauth:grant-type:token-exchange"],
                                "allowed_scopes": "openid profile email rciam:admin",
                                "obo_policy": {
                                    "allowed_subject_clients": allowed_subj,
                                    "allowed_audiences": allowed_auds
                                }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reg.status(), StatusCode::CREATED);
        }

        // Authenticate alice and obtain a user access token with `openid profile` via dev-spa.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = auth_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        let code = url::Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let user_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let user_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(user_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let user_access_token = user_tok_json["access_token"].as_str().unwrap();

        let agent_a_auth = format!("Basic {}", STANDARD.encode("agent-a:agent-secret"));
        let agent_b_auth = format!("Basic {}", STANDARD.encode("agent-b:agent-secret"));

        // 1. Scope escalation (`email` not in subject_token) is rejected.
        let esc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &agent_a_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_access_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=https://api-a.internal&scope=openid%20email"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(esc_res.status(), StatusCode::BAD_REQUEST);

        // 2. Disallowed audience is rejected.
        let bad_aud_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &agent_a_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_access_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=https://evil.example.com&scope=openid"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_aud_res.status(), StatusCode::BAD_REQUEST);

        // 3. Agent B cannot directly exchange dev-spa's token (allowed_subject_clients = ["agent-a"]).
        let bad_subj_client = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &agent_b_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_access_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=https://api-b.internal&scope=openid"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_subj_client.status(), StatusCode::FORBIDDEN);

        // 4. Hop 1: Agent A exchanges user token for api-a.internal -> nested act = { sub: "agent-a" }, TTL clamped <= 300s.
        let hop1_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &agent_a_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={user_access_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=https://api-a.internal&scope=openid%20profile"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hop1_res.status(), StatusCode::OK);
        let hop1_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(hop1_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(hop1_json["expires_in"].as_u64().unwrap() <= 300);
        let hop1_token = hop1_json["access_token"].as_str().unwrap();

        // 5. Hop 2: Agent B exchanges Agent A's OBO token -> nested act = { sub: "agent-b", act: { sub: "agent-a" } }.
        let hop2_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &agent_b_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={hop1_token}&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=https://api-b.internal&scope=openid"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hop2_res.status(), StatusCode::OK);
        let hop2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(hop2_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let hop2_token = hop2_json["access_token"].as_str().unwrap();
        let hop2_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(hop2_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(hop2_payload["act"]["sub"], "agent-b");
        assert_eq!(hop2_payload["act"]["act"]["sub"], "agent-a");
        assert_eq!(hop2_payload["aud"], "https://api-b.internal");
    }

    #[tokio::test]
    async fn dpop_rfc9449_bound_tokens_and_replay_protection_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. Discovery advertises DPoP signing algorithms.
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let disc: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            disc["dpop_signing_alg_values_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "EdDSA")
        );

        let kp_a = CryptoProvider::generate_test_ed25519_pkcs8().unwrap();
        let kp_b = CryptoProvider::generate_test_ed25519_pkcs8().unwrap();
        let token_htu = "http://localhost:8080/t/dev/oauth/token";
        let (proof_1, jkt_a) =
            CryptoProvider::build_test_dpop_proof(&kp_a, "POST", token_htu, "jti-1", None).unwrap();

        // 2. Login as alice and authorize dev-spa with dpop_jkt bound to jwk_a.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20offline_access&code_challenge={challenge}&code_challenge_method=S256&dpop_jkt={jkt_a}"
                    ))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = auth_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        let code = url::Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        // 3. Exchange code with DPoP proof signed by kp_a -> returns token_type=DPoP and cnf.jkt.
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header("DPoP", &proof_1)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tok_json["token_type"], "DPoP");
        let access_token = tok_json["access_token"].as_str().unwrap();
        let refresh_token = tok_json["refresh_token"].as_str().unwrap();
        let at_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(access_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(at_payload["cnf"]["jkt"], jkt_a);

        // 4. Replaying the same jti on /oauth/token is rejected.
        let replay_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header("DPoP", &proof_1)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={refresh_token}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);

        // 5. Refreshing with a different key (kp_b) is rejected.
        let (wrong_key_proof, _) =
            CryptoProvider::build_test_dpop_proof(&kp_b, "POST", token_htu, "jti-2", None).unwrap();
        let wrong_rt_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header("DPoP", &wrong_key_proof)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={refresh_token}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_rt_res.status(), StatusCode::BAD_REQUEST);

        // 6. Refreshing with kp_a succeeds.
        let (ok_rt_proof, _) =
            CryptoProvider::build_test_dpop_proof(&kp_a, "POST", token_htu, "jti-3", None).unwrap();
        let ok_rt_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header("DPoP", &ok_rt_proof)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={refresh_token}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_rt_res.status(), StatusCode::OK);

        // 7. /oauth/userinfo rejects Bearer for a DPoP-bound token, and accepts DPoP with valid ath.
        let bearer_ui = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bearer_ui.status(), StatusCode::UNAUTHORIZED);
        assert!(
            bearer_ui
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("DPoP ") && v.contains("invalid_dpop_proof"))
        );

        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()));
        let ui_htu = "http://localhost:8080/t/dev/oauth/userinfo";
        let (ui_proof, _) =
            CryptoProvider::build_test_dpop_proof(&kp_a, "GET", ui_htu, "jti-4", Some(&ath))
                .unwrap();
        let ok_ui = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("DPoP {access_token}"))
                    .header("DPoP", &ui_proof)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_ui.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rfc8707_resource_indicators_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!("Bearer {}", tok_json["access_token"].as_str().unwrap());

        // 0. Register tenant-level RFC 8707 resources.
        for (identifier, name) in [
            ("https://api.example.com", "Example API"),
            ("orders-db", "Orders DB"),
        ] {
            let res_create = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/admin/resources")
                        .header(AUTHORIZATION, &admin_bearer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "identifier": identifier,
                                "name": name,
                                "enabled": true
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res_create.status(), StatusCode::CREATED);
        }

        // 1. Register a client with an explicit allow-list policy for both resources.
        let reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "rs-client",
                            "name": "Resource Client",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["http://localhost:3000/callback"],
                            "allowed_grants": ["authorization_code", "refresh_token"],
                            "allowed_scopes": "openid offline_access",
                            "resource_policy": {
                                "mode": "allow_list",
                                "rules": [
                                    { "resource_identifier": "https://api.example.com" },
                                    { "resource_identifier": "orders-db" }
                                ]
                            },
                            "consent_required": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::CREATED);

        // Authenticate alice.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        // 2. Disallowed resource returns 400 invalid_target.
        let bad_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=rs-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256&resource=unknown-rs"
                    ))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);

        // 3. Resource URI with fragment returns 400 invalid_target.
        let frag_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=rs-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256&resource=https%3A%2F%2Fapi.example.com%23frag"
                    ))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(frag_res.status(), StatusCode::BAD_REQUEST);

        // 4. Multiple resources (URI + opaque `orders-db`) on /oauth/authorize -> aud array, downscoped on refresh.
        let ok_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=rs-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20offline_access&code_challenge={challenge}&code_challenge_method=S256&resource=https%3A%2F%2Fapi.example.com&resource=orders-db"
                    ))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_auth.status(), StatusCode::SEE_OTHER);
        let loc = ok_auth.headers().get("location").unwrap().to_str().unwrap();
        let code = url::Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let tok_out = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=rs-client&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_out.status(), StatusCode::OK);
        let tok_out_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_out.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let at_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    tok_out_json["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            at_payload["aud"],
            serde_json::json!(["https://api.example.com", "orders-db"])
        );

        // 5. Refresh token downscopes to opaque `orders-db` -> aud is string "orders-db".
        let rt = tok_out_json["refresh_token"].as_str().unwrap();
        let rt_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=rs-client&refresh_token={rt}&resource=orders-db"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rt_res.status(), StatusCode::OK);
        let rt_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(rt_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let rt_at_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    rt_json["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rt_at_payload["aud"], "orders-db");
    }

    #[tokio::test]
    async fn rfc7591_dynamic_client_registration_works() {
        let (app, _tenant, crypto, _clients) = setup_app().await;

        // 1. Disabled by default: discovery omits registration_endpoint, POST /oauth/register -> 403
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(disc_json.get("registration_endpoint").is_none());

        let disabled_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Disabled Client",
                            "redirect_uris": ["http://localhost:3000/cb"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled_res.status(), StatusCode::FORBIDDEN);

        // 2. Obtain admin/DCR bearer token and enable DCR on tenant
        let basic = STANDARD.encode("dev-confidential:dev-secret");
        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_tok_res.status(), StatusCode::OK);
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_token = admin_tok_json["access_token"].as_str().unwrap();

        let get_settings = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_settings.status(), StatusCode::OK);
        let tenant_dto: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_settings.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let mut settings_json = tenant_dto["settings"].clone();
        settings_json["dcr"]["enabled"] = serde_json::json!(true);
        settings_json["dcr"]["allowed_grants"] =
            serde_json::json!(["authorization_code", "refresh_token", "client_credentials"]);

        let put_settings = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(settings_json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_settings.status(), StatusCode::OK);

        // 3. Discovery now advertises registration_endpoint
        let disc2_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let disc2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc2_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            disc2_json["registration_endpoint"],
            "http://localhost:8080/t/dev/oauth/register"
        );

        // 4. Missing Initial Access Token is rejected (403)
        let no_iat_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "No IAT",
                            "redirect_uris": ["http://localhost:3000/cb"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_iat_res.status(), StatusCode::FORBIDDEN);

        // 5. Register confidential client_secret_basic client and immediately use it at /oauth/token
        let reg_cc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Dynamic Service",
                            "token_endpoint_auth_method": "client_secret_basic",
                            "grant_types": ["client_credentials"],
                            "response_types": [],
                            "scope": "openid profile"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_cc_res.status(), StatusCode::CREATED);
        let reg_cc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reg_cc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let dyn_id = reg_cc_json["client_id"].as_str().unwrap();
        let dyn_secret = reg_cc_json["client_secret"].as_str().unwrap();
        assert!(dyn_id.starts_with("dcr_"));
        assert!(reg_cc_json["client_id_issued_at"].as_i64().is_some());

        let dyn_basic = STANDARD.encode(format!("{dyn_id}:{dyn_secret}"));
        let dyn_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {dyn_basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=openid"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dyn_tok_res.status(), StatusCode::OK);

        // 6. Blocked scope (rciam:admin) and missing redirect_uri for authorization_code are rejected (400)
        let blocked_scope_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Privilege Escalation",
                            "redirect_uris": ["http://localhost:3000/cb"],
                            "scope": "openid rciam:admin"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_scope_res.status(), StatusCode::BAD_REQUEST);

        let missing_redir_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Missing Redirect",
                            "token_endpoint_auth_method": "none",
                            "grant_types": ["authorization_code"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_redir_res.status(), StatusCode::BAD_REQUEST);

        // 7. private_key_jwt requires jwks/jwks_uri, and succeeds when jwks is provided
        let pkey_missing_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Missing JWKS",
                            "token_endpoint_auth_method": "private_key_jwt",
                            "grant_types": ["client_credentials"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pkey_missing_res.status(), StatusCode::BAD_REQUEST);

        let client_key = crypto
            .generate_signing_key(
                TenantId::new(),
                KeyId::parse("dcr-test-key").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let pkey_ok_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/register")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "client_name": "Dynamic JWT Client",
                            "token_endpoint_auth_method": "private_key_jwt",
                            "grant_types": ["client_credentials"],
                            "jwks": { "keys": [client_key.public_jwk] }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pkey_ok_res.status(), StatusCode::CREATED);
        let pkey_ok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(pkey_ok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(pkey_ok_json.get("client_secret").is_none());
        assert_eq!(
            pkey_ok_json["token_endpoint_auth_method"],
            "private_key_jwt"
        );
    }

    #[tokio::test]
    async fn global_admin_bulk_config_import_and_export_works() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let basic = STANDARD.encode("dev-confidential:dev-secret");

        // 1. Tenant-only admin token (rciam:admin) is rejected (403) on import and export
        let tenant_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenant_tok_res.status(), StatusCode::OK);
        let tenant_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tenant_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let tenant_token = tenant_tok_json["access_token"].as_str().unwrap();

        let forbidden_export = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/admin/config/export")
                    .header(AUTHORIZATION, format!("Bearer {tenant_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_export.status(), StatusCode::FORBIDDEN);

        let forbidden_import = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/config/import")
                    .header(AUTHORIZATION, format!("Bearer {tenant_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_import.status(), StatusCode::FORBIDDEN);

        // 2. Obtain global admin token (rciam:admin:global)
        let global_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(global_tok_res.status(), StatusCode::OK);
        let global_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(global_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let global_token = global_tok_json["access_token"].as_str().unwrap();

        // 3. Bulk import YAML manifest creating a new tenant, group, client, and user
        let yaml_manifest = r#"
tenants:
  - slug: acme
    display_name: "Acme Corp"
    issuer: "http://localhost:8080/t/acme"
    groups:
      - name: engineers
        description: "Engineering team"
    applications:
      - id: acme-api
        name: "Acme API"
        kind: confidential
        auth_method: client_secret_basic
        secret: "acme-secret-123"
        allowed_grants: ["client_credentials"]
        allowed_scopes: "openid"
    users:
      - email: "eng@acme.example"
        display_name: "Eng User"
        password: "Password123!"
        email_verified: true
        groups: ["engineers"]
"#;
        let import_yaml_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/config/import")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(CONTENT_TYPE, "application/yaml")
                    .body(Body::from(yaml_manifest))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(import_yaml_res.status(), StatusCode::OK);
        let import_yaml_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(import_yaml_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(import_yaml_json["tenants"], 1);
        assert_eq!(import_yaml_json["groups"], 1);
        assert_eq!(import_yaml_json["clients"], 1);
        assert_eq!(import_yaml_json["users"], 1);

        // 4. Bulk import JSON manifest with ?overwrite=true updating Acme display_name
        let json_manifest = serde_json::json!({
            "tenants": [{
                "slug": "acme",
                "display_name": "Acme Corporation",
                "issuer": "http://localhost:8080/t/acme"
            }]
        });
        let import_json_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/config/import?overwrite=true")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(json_manifest.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(import_json_res.status(), StatusCode::OK);

        // 5. Export as JSON filtered to ?tenant=acme and verify secrets are omitted
        let export_json_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/admin/config/export?format=json&tenant=acme")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_json_res.status(), StatusCode::OK);
        assert_eq!(
            export_json_res.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let export_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(export_json_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(export_json["tenants"].as_array().unwrap().len(), 1);
        let acme = &export_json["tenants"][0];
        assert_eq!(acme["slug"], "acme");
        assert_eq!(acme["display_name"], "Acme Corporation");
        let acme_api_client = acme["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "acme-api")
            .unwrap();
        assert!(acme_api_client.get("secret").is_none());
        assert_eq!(acme["users"][0]["email"], "eng@acme.example");
        assert!(acme["users"][0].get("password").is_none());
        assert_eq!(acme["users"][0]["groups"], serde_json::json!(["engineers"]));

        // 6. Export as YAML via Accept header
        let export_yaml_res = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/t/dev/admin/config/export?tenant=acme")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(axum::http::header::ACCEPT, "application/yaml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_yaml_res.status(), StatusCode::OK);
        assert_eq!(
            export_yaml_res.headers().get(CONTENT_TYPE).unwrap(),
            "application/yaml"
        );
        let yaml_body = String::from_utf8(
            axum::body::to_bytes(export_yaml_res.into_body(), 65_536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let parsed_yaml: serde_yaml::Value = serde_yaml::from_str(&yaml_body).unwrap();
        assert_eq!(parsed_yaml["tenants"][0]["slug"], "acme");
    }

    #[tokio::test]
    async fn user_self_registration_prompt_create_and_security_controls_work() {
        let (app, tenant, _crypto, _clients, email_sender) = setup_app_with_email_capture().await;

        let reg_disabled = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/register")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_disabled.status(), StatusCode::FORBIDDEN);

        let prompt_disabled = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&prompt=create")
                    .header(axum::http::header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prompt_disabled.status(), StatusCode::FORBIDDEN);

        let basic = STANDARD.encode("dev-confidential:dev-secret");
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_token = tok_json["access_token"].as_str().unwrap().to_owned();

        let mut updated_settings = tenant.settings.clone();
        updated_settings.self_registration.enabled = true;
        updated_settings.self_registration.allowed_email_domains = vec!["acme.com".into()];
        updated_settings.self_registration.allowed_ip_cidrs = vec!["203.0.113.0/24".into()];
        updated_settings.self_registration.captcha.enabled = true;
        updated_settings.self_registration.captcha.provider =
            rciam_domain::models::tenant::CaptchaProvider::Builtin;
        updated_settings
            .self_registration
            .bot_detection
            .min_submit_secs = 0;
        updated_settings.self_registration.rate_limit_max_requests = 10;
        updated_settings.password_policy.min_length = 10;
        updated_settings.password_policy.require_special = true;

        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&updated_settings).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let disc: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let prompts = disc["prompt_values_supported"].as_array().unwrap();
        assert!(prompts.iter().any(|p| p == "create"));

        let authz_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&prompt=create&state=xyz")
                    .header(axum::http::header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authz_create.status(), StatusCode::SEE_OTHER);
        let loc = authz_create
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.starts_with("/t/dev/auth/register?return_to="));
        assert!(!loc.contains("prompt%3Dcreate"));

        let reg_page = app
            .clone()
            .oneshot(Request::builder().uri(loc).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(reg_page.status(), StatusCode::OK);
        let reg_html = String::from_utf8(
            axum::body::to_bytes(reg_page.into_body(), 65_536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(reg_html.contains("updatePasswordFeedback()"));
        assert!(reg_html.contains("PW_POLICY"));
        assert!(reg_html.contains("Security Check: What is "));

        let cap_tok_marker = "name=\"captcha_token\" value=\"";
        let cap_tok_start = reg_html.find(cap_tok_marker).unwrap() + cap_tok_marker.len();
        let cap_tok_end = reg_html[cap_tok_start..].find('"').unwrap() + cap_tok_start;
        let captcha_token = reg_html[cap_tok_start..cap_tok_end].to_owned();

        let q_marker = "Security Check: What is ";
        let q_start = reg_html.find(q_marker).unwrap() + q_marker.len();
        let q_end = reg_html[q_start..].find('?').unwrap() + q_start;
        let parts: Vec<&str> = reg_html[q_start..q_end].split(" + ").collect();
        let captcha_ans = (parts[0].trim().parse::<u32>().unwrap()
            + parts[1].trim().parse::<u32>().unwrap())
        .to_string();

        let fetch_captcha = || async {
            let page = app
                .clone()
                .oneshot(Request::builder().uri(loc).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let html = String::from_utf8(
                axum::body::to_bytes(page.into_body(), 65_536)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let cap_tok_marker = "name=\"captcha_token\" value=\"";
            let cap_tok_start = html.find(cap_tok_marker).unwrap() + cap_tok_marker.len();
            let cap_tok_end = html[cap_tok_start..].find('"').unwrap() + cap_tok_start;
            let tok = html[cap_tok_start..cap_tok_end].to_owned();

            let q_marker = "Security Check: What is ";
            let q_start = html.find(q_marker).unwrap() + q_marker.len();
            let q_end = html[q_start..].find('?').unwrap() + q_start;
            let parts: Vec<&str> = html[q_start..q_end].split(" + ").collect();
            let ans = (parts[0].trim().parse::<u32>().unwrap()
                + parts[1].trim().parse::<u32>().unwrap())
            .to_string();
            (tok, ans)
        };

        let allowed_peer =
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([203, 0, 113, 5], 12345)));
        let blocked_peer =
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([198, 51, 100, 99], 12345)));

        let hp_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "Str0ng!Password",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "website_url": "http://spam.bot",
                            "captcha_response": captcha_ans,
                            "captcha_token": captcha_token,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hp_res.status(), StatusCode::FORBIDDEN);

        let bad_ip_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(blocked_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "Str0ng!Password",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "captcha_response": captcha_ans,
                            "captcha_token": captcha_token,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ip_res.status(), StatusCode::FORBIDDEN);

        let bad_domain_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@gmail.com",
                            "password": "Str0ng!Password",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "captcha_response": captcha_ans,
                            "captcha_token": captcha_token,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_domain_res.status(), StatusCode::FORBIDDEN);

        let (weak_cap_tok, weak_cap_ans) = fetch_captcha().await;
        let weak_pw_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "weak",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "captcha_response": weak_cap_ans,
                            "captcha_token": weak_cap_tok,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(weak_pw_res.status(), StatusCode::BAD_REQUEST);

        let (ok_cap_tok, ok_cap_ans) = fetch_captcha().await;
        let ok_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "Str0ng!Password99",
                            "password_confirm": "Str0ng!Password99",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "preferred_username": "janed",
                            "locale": "en-US",
                            "captcha_response": ok_cap_ans,
                            "captcha_token": ok_cap_tok,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_reg.status(), StatusCode::ACCEPTED);
        let ok_body = axum::body::to_bytes(ok_reg.into_body(), 16_384)
            .await
            .unwrap();

        let (dup_cap_tok, dup_cap_ans) = fetch_captcha().await;
        let dup_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "Str0ng!Password99",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "captcha_response": dup_cap_ans,
                            "captcha_token": dup_cap_tok,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_reg.status(), StatusCode::ACCEPTED);
        let dup_body = axum::body::to_bytes(dup_reg.into_body(), 16_384)
            .await
            .unwrap();
        assert_eq!(ok_body, dup_body);

        let pre_verify_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"newuser@acme.com","password":"Str0ng!Password99"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre_verify_login.status(), StatusCode::FORBIDDEN);

        let verif_token = email_sender
            .verification_tokens
            .read()
            .await
            .last()
            .unwrap()
            .2
            .clone();
        let verify_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/auth/verify-email?token={verif_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_res.status(), StatusCode::OK);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"newuser@acme.com","password":"Str0ng!Password99"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let verifier = "reg_pkce_verifier_0123456789abcdef0123456789";
        let challenge = {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use sha2::{Digest, Sha256};
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        };
        let authz_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20email&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authz_res.status(), StatusCode::SEE_OTHER);
        let authz_loc = authz_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let code = url::Url::parse(authz_loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&client_id=dev-spa&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::OK);
        let token_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(token_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let access_token = token_json["access_token"].as_str().unwrap();

        let ui_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_res.status(), StatusCode::OK);
        let ui_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ui_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ui_json["email"], "newuser@acme.com");
        assert_eq!(ui_json["email_verified"], true);
        assert_eq!(ui_json["given_name"], "Jane");
        assert_eq!(ui_json["family_name"], "Doe");
        assert_eq!(ui_json["name"], "Jane Doe");
        assert_eq!(ui_json["preferred_username"], "janed");
        assert_eq!(ui_json["locale"], "en-US");

        for _ in 0..5 {
            let _ = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/auth/register")
                        .extension(allowed_peer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "email": "newuser@acme.com",
                                "password": "Str0ng!Password99",
                                "given_name": "Jane",
                                "family_name": "Doe",
                                "captcha_response": captcha_ans,
                                "captcha_token": captcha_token,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        let throttled = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .extension(allowed_peer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "Str0ng!Password99",
                            "given_name": "Jane",
                            "family_name": "Doe",
                            "captcha_response": captcha_ans,
                            "captcha_token": captcha_token,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            throttled
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn post_quantum_keys_jwks_token_issuance_and_verification_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));

        // Obtain an initial admin token (signed with default EdDSA).
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let admin_tok: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let initial_token = admin_tok["access_token"].as_str().unwrap().to_owned();

        // Rotate signing key to ML-DSA-65 and generate an ML-KEM-768 encryption key.
        let rotate_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/rotate")
                    .header(AUTHORIZATION, format!("Bearer {initial_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"algorithm":"ML-DSA-65"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotate_res.status(), StatusCode::OK);
        let rotate_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(rotate_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rotate_json["algorithm"], "ML-DSA-65");
        assert_eq!(rotate_json["key_use"], "sig");

        let enc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/generate")
                    .header(AUTHORIZATION, format!("Bearer {initial_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"algorithm":"ML-KEM-768"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enc_res.status(), StatusCode::CREATED);
        let enc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(enc_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(enc_json["algorithm"], "ML-KEM-768");
        assert_eq!(enc_json["key_use"], "enc");

        // Verify JWKS publishes both ML-DSA-65 (sig) and ML-KEM-768 (enc) AKP keys.
        let jwks_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(jwks_res.status(), StatusCode::OK);
        let jwks_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(jwks_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let keys = jwks_json["keys"].as_array().unwrap();
        assert!(keys.iter().any(|k| {
            k["kty"] == "AKP"
                && k["alg"] == "ML-DSA-65"
                && k["use"] == "sig"
                && k["pub"].is_string()
        }));
        assert!(keys.iter().any(|k| {
            k["kty"] == "AKP"
                && k["alg"] == "ML-KEM-768"
                && k["use"] == "enc"
                && k["pub"].is_string()
        }));

        // Issue a new token — it should now be signed with ML-DSA-65 and verify against JWKS.
        let tok_res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res2.status(), StatusCode::OK);
        let pq_tok: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res2.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let pq_access = pq_tok["access_token"].as_str().unwrap();
        let hdr = rciam_adapters_outbound::crypto::jwt::decode_header(pq_access).unwrap();
        assert_eq!(hdr.alg, "ML-DSA-65");

        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/keys")
                    .header(AUTHORIZATION, format!("Bearer {pq_access}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);

        // Discovery advertises post-quantum signing and encryption algorithms.
        let disc_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let sig_algs = disc_json["id_token_signing_alg_values_supported"]
            .as_array()
            .unwrap();
        assert!(sig_algs.iter().any(|a| a == "ML-DSA-65"));
        let enc_algs = disc_json["id_token_encryption_alg_values_supported"]
            .as_array()
            .unwrap();
        assert!(enc_algs.iter().any(|a| a == "ML-KEM-768"));
    }

    #[tokio::test]
    async fn par_push_and_authorize_code_exchange_succeeds() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let par_body = format!(
            "client_id=dev-spa&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile&state=par-state&nonce=par-nonce&code_challenge={challenge}&code_challenge_method=S256"
        );
        let par_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/par")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(par_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(par_res.status(), StatusCode::CREATED);
        let par_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(par_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let request_uri = par_json["request_uri"].as_str().unwrap().to_owned();
        assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));
        assert!(par_json["expires_in"].as_u64().unwrap() > 0);

        let encoded_uri = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "dev-spa")
            .append_pair("request_uri", &request_uri)
            .finish();
        let auth_uri = format!("/t/dev/oauth/authorize?{encoded_uri}");
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_res.status(), StatusCode::SEE_OTHER);
        let location = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let redirect_url = Url::parse(location).unwrap();
        assert_eq!(
            redirect_url
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
                .as_deref(),
            Some("par-state")
        );
        let code = redirect_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let token_body = format!(
            "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
        );
        let token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(token_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(token_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(tok_json["access_token"].is_string());
        assert!(tok_json["id_token"].is_string());

        // Replay of the same single-use request_uri must fail with 400 invalid_request.
        let replay_res = app
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);
        let replay_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(replay_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(replay_json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn par_preserves_request_uri_across_login_redirect() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let par_body = format!(
            "client_id=dev-spa&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
        );
        let par_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/par")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(par_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(par_res.status(), StatusCode::CREATED);
        let par_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(par_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let request_uri = par_json["request_uri"].as_str().unwrap().to_owned();

        let encoded_uri = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "dev-spa")
            .append_pair("request_uri", &request_uri)
            .finish();
        let auth_res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/oauth/authorize?{encoded_uri}"))
                    .header(ACCEPT, "text/html,application/xhtml+xml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_res.status(), StatusCode::SEE_OTHER);
        let loc = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert!(loc.starts_with("/t/dev/auth/login?return_to="));
        let login_url = Url::parse(&format!("http://localhost{loc}")).unwrap();
        let return_to = login_url
            .query_pairs()
            .find(|(k, _)| k == "return_to")
            .unwrap()
            .1;
        assert!(return_to.contains("request_uri="));
        assert!(return_to.contains(
            &url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
        ));
    }

    #[tokio::test]
    async fn par_discovery_metadata_includes_endpoint() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert_eq!(
            json["pushed_authorization_request_endpoint"],
            "http://localhost:8080/t/dev/oauth/par"
        );
        assert_eq!(json["require_pushed_authorization_requests"], false);
        assert_eq!(
            json["introspection_endpoint"],
            "http://localhost:8080/t/dev/oauth/introspect"
        );
    }

    #[tokio::test]
    async fn federated_refresh_introspection_requires_active_session_and_returns_subject() {
        let (_, mut tenant, crypto, clients) = setup_app().await;
        tenant.settings.session_policy.inactivity_timeout_secs = Some(60);
        let sessions = Arc::new(InMemorySessionRepo::default());
        let tokens = Arc::new(InMemoryTokenRepo::default());
        let service = TokenService::new(
            clients.clone(),
            Arc::new(NoopCimdResolver),
            tokens.clone(),
            crypto.clone(),
            crypto.clone(),
            GrantRegistry::new(),
        )
        .with_sessions(sessions.clone());
        let principal = UserId::new();
        let identity = rciam_domain::models::session::TransientFederatedUser {
            idp_id: Uuid::new_v4(),
            idp_slug: "corp".into(),
            subject: "subject".into(),
            principal_id: principal,
            email: None,
            email_verified: true,
            display_name: None,
            attributes: Default::default(),
            tags: Default::default(),
            upstream_claims: Default::default(),
            groups: Vec::new(),
            mapped_roles: Vec::new(),
        };
        let mut session =
            rciam_application::session::new_federated_session(&tenant, identity, vec![]);
        sessions.create(&session).await.unwrap();
        let now = Utc::now();
        let mut record = RefreshTokenRecord {
            id: Uuid::new_v4(),
            family_id: Uuid::new_v4(),
            parent_id: None,
            token_hash: crypto.sha256_hex("refresh"),
            tenant_id: tenant.id,
            client_id: ClientId::parse("dev-spa").unwrap(),
            user_id: None,
            session_id: Some(session.id),
            organization_id: None,
            scope: ScopeSet::default(),
            dpop_jkt: None,
            resources: vec![],
            expires_at: now + chrono::Duration::minutes(10),
            used_at: None,
            revoked_at: None,
            created_at: now,
        };
        tokens.save_refresh_token(&record).await.unwrap();
        let client_id = ClientId::parse("dev-confidential").unwrap();
        let secret = SecretString::from("dev-secret".to_owned());
        let introspect = || {
            service.introspect_token(
                &tenant,
                &client_id,
                Some(&secret),
                None,
                None,
                "refresh",
                Some("refresh_token"),
            )
        };
        let active = introspect().await.unwrap();
        assert!(active.active);
        assert_eq!(
            active.sub.as_deref(),
            Some(principal.as_uuid().to_string().as_str())
        );
        let no_sessions = TokenService::new(
            clients,
            Arc::new(NoopCimdResolver),
            tokens.clone(),
            crypto.clone(),
            crypto.clone(),
            GrantRegistry::new(),
        );
        assert!(
            !no_sessions
                .introspect_token(
                    &tenant,
                    &client_id,
                    Some(&secret),
                    None,
                    None,
                    "refresh",
                    Some("refresh_token"),
                )
                .await
                .unwrap()
                .active
        );

        record.session_id = None;
        tokens.refresh_tokens.write().await[0] = record.clone();
        assert!(!introspect().await.unwrap().active);
        record.session_id = Some(session.id);
        tokens.refresh_tokens.write().await[0] = record.clone();
        sessions.sessions.write().await.remove(&session.id);
        assert!(!introspect().await.unwrap().active);

        let identity = session.federated_identity.take();
        sessions
            .sessions
            .write()
            .await
            .insert(session.id, session.clone());
        assert!(!introspect().await.unwrap().active);
        session.revoked_at = Some(now);
        sessions
            .sessions
            .write()
            .await
            .insert(session.id, session.clone());
        assert!(!introspect().await.unwrap().active);

        session.revoked_at = None;
        session.federated_identity = identity;
        session.last_activity_at = now - chrono::Duration::seconds(120);
        tokens.refresh_tokens.write().await[0] = record.clone();
        sessions
            .sessions
            .write()
            .await
            .insert(session.id, session.clone());
        assert!(!introspect().await.unwrap().active);

        record.user_id = Some(principal);
        record.session_id = None;
        tokens.refresh_tokens.write().await[0] = record;
        let local = introspect().await.unwrap();
        assert!(local.active);
        assert_eq!(
            local.sub.as_deref(),
            Some(principal.as_uuid().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn session_lifecycle_introspection_extend_and_revoke_revokes_refresh_families() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. Login as alice -> get session cookie & session_id
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie = login_res
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let login_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(login_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let session_id = login_json["session_id"].as_str().unwrap().to_owned();

        // 2. Authorize with PKCE to get auth code linked to session
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = {
            use base64::Engine;
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(verifier.as_bytes());
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
        };
        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20profile%20offline_access&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(axum::http::header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_res.status(), StatusCode::SEE_OTHER);
        let loc = auth_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let code = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        // 3. Exchange code for access_token & refresh_token
        let tok_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", "dev-spa")
            .append_pair("code", &code)
            .append_pair("redirect_uri", "http://localhost:3000/callback")
            .append_pair("code_verifier", verifier)
            .finish();
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(tok_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let access_token = tok_json["access_token"].as_str().unwrap().to_owned();
        let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_owned();

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));

        // 4. Introspect access token -> active: true, sid matches session_id
        let intro_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &access_token)
            .finish();
        let intro_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/introspect")
                    .header(axum::http::header::AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(intro_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(intro_res.status(), StatusCode::OK);
        let intro_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(intro_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(intro_json["active"], true);
        assert_eq!(intro_json["sid"], session_id);

        // 5. Get admin token via client_credentials for dev-confidential
        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(axum::http::header::AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam%3Aadmin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_tok_res.status(), StatusCode::OK);
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!(
            "Bearer {}",
            admin_tok_json["access_token"].as_str().unwrap()
        );

        // 6. List active sessions as tenant admin
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/sessions")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let sessions_arr = list_json.as_array().unwrap();
        assert_eq!(sessions_arr.len(), 1);
        assert_eq!(sessions_arr[0]["id"], session_id);
        assert_eq!(sessions_arr[0]["user_email"], "alice@example.com");
        let orig_exp =
            chrono::DateTime::parse_from_rfc3339(sessions_arr[0]["expires_at"].as_str().unwrap())
                .unwrap();

        // 7. Extend session by 3600s
        let ext_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/dev/admin/sessions/{session_id}/extend"))
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"extend_by_secs":3600}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ext_res.status(), StatusCode::OK);
        let ext_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ext_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let new_exp =
            chrono::DateTime::parse_from_rfc3339(ext_json["expires_at"].as_str().unwrap()).unwrap();
        assert!(new_exp > orig_exp);

        // 8. Revoke session -> refresh token family must be revoked and introspection must return active: false
        let del_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/t/dev/admin/sessions/{session_id}"))
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

        let refresh_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", "dev-spa")
            .append_pair("refresh_token", &refresh_token)
            .finish();
        let refresh_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(refresh_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refresh_res.status(), StatusCode::BAD_REQUEST);

        let intro2_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &access_token)
            .finish();
        let intro2_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/introspect")
                    .header(axum::http::header::AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(intro2_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(intro2_res.status(), StatusCode::OK);
        let intro2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(intro2_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(intro2_json["active"], false);
    }

    #[tokio::test]
    async fn saml_slo_and_oidc_frontchannel_logout_revoke_upstream_sessions() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. SAML metadata advertises SingleLogoutService
        let meta_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/saml/corp-saml/metadata")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(meta_res.status(), StatusCode::OK);
        let meta_xml = String::from_utf8(
            axum::body::to_bytes(meta_res.into_body(), 16_384)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(meta_xml.contains("SingleLogoutService"));
        assert!(meta_xml.contains("/federation/saml/corp-saml/slo"));

        // 2. SAML login -> creates session linked to corp-saml + SessionIndex
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/saml/corp-saml/login?return_to=/t/dev/account/security")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let saml_signer =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer();
        let loc = login_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        let req_id = extract_saml_request_id(loc);
        let relay_state = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();
        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let unsigned_resp_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_slo_1" InResponseTo="{req_id}" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/corp-saml/acs"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_slo_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:Subject><saml:NameID>fed-slo@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="saml-sess-77" /></saml:Assertion></samlp:Response>"#
        );
        let resp_xml = saml_signer
            .sign_enveloped_default(&unsigned_resp_xml, "_assert_slo_1")
            .unwrap();
        let saml_b64 = STANDARD.encode(resp_xml.as_bytes());
        let acs_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &saml_b64)
            .append_pair("RelayState", &relay_state)
            .finish();
        let acs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/federation/saml/corp-saml/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(acs_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acs_res.status(), StatusCode::SEE_OTHER);

        // 3. Get admin token and confirm session is active
        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(axum::http::header::AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam%3Aadmin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!(
            "Bearer {}",
            admin_tok_json["access_token"].as_str().unwrap()
        );

        let list1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/sessions")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let arr1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list1.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(arr1.as_array().unwrap().len(), 1);

        // 4. Unsigned SAML LogoutRequest is rejected; signed LogoutRequest revokes the federated session
        let unsigned_logout_xml = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_idp_slo_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/corp-saml/slo"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:NameID>fed-slo@example.com</saml:NameID><samlp:SessionIndex>saml-sess-77</samlp:SessionIndex></samlp:LogoutRequest>"#;
        let unsigned_logout_b64 = STANDARD.encode(unsigned_logout_xml.as_bytes());
        let unsigned_slo_qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", &unsigned_logout_b64)
            .finish();
        let unsigned_slo_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/federation/saml/corp-saml/slo?{unsigned_slo_qs}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unsigned_slo_res.status(), StatusCode::BAD_REQUEST);

        let logout_xml = saml_signer
            .sign_enveloped_default(unsigned_logout_xml, "_idp_slo_1")
            .unwrap();
        let logout_b64 = STANDARD.encode(logout_xml.as_bytes());
        let slo_qs = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", &logout_b64)
            .finish();
        let slo_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/federation/saml/corp-saml/slo?{slo_qs}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(slo_res.status(), StatusCode::OK);

        let list2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/sessions")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let arr2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list2.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(arr2.as_array().unwrap().is_empty());

        // 5. Register OIDC IdP with front-channel logout enabled and verify endpoint
        let upsert_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{
                            "slug":"okta-logout",
                            "display_name":"Okta Logout",
                            "protocol":"oidc",
                            "oidc":{
                                "issuer_url":"https://idp.example.com",
                                "client_id":"rciam-rp",
                                "authorization_endpoint":"https://idp.example.com/authorize",
                                "token_endpoint":"https://idp.example.com/token",
                                "jwks_uri":"https://idp.example.com/jwks",
                                "end_session_endpoint":"https://idp.example.com/logout",
                                "frontchannel_logout_supported":true,
                                "backchannel_logout_supported":true
                            },
                            "enabled":true
                        }"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upsert_res.status(), StatusCode::CREATED);

        let fc_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/oidc/okta-logout/frontchannel-logout?iss=https%3A%2F%2Fidp.example.com&sid=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fc_ok.status(), StatusCode::OK);

        let fc_bad_iss = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/oidc/okta-logout/frontchannel-logout?iss=https%3A%2F%2Fevil.example.com&sid=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fc_bad_iss.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn admin_oidc_discovery_and_upsert_prefill_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // Spin up a mock upstream OIDC discovery server
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream_issuer = format!("http://{addr}");
        let iss_clone = upstream_issuer.clone();
        let mock_app = axum::Router::new().route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let iss = iss_clone.clone();
                async move {
                    axum::Json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/auth"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/jwks"),
                        "end_session_endpoint": format!("{iss}/end_session"),
                        "frontchannel_logout_supported": true,
                        "backchannel_logout_supported": true,
                        "scopes_supported": ["openid", "profile", "email"],
                        "token_endpoint_auth_methods_supported": ["client_secret_post"]
                    }))
                }
            }),
        );
        let mock_srv = tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let basic_auth = format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret"));
        let admin_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(axum::http::header::AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam%3Aadmin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let admin_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(admin_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let admin_bearer = format!(
            "Bearer {}",
            admin_tok_json["access_token"].as_str().unwrap()
        );

        // 1. Explicit discovery endpoint
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/oidc/discover")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "issuer_url": upstream_issuer }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            disc_json["authorization_endpoint"],
            format!("{upstream_issuer}/auth")
        );
        assert_eq!(
            disc_json["end_session_endpoint"],
            format!("{upstream_issuer}/end_session")
        );
        assert_eq!(disc_json["frontchannel_logout_supported"], true);
        assert_eq!(disc_json["backchannel_logout_supported"], true);

        // 2. Upsert OIDC IdP omitting endpoints -> auto-prefilled from discovery
        let upsert_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "auto-oidc",
                            "display_name": "Auto OIDC",
                            "protocol": "oidc",
                            "oidc": {
                                "issuer_url": upstream_issuer,
                                "client_id": "rp-1"
                            },
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upsert_res.status(), StatusCode::CREATED);

        let list_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/idps")
                    .header(axum::http::header::AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let idps: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let auto_idp = idps
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["slug"] == "auto-oidc")
            .unwrap();
        assert_eq!(
            auto_idp["oidc"]["token_endpoint"],
            format!("{upstream_issuer}/token")
        );
        assert_eq!(auto_idp["oidc"]["backchannel_logout_supported"], true);
        mock_srv.abort();
    }

    async fn issue_client_credentials_token(
        app: &Router,
        client_id: &str,
        client_secret: &str,
        scope: &str,
    ) -> String {
        let basic = STANDARD.encode(format!("{client_id}:{client_secret}"));
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("scope", scope)
            .finish();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        json["access_token"].as_str().unwrap().to_owned()
    }

    fn extract_cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        headers.get_all(SET_COOKIE).iter().find_map(|v| {
            let s = v.to_str().ok()?;
            let first = s.split(';').next()?.trim();
            first.strip_prefix(&prefix).map(str::to_owned)
        })
    }

    fn generate_totp_from_uri(otpauth_uri: &str) -> String {
        let totp = totp_rs::Totp::from_url(otpauth_uri).unwrap();
        totp.generate_current().to_string()
    }

    #[tokio::test]
    async fn json_auth_flow_api_adapts_to_idps_and_completes_local_and_mfa() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. Start default flow when >= 1 IDP is registered -> offers Password, Passkey, IdentityProvider
        let start_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/flow/start")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_res.status(), StatusCode::OK);
        let start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(start_json["status"], "prompt");
        let flow_sid = start_json["prompt"]["flow_session_id"].as_str().unwrap();
        let kinds: Vec<&str> = start_json["prompt"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["kind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"password"));
        assert!(kinds.contains(&"identity_provider"));

        // 2. Inspect flow prompt via GET
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/auth/flow/{flow_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);

        // 3. Submit password -> completes flow and sets rciam_sid
        let step_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/dev/auth/flow/{flow_sid}/step"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "password",
                            "email": "alice@example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(step_res.status(), StatusCode::OK);
        assert!(extract_cookie_value(step_res.headers(), "rciam_sid").is_some());
        let step_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(step_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(step_json["status"], "completed");
        assert_eq!(step_json["amr"], serde_json::json!(["pwd"]));

        // 4. Start flow on a tenant with 0 IDPs and local-mfa-required -> no IDP option, then inline MFA enrollment
        let global_admin_token = issue_client_credentials_token(
            &app,
            "dev-confidential",
            "dev-secret",
            "rciam:admin:global",
        )
        .await;
        let global_bearer = format!("Bearer {global_admin_token}");
        let create_tenant_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, &global_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "no-idp",
                            "display_name": "No IDP Tenant",
                            "issuer": "http://localhost:8080/t/no-idp",
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_tenant_res.status(), StatusCode::CREATED);

        let create_user_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/no-idp/admin/users")
                    .header(AUTHORIZATION, &global_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "bob@no-idp.example.com",
                            "password": "password123",
                            "email_verified": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_user_res.status(), StatusCode::CREATED);

        let start_mfa_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/no-idp/auth/flow/start")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "acr_values": "urn:rciam:loa:2"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_mfa_res.status(), StatusCode::OK);
        let mfa_start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start_mfa_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let mfa_flow_sid = mfa_start_json["prompt"]["flow_session_id"]
            .as_str()
            .unwrap();
        let mfa_kinds: Vec<&str> = mfa_start_json["prompt"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["kind"].as_str().unwrap())
            .collect();
        assert!(mfa_kinds.contains(&"password"));
        assert!(!mfa_kinds.contains(&"identity_provider"));

        let pw_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/no-idp/auth/flow/{mfa_flow_sid}/step"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "password",
                            "email": "bob@no-idp.example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pw_res.status(), StatusCode::OK);
        let pw_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(pw_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(pw_json["status"], "prompt");
        let pw_next_kinds: Vec<&str> = pw_json["prompt"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["kind"].as_str().unwrap())
            .collect();
        assert!(pw_next_kinds.contains(&"mfa_enrollment"));

        let enroll_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/no-idp/auth/flow/{mfa_flow_sid}/step"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "mfa_enrollment",
                            "action": "start_totp"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_start.status(), StatusCode::OK);
        let enroll_start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(enroll_start.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let otpauth_uri = enroll_start_json["prompt"]["metadata"]["otpauth_uri"]
            .as_str()
            .unwrap();
        let code = generate_totp_from_uri(otpauth_uri);

        let enroll_confirm = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/no-idp/auth/flow/{mfa_flow_sid}/step"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "mfa_enrollment",
                            "action": "confirm_totp",
                            "code": code
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_confirm.status(), StatusCode::OK);
        let confirm_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(enroll_confirm.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(confirm_json["status"], "completed");
        assert_eq!(confirm_json["acr"], "urn:rciam:loa:2");
        assert_eq!(confirm_json["amr"], serde_json::json!(["pwd", "otp"]));
    }

    #[tokio::test]
    async fn html_login_flow_renders_dynamic_prompts_and_sets_session_cookie() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. GET /t/dev/auth/login -> sets rciam_flow_sid and shows local form + Corp SAML
        let page_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?return_to=/t/dev/account/security")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page_res.status(), StatusCode::OK);
        let flow_sid = extract_cookie_value(page_res.headers(), "rciam_flow_sid").unwrap();
        let html = String::from_utf8(
            axum::body::to_bytes(page_res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("Corp SAML"));
        assert!(html.contains(r#"id="password""#));

        // 2. POST /t/dev/auth/login/form -> completes flow, sets rciam_sid, redirects
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("email", "alice@example.com")
            .append_pair("password", "password123")
            .append_pair("return_to", "/t/dev/account/security")
            .finish();
        let submit_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login/form")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("rciam_flow_sid={flow_sid}"))
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(submit_res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            submit_res
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/t/dev/account/security"
        );
        assert!(
            extract_cookie_value(submit_res.headers(), "rciam_sid").is_some_and(|v| !v.is_empty())
        );

        // 3. Federated-only hides local password form
        let fed_only_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?acr_values=urn:rciam:loa:fed")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fed_only_res.status(), StatusCode::OK);
        let fed_html = String::from_utf8(
            axum::body::to_bytes(fed_only_res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(fed_html.contains("Corp SAML"));
        assert!(!fed_html.contains(r#"id="password""#));
    }

    #[tokio::test]
    async fn federation_callback_skips_local_mfa_and_completes_flow() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // 1. Create a custom flow: IdentityProvider -> MfaEnrollment(RequiredWithInlineEnrollment)
        let create_flow_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/auth-flows")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "fed-then-mfa",
                            "display_name": "Federated Then MFA",
                            "acr_value": "urn:rciam:fed-mfa",
                            "enabled": true,
                            "root": {
                                "type": "sub_flow",
                                "id": "root",
                                "name": "Federated Then MFA",
                                "requirement": "required",
                                "steps": [
                                    {
                                        "type": "authenticator",
                                        "id": "idp-step",
                                        "kind": "identity_provider",
                                        "requirement": "required",
                                        "config": {}
                                    },
                                    {
                                        "type": "authenticator",
                                        "id": "totp",
                                        "kind": "totp",
                                        "requirement": "required",
                                        "config": {
                                            "mfa_enforcement": "required_with_inline_enrollment"
                                        }
                                    },
                                    {
                                        "type": "authenticator",
                                        "id": "email-otp",
                                        "kind": "email_otp",
                                        "requirement": "required",
                                        "config": {
                                            "mfa_enforcement": "required_with_inline_enrollment"
                                        }
                                    },
                                    {
                                        "type": "authenticator",
                                        "id": "mfa-enroll",
                                        "kind": "mfa_enrollment",
                                        "requirement": "required",
                                        "config": {
                                            "mfa_enforcement": "required_with_inline_enrollment"
                                        }
                                    }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_flow_res.status(), StatusCode::CREATED);

        // 2. Start HTML login with acr_values=urn:rciam:fed-mfa
        let login_page_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?acr_values=urn:rciam:fed-mfa&return_to=/t/dev/account/security")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_page_res.status(), StatusCode::OK);
        let flow_sid = extract_cookie_value(login_page_res.headers(), "rciam_flow_sid").unwrap();

        // 3. Start SAML login carrying rciam_flow_sid
        let saml_login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/federation/saml/corp-saml/login?return_to=/t/dev/account/security")
                    .header(COOKIE, format!("rciam_flow_sid={flow_sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(saml_login_res.status(), StatusCode::SEE_OTHER);
        let idp_url = Url::parse(
            saml_login_res
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let relay_state = idp_url
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();

        // 4. SAML ACS callback completes without prompting for local MFA.
        let saml_signer =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer();
        let req_id = extract_saml_request_id(idp_url.as_str());
        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let unsigned_resp_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_mfa_1" InResponseTo="{req_id}" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/corp-saml/acs"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_mfa_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:Subject><saml:NameID>fed-mfa@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>"#
        );
        let resp_xml = saml_signer
            .sign_enveloped_default(&unsigned_resp_xml, "_assert_mfa_1")
            .unwrap();
        let saml_b64 = STANDARD.encode(resp_xml.as_bytes());
        let acs_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &saml_b64)
            .append_pair("RelayState", &relay_state)
            .finish();
        let acs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/federation/saml/corp-saml/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("rciam_flow_sid={flow_sid}"))
                    .body(Body::from(acs_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acs_res.status(), StatusCode::SEE_OTHER);
        let next_loc = acs_res.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(next_loc, "/t/dev/account/security");
        assert!(extract_cookie_value(acs_res.headers(), "rciam_sid").is_some());
    }

    #[tokio::test]
    async fn admin_auth_flow_crud_and_discovery_acr_values_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // 1. List includes built-in flows
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/auth-flows")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let slugs: Vec<&str> = list_json
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["slug"].as_str().unwrap())
            .collect();
        assert!(slugs.contains(&"browser-default"));
        assert!(slugs.contains(&"local-mfa-required"));
        assert!(slugs.contains(&"federated-only"));

        // 2. Create custom flow
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/auth-flows")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "custom-corp-flow",
                            "display_name": "Custom Corp Flow",
                            "acr_value": "urn:rciam:corp:1",
                            "enabled": true,
                            "root": {
                                "type": "authenticator",
                                "id": "pw",
                                "kind": "password",
                                "requirement": "required",
                                "config": {}
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);

        // 3. Get custom flow
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/auth-flows/custom-corp-flow")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);

        // 4. Discovery includes custom flow acr_value
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let acrs: Vec<&str> = disc_json["acr_values_supported"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(acrs.contains(&"urn:rciam:corp:1"));

        // 5. Update custom flow
        let update_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/auth-flows/custom-corp-flow")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "display_name": "Custom Corp Flow v2",
                            "acr_value": "urn:rciam:corp:2",
                            "enabled": true,
                            "root": {
                                "type": "authenticator",
                                "id": "pw",
                                "kind": "password",
                                "requirement": "required",
                                "config": {}
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_res.status(), StatusCode::OK);
        let updated_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(update_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(updated_json["display_name"], "Custom Corp Flow v2");

        // 6. Delete custom flow
        let del_res = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/auth-flows/custom-corp-flow")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn correlation_middleware_generates_and_propagates_request_id_on_router() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let generated_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(generated_res.status(), StatusCode::OK);
        let generated_id = generated_res
            .headers()
            .get(crate::correlation::REQUEST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        let parsed = Uuid::parse_str(generated_id).unwrap();
        assert_eq!(parsed.get_version(), Some(uuid::Version::SortRand));

        let propagated_res = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(crate::correlation::REQUEST_ID_HEADER, "router-corr-999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(propagated_res.status(), StatusCode::OK);
        assert_eq!(
            propagated_res
                .headers()
                .get(crate::correlation::REQUEST_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            "router-corr-999"
        );
    }

    #[tokio::test]
    async fn html_login_totp_required_with_inline_enrollment_renders_enroll_page() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // Create a flow with Password -> Totp(RequiredWithInlineEnrollment) (no explicit MfaEnrollment node).
        let create_flow_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/auth-flows")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "pwd-then-totp-inline",
                            "display_name": "Password Then TOTP Inline",
                            "acr_value": "urn:rciam:pwd-totp-inline",
                            "enabled": true,
                            "root": {
                                "type": "sub_flow",
                                "id": "root",
                                "name": "Root",
                                "requirement": "required",
                                "steps": [
                                    {
                                        "type": "authenticator",
                                        "id": "password",
                                        "kind": "password",
                                        "requirement": "required",
                                        "config": {}
                                    },
                                    {
                                        "type": "authenticator",
                                        "id": "totp",
                                        "kind": "totp",
                                        "requirement": "required",
                                        "config": {
                                            "mfa_enforcement": "required_with_inline_enrollment"
                                        }
                                    }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_flow_res.status(), StatusCode::CREATED);

        // Start HTML login with this flow.
        let login_page_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?acr_values=urn:rciam:pwd-totp-inline&return_to=/t/dev/account/security")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_page_res.status(), StatusCode::OK);
        let flow_sid = extract_cookie_value(login_page_res.headers(), "rciam_flow_sid").unwrap();

        // Submit primary password login.
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("email", "alice@example.com")
            .append_pair("password", "password123")
            .append_pair("node_id", "password")
            .append_pair("return_to", "/t/dev/account/security")
            .finish();
        let post_login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login/form")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("rciam_flow_sid={flow_sid}"))
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_login_res.status(), StatusCode::OK);
        let enroll_html = String::from_utf8(
            axum::body::to_bytes(post_login_res.into_body(), 131_072)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            enroll_html.contains("Set Up Two-Factor Authentication"),
            "expected inline MFA enrollment page, got: {enroll_html}"
        );
        assert!(
            enroll_html.contains("<svg ") && enroll_html.contains("aria-label=\"TOTP QR Code\""),
            "expected inline QR code SVG on enrollment page"
        );
        assert!(
            enroll_html.contains("Copy Key") && enroll_html.contains("Copy URI"),
            "expected copy buttons for manual enrollment"
        );
        let uri_start = enroll_html.find("otpauth:").unwrap();
        let uri_end = enroll_html[uri_start..].find('<').unwrap() + uri_start;
        let otpauth_uri = enroll_html[uri_start..uri_end]
            .replace("&#x2f;", "/")
            .replace("&amp;", "&");
        let code = generate_totp_from_uri(&otpauth_uri);

        // Confirm inline enrollment via POST /t/dev/auth/mfa/enroll.
        let enroll_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("flow_session_id", &flow_sid)
            .append_pair("node_id", "totp")
            .append_pair("action", "confirm")
            .append_pair("code", &code)
            .append_pair("return_to", "/t/dev/account/security")
            .finish();
        let enroll_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/mfa/enroll")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("rciam_flow_sid={flow_sid}"))
                    .body(Body::from(enroll_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_res.status(), StatusCode::SEE_OTHER);
        assert!(extract_cookie_value(enroll_res.headers(), "rciam_sid").is_some());
    }

    #[tokio::test]
    async fn oidc_conformance_p0_endpoints_and_prompt_max_age() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. prompt=none without a session must redirect to redirect_uri with error=login_required.
        let none_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=st-none&prompt=none&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
                    .header(ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(none_res.status(), StatusCode::SEE_OTHER);
        let loc = none_res
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            loc.starts_with("http://localhost:3000/callback?")
                && loc.contains("error=login_required")
                && loc.contains("state=st-none"),
            "unexpected prompt=none redirect: {loc}"
        );

        // 2. Log in via /t/dev/auth/login to obtain a session cookie.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let sid = extract_cookie_value(login_res.headers(), "rciam_sid").unwrap();

        // 3. prompt=login with an active session must redirect to /auth/login and strip login from prompt.
        let prompt_login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=st-pl&prompt=login&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
                    .header(ACCEPT, "text/html")
                    .header(COOKIE, format!("rciam_sid={sid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prompt_login_res.status(), StatusCode::SEE_OTHER);
        let pl_loc = prompt_login_res
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            pl_loc.starts_with("/t/dev/auth/login?return_to="),
            "expected login redirect, got: {pl_loc}"
        );
        assert!(
            !pl_loc.contains("prompt%3Dlogin"),
            "expected login stripped from prompt in return_to, got: {pl_loc}"
        );

        // 4. POST /oauth/authorize with form-urlencoded body + max_age=10000 issues an auth code.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = {
            use sha2::Digest;
            let digest = sha2::Sha256::digest(verifier.as_bytes());
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
        };
        let auth_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", "dev-spa")
            .append_pair("redirect_uri", "http://localhost:3000/callback")
            .append_pair("scope", "openid")
            .append_pair("state", "st-post")
            .append_pair("max_age", "10000")
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let auth_post_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/authorize")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, format!("rciam_sid={sid}"))
                    .body(Body::from(auth_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_post_res.status(), StatusCode::SEE_OTHER);
        let cb_loc = auth_post_res
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let cb_url = url::Url::parse(cb_loc).unwrap();
        let code = cb_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        // 5. POST /oauth/token must return Cache-Control: no-store and Pragma: no-cache, and ID token must contain auth_time.
        let token_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", "dev-spa")
            .append_pair("code", &code)
            .append_pair("redirect_uri", "http://localhost:3000/callback")
            .append_pair("code_verifier", verifier)
            .finish();
        let token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(token_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::OK);
        assert_eq!(
            token_res
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            token_res
                .headers()
                .get(axum::http::header::PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let token_bytes = axum::body::to_bytes(token_res.into_body(), 16_384)
            .await
            .unwrap();
        let token_json: serde_json::Value = serde_json::from_slice(&token_bytes).unwrap();
        let access_token = token_json["access_token"].as_str().unwrap().to_owned();
        let id_token = token_json["id_token"].as_str().unwrap();
        let payload_b64 = id_token.split('.').nth(1).unwrap();
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let id_claims: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert!(
            id_claims["auth_time"].as_i64().is_some(),
            "expected auth_time in id_token, got {id_claims}"
        );

        // 6. POST /oauth/userinfo with Bearer header and with form-encoded access_token.
        let ui_post_hdr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_post_hdr.status(), StatusCode::OK);

        let ui_post_body = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/userinfo")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("access_token={access_token}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_post_body.status(), StatusCode::OK);
    }

    #[test]
    fn openapi_json_pretty_produces_valid_openapi_3_1_document() {
        let json_str = openapi_json_pretty().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert!(
            parsed["openapi"]
                .as_str()
                .is_some_and(|v| v.starts_with("3.1"))
        );
        assert!(
            parsed["paths"]
                .as_object()
                .is_some_and(|paths| !paths.is_empty())
        );
    }

    #[tokio::test]
    async fn idp_dry_run_enforces_tenant_admin_auth_and_reuses_oidc_callback_without_side_effects()
    {
        let (app, tenant, crypto, _clients) = setup_app().await;

        // 1. Verify unauthenticated receives 401 + WWW-Authenticate and non-admin receives 403 Forbidden
        let unauth_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/corp-saml/dry-run")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_start.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth_start.headers().get(WWW_AUTHENTICATE).is_some());

        let non_admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "read:users")
                .await;
        let non_admin_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/corp-saml/dry-run")
                    .header(AUTHORIZATION, format!("Bearer {non_admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_admin_start.status(), StatusCode::FORBIDDEN);

        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_tok}");

        // 2. Spin up mock upstream OIDC token + JWKS server
        let idp_sig_key = crypto
            .generate_signing_key(
                tenant.id,
                KeyId::parse("upstream-oidc-kid").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream_iss = format!("http://{addr}");

        let shared_nonce: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        let nonce_for_srv = shared_nonce.clone();
        let iss_for_srv = upstream_iss.clone();
        let crypto_for_srv = crypto.clone();
        let sig_key_for_srv = idp_sig_key.clone();
        let jwks_val = serde_json::json!({ "keys": [idp_sig_key.public_jwk] });

        let mock_oidc = axum::Router::new()
            .route(
                "/jwks",
                axum::routing::get(move || {
                    let j = jwks_val.clone();
                    async move { axum::Json(j) }
                }),
            )
            .route(
                "/token",
                axum::routing::post(move || {
                    let nonce_lock = nonce_for_srv.clone();
                    let iss = iss_for_srv.clone();
                    let signer = crypto_for_srv.clone();
                    let key = sig_key_for_srv.clone();
                    async move {
                        let nonce = nonce_lock.read().await.clone();
                        let now_ts = Utc::now().timestamp();
                        let mut id_claims = serde_json::json!({
                            "iss": iss,
                            "sub": "dry-run-user-007",
                            "aud": "rciam-dryrun-rp",
                            "email": "dryrun.user@example.com",
                            "email_verified": true,
                            "name": "Dry Run User",
                            "Department": "Platform",
                            "iat": now_ts,
                            "exp": now_ts + 300,
                        });
                        if let Some(n) = nonce {
                            id_claims["nonce"] = serde_json::Value::String(n);
                        }
                        let id_token = signer.sign_jwt(&key, &id_claims).await.unwrap();
                        let at_claims = serde_json::json!({
                            "iss": iss,
                            "sub": "dry-run-user-007",
                            "scope": "openid profile email",
                            "exp": now_ts + 300,
                        });
                        let access_token = signer.sign_jwt(&key, &at_claims).await.unwrap();
                        axum::Json(serde_json::json!({
                            "access_token": access_token,
                            "id_token": id_token,
                            "refresh_token": "rt-secret-should-not-leak",
                            "token_type": "Bearer",
                            "expires_in": 300,
                            "scope": "openid profile email"
                        }))
                    }
                }),
            );
        let _mock_handle = tokio::spawn(async move {
            axum::serve(listener, mock_oidc).await.unwrap();
        });

        // 3. Create a DISABLED OIDC IDP with a present/fuzzy-missing claim mapping
        let upsert_idp_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "okta-staging",
                            "display_name": "Okta Staging (Disabled)",
                            "protocol": "oidc",
                            "enabled": false,
                            "oidc": {
                                "issuer_url": upstream_iss,
                                "client_id": "rciam-dryrun-rp",
                                "client_secret": "top-secret",
                                "auth_method": "client_secret_post",
                                "authorization_endpoint": format!("{upstream_iss}/authorize"),
                                "token_endpoint": format!("{upstream_iss}/token"),
                                "jwks_uri": format!("{upstream_iss}/jwks"),
                                "frontchannel_logout_supported": true,
                                "scopes": "openid profile email"
                            },
                            "attribute_mapping": [
                                { "source_claim": "department", "target_attribute": "dept" },
                                { "source_claim": "email", "target_attribute": "work_email" }
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upsert_idp_res.status(), StatusCode::CREATED);

        // Snapshot users & sessions before dry run
        let users_before: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/t/dev/admin/users")
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(users_before.as_array().unwrap().len(), 1);

        // 4. Initiate OIDC dry run -> MUST return 200 OK (UI api() compatibility!)
        let start_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/okta-staging/dry-run")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_res.status(), StatusCode::OK);
        let start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let dry_run_id = start_json["dry_run_id"].as_str().unwrap().to_owned();
        assert_eq!(start_json["status"], "pending");
        assert_eq!(start_json["protocol"], "oidc");
        assert_eq!(
            start_json["callback_or_acs_url"],
            "http://localhost:8080/t/dev/federation/oidc/okta-staging/callback"
        );
        let auth_url = Url::parse(start_json["authorization_url"].as_str().unwrap()).unwrap();
        let state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let nonce = auth_url
            .query_pairs()
            .find(|(k, _)| k == "nonce")
            .unwrap()
            .1
            .into_owned();
        *shared_nonce.write().await = Some(nonce);

        // 5. Complete via existing /t/dev/federation/oidc/okta-staging/callback
        let cb_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/federation/oidc/okta-staging/callback?code=auth-code-xyz&state={state}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cb_res.status(), StatusCode::OK);
        assert!(
            cb_res.headers().get(SET_COOKIE).is_none(),
            "dry-run callback must NOT set rciam_sid session cookie"
        );
        let popup_html = String::from_utf8(
            axum::body::to_bytes(cb_res.into_body(), 65_536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(popup_html.contains("Dry-Run Response Captured"));
        assert!(popup_html.contains("rciam:idp-dry-run-complete"));
        assert!(!popup_html.contains("dryrun.user@example.com"));
        assert!(!popup_html.contains("rt-secret-should-not-leak"));

        // 6. Poll GET /t/dev/admin/idps/okta-staging/dry-run/{dry_run_id} (require TenantAdmin)
        let unauth_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/admin/idps/okta-staging/dry-run/{dry_run_id}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_get.status(), StatusCode::UNAUTHORIZED);
        assert!(unauth_get.headers().get(WWW_AUTHENTICATE).is_some());

        let report_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/admin/idps/okta-staging/dry-run/{dry_run_id}"
                    ))
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(report_res.status(), StatusCode::OK);
        let report_raw = axum::body::to_bytes(report_res.into_body(), 65_536)
            .await
            .unwrap();
        let report_str = String::from_utf8_lossy(&report_raw);
        assert!(
            !report_str.contains("auth-code-xyz"),
            "raw auth code must be redacted"
        );
        assert!(
            !report_str.contains("rt-secret-should-not-leak"),
            "raw refresh token must not be stored"
        );

        let report_json: serde_json::Value = serde_json::from_slice(&report_raw).unwrap();
        assert_eq!(report_json["status"], "completed");
        assert_eq!(report_json["result"]["success"], true);
        assert_eq!(report_json["result"]["oidc"]["code_received"], true);
        assert_eq!(
            report_json["result"]["oidc"]["callback_params"]["code"],
            "<redacted>"
        );
        assert_eq!(
            report_json["result"]["oidc"]["id_token"]["signature_verified"],
            true
        );
        assert_eq!(
            report_json["result"]["oidc"]["id_token"]["payload"]["sub"],
            "dry-run-user-007"
        );
        assert_eq!(
            report_json["result"]["oidc"]["access_token"]["format"],
            "jwt"
        );

        // Verify missing claim 'department' suggested 'Department' & present claim 'email' succeeded
        let mappings = report_json["result"]["claim_mappings"].as_array().unwrap();
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0]["source_claim"], "department");
        assert_eq!(mappings[0]["present"], false);
        assert_eq!(
            mappings[0]["suggested_source_claims"],
            serde_json::json!(["Department"])
        );
        assert_eq!(mappings[1]["source_claim"], "email");
        assert_eq!(mappings[1]["present"], true);
        assert_eq!(mappings[1]["value"], "dryrun.user@example.com");

        // Verify upstream OAuth error callback on second dry run
        let err_start_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/okta-staging/dry-run")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let err_start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(err_start_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let err_dry_id = err_start_json["dry_run_id"].as_str().unwrap();
        let err_state = Url::parse(err_start_json["authorization_url"].as_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();

        let err_cb_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/federation/oidc/okta-staging/callback?error=invalid_scope&error_description=Unknown+scope&state={err_state}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_cb_res.status(), StatusCode::OK);
        assert!(err_cb_res.headers().get(SET_COOKIE).is_none());

        let err_report_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!(
                                "/t/dev/admin/idps/okta-staging/dry-run/{err_dry_id}"
                            ))
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(err_report_json["status"], "failed");
        assert_eq!(err_report_json["result"]["success"], false);
        assert_eq!(
            err_report_json["result"]["error_stage"],
            "authorization_callback"
        );
        assert_eq!(err_report_json["result"]["error"]["code"], "invalid_scope");

        // 7. Confirm ZERO user or session side effects
        let users_after: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/t/dev/admin/users")
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            users_after.as_array().unwrap().len(),
            1,
            "dry run must not JIT-provision any user"
        );

        let sessions_after: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.oneshot(
                    Request::builder()
                        .uri("/t/dev/admin/sessions")
                        .header(AUTHORIZATION, &admin_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(
            sessions_after.as_array().unwrap().is_empty(),
            "dry run must not create any user session"
        );
    }

    #[tokio::test]
    async fn idp_dry_run_reuses_saml_acs_captures_assertions_errors_and_advice_without_side_effects()
     {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_tok}");

        // 1. Start SAML dry run against pre-seeded 'corp-saml' (which maps 'department' -> 'dept')
        let start_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/idps/corp-saml/dry-run")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_res.status(), StatusCode::OK);
        let start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let dry_run_id = start_json["dry_run_id"].as_str().unwrap().to_owned();
        assert_eq!(start_json["protocol"], "saml2");
        assert_eq!(
            start_json["callback_or_acs_url"],
            "http://localhost:8080/t/dev/federation/saml/corp-saml/acs"
        );
        assert!(
            start_json["request_details"]["authn_request_xml"]
                .as_str()
                .unwrap()
                .contains("AuthnRequest")
        );
        let relay_state = start_json["request_details"]["relay_state"]
            .as_str()
            .unwrap()
            .to_owned();

        // 2. Post signed SAML assertion missing 'department' (sending 'DepartmentName' instead) to existing ACS
        let saml_signer =
            rciam_adapters_outbound::federation::xmldsig::test_support::default_rsa_signer();
        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let unsigned_saml_xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Destination="http://localhost:8080/t/dev/federation/saml/corp-saml/acs"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert1"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">saml.dryrun@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="idx-1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="DepartmentName"><saml:AttributeValue>Security</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        );
        let saml_xml = saml_signer
            .sign_enveloped_default(&unsigned_saml_xml, "_assert1")
            .unwrap();
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &STANDARD.encode(saml_xml.as_bytes()))
            .append_pair("RelayState", &relay_state)
            .finish();

        let acs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/federation/saml/corp-saml/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acs_res.status(), StatusCode::OK);
        assert!(acs_res.headers().get(SET_COOKIE).is_none());

        // 3. Fetch report and inspect cryptographically verified SAML assertion & missing attribute advice
        let report_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/t/dev/admin/idps/corp-saml/dry-run/{dry_run_id}"))
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                65_536,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(report_json["status"], "completed");
        assert_eq!(report_json["result"]["success"], true);
        assert_eq!(
            report_json["result"]["saml"]["assertion"]["signature_verified"],
            true
        );
        assert_eq!(
            report_json["result"]["saml"]["assertion"]["certificate_matches_config"],
            true
        );
        assert_eq!(
            report_json["result"]["saml"]["assertion"]["subject_name_id"],
            "saml.dryrun@example.com"
        );
        assert_eq!(
            report_json["result"]["claim_mappings"][0]["source_claim"],
            "department"
        );
        assert_eq!(report_json["result"]["claim_mappings"][0]["present"], false);
        assert_eq!(
            report_json["result"]["claim_mappings"][0]["suggested_source_claims"],
            serde_json::json!(["DepartmentName"])
        );

        // 4. Second SAML dry run with non-Success SAML Responder error status
        let err_start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/t/dev/admin/idps/corp-saml/dry-run")
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let err_dry_id = err_start_json["dry_run_id"].as_str().unwrap();
        let err_relay = err_start_json["request_details"]["relay_state"]
            .as_str()
            .unwrap();
        let err_xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_err1"><saml:Issuer>https://idp.corp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/><samlp:StatusMessage>Unknown SP EntityID</samlp:StatusMessage></samlp:Status></samlp:Response>"#;
        let err_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &STANDARD.encode(err_xml.as_bytes()))
            .append_pair("RelayState", err_relay)
            .finish();
        let err_acs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/federation/saml/corp-saml/acs")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(err_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_acs_res.status(), StatusCode::OK);
        assert!(err_acs_res.headers().get(SET_COOKIE).is_none());

        let err_report: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/t/dev/admin/idps/corp-saml/dry-run/{err_dry_id}"))
                            .header(AUTHORIZATION, &admin_bearer)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(err_report["status"], "failed");
        assert_eq!(err_report["result"]["success"], false);
        assert!(
            err_report["result"]["saml"]["status_message"]
                .as_str()
                .unwrap()
                .contains("Unknown SP EntityID")
        );

        // 5. Confirm zero users or sessions created
        let users_after: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.oneshot(
                    Request::builder()
                        .uri("/t/dev/admin/users")
                        .header(AUTHORIZATION, &admin_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
                32_768,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(users_after.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn admin_client_upsert_persists_preserves_and_clears_auth_flow_slug() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // 1. Create client with explicit auth_flow_slug
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "flow-override-app",
                            "name": "Flow Override App",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["https://app.example.com/cb"],
                            "allowed_grants": ["authorization_code"],
                            "allowed_scopes": "openid profile",
                            "auth_flow_slug": "local-mfa-required",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let fetch_client = || async {
            let list_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/t/dev/admin/clients")
                        .header(AUTHORIZATION, &admin_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(list_res.status(), StatusCode::OK);
            let clients: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(list_res.into_body(), 65_536)
                    .await
                    .unwrap(),
            )
            .unwrap();
            clients
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == "flow-override-app")
                .cloned()
                .unwrap()
        };

        let c1 = fetch_client().await;
        assert_eq!(c1["auth_flow_slug"], "local-mfa-required");

        // 2. Updating without auth_flow_slug preserves existing value
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "flow-override-app",
                            "name": "Flow Override App Updated",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["https://app.example.com/cb"],
                            "allowed_grants": ["authorization_code"],
                            "allowed_scopes": "openid profile",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let c2 = fetch_client().await;
        assert_eq!(c2["name"], "Flow Override App Updated");
        assert_eq!(c2["auth_flow_slug"], "local-mfa-required");

        // 3. Updating with empty string clears auth_flow_slug back to null
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "flow-override-app",
                            "name": "Flow Override App Updated",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["https://app.example.com/cb"],
                            "allowed_grants": ["authorization_code"],
                            "allowed_scopes": "openid profile",
                            "auth_flow_slug": "",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let c3 = fetch_client().await;
        assert!(c3["auth_flow_slug"].is_null());
    }

    #[tokio::test]
    async fn oauth_protected_resource_metadata_returns_rfc9728_document() {
        let (app, tenant, _crypto, _clients) = setup_app().await;

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let expected_issuer = tenant.issuer.as_str().trim_end_matches('/');
        assert_eq!(json["resource"], expected_issuer);
        assert_eq!(
            json["authorization_servers"],
            serde_json::json!([expected_issuer])
        );
        assert_eq!(
            json["bearer_methods_supported"],
            serde_json::json!(["header"])
        );
        assert!(json["scopes_supported"].is_array());
    }

    #[tokio::test]
    async fn admin_client_assignments_crud_validation_and_authorize_device_enforcement() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // 1. GET unknown client -> 404
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients/does-not-exist/assignments")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // 2. Create a client supporting auth_code + device_code and a cc-only client
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "restricted-app",
                            "name": "Restricted App",
                            "kind": "public",
                            "auth_method": "none",
                            "redirect_uris": ["https://app.example.com/cb"],
                            "allowed_grants": ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"],
                            "allowed_scopes": "openid profile",
                            "consent_required": false,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "cc-only",
                            "name": "CC Only",
                            "kind": "confidential",
                            "auth_method": "client_secret_basic",
                            "secret": "cc-secret",
                            "allowed_grants": ["client_credentials"],
                            "allowed_scopes": "rciam:admin",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        // 3. Create group and two users
        let group_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/groups")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "allowed-grp" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(group_res.status(), StatusCode::CREATED);
        let group_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(group_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let group_id = group_json["id"].as_str().unwrap().to_owned();

        let create_user = |email: &str| {
            let app = app.clone();
            let admin_bearer = admin_bearer.clone();
            let email = email.to_owned();
            async move {
                let res = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/t/dev/admin/users")
                            .header(AUTHORIZATION, &admin_bearer)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "email": email,
                                    "password": "Password123!",
                                    "email_verified": true,
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::CREATED);
                let json: serde_json::Value = serde_json::from_slice(
                    &axum::body::to_bytes(res.into_body(), 16_384).await.unwrap(),
                )
                .unwrap();
                json["id"].as_str().unwrap().to_owned()
            }
        };

        let allowed_user_id = create_user("allowed-assign@example.com").await;
        let outsider_user_id = create_user("outsider-assign@example.com").await;

        // 4. PUT non-empty assignments on cc-only client -> 400
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/cc-only/assignments")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "user_ids": [allowed_user_id],
                            "group_ids": [],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 5. PUT duplicate IDs on restricted-app -> 200 deduplicated
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/restricted-app/assignments")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "user_ids": [allowed_user_id, allowed_user_id],
                            "group_ids": [group_id, group_id],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let saved: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert_eq!(saved["user_ids"].as_array().unwrap().len(), 1);
        assert_eq!(saved["group_ids"].as_array().unwrap().len(), 1);

        // 6. GET returns saved assignments
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients/restricted-app/assignments")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let fetched: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert_eq!(fetched["user_ids"][0], allowed_user_id);
        assert_eq!(fetched["group_ids"][0], group_id);

        // 7. Removing all user-based grants while restricted -> 400
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "restricted-app",
                            "name": "Restricted App",
                            "kind": "confidential",
                            "auth_method": "client_secret_basic",
                            "secret": "s",
                            "allowed_grants": ["client_credentials"],
                            "allowed_scopes": "openid",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Helper to log in and return session cookie header
        let login_cookie = |email: &str| {
            let app = app.clone();
            let email = email.to_owned();
            async move {
                let res = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/t/dev/auth/login")
                            .header(CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "email": email,
                                    "password": "Password123!",
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                res.headers()
                    .get("set-cookie")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned()
            }
        };

        let allowed_cookie = login_cookie("allowed-assign@example.com").await;
        let outsider_cookie = login_cookie("outsider-assign@example.com").await;

        // 8. /oauth/authorize denies outsider, allows assigned user
        let auth_uri = "/t/dev/oauth/authorize?response_type=code&client_id=restricted-app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
        let outsider_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(auth_uri)
                    .header(ACCEPT, "application/json")
                    .header(COOKIE, &outsider_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outsider_auth.status(), StatusCode::FORBIDDEN);
        let err_body = axum::body::to_bytes(outsider_auth.into_body(), 16_384)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&err_body).contains("user not found"));

        let allowed_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(auth_uri)
                    .header(ACCEPT, "application/json")
                    .header(COOKIE, &allowed_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_auth.status(), StatusCode::SEE_OTHER);

        // 9. /oauth/device denies outsider, allows assigned user
        let dev_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device_authorization")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client_id=restricted-app&scope=openid"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_res.status(), StatusCode::OK);
        let dev_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dev_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let user_code = dev_json["user_code"].as_str().unwrap();

        let outsider_dev = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, &outsider_cookie)
                    .body(Body::from(format!(
                        "user_code={user_code}&decision=approve"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outsider_dev.status(), StatusCode::OK);
        let outsider_dev_html = String::from_utf8_lossy(
            &axum::body::to_bytes(outsider_dev.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(outsider_dev_html.contains("user not found"));

        let allowed_dev = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, &allowed_cookie)
                    .body(Body::from(format!(
                        "user_code={user_code}&decision=approve"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_dev.status(), StatusCode::OK);
        let allowed_dev_html = String::from_utf8_lossy(
            &axum::body::to_bytes(allowed_dev.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(allowed_dev_html.contains("Device authorized"));

        // 10. Clearing assignments restores access for outsider
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/restricted-app/assignments")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "user_ids": [], "group_ids": [] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let _ = outsider_user_id;

        let outsider_auth_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(auth_uri)
                    .header(ACCEPT, "application/json")
                    .header(COOKIE, &outsider_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outsider_auth_after.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn admin_client_secret_rotation_grace_period_tristate_and_redaction() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let admin_token =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_token}");

        // 1. Create a confidential client for secret rotation tests.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "rot-app",
                            "name": "Rotation App",
                            "kind": "confidential",
                            "auth_method": "client_secret_post",
                            "secret": "initial-rot-secret",
                            "allowed_grants": ["client_credentials"],
                            "allowed_scopes": "openid",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        // 2. PUT /secret-rotation sets policy, email, webhook URL, and signing secret.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "policy": "30_days",
                            "admin_email": "ops@example.com",
                            "webhook_url": "https://hooks.example.com/rotated",
                            "webhook_secret": "whsec_initial",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let status: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert_eq!(status["policy"], "30_days");
        assert_eq!(status["admin_email"], "ops@example.com");
        assert_eq!(status["webhook_url"], "https://hooks.example.com/rotated");
        assert_eq!(status["webhook_has_secret"], true);

        // 3. Omitting fields preserves them; explicit null policy resets to inherit tenant default.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "policy": null }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let status: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert!(status["policy"].is_null());
        assert_eq!(status["admin_email"], "ops@example.com");
        assert_eq!(status["webhook_url"], "https://hooks.example.com/rotated");
        assert_eq!(status["webhook_has_secret"], true);

        // 4. Clearing webhook_url via null also clears orphaned webhook_secret.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "webhook_url": null }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let status: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert!(status["webhook_url"].is_null());
        assert_eq!(status["webhook_has_secret"], false);

        // 5. Re-set webhook and verify DELETE /secret-rotation/webhook clears it.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "webhook_url": "https://hooks.example.com/rotated-2",
                            "webhook_secret": "whsec_second",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation/webhook")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients/rot-app/secret-rotation")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let status: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        assert!(status["webhook_url"].is_null());
        assert_eq!(status["webhook_has_secret"], false);

        // 6. Manual rotate-secret returns new secret + previous_secret_expires_at, and BOTH secrets work during grace period.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients/rot-app/rotate-secret")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let rot: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 16_384).await.unwrap())
                .unwrap();
        let new_secret = rot["client_secret"].as_str().unwrap();
        assert!(rot["previous_secret_expires_at"].is_string());

        for secret in ["initial-rot-secret", new_secret] {
            let token_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/oauth/token")
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(format!(
                            "grant_type=client_credentials&client_id=rot-app&client_secret={secret}&scope=openid"
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                token_res.status(),
                StatusCode::OK,
                "expected secret to authenticate during grace period"
            );
        }

        // 7. Tenant settings redact default_webhook_secret on GET and PUT while preserving it when omitted.
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &admin_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let mut settings = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(get_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap()["settings"]
            .clone();

        settings["client_secret_rotation"]["default_webhook_url"] =
            serde_json::json!("https://tenant-hooks.example.com/rot");
        settings["client_secret_rotation"]["default_webhook_secret"] =
            serde_json::json!("tenant-whsec-super-secret");

        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(settings.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);
        let put_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(put_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(put_json["client_secret_rotation"]["default_webhook_secret"].is_null());
        assert_eq!(
            put_json["client_secret_rotation"]["default_webhook_has_secret"],
            true
        );

        // Subsequent PUT omitting default_webhook_secret preserves it.
        let put_res_2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(put_json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res_2.status(), StatusCode::OK);
        let put_json_2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(put_res_2.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(put_json_2["client_secret_rotation"]["default_webhook_secret"].is_null());
        assert_eq!(
            put_json_2["client_secret_rotation"]["default_webhook_has_secret"],
            true
        );
    }

    #[tokio::test]
    async fn global_admin_settings_base_url_crud_authz_and_live_rewriting_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let basic = STANDARD.encode("dev-confidential:dev-secret");

        // 1. Tenant-only admin token is rejected (403) on GET/PUT /admin/settings.
        let tenant_tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, format!("Basic {basic}"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenant_tok_res.status(), StatusCode::OK);
        let tenant_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tenant_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let tenant_token = tenant_tok_json["access_token"].as_str().unwrap();

        for (method, body) in [("GET", Body::empty()), ("PUT", Body::from("{}"))] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/t/dev/admin/settings")
                        .header(AUTHORIZATION, format!("Bearer {tenant_token}"))
                        .header(CONTENT_TYPE, "application/json")
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "method={method}");
        }

        // 2. Global admin token reads unset global settings.
        let issue_global_token = || async {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/oauth/token")
                        .header(AUTHORIZATION, format!("Basic {basic}"))
                        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(
                            "grant_type=client_credentials&scope=rciam:admin:global",
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(res.into_body(), 16_384).await.unwrap(),
            )
            .unwrap();
            json["access_token"].as_str().unwrap().to_owned()
        };
        let global_token = issue_global_token().await;

        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/settings")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let get_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(get_json["source"], "unset");
        assert!(get_json.get("effective_server_base_url").is_none());

        // 3. Invalid base URLs (path or userinfo) return 400.
        for bad_url in [
            "http://localhost:8081/t/dev",
            "https://user:pass@auth.example.com",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri("/t/dev/admin/settings")
                        .header(AUTHORIZATION, format!("Bearer {global_token}"))
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({ "server_base_url": bad_url }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "bad_url={bad_url}");
        }

        // 4. Setting server_base_url immediately rewrites discovery and /admin/tenants.
        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/settings")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "server_base_url": "http://localhost:8081" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);
        let put_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(put_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(put_json["source"], "database");
        assert_eq!(
            put_json["effective_server_base_url"],
            "http://localhost:8081"
        );

        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(disc_json["issuer"], "http://localhost:8081/t/dev");

        // Re-issue token under the new effective issuer.
        let global_token = issue_global_token().await;
        let tenants_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenants_res.status(), StatusCode::OK);
        let tenants_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tenants_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tenants_json[0]["issuer"], "http://localhost:8081/t/dev");

        // 5. Updating tenant settings while override is active must NOT overwrite stored issuer.
        let mut settings = tenants_json[0]["settings"].clone();
        settings["access_token_ttl_secs"] = serde_json::json!(1200);
        let upd_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(settings.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd_res.status(), StatusCode::OK);

        // 6. Clearing server_base_url restores the original stored issuer.
        let clear_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/settings")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "server_base_url": null }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clear_res.status(), StatusCode::OK);
        let clear_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(clear_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(clear_json["source"], "unset");

        let disc_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_after.status(), StatusCode::OK);
        let disc_after_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(disc_after.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(disc_after_json["issuer"], "http://localhost:8080/t/dev");

        let global_token = issue_global_token().await;
        let tenants_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {global_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenants_after.status(), StatusCode::OK);
        let tenants_after_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tenants_after.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            tenants_after_json[0]["issuer"],
            "http://localhost:8080/t/dev"
        );
    }

    struct StubPasskeyProvider;

    #[async_trait::async_trait]
    impl rciam_domain::ports::mfa::PasskeyProvider for StubPasskeyProvider {
        async fn start_registration(
            &self,
            _rp_id: &str,
            _rp_origin: &str,
            _user_id: UserId,
            _username: &str,
            _exclude_passkeys: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({}), serde_json::json!({})))
        }
        async fn finish_registration(
            &self,
            _rp_id: &str,
            _rp_origin: &str,
            _response: serde_json::Value,
            _state: serde_json::Value,
        ) -> Result<(String, serde_json::Value), DomainError> {
            Ok(("cred-1".into(), serde_json::json!({})))
        }
        async fn start_authentication(
            &self,
            _rp_id: &str,
            _rp_origin: &str,
            _passkeys: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((
                serde_json::json!({"challenge": "abc"}),
                serde_json::json!({"state": "ok"}),
            ))
        }
        async fn finish_authentication(
            &self,
            _rp_id: &str,
            _rp_origin: &str,
            _response: serde_json::Value,
            _state: serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct SecurityTestHarness {
        tenant: Tenant,
        other_tenant: Tenant,
        client: Client,
        user: User,
        other_user: User,
        crypto: Arc<CryptoProvider>,
        tenants_repo: Arc<InMemoryTenantRepo>,
        user_repo: Arc<InMemoryUserRepo>,
        session_repo: Arc<InMemorySessionRepo>,
        token_repo: Arc<InMemoryTokenRepo>,
        mfa_repo: Arc<InMemoryMfaRepo>,
        keys: KeyManagerService,
        admin: AdminService,
        auth: AuthService,
        mfa: MfaService,
        auth_code_handler: AuthorizationCodeGrantHandler,
        refresh_handler: RefreshTokenGrantHandler,
        device_handler: DeviceCodeGrantHandler,
        audit: Arc<CapturingAudit>,
        app: Router,
    }

    #[derive(Default)]
    struct CapturingAudit(std::sync::Mutex<Vec<rciam_domain::models::audit::AuditEventDraft>>);

    impl rciam_domain::ports::audit::AuditPublisher for CapturingAudit {
        fn publish(&self, event: rciam_domain::models::audit::AuditEventDraft) {
            self.0.lock().unwrap().push(event);
        }
    }

    async fn setup_security_harness() -> SecurityTestHarness {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let other_tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("other").unwrap(),
            display_name: "Other".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/other").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };

        let crypto = Arc::new(CryptoProvider::new());
        let client_repo = Arc::new(InMemoryClientRepo::default());
        let key_repo = Arc::new(InMemoryKeyRepo::default());
        let user_repo = Arc::new(InMemoryUserRepo::default());
        let session_repo = Arc::new(InMemorySessionRepo::default());
        let token_repo = Arc::new(InMemoryTokenRepo::default());
        let cimd = Arc::new(NoopCimdResolver);
        let fed_repo = Arc::new(InMemoryFederationRepo::default());
        let mfa_repo = Arc::new(InMemoryMfaRepo::default());
        let email_sender = Arc::new(CapturingEmailSender::default());
        let resource_repo = Arc::new(InMemoryResourceRepo::default());
        let consent_repo = Arc::new(InMemoryConsentRepo::default());
        let global_settings_repo = Arc::new(InMemoryGlobalSettingsRepo::default());
        let auth_flow_repo = Arc::new(InMemoryAuthFlowRepo::default());
        let auth_flow_session_repo = Arc::new(InMemoryAuthFlowSessionRepo::default());

        let mut grants = BTreeSet::new();
        grants.insert(GrantType::AuthorizationCode);
        grants.insert(GrantType::RefreshToken);
        grants.insert(GrantType::DeviceCode);
        grants.insert(GrantType::ClientCredentials);

        let client = Client {
            id: ClientId::parse("dev-spa").unwrap(),
            tenant_id: tenant.id,
            name: "Dev SPA".into(),
            kind: ClientKind::Public,
            auth_method: ClientAuthMethod::None,
            secret_hash: None,
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![RedirectUri::parse("http://localhost:3000/callback").unwrap()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: grants,
            allowed_scopes: ScopeSet::from_scopes([
                Scope::parse("openid").unwrap(),
                Scope::parse("profile").unwrap(),
                Scope::parse("email").unwrap(),
                Scope::parse("offline_access").unwrap(),
                Scope::parse("rciam:admin:global").unwrap(),
            ]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        client_repo.upsert(&client).await.unwrap();

        let pw_hash = crypto
            .hash_secret(&SecretString::from("password123".to_owned()))
            .await
            .unwrap();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some(pw_hash.clone()),
            attributes: serde_json::Map::new(),
            tags: std::collections::BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        user_repo.upsert(&user).await.unwrap();

        let other_user = User {
            id: UserId::new(),
            tenant_id: other_tenant.id,
            email: EmailAddress::parse("bob@other.example").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Bob".into()),
            password_hash: Some(pw_hash),
            attributes: serde_json::Map::new(),
            tags: std::collections::BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        user_repo.upsert(&other_user).await.unwrap();

        let keys = KeyManagerService::new(key_repo.clone(), crypto.clone());
        keys.ensure_active_key(tenant.id).await.unwrap();
        keys.ensure_active_key(other_tenant.id).await.unwrap();

        let hooks = HookPipeline::new(Arc::new(
            QuickJsScriptEngine::new().with_allow_localhost(true),
        ))
        .with_rest_client(Arc::new(
            HttpRestHookClient::new().with_allow_localhost(true),
        ))
        .with_token_issuer(keys.clone(), crypto.clone());

        let org_service = OrganizationService::new(
            Arc::new(InMemoryOrganizationRepo::default()),
            user_repo.clone(),
            fed_repo.clone(),
        );
        let auth_code_handler = AuthorizationCodeGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
            hooks.clone(),
        )
        .with_sessions(session_repo.clone())
        .with_organizations(org_service.clone());
        let refresh_handler = RefreshTokenGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
        )
        .with_sessions(session_repo.clone())
        .with_organizations(org_service.clone());
        let device_handler = DeviceCodeGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
        )
        .with_sessions(session_repo.clone());

        let mut registry = GrantRegistry::new();
        registry.register(Arc::new(auth_code_handler.clone()));
        registry.register(Arc::new(refresh_handler.clone()));
        registry.register(Arc::new(device_handler.clone()));

        let tokens = TokenService::new(
            client_repo.clone(),
            cimd.clone(),
            token_repo.clone(),
            crypto.clone(),
            crypto.clone(),
            registry,
        )
        .with_sessions(session_repo.clone())
        .with_keys(keys.clone())
        .with_resources(resource_repo.clone());

        let auth = AuthService::new(
            user_repo.clone(),
            session_repo.clone(),
            client_repo.clone(),
            cimd,
            token_repo.clone(),
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            hooks.clone(),
        )
        .with_consents(consent_repo.clone())
        .with_resources(resource_repo.clone())
        .with_organizations(org_service.clone());

        let device = DeviceAuthorizationService::new(
            client_repo.clone(),
            session_repo.clone(),
            token_repo.clone(),
            crypto.clone(),
        )
        .with_users(user_repo.clone())
        .with_consents(consent_repo)
        .with_resources(resource_repo.clone());

        let tenants_repo = Arc::new(InMemoryTenantRepo(RwLock::new(vec![
            tenant.clone(),
            other_tenant.clone(),
        ])));
        let base_url_repo =
            rciam_application::BaseUrlTenantRepository::new(tenants_repo.clone(), None);
        let tenant_repo_dyn: Arc<dyn TenantRepository> = Arc::new(base_url_repo.clone());
        let tenants = TenantService::new(tenant_repo_dyn.clone());

        let audit = Arc::new(CapturingAudit::default());
        let totp_adapter = Arc::new(TotpAdapter::new());
        let passkey_provider: Arc<dyn rciam_domain::ports::mfa::PasskeyProvider> =
            Arc::new(StubPasskeyProvider);
        let mfa = MfaService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            totp_adapter.clone(),
            email_sender.clone(),
            passkey_provider.clone(),
            crypto.clone(),
            crypto.clone(),
        )
        .with_clients(client_repo.clone())
        .with_tenants(tenant_repo_dyn.clone())
        .with_federation(fed_repo.clone())
        .with_audit_publisher(audit.clone());

        let oidc_fed_client = Arc::new(HttpOidcFederationClient::new().with_allow_localhost(true));
        let federation = FederationService::new(
            fed_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            oidc_fed_client.clone(),
            Arc::new(Saml2SpClient::new()),
            hooks.clone(),
        )
        .with_tokens(token_repo.clone());

        let auth_flow_engine = AuthFlowEngine::new(
            auth_flow_repo.clone(),
            auth_flow_session_repo,
            client_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            federation.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            totp_adapter,
            email_sender.clone(),
            passkey_provider,
            crypto.clone(),
            crypto.clone(),
            hooks,
        );

        let admin = AdminService::new(
            tenant_repo_dyn.clone(),
            client_repo.clone(),
            user_repo.clone(),
            key_repo,
            fed_repo,
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            Arc::new(NoopCacheInvalidator),
        )
        .with_audit_publisher(audit.clone())
        .with_tenant_service(tenants.clone())
        .with_global_settings(global_settings_repo, base_url_repo)
        .with_global_admin_tenant(tenant.slug.clone())
        .with_resources(resource_repo.clone())
        .with_session_repos(session_repo.clone(), token_repo.clone())
        .with_oidc_client(oidc_fed_client)
        .with_auth_flows(auth_flow_repo);

        let registration = RegistrationService::new(
            user_repo.clone(),
            Arc::new(InMemoryEmailVerificationRepo::default()),
            crypto.clone(),
            email_sender.clone(),
            Arc::new(rciam_adapters_outbound::HttpCaptchaVerifier::new()),
        );
        let dcr = DynamicClientRegistrationService::new(
            tenant_repo_dyn,
            client_repo,
            keys.clone(),
            crypto.clone(),
            crypto.clone(),
            Arc::new(NoopCacheInvalidator),
        )
        .with_resources(resource_repo);

        let user_store_service = UserStoreService::new(
            Arc::new(NoopUserStoreRepo),
            user_repo.clone(),
            Arc::new(NoopUserStoreProvider),
            crypto.clone(),
        );
        let recovery_service = AccountRecoveryService::new(
            user_repo.clone(),
            Arc::new(NoopPasswordResetRepo),
            Arc::new(NoopRecoveryCodeRepo),
            user_store_service.clone(),
            session_repo.clone(),
            token_repo.clone(),
            Arc::new(rciam_adapters_outbound::LoggingEmailSender::new()),
            crypto.clone(),
        );
        let email_otp = EmailOtpService::new(
            user_repo.clone(),
            mfa_repo.clone(),
            email_sender.clone(),
            Arc::new(rciam_application::InMemoryOtpRateLimitStore::new()),
            [9_u8; 32],
        );
        let webauthn = WebAuthnService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            Arc::new(rciam_adapters_outbound::WebAuthnPasskeyProvider::new()),
        );
        let self_service = SelfServiceAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            Arc::new(NoopIntentRepo),
            Arc::new(rciam_adapters_outbound::TotpAdapter::new()),
            Arc::new(rciam_adapters_outbound::WebAuthnPasskeyProvider::new()),
            email_sender.clone(),
            [9_u8; 32],
        );
        let admin_authenticators = AdminAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            Arc::new(NoopAuthenticatorRepo),
            email_sender.clone(),
            [9_u8; 32],
        );
        let app = build_router(TestState {
            tenants,
            keys: keys.clone(),
            tokens,
            auth: auth.clone(),
            mfa: mfa.clone(),
            email_otp: email_otp.clone(),
            webauthn: webauthn.clone(),
            self_service: self_service.clone(),
            organization_service: org_service.clone(),
            rbac_service: RbacService::new(Arc::new(NoopRbacRepo)),
            device,
            federation,
            auth_flow_engine,
            admin: admin.clone(),
            admin_authenticators: admin_authenticators.clone(),
            dcr,
            registration,
            user_store_service,
            recovery_service,
            webhook_service: new_test_webhook_service(),
            templates: TemplateEngine::new(None),
        });

        SecurityTestHarness {
            tenant,
            other_tenant,
            client,
            user,
            other_user,
            crypto,
            tenants_repo,
            user_repo,
            session_repo,
            token_repo,
            mfa_repo,
            keys,
            admin,
            auth,
            mfa,
            auth_code_handler,
            refresh_handler,
            device_handler,
            audit,
            app,
        }
    }

    fn base_token_ctx(
        tenant: &Tenant,
        client: &Client,
    ) -> rciam_application::grants::TokenRequestContext {
        rciam_application::grants::TokenRequestContext {
            tenant: tenant.clone(),
            client: client.clone(),
            requested_scopes: None,
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: None,
            device_code: None,
            subject_token: None,
            subject_token_type: None,
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resources: Vec::new(),
            resource_ttl_secs: None,
            resource_token_contract: None,
            assertion: None,
            dpop_jkt: None,
        }
    }

    #[tokio::test]
    async fn car04_concurrent_refresh_token_rotation_detects_replay_and_revokes_family() {
        let env = setup_security_harness().await;
        let now = Utc::now();
        let raw_rt = "refresh-token-concurrent-test";
        let family_id = Uuid::new_v4();
        let rt_record = RefreshTokenRecord {
            id: Uuid::new_v4(),
            family_id,
            parent_id: None,
            token_hash: env.crypto.sha256_hex(raw_rt),
            tenant_id: env.tenant.id,
            client_id: env.client.id.clone(),
            user_id: Some(env.user.id),
            session_id: None,
            organization_id: None,
            scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
            dpop_jkt: None,
            resources: Vec::new(),
            expires_at: now + chrono::Duration::hours(1),
            used_at: None,
            revoked_at: None,
            created_at: now,
        };
        env.token_repo.save_refresh_token(&rt_record).await.unwrap();

        let mut ctx1 = base_token_ctx(&env.tenant, &env.client);
        ctx1.refresh_token = Some(raw_rt.to_owned());
        let ctx2 = ctx1.clone();

        let (res1, res2) = tokio::join!(
            env.refresh_handler.handle(ctx1),
            env.refresh_handler.handle(ctx2)
        );

        assert!(
            res1.is_ok() ^ res2.is_ok(),
            "expected exactly one concurrent refresh to succeed: res1={res1:?}, res2={res2:?}"
        );
        let (winner, loser) = if res1.is_ok() {
            (res1.unwrap(), res2.unwrap_err())
        } else {
            (res2.unwrap(), res1.unwrap_err())
        };

        assert!(
            matches!(
                loser,
                DomainError::TokenReplayDetected {
                    family_id: fid
                } if fid == family_id
            ),
            "expected TokenReplayDetected for family {family_id}, got {loser:?}"
        );

        // Entire token family — including the newly rotated refresh token — must now be revoked.
        let rotated_raw = winner.refresh_token.unwrap();
        let rotated_hash = env.crypto.sha256_hex(&rotated_raw);
        let rotated_record = env
            .token_repo
            .find_refresh_token_by_hash(env.tenant.id, &rotated_hash)
            .await
            .unwrap()
            .unwrap();
        assert!(rotated_record.revoked_at.is_some());

        let token_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={rotated_raw}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn car05_approved_device_code_is_single_use_and_checks_user_status() {
        let env = setup_security_harness().await;
        let now = Utc::now();
        let raw_dc = "device-code-single-use-test";
        let dc_record = DeviceCodeRecord {
            id: Uuid::new_v4(),
            device_code_hash: env.crypto.sha256_hex(raw_dc),
            user_code: "BCDF-GHJK".into(),
            tenant_id: env.tenant.id,
            client_id: env.client.id.clone(),
            scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
            resources: Vec::new(),
            status: DeviceCodeStatus::Approved,
            user_id: Some(env.user.id),
            session_id: None,
            expires_at: now + chrono::Duration::minutes(10),
            last_polled_at: None,
            consumed_at: None,
            interval_secs: 5,
            created_at: now,
        };
        env.token_repo.save_device_code(&dc_record).await.unwrap();

        let mut ctx1 = base_token_ctx(&env.tenant, &env.client);
        ctx1.device_code = Some(raw_dc.to_owned());
        let ctx2 = ctx1.clone();

        let (res1, res2) = tokio::join!(
            env.device_handler.handle(ctx1.clone()),
            env.device_handler.handle(ctx2)
        );
        assert!(
            res1.is_ok() ^ res2.is_ok(),
            "expected exactly one device_code redemption to succeed: res1={res1:?}, res2={res2:?}"
        );
        let loser = if res1.is_ok() {
            res2.unwrap_err()
        } else {
            res1.unwrap_err()
        };
        assert!(matches!(
            loser,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::InvalidGrant,
                ..
            }
        ));

        // Sequential replay via HTTP /oauth/token must also fail with invalid_grant.
        let token_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=dev-spa&device_code={raw_dc}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::BAD_REQUEST);
        let body_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(token_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body_json["error"], "invalid_grant");

        // Unverified email user cannot redeem an approved device code.
        let mut unverified_user = env.user.clone();
        unverified_user.id = UserId::new();
        unverified_user.email = EmailAddress::parse("unverified@example.com").unwrap();
        unverified_user.email_verified = false;
        env.user_repo.upsert(&unverified_user).await.unwrap();

        let raw_dc_unverified = "device-code-unverified-user";
        env.token_repo
            .save_device_code(&DeviceCodeRecord {
                id: Uuid::new_v4(),
                device_code_hash: env.crypto.sha256_hex(raw_dc_unverified),
                user_code: "LMNP-QRST".into(),
                tenant_id: env.tenant.id,
                client_id: env.client.id.clone(),
                scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                resources: Vec::new(),
                status: DeviceCodeStatus::Approved,
                user_id: Some(unverified_user.id),
                session_id: None,
                expires_at: now + chrono::Duration::minutes(10),
                last_polled_at: None,
                consumed_at: None,
                interval_secs: 5,
                created_at: now,
            })
            .await
            .unwrap();

        let mut unverified_ctx = base_token_ctx(&env.tenant, &env.client);
        unverified_ctx.device_code = Some(raw_dc_unverified.to_owned());
        let err = env.device_handler.handle(unverified_ctx).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn sec01_cross_tenant_group_assignments_are_rejected() {
        let env = setup_security_harness().await;
        let tenant_ctx = rciam_domain::models::security::RequestContext::new(
            env.tenant.clone(),
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "sec01-admin-a",
                "iss": env.tenant.issuer.as_str(),
                "tenant_id": env.tenant.id.as_uuid().to_string(),
                "tenant_slug": env.tenant.slug.as_str(),
                "scope": "rciam:admin"
            })),
        );
        let other_ctx = rciam_domain::models::security::RequestContext::new(
            env.other_tenant.clone(),
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "sec01-admin-b",
                "iss": env.other_tenant.issuer.as_str(),
                "tenant_id": env.other_tenant.id.as_uuid().to_string(),
                "tenant_slug": env.other_tenant.slug.as_str(),
                "scope": "rciam:admin"
            })),
        );
        let group_a = env
            .admin
            .upsert_group(&tenant_ctx, "engineering".into(), None)
            .await
            .unwrap();
        let group_b = env
            .admin
            .upsert_group(&other_ctx, "other-eng".into(), None)
            .await
            .unwrap();

        // Cross-tenant group on set_user_groups.
        let err = env
            .admin
            .set_user_groups(&tenant_ctx, env.user.id, &[group_b.id])
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // Cross-tenant user on set_user_groups.
        let err = env
            .admin
            .set_user_groups(&tenant_ctx, env.other_user.id, &[group_a.id])
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // Cross-tenant member user on set_group_members.
        let err = env
            .admin
            .set_group_members(&tenant_ctx, group_a.id, &[env.other_user.id])
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // Cross-tenant group on set_group_members.
        let err = env
            .admin
            .set_group_members(&tenant_ctx, group_b.id, &[env.user.id])
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        // Same-tenant assignments succeed.
        env.admin
            .set_user_groups(&tenant_ctx, env.user.id, &[group_a.id])
            .await
            .unwrap();
        env.admin
            .set_group_members(&tenant_ctx, group_a.id, &[env.user.id])
            .await
            .unwrap();
        let groups = env
            .user_repo
            .list_groups_for_user(env.tenant.id, env.user.id)
            .await
            .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].id, group_a.id);
    }

    #[tokio::test]
    async fn sec05_disabled_issuing_tenant_rejected_at_authorize_with_dpop() {
        let env = setup_security_harness().await;
        // Disable other_tenant and mint a token signed by other_tenant's active key.
        {
            let mut guard = env.tenants_repo.0.write().await;
            let other = guard
                .iter_mut()
                .find(|t| t.id == env.other_tenant.id)
                .unwrap();
            other.enabled = false;
        }
        let mut disabled_other = env.other_tenant.clone();
        disabled_other.enabled = false;
        let signing_key = env
            .keys
            .ensure_active_key_for_tenant(&disabled_other)
            .await
            .unwrap();
        let now_ts = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": disabled_other.issuer.as_str(),
            "sub": env.other_user.id.as_uuid().to_string(),
            "aud": disabled_other.issuer.as_str(),
            "iat": now_ts,
            "exp": now_ts + 300,
            "scope": "rciam:admin:global",
        });
        let jwt = env.crypto.sign_jwt(&signing_key, &claims).await.unwrap();

        let err = env
            .admin
            .authorize_with_dpop(
                &env.tenant,
                "Bearer",
                &jwt,
                None,
                "GET",
                "http://localhost:8080/t/dev/admin/tenants",
                &rciam_domain::models::security::GLOBAL_ADMIN_POLICY,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::TenantDisabled));

        let res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sec05_disabling_user_revokes_sessions_refresh_tokens_and_blocks_all_endpoints() {
        let env = setup_security_harness().await;
        let now = Utc::now();

        // Create an active session and refresh token for Alice before disabling her.
        let session =
            rciam_application::session::new_session(&env.tenant, env.user.id, vec!["pwd".into()]);
        env.session_repo.create(&session).await.unwrap();

        let raw_rt = "alice-active-rt";
        env.token_repo
            .save_refresh_token(&RefreshTokenRecord {
                id: Uuid::new_v4(),
                family_id: Uuid::new_v4(),
                parent_id: None,
                token_hash: env.crypto.sha256_hex(raw_rt),
                tenant_id: env.tenant.id,
                client_id: env.client.id.clone(),
                user_id: Some(env.user.id),
                session_id: Some(session.id),
                organization_id: None,
                scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                dpop_jkt: None,
                resources: Vec::new(),
                expires_at: now + chrono::Duration::hours(1),
                used_at: None,
                revoked_at: None,
                created_at: now,
            })
            .await
            .unwrap();

        // Disable Alice via AdminService::update_user -> must revoke sessions and RT families.
        let admin_ctx = rciam_domain::models::security::RequestContext::new(
            env.tenant.clone(),
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "sec05-admin",
                "iss": env.tenant.issuer.as_str(),
                "tenant_id": env.tenant.id.as_uuid().to_string(),
                "tenant_slug": env.tenant.slug.as_str(),
                "scope": "rciam:admin"
            })),
        );
        let updated = env
            .admin
            .update_user(
                &admin_ctx,
                env.user.id,
                None,
                None,
                None,
                None,
                Some(false),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(!updated.enabled);
        assert!(
            env.session_repo
                .find_active(env.tenant.id, session.id)
                .await
                .unwrap()
                .is_none()
        );
        let rt_rec = env
            .token_repo
            .find_refresh_token_by_hash(env.tenant.id, &env.crypto.sha256_hex(raw_rt))
            .await
            .unwrap()
            .unwrap();
        assert!(rt_rec.revoked_at.is_some());

        // Even if fresh unrevoked artifacts exist for a disabled user, every endpoint rejects them.
        let fresh_session =
            rciam_application::session::new_session(&env.tenant, env.user.id, vec!["pwd".into()]);
        env.session_repo.create(&fresh_session).await.unwrap();

        // 1. AuthorizationCodeGrantHandler
        let raw_code = "disabled-user-auth-code";
        let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let pkce_challenge = rciam_domain::values::oauth::PkceChallenge::parse(
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes())),
        )
        .unwrap();
        env.token_repo
            .save_auth_code(&AuthorizationCode {
                code_hash: env.crypto.sha256_hex(raw_code),
                tenant_id: env.tenant.id,
                client_id: env.client.id.clone(),
                user_id: Some(env.user.id),
                session_id: Some(fresh_session.id),
                organization_id: None,
                redirect_uri: RedirectUri::parse("http://localhost:3000/callback").unwrap(),
                scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                code_challenge: Some(pkce_challenge),
                nonce: None,
                dpop_jkt: None,
                resources: Vec::new(),
                expires_at: now + chrono::Duration::minutes(5),
                consumed_at: None,
                created_at: now,
            })
            .await
            .unwrap();
        let mut code_ctx = base_token_ctx(&env.tenant, &env.client);
        code_ctx.code = Some(raw_code.to_owned());
        code_ctx.redirect_uri = Some(RedirectUri::parse("http://localhost:3000/callback").unwrap());
        code_ctx.code_verifier =
            Some(rciam_domain::values::oauth::CodeVerifier::parse(pkce_verifier).unwrap());
        let err = env.auth_code_handler.handle(code_ctx).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ref description,
            } if description.contains("disabled")
        ));

        // 2. RefreshTokenGrantHandler
        let fresh_raw_rt = "disabled-user-fresh-rt";
        env.token_repo
            .save_refresh_token(&RefreshTokenRecord {
                id: Uuid::new_v4(),
                family_id: Uuid::new_v4(),
                parent_id: None,
                token_hash: env.crypto.sha256_hex(fresh_raw_rt),
                tenant_id: env.tenant.id,
                client_id: env.client.id.clone(),
                user_id: Some(env.user.id),
                session_id: Some(fresh_session.id),
                organization_id: None,
                scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                dpop_jkt: None,
                resources: Vec::new(),
                expires_at: now + chrono::Duration::hours(1),
                used_at: None,
                revoked_at: None,
                created_at: now,
            })
            .await
            .unwrap();
        let mut rt_ctx = base_token_ctx(&env.tenant, &env.client);
        rt_ctx.refresh_token = Some(fresh_raw_rt.to_owned());
        let err = env.refresh_handler.handle(rt_ctx).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // 3. DeviceCodeGrantHandler
        let fresh_raw_dc = "disabled-user-fresh-dc";
        env.token_repo
            .save_device_code(&DeviceCodeRecord {
                id: Uuid::new_v4(),
                device_code_hash: env.crypto.sha256_hex(fresh_raw_dc),
                user_code: "VWXZ-BCDF".into(),
                tenant_id: env.tenant.id,
                client_id: env.client.id.clone(),
                scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                resources: Vec::new(),
                status: DeviceCodeStatus::Approved,
                user_id: Some(env.user.id),
                session_id: Some(fresh_session.id),
                expires_at: now + chrono::Duration::minutes(10),
                last_polled_at: None,
                consumed_at: None,
                interval_secs: 5,
                created_at: now,
            })
            .await
            .unwrap();
        let mut dc_ctx = base_token_ctx(&env.tenant, &env.client);
        dc_ctx.device_code = Some(fresh_raw_dc.to_owned());
        let err = env.device_handler.handle(dc_ctx).await.unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // 4. AuthService::authorize
        let err = env
            .auth
            .authorize(
                &env.tenant,
                fresh_session.id,
                rciam_application::AuthorizeInput {
                    client_id: env.client.id.clone(),
                    redirect_uri: RedirectUri::parse("http://localhost:3000/callback").unwrap(),
                    scope: ScopeSet::from_scopes([Scope::parse("openid").unwrap()]),
                    state: Some("s1".into()),
                    nonce: None,
                    code_challenge: None,
                    dpop_jkt: None,
                    resources: Vec::new(),
                    request_uri: None,
                    max_age: None,
                    organization: None,
                    organization_id: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // 5. AuthService::userinfo_with_dpop and HTTP /oauth/userinfo
        let signing_key = env
            .keys
            .ensure_active_key_for_tenant(&env.tenant)
            .await
            .unwrap();
        let now_ts = now.timestamp();
        let userinfo_claims = serde_json::json!({
            "iss": env.tenant.issuer.as_str(),
            "sub": env.user.id.as_uuid().to_string(),
            "aud": env.tenant.issuer.as_str(),
            "iat": now_ts,
            "exp": now_ts + 300,
            "scope": "openid profile email",
        });
        let access_jwt = env
            .crypto
            .sign_jwt(&signing_key, &userinfo_claims)
            .await
            .unwrap();
        let err = env
            .auth
            .userinfo_with_dpop(
                &env.tenant,
                "Bearer",
                &access_jwt,
                None,
                "GET",
                "http://localhost:8080/t/dev/oauth/userinfo",
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));
        let ui_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/userinfo")
                    .header(AUTHORIZATION, format!("Bearer {access_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_res.status(), StatusCode::UNAUTHORIZED);
        assert!(ui_res.headers().get(WWW_AUTHENTICATE).is_some());

        // 6. MfaService::complete_mfa_challenge
        let pending_id = Uuid::new_v4();
        let otp_code = "123456";
        env.mfa_repo
            .save_pending_mfa(&MfaPendingSession {
                id: pending_id,
                tenant_id: env.tenant.id,
                user_id: env.user.id,
                methods: vec![rciam_domain::models::mfa::MfaMethod::EmailOtp],
                expires_at: now + chrono::Duration::minutes(5),
                created_at: now,
            })
            .await
            .unwrap();
        env.mfa_repo
            .save_email_otp(&EmailOtpChallenge {
                id: Uuid::new_v4(),
                tenant_id: env.tenant.id,
                user_id: env.user.id,
                purpose: rciam_domain::models::mfa::EmailOtpPurpose::LoginOtp,
                destination_email: Some(env.user.email.as_str().to_ascii_lowercase()),
                login_tx_id: None,
                code_hash: env.crypto.sha256_hex(otp_code),
                attempt_count: 0,
                max_attempts: 5,
                invalidated_at: None,
                expires_at: now + chrono::Duration::minutes(5),
                consumed_at: None,
                created_at: now,
            })
            .await
            .unwrap();
        let err = env
            .mfa
            .complete_mfa_challenge(
                &env.tenant,
                pending_id,
                rciam_domain::models::mfa::MfaMethod::EmailOtp,
                otp_code,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // 7. MfaService::start_passkey_login_for_client and finish_passkey_login
        env.mfa_repo
            .save_passkey(&PasskeyCredential {
                id: Uuid::new_v4(),
                tenant_id: env.tenant.id,
                user_id: env.user.id,
                credential_id: "cred-alice".into(),
                label: "Alice key".into(),
                passkey_json: serde_json::json!({"id": "cred-alice"}),
                created_at: now,
            })
            .await
            .unwrap();
        let err = env
            .mfa
            .start_passkey_login_for_client(
                env.tenant.id,
                &env.user.email,
                Some(&env.client.id),
                "localhost",
                "http://localhost:8080",
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        let ceremony_id = Uuid::new_v4();
        env.mfa_repo
            .save_ceremony(&WebAuthnCeremonyState {
                id: ceremony_id,
                tenant_id: env.tenant.id,
                user_id: Some(env.user.id),
                kind: "auth".into(),
                state_json: serde_json::json!({"state": "ok"}),
                expires_at: now + chrono::Duration::minutes(5),
                created_at: now,
            })
            .await
            .unwrap();
        let err = env
            .mfa
            .finish_passkey_login(
                &env.tenant,
                ceremony_id,
                "localhost",
                "http://localhost:8080",
                serde_json::json!({}),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // Unverified email user is also rejected by passkey login start and finish.
        let mut unverified = env.user.clone();
        unverified.id = UserId::new();
        unverified.email = EmailAddress::parse("unverified-passkey@example.com").unwrap();
        unverified.enabled = true;
        unverified.email_verified = false;
        env.user_repo.upsert(&unverified).await.unwrap();
        env.mfa_repo
            .save_passkey(&PasskeyCredential {
                id: Uuid::new_v4(),
                tenant_id: env.tenant.id,
                user_id: unverified.id,
                credential_id: "cred-unverified".into(),
                label: "Unverified key".into(),
                passkey_json: serde_json::json!({"id": "cred-unverified"}),
                created_at: now,
            })
            .await
            .unwrap();
        let err = env
            .mfa
            .start_passkey_login_for_client(
                env.tenant.id,
                &unverified.email,
                Some(&env.client.id),
                "localhost",
                "http://localhost:8080",
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        let unverified_ceremony_id = Uuid::new_v4();
        env.mfa_repo
            .save_ceremony(&WebAuthnCeremonyState {
                id: unverified_ceremony_id,
                tenant_id: env.tenant.id,
                user_id: Some(unverified.id),
                kind: "auth".into(),
                state_json: serde_json::json!({"state": "ok"}),
                expires_at: now + chrono::Duration::minutes(5),
                created_at: now,
            })
            .await
            .unwrap();
        let err = env
            .mfa
            .finish_passkey_login(
                &env.tenant,
                unverified_ceremony_id,
                "localhost",
                "http://localhost:8080",
                serde_json::json!({}),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: rciam_domain::error::OAuthErrorCode::AccessDenied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn non_control_plane_tenant_cannot_mint_accepted_global_admin_token() {
        let (app, _dev_tenant, crypto, client_repo) = setup_app().await;

        let dev_global_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(
                        AUTHORIZATION,
                        format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret")),
                    )
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_global_res.status(), StatusCode::OK);
        let dev_global_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dev_global_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let dev_global_token = dev_global_json["access_token"].as_str().unwrap();

        let create_other = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {dev_global_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "other",
                            "display_name": "Other Tenant",
                            "issuer": "http://localhost:8080/t/other",
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_other.status(), StatusCode::CREATED);
        let other_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_other.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let other_tenant_id =
            TenantId::from_uuid(Uuid::parse_str(other_json["id"].as_str().unwrap()).unwrap());

        // Seed a client directly in the non-control-plane tenant with rciam:admin:global
        // to test defense-in-depth at AdminService::authorize_with_dpop.
        let now = Utc::now();
        let secret_hash = crypto
            .hash_secret(&SecretString::from("other-secret".to_owned()))
            .await
            .unwrap();
        let rogue_client = Client {
            id: ClientId::parse("other-rogue").unwrap(),
            tenant_id: other_tenant_id,
            name: "Other Rogue Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(secret_hash),
            jwks: None,
            jwks_uri: None,
            redirect_uris: vec![],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::from([GrantType::ClientCredentials]),
            allowed_scopes: ScopeSet::from_scopes([
                Scope::parse("rciam:admin").unwrap(),
                Scope::parse("rciam:admin:global").unwrap(),
            ]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: rciam_domain::models::client::ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        };
        client_repo.upsert(&rogue_client).await.unwrap();

        let other_global_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/other/oauth/token")
                    .header(
                        AUTHORIZATION,
                        format!("Basic {}", STANDARD.encode("other-rogue:other-secret")),
                    )
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_global_res.status(), StatusCode::OK);
        let other_global_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(other_global_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let other_global_token = other_global_json["access_token"].as_str().unwrap();

        // A token claiming rciam:admin:global issued by a non-control-plane tenant
        // must be rejected on both global and tenant-scoped admin routes.
        for uri in [
            "/t/other/admin/tenants",
            "/t/dev/admin/tenants",
            "/t/dev/admin/clients",
            "/t/other/admin/clients",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(AUTHORIZATION, format!("Bearer {other_global_token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for non-control-plane global token on {uri}"
            );
        }

        // A regular tenant-scoped rciam:admin token from `other` still works on `other`.
        let other_admin_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/other/oauth/token")
                    .header(
                        AUTHORIZATION,
                        format!("Basic {}", STANDARD.encode("other-rogue:other-secret")),
                    )
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_admin_res.status(), StatusCode::OK);
        let other_admin_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(other_admin_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let other_admin_token = other_admin_json["access_token"].as_str().unwrap();

        let other_clients_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/other/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {other_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_clients_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_service_enforces_caller_scope_dominance_for_clients_and_settings() {
        let (app, _dev_tenant, _crypto, _client_repo) = setup_app().await;

        let issue_token = |scope: &str| {
            let app = app.clone();
            let scope = scope.to_owned();
            async move {
                let res = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/t/dev/oauth/token")
                            .header(
                                AUTHORIZATION,
                                format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret")),
                            )
                            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(format!(
                                "grant_type=client_credentials&scope={scope}"
                            )))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                let json: serde_json::Value = serde_json::from_slice(
                    &axum::body::to_bytes(res.into_body(), 16_384).await.unwrap(),
                )
                .unwrap();
                json["access_token"].as_str().unwrap().to_owned()
            }
        };

        let tenant_admin_token = issue_token("rciam:admin").await;
        let global_admin_token = issue_token("rciam:admin:global").await;

        // Create a non-control-plane tenant `other`.
        let create_other = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, format!("Bearer {global_admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "other",
                            "display_name": "Other Tenant",
                            "issuer": "http://localhost:8080/t/other",
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_other.status(), StatusCode::CREATED);

        let global_client_body = serde_json::json!({
            "id": "escalated-client",
            "name": "Escalated Client",
            "kind": "confidential",
            "auth_method": "client_secret_basic",
            "secret": "top-secret-123",
            "allowed_grants": ["client_credentials"],
            "allowed_scopes": "rciam:admin:global",
            "enabled": true
        })
        .to_string();

        // 1. Tenant-scoped admin cannot assign rciam:admin:global even in the control-plane tenant.
        let non_global_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {tenant_admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(global_client_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_global_res.status(), StatusCode::FORBIDDEN);

        // 2. Global admin cannot assign rciam:admin:global to a client in a non-control-plane tenant.
        let non_cp_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/other/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {global_admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(global_client_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_cp_res.status(), StatusCode::FORBIDDEN);

        // 3. Global admin CAN assign rciam:admin:global to a client in the control-plane tenant.
        let cp_ok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {global_admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(global_client_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cp_ok_res.status(), StatusCode::CREATED);

        // 4. Non-global admin cannot remove rciam:admin:global from dcr, token_exchange, or cimd blocked_scopes.
        let get_settings_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {tenant_admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_settings_res.status(), StatusCode::OK);
        let settings_summary: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_settings_res.into_body(), 32_768)
                .await
                .unwrap(),
        )
        .unwrap();
        let base_settings = settings_summary["settings"].clone();

        for policy_key in ["dcr", "token_exchange", "cimd"] {
            let mut tampered = base_settings.clone();
            tampered[policy_key]["blocked_scopes"] = serde_json::json!(["rciam:admin"]);
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri("/t/dev/admin/tenant/settings")
                        .header(AUTHORIZATION, format!("Bearer {tenant_admin_token}"))
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(tampered.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "non-global caller must not remove rciam:admin:global from {policy_key}.blocked_scopes"
            );
        }

        // Updating settings while keeping rciam:admin:global blocked succeeds for a tenant admin.
        let mut valid_settings = base_settings;
        valid_settings["access_token_ttl_secs"] = serde_json::json!(600);
        let valid_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, format!("Bearer {tenant_admin_token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(valid_settings.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(valid_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn car06_settings_redaction_export_and_secret_preservation_over_http() {
        let (app, _dev_tenant, _crypto, _client_repo) = setup_app().await;

        let token_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(
                        AUTHORIZATION,
                        format!("Basic {}", STANDARD.encode("dev-confidential:dev-secret")),
                    )
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=rciam:admin rciam:admin:global",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_res.status(), StatusCode::OK);
        let token_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(token_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let bearer = format!("Bearer {}", token_json["access_token"].as_str().unwrap());

        // 1. Seed secrets via PUT /t/dev/admin/tenant/settings.
        let put_body = serde_json::json!({
            "access_token_ttl_secs": 900,
            "id_token_ttl_secs": 900,
            "refresh_token_ttl_secs": 2592000,
            "require_pkce_for_public_clients": true,
            "allowed_grants": ["authorization_code", "client_credentials", "refresh_token"],
            "external_apis": [
                {
                    "name": "crm-basic",
                    "base_url": "https://crm.example.com",
                    "timeout_ms": 2000,
                    "auth": {
                        "type": "basic",
                        "username": "crm-svc",
                        "password": "super-secret-basic-pw"
                    }
                },
                {
                    "name": "risk-apikey",
                    "base_url": "https://risk.example.com",
                    "timeout_ms": 2000,
                    "auth": {
                        "type": "api_key",
                        "header_name": "X-Risk-Key",
                        "prefix": "Token",
                        "api_key": "super-secret-api-key"
                    }
                }
            ],
            "self_registration": {
                "enabled": true,
                "captcha": {
                    "enabled": true,
                    "provider": "turnstile",
                    "site_key": "site-pub-key",
                    "secret_key": "super-secret-captcha-key"
                }
            }
        });

        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(put_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);
        let put_raw = String::from_utf8(
            axum::body::to_bytes(put_res.into_body(), 65_536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        for secret in [
            "super-secret-basic-pw",
            "super-secret-api-key",
            "super-secret-captcha-key",
        ] {
            assert!(
                !put_raw.contains(secret),
                "PUT response leaked secret {secret}"
            );
        }
        let put_json: serde_json::Value = serde_json::from_str(&put_raw).unwrap();
        assert_eq!(put_json["external_apis"][0]["auth"]["password"], "");
        assert_eq!(
            put_json["external_apis"][0]["auth"]["password_configured"],
            true
        );
        assert_eq!(put_json["external_apis"][1]["auth"]["api_key"], "");
        assert_eq!(
            put_json["external_apis"][1]["auth"]["api_key_configured"],
            true
        );
        assert!(put_json["self_registration"]["captcha"]["secret_key"].is_null());
        assert_eq!(
            put_json["self_registration"]["captcha"]["secret_key_configured"],
            true
        );

        // 2. GET /t/dev/admin/tenant/settings, GET /t/dev/admin/tenants, and GET /t/dev/admin/config/export
        // must all strip plaintext secrets and report `*_configured: true`.
        for uri in [
            "/t/dev/admin/tenant/settings",
            "/t/dev/admin/tenants",
            "/t/dev/admin/config/export?tenant=dev",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(AUTHORIZATION, &bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "GET {uri} failed");
            let body_str = String::from_utf8(
                axum::body::to_bytes(res.into_body(), 65_536)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            for secret in [
                "super-secret-basic-pw",
                "super-secret-api-key",
                "super-secret-captcha-key",
            ] {
                assert!(
                    !body_str.contains(secret),
                    "GET {uri} leaked plaintext secret {secret}"
                );
            }
            assert!(
                body_str.contains("\"password_configured\": true")
                    || body_str.contains("\"password_configured\":true"),
                "GET {uri} missing password_configured=true"
            );
            assert!(
                body_str.contains("\"api_key_configured\": true")
                    || body_str.contains("\"api_key_configured\":true"),
                "GET {uri} missing api_key_configured=true"
            );
            assert!(
                body_str.contains("\"secret_key_configured\": true")
                    || body_str.contains("\"secret_key_configured\":true"),
                "GET {uri} missing secret_key_configured=true"
            );
        }

        // 3. Re-submit redacted payload with omitted/empty secrets -> stored secrets must be preserved.
        let mut update_omitted = put_json;
        update_omitted["access_token_ttl_secs"] = serde_json::json!(600);
        update_omitted["external_apis"][0]["auth"]
            .as_object_mut()
            .unwrap()
            .remove("password");
        update_omitted["external_apis"][1]["auth"]["api_key"] = serde_json::json!("");
        update_omitted["self_registration"]["captcha"]
            .as_object_mut()
            .unwrap()
            .remove("secret_key");

        let preserve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/tenant/settings")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(update_omitted.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preserve_res.status(), StatusCode::OK);
        let preserved_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(preserve_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(preserved_json["access_token_ttl_secs"], 600);
        assert_eq!(
            preserved_json["external_apis"][0]["auth"]["password_configured"],
            true
        );
        assert_eq!(
            preserved_json["external_apis"][1]["auth"]["api_key_configured"],
            true
        );
        assert_eq!(
            preserved_json["self_registration"]["captcha"]["secret_key_configured"],
            true
        );
    }

    #[tokio::test]
    async fn sec08_cookies_set_secure_attribute_for_https_issuer_and_omit_for_http() {
        let env = setup_security_harness().await;

        // Add an HTTPS tenant with a user alongside the HTTP `dev` tenant.
        let now = Utc::now();
        let https_tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("secure-t").unwrap(),
            display_name: "Secure Tenant".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/secure-t").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        env.tenants_repo.0.write().await.push(https_tenant.clone());
        env.keys.ensure_active_key(https_tenant.id).await.unwrap();
        let pw_hash = env
            .crypto
            .hash_secret(&SecretString::from("password123".to_owned()))
            .await
            .unwrap();
        env.user_repo
            .upsert(&User {
                id: UserId::new(),
                tenant_id: https_tenant.id,
                email: EmailAddress::parse("alice@example.com").unwrap(),
                email_verified: true,
                username: None,
                user_store_id: None,
                external_id: None,
                display_name: Some("Alice".into()),
                password_hash: Some(pw_hash),
                attributes: serde_json::Map::new(),
                tags: std::collections::BTreeMap::new(),
                enabled: true,
                failed_login_attempts: 0,
                last_failed_login_at: None,
                locked_until: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();

        for (slug, expect_secure) in [("secure-t", true), ("dev", false)] {
            // 1. GET /auth/login sets rciam_flow_sid.
            let page_res = env
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/t/{slug}/auth/login"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(page_res.status(), StatusCode::OK);
            let flow_cookies: Vec<String> = page_res
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect();
            assert!(
                flow_cookies
                    .iter()
                    .any(|c| c.starts_with("rciam_flow_sid=")),
                "missing rciam_flow_sid for {slug}"
            );
            for c in &flow_cookies {
                assert_eq!(
                    c.contains("Secure"),
                    expect_secure,
                    "unexpected Secure flag on {slug} login page cookie: {c}"
                );
            }

            // 2. POST /auth/login sets rciam_sid.
            let login_res = env
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/t/{slug}/auth/login"))
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            r#"{"email":"alice@example.com","password":"password123"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login_res.status(), StatusCode::OK);
            let sid_cookies: Vec<String> = login_res
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect();
            assert!(
                sid_cookies.iter().any(|c| c.starts_with("rciam_sid=")),
                "missing rciam_sid for {slug}"
            );
            for c in &sid_cookies {
                assert_eq!(
                    c.contains("Secure"),
                    expect_secure,
                    "unexpected Secure flag on {slug} login cookie: {c}"
                );
            }

            // 3. POST /auth/logout with the active session cookie clears rciam_sid with matching Secure attribute.
            let sid_val = extract_cookie_value(login_res.headers(), "rciam_sid").unwrap();
            let logout_res = env
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/t/{slug}/auth/logout"))
                        .header(COOKIE, format!("rciam_sid={sid_val}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(logout_res.status(), StatusCode::NO_CONTENT);
            let logout_cookies: Vec<String> = logout_res
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect();
            assert!(
                logout_cookies.iter().any(|c| c.starts_with("rciam_sid=")),
                "missing rciam_sid removal cookie for {slug}: {logout_cookies:?}"
            );
            for c in &logout_cookies {
                assert_eq!(
                    c.contains("Secure"),
                    expect_secure,
                    "unexpected Secure flag on {slug} logout cookie: {c}"
                );
            }
        }
    }

    #[tokio::test]
    async fn sec08_admin_mutations_record_real_caller_subject_in_audit_events() {
        use rciam_domain::models::audit::{ActorRef, AuditEventType};

        let env = setup_security_harness().await;
        let now = Utc::now().timestamp();
        let active_key = env.keys.ensure_active_key(env.tenant.id).await.unwrap();
        let caller_sub = "ops-admin-42";
        let admin_jwt = env
            .crypto
            .sign_jwt(
                &active_key,
                &serde_json::json!({
                    "iss": env.tenant.issuer.as_str(),
                    "sub": caller_sub,
                    "aud": env.tenant.issuer.as_str(),
                    "tenant_id": env.tenant.id.as_uuid().to_string(),
                    "tenant_slug": env.tenant.slug.as_str(),
                    "scope": "rciam:admin rciam:admin:global",
                    "iat": now,
                    "exp": now + 600
                }),
            )
            .await
            .unwrap();
        let bearer = format!("Bearer {admin_jwt}");

        // 1. Create user
        let create_user = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/users")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"newbie@example.com","display_name":"Newbie","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_user.status(), StatusCode::CREATED);
        let user_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_user.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let new_uid = user_json["id"].as_str().unwrap();

        // 2. Update user & tags
        let update_user = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/users/{new_uid}"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"display_name":"Updated Newbie"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_user.status(), StatusCode::OK);

        let set_tags = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/users/{new_uid}/tags"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"tags":{"team":["sec"]}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(set_tags.status(), StatusCode::NO_CONTENT);

        // 3. Create group, set user groups, set group members
        let create_group = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/groups")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"security-ops"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_group.status(), StatusCode::CREATED);
        let group_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_group.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let gid = group_json["id"].as_str().unwrap();

        let set_ug = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/users/{new_uid}/groups"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"group_ids":["{gid}"]}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(set_ug.status(), StatusCode::NO_CONTENT);

        let set_gm = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/groups/{gid}/members"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"user_ids":["{new_uid}"]}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(set_gm.status(), StatusCode::NO_CONTENT);

        // 4. Keys generate & rotate
        let gen_key = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/generate")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gen_key.status(), StatusCode::CREATED);

        let rot_key = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/keys/rotate")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_key.status(), StatusCode::OK);

        // 5. Update hooks, create tenant, upsert global scope
        let hooks_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/hooks")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hooks_res.status(), StatusCode::OK);

        let tenant_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/tenants")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"slug":"audited","display_name":"Audited","issuer":"https://auth.example.com/t/audited","enabled":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenant_res.status(), StatusCode::CREATED);

        let scope_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/scopes/global")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"name":"audit:test","description":"Audit test scope"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scope_res.status(), StatusCode::CREATED);

        // 6. Session extend and revoke
        let session =
            rciam_application::session::new_session(&env.tenant, env.user.id, vec!["pwd".into()]);
        env.session_repo.create(&session).await.unwrap();
        let extend_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/t/dev/admin/sessions/{}/extend",
                        session.id.as_uuid()
                    ))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"extend_by_secs":3600}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(extend_res.status(), StatusCode::OK);

        let revoke_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/t/dev/admin/sessions/{}", session.id.as_uuid()))
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoke_res.status(), StatusCode::NO_CONTENT);

        // 7. Auth flow create/update/delete
        let flow_body = serde_json::json!({
            "slug": "audited-flow",
            "display_name": "Audited Flow",
            "root": {
                "type": "authenticator",
                "id": "pwd",
                "kind": "password"
            }
        });
        let create_flow = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/auth-flows")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(flow_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_flow.status(), StatusCode::CREATED);

        let update_flow = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/auth-flows/audited-flow")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(flow_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_flow.status(), StatusCode::OK);

        let delete_flow = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/auth-flows/audited-flow")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_flow.status(), StatusCode::NO_CONTENT);

        // Assert every emitted admin audit event carries the real caller subject (never `"admin"`).
        let events = env.audit.0.lock().unwrap();
        assert!(
            events.len() >= 15,
            "expected at least 15 audit events, got {}",
            events.len()
        );
        let expected_actor = Some(ActorRef::admin(caller_sub));
        for event in events.iter() {
            assert_eq!(
                event.actor, expected_actor,
                "audit event {:?} recorded wrong actor {:?}",
                event.event_type, event.actor
            );
            assert_ne!(
                event.actor.as_ref().map(|a| a.actor_id.as_str()),
                Some("admin"),
                "audit event {:?} must not hardcode 'admin'",
                event.event_type
            );
        }
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::UserCreated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::GroupCreated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::KeyGenerated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::KeyRotated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::HooksUpdated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::TenantCreated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::GlobalScopeUpserted)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::SessionExtended)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::SessionRevoked)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::AuthFlowConfigCreated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::AuthFlowConfigUpdated)
        );
        assert!(
            events
                .iter()
                .any(|e| e.event_type == AuditEventType::AuthFlowConfigDeleted)
        );
    }

    #[tokio::test]
    async fn rapidoc_pins_version_and_sets_csp_and_x_frame_options() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/rapidoc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src https://unpkg.com/rapidoc@9.3.8/dist/rapidoc-min.js"));
        assert_eq!(
            res.headers()
                .get("x-frame-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
        let html = String::from_utf8(
            axum::body::to_bytes(res.into_body(), 32_768)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("https://unpkg.com/rapidoc@9.3.8/dist/rapidoc-min.js"));
        assert!(html.contains("crossorigin=\"anonymous\""));
        assert!(html.contains("referrerpolicy=\"no-referrer\""));
    }

    #[tokio::test]
    async fn host_header_ipv6_and_bare_domain_return_404_not_400() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        for host in ["[::1]:8080", "[::1]", "127.0.0.1:8080", "example.com"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/.well-known/openid-configuration")
                        .header(axum::http::header::HOST, host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::NOT_FOUND,
                "expected 404 TenantNotFound for Host: {host}"
            );
        }
    }

    #[tokio::test]
    async fn build_router_with_options_enforces_rate_limits_and_emits_audit_event() {
        use rciam_application::audit::{AsyncAuditPublisher, HmacPiiHasher};
        use rciam_domain::models::audit::{AuditDetails, AuditEventType, AuditOutcome};
        use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};

        let hasher: Arc<dyn PiiHasher> = Arc::new(HmacPiiHasher::new(b"router-rate-limit-key"));
        let (publisher, mut rx) = AsyncAuditPublisher::new(32, hasher.clone());
        let publisher: Arc<dyn AuditPublisher> = Arc::new(publisher);

        let (app, _tenant, _crypto, _clients) = setup_app_with_options(RouterOptions {
            audit_publisher: Some(publisher),
            pii_hasher: Some(hasher),
            trusted_proxies: vec!["10.0.0.0/8".into()],
            rate_limit_max_requests: 1,
            rate_limit_window: std::time::Duration::from_secs(60),
            rate_limit_store: None,
        })
        .await;

        let proxy_peer =
            axum::extract::ConnectInfo(std::net::SocketAddr::from(([10, 0, 0, 5], 44444)));

        // 1. /auth/mfa/verify is rate-limited
        let mfa_req1 = Request::builder()
            .method("POST")
            .uri("/t/dev/auth/mfa/verify")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.50")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("method=totp&code=000000"))
            .unwrap();
        let mfa_res1 = app.clone().oneshot(mfa_req1).await.unwrap();
        assert_ne!(mfa_res1.status(), StatusCode::TOO_MANY_REQUESTS);

        let mfa_req2 = Request::builder()
            .method("POST")
            .uri("/t/dev/auth/mfa/verify")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.50")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("method=totp&code=000000"))
            .unwrap();
        let mfa_res2 = app.clone().oneshot(mfa_req2).await.unwrap();
        assert_eq!(mfa_res2.status(), StatusCode::TOO_MANY_REQUESTS);

        // Drain events until we see RateLimitExceeded for /t/dev/auth/mfa/verify
        let mut saw_rate_limit_audit = false;
        while let Ok(ev) = rx.try_recv() {
            if ev.event_type == AuditEventType::RateLimitExceeded {
                assert_eq!(ev.outcome, AuditOutcome::Denied);
                assert_eq!(ev.tenant.tenant_slug.as_deref(), Some("dev"));
                let json = serde_json::to_string(&ev).unwrap();
                assert!(!json.contains("203.0.113.50"));
                if matches!(
                    &ev.details,
                    AuditDetails::RateLimitExceeded { route_group, principal_hash }
                    if route_group == "/t/dev/auth/mfa/verify" && principal_hash.starts_with("hmac-sha256:")
                ) {
                    saw_rate_limit_audit = true;
                }
            }
        }
        assert!(
            saw_rate_limit_audit,
            "expected RateLimit.Exceeded audit event"
        );

        // 2. /oauth/device_authorization is rate-limited (both root and /t/dev)
        let dev_req1 = Request::builder()
            .method("POST")
            .uri("/t/dev/oauth/device_authorization")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.51")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("client_id=dev-spa"))
            .unwrap();
        assert_ne!(
            app.clone().oneshot(dev_req1).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let dev_req2 = Request::builder()
            .method("POST")
            .uri("/t/dev/oauth/device_authorization")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.51")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("client_id=dev-spa"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(dev_req2).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // 3. /t/dev/auth/flow/start is rate-limited
        let flow_req1 = Request::builder()
            .method("POST")
            .uri("/t/dev/auth/flow/start")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.52")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_ne!(
            app.clone().oneshot(flow_req1).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let flow_req2 = Request::builder()
            .method("POST")
            .uri("/t/dev/auth/flow/start")
            .extension(proxy_peer)
            .header("x-forwarded-for", "203.0.113.52")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            app.oneshot(flow_req2).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    fn collect_schema_refs(val: &serde_json::Value, refs: &mut Vec<String>) {
        match val {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(r)) = map.get("$ref") {
                    refs.push(r.clone());
                }
                for v in map.values() {
                    collect_schema_refs(v, refs);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect_schema_refs(item, refs);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn openapi_all_schema_refs_resolve_in_components() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = doc["components"]["schemas"].as_object().unwrap();
        let mut refs = Vec::new();
        collect_schema_refs(&doc, &mut refs);
        assert!(
            !refs.is_empty(),
            "expected at least one $ref in OpenAPI spec"
        );

        let mut missing = Vec::new();
        for r in refs {
            if let Some(name) = r.strip_prefix("#/components/schemas/")
                && !schemas.contains_key(name)
            {
                missing.push(name.to_owned());
            }
        }
        assert!(
            missing.is_empty(),
            "unresolved OpenAPI schema $refs: {missing:?}"
        );

        // Verify key Phase 4 routes & security schemes are present.
        assert!(doc["components"]["securitySchemes"]["bearer_auth"].is_object());
        assert!(doc["paths"]["/t/{tenant_slug}/oauth/authorize"]["get"].is_object());
        assert!(doc["paths"]["/t/{tenant_slug}/oauth/authorize"]["post"].is_object());
        assert!(doc["paths"]["/t/{tenant_slug}/oauth/userinfo"]["get"]["security"].is_array());
        assert!(doc["paths"]["/t/{tenant_slug}/oauth/userinfo"]["post"]["security"].is_array());
        assert!(doc["paths"]["/t/{tenant_slug}/admin/global-contracts"]["get"].is_object());
        assert!(doc["paths"]["/t/{tenant_slug}/admin/global-contracts/{slug}"]["put"].is_object());
        assert!(
            doc["paths"]["/t/{tenant_slug}/admin/global-contracts/{slug}"]["delete"].is_object()
        );
        assert!(doc["paths"]["/admin/global-contracts"].is_null());
        assert!(doc["paths"]["/admin/global-contracts/{slug}"].is_null());
        assert!(schemas.contains_key("UpdateUserRequest"));
        assert!(schemas.contains_key("SetGroupMembersRequest"));
        assert!(schemas.contains_key("PatchGroupMembersRequest"));
        assert!(schemas.contains_key("GroupMembersResponseDto"));
        assert!(doc["paths"]["/t/{tenant_slug}/admin/groups/{group_id}"]["put"].is_object());
        assert!(
            doc["paths"]["/t/{tenant_slug}/admin/groups/{group_id}/members"]["get"].is_object()
        );
        assert!(
            doc["paths"]["/t/{tenant_slug}/admin/groups/{group_id}/members"]["patch"].is_object()
        );

        // Verify authorize GET declares OAuth query params.
        let params = doc["paths"]["/t/{tenant_slug}/oauth/authorize"]["get"]["parameters"]
            .as_array()
            .unwrap();
        let param_names: BTreeSet<&str> =
            params.iter().filter_map(|p| p["name"].as_str()).collect();
        for expected in [
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method",
            "request_uri",
            "resource",
            "prompt",
            "acr_values",
        ] {
            assert!(
                param_names.contains(expected),
                "GET /oauth/authorize missing query param {expected}"
            );
        }
    }

    #[tokio::test]
    async fn not_found_returns_404_for_missing_user_contract_resource_and_auth_flow() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let bearer = format!("Bearer {admin_tok}");
        let missing_id = Uuid::new_v4();

        for (method, uri, body) in [
            ("GET", format!("/t/dev/admin/users/{missing_id}"), None),
            (
                "DELETE",
                "/t/dev/admin/contracts/missing-contract".into(),
                None,
            ),
            (
                "DELETE",
                format!("/t/dev/admin/resources/{missing_id}"),
                None,
            ),
            ("GET", "/t/dev/admin/auth-flows/missing-flow".into(), None),
            (
                "PUT",
                "/t/dev/admin/auth-flows/missing-flow".into(),
                Some(
                    serde_json::json!({
                        "display_name": "Missing",
                        "root": { "type": "authenticator", "id": "pw", "kind": "password" }
                    })
                    .to_string(),
                ),
            ),
            (
                "DELETE",
                "/t/dev/admin/auth-flows/missing-flow".into(),
                None,
            ),
        ] {
            let mut builder = Request::builder()
                .method(method)
                .uri(&uri)
                .header(AUTHORIZATION, &bearer);
            let req = if let Some(b) = body {
                builder = builder.header(CONTENT_TYPE, "application/json");
                builder.body(Body::from(b)).unwrap()
            } else {
                builder.body(Body::empty()).unwrap()
            };
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                res.status(),
                StatusCode::NOT_FOUND,
                "expected 404 for {method} {uri}"
            );
            let json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(res.into_body(), 16_384).await.unwrap(),
            )
            .unwrap();
            assert_eq!(json["error"], "not_found");
        }
    }

    #[tokio::test]
    async fn missing_and_invalid_bearer_return_401_www_authenticate_while_insufficient_scope_returns_403()
     {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // Missing, malformed, and invalid tokens on admin and userinfo return 401 + WWW-Authenticate.
        for (method, uri) in [
            ("GET", "/t/dev/admin/clients"),
            ("GET", "/t/dev/oauth/userinfo"),
            ("POST", "/t/dev/oauth/userinfo"),
        ] {
            for auth_hdr in [None, Some("Basic abc"), Some("Bearer not-a-valid-jwt")] {
                let mut builder = Request::builder().method(method).uri(uri);
                if let Some(val) = auth_hdr {
                    builder = builder.header(AUTHORIZATION, val);
                }
                let res = app
                    .clone()
                    .oneshot(builder.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    res.status(),
                    StatusCode::UNAUTHORIZED,
                    "expected 401 for {method} {uri} auth={auth_hdr:?}"
                );
                let www = res
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert!(
                    www.starts_with("Bearer "),
                    "expected Bearer WWW-Authenticate header for {method} {uri}, got {www:?}"
                );
            }
        }

        // Valid token lacking rciam:admin returns 403 Forbidden.
        let low_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "read:users")
                .await;
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, format!("Bearer {low_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn token_and_device_authorization_parse_repeated_resource_form_params() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let admin_bearer = format!("Bearer {admin_tok}");

        for (identifier, name) in [
            ("https://api-a.example.com", "API A"),
            ("https://api-b.example.com", "API B"),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/admin/resources")
                        .header(AUTHORIZATION, &admin_bearer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "identifier": identifier,
                                "name": name,
                                "enabled": true
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        // Register a public device client allowed to access both resources.
        let client_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "multi-rs-dev",
                            "name": "Multi Resource Device",
                            "kind": "public",
                            "auth_method": "none",
                            "allowed_grants": ["urn:ietf:params:oauth:grant-type:device_code"],
                            "allowed_scopes": "openid",
                            "resource_policy": {
                                "mode": "allow_list",
                                "rules": [
                                    { "resource_identifier": "https://api-a.example.com" },
                                    { "resource_identifier": "https://api-b.example.com" }
                                ]
                            },
                            "consent_required": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(client_res.status(), StatusCode::CREATED);

        // Register a confidential client allowed to access both resources via client_credentials.
        let cc_client_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/clients")
                    .header(AUTHORIZATION, &admin_bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "multi-rs-cc",
                            "name": "Multi Resource Service",
                            "kind": "confidential",
                            "auth_method": "client_secret_basic",
                            "secret": "cc-secret",
                            "allowed_grants": ["client_credentials"],
                            "allowed_scopes": "read:users",
                            "resource_policy": {
                                "mode": "allow_list",
                                "rules": [
                                    { "resource_identifier": "https://api-a.example.com" },
                                    { "resource_identifier": "https://api-b.example.com" }
                                ]
                            },
                            "consent_required": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cc_client_res.status(), StatusCode::CREATED);

        // 1. Repeated `resource=` params on POST /oauth/token (client_credentials).
        let basic_auth = format!("Basic {}", STANDARD.encode("multi-rs-cc:cc-secret"));
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(AUTHORIZATION, &basic_auth)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=client_credentials&scope=read:users&resource=https%3A%2F%2Fapi-a.example.com&resource=https%3A%2F%2Fapi-b.example.com",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let at_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    tok_json["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            at_payload["aud"],
            serde_json::json!(["https://api-a.example.com", "https://api-b.example.com"])
        );

        // 2. Repeated `resource=` params on POST /oauth/device_authorization -> both recorded and issued in token `aud`.
        let dev_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device_authorization")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "client_id=multi-rs-dev&scope=openid&resource=https%3A%2F%2Fapi-a.example.com&resource=https%3A%2F%2Fapi-b.example.com",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_res.status(), StatusCode::OK);
        let dev_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dev_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let device_code = dev_json["device_code"].as_str().unwrap();
        let user_code = dev_json["user_code"].as_str().unwrap();

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let approve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/device")
                    .header(COOKIE, &cookie)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "user_code={user_code}&decision=approve"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_res.status(), StatusCode::OK);

        let dev_tok_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=multi-rs-dev&device_code={device_code}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_tok_res.status(), StatusCode::OK);
        let dev_tok_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dev_tok_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let dev_at_payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    dev_tok_json["access_token"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            dev_at_payload["aud"],
            serde_json::json!(["https://api-a.example.com", "https://api-b.example.com"])
        );
    }

    #[tokio::test]
    async fn delete_global_contract_route_and_permissions() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let tenant_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let global_tok = issue_client_credentials_token(
            &app,
            "dev-confidential",
            "dev-secret",
            "rciam:admin:global",
        )
        .await;

        let put_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/global-contracts/base-profile")
                    .header(AUTHORIZATION, format!("Bearer {global_tok}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "display_name": "Base Profile",
                            "claims": []
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        // Tenant-only admin is rejected (403).
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/global-contracts/base-profile")
                    .header(AUTHORIZATION, format!("Bearer {tenant_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Missing global contract returns 404.
        let not_found = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/global-contracts/does-not-exist")
                    .header(AUTHORIZATION, format!("Bearer {global_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

        // Delete existing global contract returns 204.
        let deleted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/global-contracts/base-profile")
                    .header(AUTHORIZATION, format!("Bearer {global_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

        // Re-deleting via subdomain root route returns 404 from delete_global_contract handler.
        let deleted_again = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/admin/global-contracts/base-profile")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, format!("Bearer {global_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deleted_again.status(), StatusCode::NOT_FOUND);
        let del_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(deleted_again.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(del_body["error"], "not_found");
        assert!(
            del_body["error_description"]
                .as_str()
                .is_some_and(|s| s.contains("base-profile"))
        );
    }

    #[tokio::test]
    async fn subdomain_root_routes_resources_and_auth_flow_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let bearer = format!("Bearer {admin_tok}");
        let host = "dev.auth.example.com";

        // 1. Subdomain root /admin/resources CRUD.
        let create_rs = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/resources")
                    .header(axum::http::header::HOST, host)
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "identifier": "https://root-api.example.com",
                            "name": "Root API",
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_rs.status(), StatusCode::CREATED);
        let rs_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_rs.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let rs_id = rs_json["id"].as_str().unwrap();

        let list_rs = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/resources")
                    .header(axum::http::header::HOST, host)
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_rs.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_rs.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list_json.as_array().unwrap().len(), 1);

        let del_rs = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/admin/resources/{rs_id}"))
                    .header(axum::http::header::HOST, host)
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_rs.status(), StatusCode::NO_CONTENT);

        // 2. Subdomain root /auth/flow/start, GET /auth/flow/{id}, POST /auth/flow/{id}/step.
        let start_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/auth/flow/start")
                    .header(axum::http::header::HOST, host)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_res.status(), StatusCode::OK);
        let start_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(start_json["status"], "prompt");
        let flow_id = start_json["prompt"]["flow_session_id"].as_str().unwrap();

        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/auth/flow/{flow_id}"))
                    .header(axum::http::header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);

        let step_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/auth/flow/{flow_id}/step"))
                    .header(axum::http::header::HOST, host)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "password",
                            "email": "alice@example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(step_res.status(), StatusCode::OK);
        let step_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(step_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(step_json["status"], "completed");
    }

    #[tokio::test]
    async fn phase5_users_pagination_search_and_x_total_count() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let bearer = format!("Bearer {admin_tok}");

        // Seed additional users (alice@example.com already exists from setup_app).
        for (email, display_name) in [
            ("bob@example.com", "Bob Builder"),
            ("carol@example.com", "Carol Admin"),
            ("dave@example.com", "Dave Searchable"),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/admin/users")
                        .header(AUTHORIZATION, &bearer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "email": email,
                                "display_name": display_name,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        // Paginated request: limit=2, offset=1 -> sorted emails: alice, bob, carol, dave -> [bob, carol], x-total-count=4
        let page_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/users?limit=2&offset=1")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page_res.status(), StatusCode::OK);
        assert_eq!(
            page_res
                .headers()
                .get("x-total-count")
                .and_then(|v| v.to_str().ok()),
            Some("4")
        );
        let page_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(page_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let emails: Vec<&str> = page_json
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["email"].as_str().unwrap())
            .collect();
        assert_eq!(emails, vec!["bob@example.com", "carol@example.com"]);

        // Case-insensitive search matching display_name.
        let search_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/users?search=SEARCHABLE")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_res.status(), StatusCode::OK);
        assert_eq!(
            search_res
                .headers()
                .get("x-total-count")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let search_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(search_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(search_json.as_array().unwrap().len(), 1);
        assert_eq!(search_json[0]["email"], "dave@example.com");

        // Limit clamped to [1, 200] so limit=0 returns 1 item with full x-total-count.
        let clamped_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/users?limit=0")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clamped_res.status(), StatusCode::OK);
        assert_eq!(
            clamped_res
                .headers()
                .get("x-total-count")
                .and_then(|v| v.to_str().ok()),
            Some("4")
        );
        let clamped_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(clamped_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(clamped_json.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn phase5_group_edit_and_non_destructive_members_patch() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let bearer = format!("Bearer {admin_tok}");

        // Create two groups.
        let g1_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/groups")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "alpha", "description": "Initial" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g1_res.status(), StatusCode::CREATED);
        let g1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(g1_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        let g1_id = g1["id"].as_str().unwrap();

        let g2_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/admin/groups")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "beta", "description": "Second" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g2_res.status(), StatusCode::CREATED);

        // Rename alpha -> alpha-renamed succeeds via root /admin/groups/{id} route.
        let rename_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/admin/groups/{g1_id}"))
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "alpha-renamed", "description": "Updated" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rename_res.status(), StatusCode::OK);
        let renamed: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(rename_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(renamed["name"], "alpha-renamed");
        assert_eq!(renamed["description"], "Updated");

        // Conflict when renaming to another existing group's name.
        let conflict_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/groups/{g1_id}"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "beta" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict_res.status(), StatusCode::CONFLICT);

        // Missing group returns 404.
        let missing_id = Uuid::new_v4();
        let not_found_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/dev/admin/groups/{missing_id}"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "name": "ghost" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found_res.status(), StatusCode::NOT_FOUND);

        // Create 3 users, patch add first 2, then patch add 3rd & remove 1st -> preserves 2nd and 3rd.
        let mut user_ids = Vec::new();
        for email in ["u1@example.com", "u2@example.com", "u3@example.com"] {
            let u_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/admin/users")
                        .header(AUTHORIZATION, &bearer)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({ "email": email }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(u_res.status(), StatusCode::CREATED);
            let u_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(u_res.into_body(), 16_384)
                    .await
                    .unwrap(),
            )
            .unwrap();
            user_ids.push(u_json["id"].as_str().unwrap().to_owned());
        }

        let patch1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/t/dev/admin/groups/{g1_id}/members"))
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "add_user_ids": [user_ids[0], user_ids[1]]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch1.status(), StatusCode::NO_CONTENT);

        let patch2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/admin/groups/{g1_id}/members"))
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "add_user_ids": [user_ids[2]],
                            "remove_user_ids": [user_ids[0]]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch2.status(), StatusCode::NO_CONTENT);

        let get_members = app
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/admin/groups/{g1_id}/members"))
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_members.status(), StatusCode::OK);
        let members_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_members.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(members_json["group_id"], g1_id);
        let member_emails: Vec<&str> = members_json["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["email"].as_str().unwrap())
            .collect();
        assert_eq!(member_emails, vec!["u2@example.com", "u3@example.com"]);
        assert_eq!(members_json["user_ids"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn phase5_tenant_admin_can_read_global_contracts_but_cannot_mutate() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let tenant_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let global_tok = issue_client_credentials_token(
            &app,
            "dev-confidential",
            "dev-secret",
            "rciam:admin:global",
        )
        .await;

        let put_global = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/global-contracts/shared-base")
                    .header(AUTHORIZATION, format!("Bearer {global_tok}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "display_name": "Shared Base", "claims": [] })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_global.status(), StatusCode::OK);

        // Tenant-only admin CAN list global contracts.
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/admin/global-contracts")
                    .header(AUTHORIZATION, format!("Bearer {tenant_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_res.into_body(), 16_384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            list_json
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["slug"] == "shared-base")
        );

        // Tenant-only admin CANNOT PUT or DELETE global contracts.
        let put_forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/t/dev/admin/global-contracts/shared-base")
                    .header(AUTHORIZATION, format!("Bearer {tenant_tok}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "display_name": "Hijack", "claims": [] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_forbidden.status(), StatusCode::FORBIDDEN);

        let del_forbidden = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/t/dev/admin/global-contracts/shared-base")
                    .header(AUTHORIZATION, format!("Bearer {tenant_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_forbidden.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn phase5_upsert_client_jwks_and_jwks_uri_tri_state_clearing() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;
        let admin_tok =
            issue_client_credentials_token(&app, "dev-confidential", "dev-secret", "rciam:admin")
                .await;
        let bearer = format!("Bearer {admin_tok}");

        let inline_jwks =
            serde_json::json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "abc" }] });
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/clients")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "tri-state-client",
                            "name": "Tri State Client",
                            "kind": "confidential",
                            "auth_method": "private_key_jwt",
                            "jwks": inline_jwks,
                            "jwks_uri": "https://client.example.com/.well-known/jwks.json"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);

        // Omit both jwks and jwks_uri -> preserves existing values.
        let preserve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/clients")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "tri-state-client",
                            "name": "Tri State Renamed",
                            "kind": "confidential",
                            "auth_method": "private_key_jwt"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preserve_res.status(), StatusCode::CREATED);

        let list1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/clients")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let clients1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list1.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        let c1 = clients1
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "tri-state-client")
            .unwrap();
        assert_eq!(c1["jwks"], inline_jwks);
        assert_eq!(
            c1["jwks_uri"],
            "https://client.example.com/.well-known/jwks.json"
        );

        // Explicitly pass null -> clears both jwks and jwks_uri.
        let clear_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/clients")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "tri-state-client",
                            "name": "Tri State Cleared",
                            "kind": "confidential",
                            "auth_method": "private_key_jwt",
                            "jwks": null,
                            "jwks_uri": null
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clear_res.status(), StatusCode::CREATED);

        let list2 = app
            .oneshot(
                Request::builder()
                    .uri("/admin/clients")
                    .header(axum::http::header::HOST, "dev.auth.example.com")
                    .header(AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let clients2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list2.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        let c2 = clients2
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "tri-state-client")
            .unwrap();
        assert!(c2["jwks"].is_null());
        assert!(c2["jwks_uri"].is_null());
    }

    #[tokio::test]
    async fn device_page_redirects_unauthenticated_and_renders_when_authenticated() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        // 1. Unauthenticated GET /t/dev/oauth/device redirects to login with return_to preserved.
        let unauth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/device?user_code=ABCD-EFGH")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_res.status(), StatusCode::SEE_OTHER);
        let loc = unauth_res
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            loc.starts_with("/t/dev/auth/login?return_to="),
            "expected login redirect, got: {loc}"
        );
        let decoded = url::form_urlencoded::parse(loc.split_once('?').unwrap().1.as_bytes())
            .find(|(k, _)| k == "return_to")
            .unwrap()
            .1
            .into_owned();
        assert_eq!(decoded, "/t/dev/oauth/device?user_code=ABCD-EFGH");
        assert!(
            crate::handlers::auth_ui::extract_required_tags(
                Some(&decoded),
                &std::collections::BTreeMap::new()
            )
            .is_empty(),
            "user_code must not be treated as a required authorization tag"
        );

        // 2. Stale/invalid session cookie also redirects to login.
        let stale_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/device?user_code=ABCD-EFGH")
                    .header(COOKIE, "rciam_sid=00000000-0000-0000-0000-000000000001")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_res.status(), StatusCode::SEE_OTHER);

        // 3. Authenticated GET /t/dev/oauth/device renders the approval screen.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"email":"alice@example.com","password":"password123"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let sid_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let auth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/device?user_code=ABCD-EFGH")
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_res.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(
            &axum::body::to_bytes(auth_res.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(body.contains("ABCD-EFGH"));
    }

    #[tokio::test]
    async fn login_page_reuses_flow_session_when_undefined_query_params_are_present() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

        let first_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?utm_source=campaign")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first_res.status(), StatusCode::OK);
        let flow_cookie = first_res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|s| {
                let kv = s.split(';').next()?;
                kv.starts_with("rciam_flow_sid=").then(|| kv.to_owned())
            })
            .unwrap();

        let second_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/auth/login?utm_source=campaign")
                    .header(COOKIE, &flow_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second_res.status(), StatusCode::OK);
        let second_flow_cookie = second_res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|s| {
                let kv = s.split(';').next()?;
                kv.starts_with("rciam_flow_sid=").then(|| kv.to_owned())
            });
        assert_eq!(
            second_flow_cookie.as_deref(),
            Some(flow_cookie.as_str()),
            "login_page should reuse the existing flow session when only undefined query params are present"
        );
    }

    #[derive(Default)]
    struct SpyBackchannelLogoutDispatcher {
        sent: std::sync::Mutex<Vec<(String, String)>>,
    }

    #[async_trait::async_trait]
    impl rciam_domain::ports::webhook::BackchannelLogoutDispatcher for SpyBackchannelLogoutDispatcher {
        async fn dispatch_logout_token(
            &self,
            backchannel_logout_uri: &str,
            logout_token: &str,
        ) -> Result<(), DomainError> {
            self.sent
                .lock()
                .unwrap()
                .push((backchannel_logout_uri.to_owned(), logout_token.to_owned()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn oidc_op_single_logout_end_to_end_and_security_guards() {
        for session_required in [true, false] {
            check_oidc_op_single_logout(session_required).await;
        }
    }

    async fn check_oidc_op_single_logout(session_required: bool) {
        let (mut state, tenant, crypto, client_repo, _emails) =
            setup_test_state_with_email_capture().await;
        let spy = Arc::new(SpyBackchannelLogoutDispatcher::default());
        state.auth = state.auth.with_backchannel_logout_dispatcher(spy.clone());
        let app = build_router(state.clone());

        // 1. Discovery advertises OP-side OIDC Single Logout metadata.
        let disc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/t/dev/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc_res.status(), StatusCode::OK);
        let disc_body = axum::body::to_bytes(disc_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let disc: serde_json::Value = serde_json::from_slice(&disc_body).unwrap();
        assert_eq!(
            disc["end_session_endpoint"],
            "http://localhost:8080/t/dev/oauth/logout"
        );
        assert_eq!(disc["backchannel_logout_supported"], true);
        assert_eq!(disc["backchannel_logout_session_supported"], true);
        assert_eq!(disc["frontchannel_logout_supported"], true);
        assert_eq!(disc["frontchannel_logout_session_supported"], true);

        // Configure dev-spa with post-logout redirect, back-channel, and front-channel URIs.
        let mut spa = client_repo
            .find(tenant.id, &ClientId::parse("dev-spa").unwrap())
            .await
            .unwrap()
            .unwrap();
        spa.post_logout_redirect_uris =
            vec![RedirectUri::parse("http://localhost:3000/signed-out").unwrap()];
        spa.backchannel_logout_uri = Some("https://rp.example.com/backchannel-logout".into());
        spa.backchannel_logout_session_required = session_required;
        spa.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel-logout".into());
        spa.frontchannel_logout_session_required = session_required;
        client_repo.upsert(&spa).await.unwrap();

        // Log in as alice@example.com and obtain a session cookie.
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "alice@example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let sid_cookie = login_res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|s| {
                let kv = s.split(';').next()?;
                kv.starts_with("rciam_sid=").then(|| kv.to_owned())
            })
            .unwrap();
        let sid_uuid = sid_cookie.strip_prefix("rciam_sid=").unwrap();

        // Run authorization_code + PKCE + offline_access to get id_token & refresh_token
        // and record session_clients participation.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let authz_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid%20offline_access&state=st1&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authz_res.status(), StatusCode::SEE_OTHER);
        let authz_loc =
            url::Url::parse(authz_res.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
        let code = authz_loc
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&client_id=dev-spa&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&code_verifier={verifier}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_body = axum::body::to_bytes(tok_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let tok: serde_json::Value = serde_json::from_slice(&tok_body).unwrap();
        let id_token = tok["id_token"].as_str().unwrap().to_owned();
        let refresh_token = tok["refresh_token"].as_str().unwrap().to_owned();

        // 2. Security guard rejections (400 invalid_request).
        for bad_uri in [
            "/t/dev/oauth/logout?post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fsigned-out",
            "/t/dev/oauth/logout?client_id=dev-spa&post_logout_redirect_uri=https%3A%2F%2Fevil.example.com%2Fout",
            &format!(
                "/t/dev/oauth/logout?id_token_hint={id_token}&client_id=dev-confidential&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fsigned-out"
            ),
            "/t/dev/oauth/logout?id_token_hint=not.a.jwt",
        ] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(bad_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }

        // 3. Logout with valid id_token_hint + registered post_logout_redirect_uri + state
        // renders front-channel iframes, dispatches back-channel logout_token, revokes session & RT.
        let logout_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/logout?id_token_hint={id_token}&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fsigned-out&state=bye123"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::OK);
        let cleared_cookie = logout_res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|s| s.starts_with("rciam_sid=;"));
        assert!(cleared_cookie, "expected rciam_sid cookie to be cleared");
        let logout_html = String::from_utf8(
            axum::body::to_bytes(logout_res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            logout_html.contains(
                "<iframe src=\"https:&#x2f;&#x2f;rp.example.com&#x2f;frontchannel-logout?"
            )
        );
        assert!(logout_html.contains(&format!("sid={sid_uuid}")));
        assert!(logout_html.contains("http://localhost:3000/signed-out?state=bye123"));

        // Verify back-channel logout_token JWT.
        let sent = spy.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "https://rp.example.com/backchannel-logout");
        let bc_header = rciam_adapters_outbound::crypto::jwt::decode_header(&sent[0].1).unwrap();
        assert_eq!(bc_header.typ.as_deref(), Some("logout+jwt"));
        let jwks = state.keys.jwks_document(tenant.id).await.unwrap();
        let bc_claims = crypto
            .verify_jwt_assertion(&jwks.keys, &sent[0].1, "dev-spa")
            .await
            .unwrap();
        assert_eq!(bc_claims["iss"], tenant.issuer.as_str());
        assert_eq!(bc_claims["sid"], sid_uuid);
        assert!(bc_claims.get("nonce").is_none());
        assert!(bc_claims.get("jti").and_then(|v| v.as_str()).is_some());
        assert!(
            bc_claims["events"]
                .get("http://schemas.openid.net/event/backchannel-logout")
                .is_some()
        );

        // OP session is revoked: prompt=none redirects with error=login_required.
        let after_prompt_none = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/dev/oauth/authorize?response_type=code&client_id=dev-spa&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=st2&prompt=none&code_challenge={challenge}&code_challenge_method=S256"
                    ))
                    .header(COOKIE, &sid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_prompt_none.status(), StatusCode::SEE_OTHER);
        assert!(
            after_prompt_none
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("error=login_required")
        );

        // Refresh token is revoked.
        let rt_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&client_id=dev-spa&refresh_token={refresh_token}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rt_res.status(), StatusCode::BAD_REQUEST);

        // 4. POST /oauth/logout without front-channel URI issues 303 redirect and accepts expired id_token_hint.
        spa.frontchannel_logout_uri = None;
        spa.backchannel_logout_uri = None;
        client_repo.upsert(&spa).await.unwrap();
        let signing_key = state
            .keys
            .ensure_active_key_for_tenant(&tenant)
            .await
            .unwrap();
        let now_ts = Utc::now().timestamp();
        let expired_hint = crypto
            .sign_jwt(
                &signing_key,
                &serde_json::json!({
                    "iss": tenant.issuer.as_str(),
                    "sub": Uuid::new_v4().to_string(),
                    "aud": "dev-spa",
                    "iat": now_ts - 7200,
                    "exp": now_ts - 3600,
                }),
            )
            .await
            .unwrap();
        let post_logout = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/oauth/logout")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "id_token_hint={expired_hint}&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fsigned-out&state=post1"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_logout.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            post_logout
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "http://localhost:3000/signed-out?state=post1"
        );

        // 5. Logout without post_logout_redirect_uri renders 200 confirmation page.
        let confirm_res = app
            .oneshot(
                Request::builder()
                    .uri("/t/dev/oauth/logout")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(confirm_res.status(), StatusCode::OK);
        let confirm_html = String::from_utf8(
            axum::body::to_bytes(confirm_res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(confirm_html.contains("Signed out"));
    }

    #[tokio::test]
    async fn persistent_account_lockout_blocks_valid_password_until_admin_unlock() {
        let env = setup_security_harness().await;

        // Configure tight lockout policy on dev tenant.
        let mut settings = env.tenant.settings.clone();
        settings.lockout_policy = rciam_domain::models::tenant::LockoutPolicy {
            enabled: true,
            max_failed_attempts: 3,
            base_lockout_secs: 300,
            max_lockout_secs: 900,
            exponential_backoff: true,
            reset_window_secs: 300,
        };
        let mut updated_tenant = env.tenant.clone();
        updated_tenant.settings = settings;
        env.tenants_repo.upsert(&updated_tenant).await.unwrap();

        let signing_key = env.keys.ensure_active_key(env.tenant.id).await.unwrap();
        let now_ts = Utc::now().timestamp();
        let admin_token = env
            .crypto
            .sign_jwt(
                &signing_key,
                &serde_json::json!({
                    "iss": env.tenant.issuer.as_str(),
                    "sub": "admin-tester",
                    "aud": env.tenant.issuer.as_str(),
                    "tenant_id": env.tenant.id.as_uuid().to_string(),
                    "tenant_slug": env.tenant.slug.as_str(),
                    "scope": "openid rciam:admin",
                    "iat": now_ts,
                    "exp": now_ts + 300,
                }),
            )
            .await
            .unwrap();

        // 3 separate failed login requests trigger persistent DB lockout.
        for _ in 0..3 {
            let res = env
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/t/dev/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "email": "alice@example.com",
                                "password": "WrongPassword123!"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        }

        // 4th login WITH THE CORRECT PASSWORD must be rejected as locked.
        let locked_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "alice@example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_res.status(), StatusCode::FORBIDDEN);
        let locked_body = String::from_utf8(
            axum::body::to_bytes(locked_res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        // No lockout oracle: identical to a wrong-password failure.
        assert!(!locked_body.contains("locked"));
        assert!(locked_body.contains("invalid email or password"));

        // Admin API reports locked=true and failed_login_attempts=3.
        let get_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/dev/admin/users/{}", env.user.id.as_uuid()))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let user_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(user_json["locked"], true);
        assert_eq!(user_json["failed_login_attempts"], 3);
        assert!(user_json["locked_until"].is_string());

        // Admin unlock clears lockout and emits Account.Unlocked.
        let unlock_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/t/dev/admin/users/{}/unlock",
                        env.user.id.as_uuid()
                    ))
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock_res.status(), StatusCode::OK);
        let unlocked_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(unlock_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unlocked_json["locked"], false);
        assert_eq!(unlocked_json["failed_login_attempts"], 0);
        assert!(unlocked_json["locked_until"].is_null());

        // Login with valid password succeeds again after unlock.
        let ok_res = env
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "alice@example.com",
                            "password": "password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res.status(), StatusCode::OK);

        // Inspect captured audit events for Account.Locked and Account.Unlocked.
        let events = env.audit.0.lock().unwrap();
        let saw_locked = events
            .iter()
            .any(|ev| ev.event_type == rciam_domain::models::audit::AuditEventType::AccountLocked);
        let saw_unlocked = events.iter().any(|ev| {
            ev.event_type == rciam_domain::models::audit::AuditEventType::AccountUnlocked
        });
        assert!(saw_locked, "expected Account.Locked audit event");
        assert!(saw_unlocked, "expected Account.Unlocked audit event");
    }

    #[tokio::test]
    async fn breached_password_policy_enforces_block_warn_and_fail_closed() {
        use rciam_domain::models::audit::{AuditEventType, AuditOutcome};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode_flag = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0=ok with breach, 1=500
        let mode_clone = mode_flag.clone();
        // Per-run throwaway inputs; the mock serves the SHA-1 suffix of `breached_raw`.
        let breached_raw = format!("breached-{}", uuid::Uuid::new_v4());
        let suffix = {
            use sha1::Digest as _;
            let digest = sha1::Sha1::digest(breached_raw.as_bytes());
            let hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
            hex[5..].to_owned()
        };
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = if mode_clone.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom".to_owned()
                } else {
                    let body = format!("{suffix}:42\r\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let checker = Arc::new(
            rciam_adapters_outbound::HibpKAnonymityChecker::new()
                .with_base_url(format!("http://{addr}/range/"))
                .with_allow_localhost(true),
        );

        let env = setup_security_harness().await;
        let (publisher, mut rx) = rciam_application::audit::AsyncAuditPublisher::new(
            32,
            Arc::new(rciam_application::audit::HmacPiiHasher::ephemeral()),
        );
        let publisher: Arc<dyn AuditPublisher> = Arc::new(publisher);

        let mut tenant = env.tenant.clone();
        tenant.settings.breached_password_policy =
            rciam_domain::models::tenant::BreachedPasswordPolicy {
                enabled: true,
                mode: rciam_domain::models::tenant::BreachedPasswordMode::Block,
                timeout_ms: 2000,
                fail_open: false,
            };

        let breached_pw = SecretString::from(breached_raw.clone());

        // Block mode rejects breached password and emits Password.BreachDetected (Denied).
        let err = rciam_application::threat_protection::enforce_breached_password_policy(
            &tenant,
            &breached_pw,
            checker.as_ref(),
            publisher.as_ref(),
            None,
            None,
            Some("new@example.com"),
            "registration",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        let ev1 = rx.recv().await.unwrap();
        assert_eq!(ev1.event_type, AuditEventType::PasswordBreachDetected);
        assert_eq!(ev1.outcome, AuditOutcome::Denied);

        // Warn mode allows breached password and still emits Password.BreachDetected.
        tenant.settings.breached_password_policy.mode =
            rciam_domain::models::tenant::BreachedPasswordMode::Warn;
        rciam_application::threat_protection::enforce_breached_password_policy(
            &tenant,
            &breached_pw,
            checker.as_ref(),
            publisher.as_ref(),
            None,
            None,
            Some("new@example.com"),
            "password_change",
        )
        .await
        .unwrap();
        let ev2 = rx.recv().await.unwrap();
        assert_eq!(ev2.event_type, AuditEventType::PasswordBreachDetected);
        assert_eq!(ev2.outcome, AuditOutcome::Success);

        // Fail-closed rejects when HIBP returns 500 for an uncached password prefix.
        mode_flag.store(1, std::sync::atomic::Ordering::SeqCst);
        let uncached_pw = SecretString::from(format!("uncached-{}", uuid::Uuid::new_v4()));
        let err_unavail = rciam_application::threat_protection::enforce_breached_password_policy(
            &tenant,
            &uncached_pw,
            checker.as_ref(),
            publisher.as_ref(),
            None,
            None,
            Some("new@example.com"),
            "password_reset",
        )
        .await
        .unwrap_err();
        assert!(matches!(err_unavail, DomainError::Validation(_)));
    }

    #[derive(Default)]
    struct InMemoryWebhookRepo {
        subs: std::sync::Mutex<
            std::collections::HashMap<
                uuid::Uuid,
                rciam_domain::models::webhook::WebhookSubscription,
            >,
        >,
        deliveries: std::sync::Mutex<
            std::collections::HashMap<uuid::Uuid, rciam_domain::models::webhook::WebhookDelivery>,
        >,
    }

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::WebhookRepository for InMemoryWebhookRepo {
        async fn list_subscriptions(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
        ) -> Result<Vec<rciam_domain::models::webhook::WebhookSubscription>, DomainError> {
            Ok(self
                .subs
                .lock()
                .unwrap()
                .values()
                .filter(|s| s.tenant_id == tenant_id)
                .cloned()
                .collect())
        }

        async fn list_enabled_subscriptions(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
        ) -> Result<Vec<rciam_domain::models::webhook::WebhookSubscription>, DomainError> {
            Ok(self
                .subs
                .lock()
                .unwrap()
                .values()
                .filter(|s| s.tenant_id == tenant_id && s.enabled)
                .cloned()
                .collect())
        }

        async fn find_subscription(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
            id: uuid::Uuid,
        ) -> Result<Option<rciam_domain::models::webhook::WebhookSubscription>, DomainError>
        {
            Ok(self
                .subs
                .lock()
                .unwrap()
                .get(&id)
                .filter(|s| s.tenant_id == tenant_id)
                .cloned())
        }

        async fn create_subscription(
            &self,
            sub: &rciam_domain::models::webhook::WebhookSubscription,
        ) -> Result<rciam_domain::models::webhook::WebhookSubscription, DomainError> {
            self.subs.lock().unwrap().insert(sub.id, sub.clone());
            Ok(sub.clone())
        }

        async fn update_subscription(
            &self,
            sub: &rciam_domain::models::webhook::WebhookSubscription,
        ) -> Result<Option<rciam_domain::models::webhook::WebhookSubscription>, DomainError>
        {
            let mut guard = self.subs.lock().unwrap();
            if guard
                .get(&sub.id)
                .is_some_and(|s| s.tenant_id == sub.tenant_id)
            {
                guard.insert(sub.id, sub.clone());
                Ok(Some(sub.clone()))
            } else {
                Ok(None)
            }
        }

        async fn delete_subscription(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
            id: uuid::Uuid,
        ) -> Result<bool, DomainError> {
            let mut guard = self.subs.lock().unwrap();
            if guard.get(&id).is_some_and(|s| s.tenant_id == tenant_id) {
                guard.remove(&id);
                Ok(true)
            } else {
                Ok(false)
            }
        }

        async fn enqueue_delivery(
            &self,
            delivery: &rciam_domain::models::webhook::WebhookDelivery,
        ) -> Result<bool, DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            if guard.values().any(|d| {
                d.subscription_id == delivery.subscription_id && d.event_id == delivery.event_id
            }) {
                return Ok(false);
            }
            guard.insert(delivery.id, delivery.clone());
            Ok(true)
        }

        async fn record_completed_delivery(
            &self,
            delivery: &rciam_domain::models::webhook::WebhookDelivery,
        ) -> Result<rciam_domain::models::webhook::WebhookDelivery, DomainError> {
            self.deliveries
                .lock()
                .unwrap()
                .insert(delivery.id, delivery.clone());
            Ok(delivery.clone())
        }

        async fn find_delivery(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
            subscription_id: uuid::Uuid,
            delivery_id: uuid::Uuid,
        ) -> Result<Option<rciam_domain::models::webhook::WebhookDelivery>, DomainError> {
            Ok(self
                .deliveries
                .lock()
                .unwrap()
                .get(&delivery_id)
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .cloned())
        }

        async fn find_delivery_by_id(
            &self,
            delivery_id: uuid::Uuid,
        ) -> Result<Option<rciam_domain::models::webhook::WebhookDelivery>, DomainError> {
            Ok(self.deliveries.lock().unwrap().get(&delivery_id).cloned())
        }

        async fn list_deliveries(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
            subscription_id: uuid::Uuid,
            filter: &rciam_domain::models::webhook::WebhookDeliveryFilter,
        ) -> Result<(Vec<rciam_domain::models::webhook::WebhookDelivery>, i64), DomainError>
        {
            let guard = self.deliveries.lock().unwrap();
            let items: Vec<_> = guard
                .values()
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .filter(|d| filter.status.is_none_or(|st| d.status == st))
                .cloned()
                .collect();
            let total = items.len() as i64;
            Ok((items, total))
        }

        async fn mark_delivery_succeeded(
            &self,
            _delivery_id: uuid::Uuid,
            _job_id: uuid::Uuid,
            _http_status: i32,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        async fn complete_delivery_job(&self, _job_id: uuid::Uuid) -> Result<(), DomainError> {
            Ok(())
        }

        async fn mark_delivery_retry_or_dead_letter(
            &self,
            _delivery_id: uuid::Uuid,
            _job_id: uuid::Uuid,
            _http_status: Option<i32>,
            _error: &str,
            _next_retry_at: Option<chrono::DateTime<chrono::Utc>>,
        ) -> Result<rciam_domain::models::webhook::WebhookDeliveryStatus, DomainError> {
            Ok(rciam_domain::models::webhook::WebhookDeliveryStatus::DeadLetter)
        }

        async fn redrive_delivery(
            &self,
            tenant_id: rciam_domain::values::ids::TenantId,
            subscription_id: uuid::Uuid,
            delivery_id: uuid::Uuid,
        ) -> Result<rciam_domain::models::webhook::WebhookDelivery, DomainError> {
            let mut guard = self.deliveries.lock().unwrap();
            let d = guard
                .get_mut(&delivery_id)
                .filter(|d| d.tenant_id == tenant_id && d.subscription_id == subscription_id)
                .ok_or_else(|| DomainError::NotFound("webhook delivery not found".into()))?;
            if d.status != rciam_domain::models::webhook::WebhookDeliveryStatus::DeadLetter {
                return Err(DomainError::Conflict(
                    "only dead-letter deliveries can be redriven".into(),
                ));
            }
            d.status = rciam_domain::models::webhook::WebhookDeliveryStatus::Pending;
            d.attempt_count = 0;
            d.last_error = None;
            Ok(d.clone())
        }

        async fn resolve_tenant_id_by_slug(
            &self,
            _slug: &str,
        ) -> Result<Option<rciam_domain::values::ids::TenantId>, DomainError> {
            Ok(None)
        }
    }

    struct StubEventWebhookDispatcher;

    #[async_trait::async_trait]
    impl rciam_domain::ports::webhook::EventWebhookDispatcher for StubEventWebhookDispatcher {
        async fn deliver(
            &self,
            url: &str,
            _signing_secret: &secrecy::SecretString,
            _delivery_id: uuid::Uuid,
            _event_type: &str,
            _payload: &serde_json::Value,
            _timeout: std::time::Duration,
        ) -> rciam_domain::ports::webhook::EventWebhookDeliveryOutcome {
            if url.contains("fail") {
                rciam_domain::ports::webhook::EventWebhookDeliveryOutcome {
                    http_status: Some(500),
                    error: Some("webhook endpoint returned HTTP 500".into()),
                }
            } else {
                rciam_domain::ports::webhook::EventWebhookDeliveryOutcome {
                    http_status: Some(200),
                    error: None,
                }
            }
        }
    }

    fn new_test_webhook_service() -> WebhookService {
        WebhookService::new(
            Arc::new(InMemoryWebhookRepo::default()),
            Arc::new(StubEventWebhookDispatcher),
            Arc::new(rciam_application::audit::NoopAuditPublisher),
            false,
        )
    }

    #[tokio::test]
    async fn admin_webhooks_crud_secret_redaction_ssrf_test_and_redrive() {
        let h = setup_security_harness().await;
        let app = h.app.clone();
        let slug = h.tenant.slug.as_str();
        let now_ts = Utc::now().timestamp();
        let key_primary = h.keys.ensure_active_key(h.tenant.id).await.unwrap();
        let admin_tok = h
            .crypto
            .sign_jwt(
                &key_primary,
                &serde_json::json!({
                    "iss": h.tenant.issuer.as_str(),
                    "sub": "admin-1",
                    "aud": h.tenant.issuer.as_str(),
                    "tenant_id": h.tenant.id.as_uuid().to_string(),
                    "tenant_slug": slug,
                    "scope": "openid rciam:admin",
                    "iat": now_ts,
                    "exp": now_ts + 300,
                }),
            )
            .await
            .unwrap();
        let key_other = h.keys.ensure_active_key(h.other_tenant.id).await.unwrap();
        let other_tok = h
            .crypto
            .sign_jwt(
                &key_other,
                &serde_json::json!({
                    "iss": h.other_tenant.issuer.as_str(),
                    "sub": "admin-2",
                    "aud": h.other_tenant.issuer.as_str(),
                    "tenant_id": h.other_tenant.id.as_uuid().to_string(),
                    "tenant_slug": h.other_tenant.slug.as_str(),
                    "scope": "openid rciam:admin",
                    "iat": now_ts,
                    "exp": now_ts + 300,
                }),
            )
            .await
            .unwrap();

        // 1. Event types catalog works.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/{slug}/admin/webhooks/event-types"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let types_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            types_json["event_types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "User.Created")
        );

        // 2. SSRF target is rejected with 400.
        let ssrf_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/webhooks"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "bad",
                            "url": "http://169.254.169.254/latest/meta-data",
                            "event_types": ["User.*"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ssrf_res.status(), StatusCode::BAD_REQUEST);

        // 3. Create returns 201 with signing_secret once.
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/webhooks"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "Primary",
                            "url": "https://hooks.example.com/ok",
                            "event_types": ["User.*"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_res.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let webhook_id = created["id"].as_str().unwrap();
        assert!(
            created["signing_secret"]
                .as_str()
                .unwrap()
                .starts_with("whsec_")
        );

        // 4. GET never leaks signing_secret.
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/t/{slug}/admin/webhooks/{webhook_id}"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let fetched: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(get_res.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(fetched.get("signing_secret").is_none());
        assert_eq!(fetched["has_signing_secret"], true);

        // 5. Cross-tenant isolation returns 404.
        let cross_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/t/{}/admin/webhooks/{webhook_id}",
                        h.other_tenant.slug.as_str()
                    ))
                    .header("Authorization", format!("Bearer {other_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_res.status(), StatusCode::NOT_FOUND);

        // 6. Test delivery succeeds & redriving a delivered record returns 409.
        let test_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/webhooks/{webhook_id}/test"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(test_res.status(), StatusCode::OK);
        let delivery: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(test_res.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let ok_delivery_id = delivery["id"].as_str().unwrap();
        assert_eq!(delivery["status"], "delivered");

        let redrive_ok_err = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/t/{slug}/admin/webhooks/{webhook_id}/deliveries/{ok_delivery_id}/redrive"
                    ))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redrive_ok_err.status(), StatusCode::CONFLICT);

        // 7. Failing URL records dead_letter, and redrive returns 202.
        let upd_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/{slug}/admin/webhooks/{webhook_id}"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "url": "https://hooks.example.com/fail" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd_res.status(), StatusCode::OK);

        let fail_test_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/webhooks/{webhook_id}/test"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fail_test_res.status(), StatusCode::OK);
        let fail_deliv: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(fail_test_res.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let fail_id = fail_deliv["id"].as_str().unwrap();
        assert_eq!(fail_deliv["status"], "dead_letter");

        let redrive_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/t/{slug}/admin/webhooks/{webhook_id}/deliveries/{fail_id}/redrive"
                    ))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redrive_res.status(), StatusCode::ACCEPTED);

        // 8. Delete returns 204.
        let del_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/t/{slug}/admin/webhooks/{webhook_id}"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    }

    type InMemoryIdpBindingRow = (
        TenantId,
        rciam_domain::values::ids::OrganizationId,
        Uuid,
        bool,
        chrono::DateTime<Utc>,
    );

    #[derive(Default)]
    struct InMemoryOrganizationRepo {
        orgs: std::sync::Mutex<Vec<rciam_domain::models::organization::Organization>>,
        members: std::sync::Mutex<Vec<rciam_domain::models::organization::OrganizationMember>>,
        idps: std::sync::Mutex<Vec<InMemoryIdpBindingRow>>,
        invitations:
            std::sync::Mutex<Vec<rciam_domain::models::organization::OrganizationInvitation>>,
    }

    #[async_trait::async_trait]
    impl rciam_domain::ports::repositories::OrganizationRepository for InMemoryOrganizationRepo {
        async fn count(&self, tenant_id: TenantId) -> Result<i64, DomainError> {
            Ok(i64::try_from(
                self.orgs
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|o| o.tenant_id == tenant_id)
                    .count(),
            )
            .unwrap())
        }
        async fn list(
            &self,
            tenant_id: TenantId,
            search: Option<&str>,
        ) -> Result<Vec<rciam_domain::models::organization::Organization>, DomainError> {
            let pat = search.map(|s| s.to_ascii_lowercase());
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .filter(|o| o.tenant_id == tenant_id)
                .filter(|o| {
                    pat.as_ref().is_none_or(|p| {
                        o.slug.contains(p) || o.display_name.to_ascii_lowercase().contains(p)
                    })
                })
                .cloned()
                .collect())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: rciam_domain::values::ids::OrganizationId,
        ) -> Result<Option<rciam_domain::models::organization::Organization>, DomainError> {
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.id == id)
                .cloned())
        }
        async fn find_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<rciam_domain::models::organization::Organization>, DomainError> {
            let s = slug.to_ascii_lowercase();
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.slug == s)
                .cloned())
        }
        async fn find_by_slug_or_id(
            &self,
            tenant_id: TenantId,
            identifier: &str,
        ) -> Result<Option<rciam_domain::models::organization::Organization>, DomainError> {
            if let Ok(uuid) = Uuid::parse_str(identifier.trim()) {
                self.find_by_id(
                    tenant_id,
                    rciam_domain::values::ids::OrganizationId::from_uuid(uuid),
                )
                .await
            } else {
                self.find_by_slug(tenant_id, identifier.trim()).await
            }
        }
        async fn find_by_verified_domain(
            &self,
            tenant_id: TenantId,
            domain: &str,
        ) -> Result<Option<rciam_domain::models::organization::Organization>, DomainError> {
            let d = domain.to_ascii_lowercase();
            Ok(self
                .orgs
                .lock()
                .unwrap()
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.enabled && o.verified_domains.contains(&d))
                .cloned())
        }
        async fn has_domain_conflict(
            &self,
            tenant_id: TenantId,
            domains: &[String],
            exclude_org_id: Option<rciam_domain::values::ids::OrganizationId>,
        ) -> Result<Option<String>, DomainError> {
            for o in self.orgs.lock().unwrap().iter() {
                if o.tenant_id != tenant_id || exclude_org_id == Some(o.id) {
                    continue;
                }
                for d in domains {
                    if o.verified_domains.contains(d) {
                        return Ok(Some(d.clone()));
                    }
                }
            }
            Ok(None)
        }
        async fn create(
            &self,
            org: &rciam_domain::models::organization::Organization,
        ) -> Result<rciam_domain::models::organization::Organization, DomainError> {
            self.orgs.lock().unwrap().push(org.clone());
            Ok(org.clone())
        }
        async fn update(
            &self,
            org: &rciam_domain::models::organization::Organization,
        ) -> Result<Option<rciam_domain::models::organization::Organization>, DomainError> {
            let mut guard = self.orgs.lock().unwrap();
            let Some(pos) = guard
                .iter()
                .position(|o| o.tenant_id == org.tenant_id && o.id == org.id)
            else {
                return Ok(None);
            };
            guard[pos] = org.clone();
            Ok(Some(org.clone()))
        }
        async fn delete(
            &self,
            tenant_id: TenantId,
            id: rciam_domain::values::ids::OrganizationId,
        ) -> Result<bool, DomainError> {
            let mut guard = self.orgs.lock().unwrap();
            let before = guard.len();
            guard.retain(|o| !(o.tenant_id == tenant_id && o.id == id));
            Ok(guard.len() < before)
        }
        async fn list_members(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            _search: Option<&str>,
            limit: i64,
            offset: i64,
        ) -> Result<
            (
                Vec<rciam_domain::models::organization::OrganizationMemberDetail>,
                i64,
            ),
            DomainError,
        > {
            let items: Vec<_> = self
                .members
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.tenant_id == tenant_id && m.organization_id == org_id)
                .map(
                    |m| rciam_domain::models::organization::OrganizationMemberDetail {
                        organization_id: m.organization_id,
                        user_id: m.user_id,
                        email: format!("{}@test.local", m.user_id),
                        display_name: None,
                        roles: m.roles.clone(),
                        created_at: m.created_at,
                        updated_at: m.updated_at,
                    },
                )
                .collect();
            let total = i64::try_from(items.len()).unwrap();
            let page = items
                .into_iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(1)).unwrap_or(50))
                .collect();
            Ok((page, total))
        }
        async fn find_member(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            user_id: UserId,
        ) -> Result<Option<rciam_domain::models::organization::OrganizationMember>, DomainError>
        {
            Ok(self
                .members
                .lock()
                .unwrap()
                .iter()
                .find(|m| {
                    m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
                })
                .cloned())
        }
        async fn upsert_member(
            &self,
            member: &rciam_domain::models::organization::OrganizationMember,
        ) -> Result<rciam_domain::models::organization::OrganizationMember, DomainError> {
            let mut guard = self.members.lock().unwrap();
            if let Some(pos) = guard.iter().position(|m| {
                m.organization_id == member.organization_id && m.user_id == member.user_id
            }) {
                guard[pos] = member.clone();
            } else {
                guard.push(member.clone());
            }
            Ok(member.clone())
        }
        async fn remove_member(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            user_id: UserId,
        ) -> Result<bool, DomainError> {
            let mut guard = self.members.lock().unwrap();
            let before = guard.len();
            guard.retain(|m| {
                !(m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id)
            });
            Ok(guard.len() < before)
        }
        async fn list_user_organizations(
            &self,
            _tenant_id: TenantId,
            _user_id: UserId,
        ) -> Result<
            Vec<(
                rciam_domain::models::organization::Organization,
                Vec<String>,
            )>,
            DomainError,
        > {
            Ok(Vec::new())
        }
        async fn list_idps(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
        ) -> Result<Vec<rciam_domain::models::organization::OrganizationIdpBinding>, DomainError>
        {
            Ok(self
                .idps
                .lock()
                .unwrap()
                .iter()
                .filter(|(t, o, ..)| *t == tenant_id && *o == org_id)
                .map(|(t, o, idp_id, auto_redirect, created_at)| {
                    rciam_domain::models::organization::OrganizationIdpBinding {
                        tenant_id: *t,
                        organization_id: *o,
                        idp_id: *idp_id,
                        idp_slug: "idp".into(),
                        idp_display_name: "IdP".into(),
                        idp_enabled: true,
                        auto_redirect: *auto_redirect,
                        created_at: *created_at,
                    }
                })
                .collect())
        }
        async fn bind_idp(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            idp_id: Uuid,
            auto_redirect: bool,
        ) -> Result<rciam_domain::models::organization::OrganizationIdpBinding, DomainError>
        {
            let now = Utc::now();
            self.idps
                .lock()
                .unwrap()
                .push((tenant_id, org_id, idp_id, auto_redirect, now));
            Ok(rciam_domain::models::organization::OrganizationIdpBinding {
                tenant_id,
                organization_id: org_id,
                idp_id,
                idp_slug: "idp".into(),
                idp_display_name: "IdP".into(),
                idp_enabled: true,
                auto_redirect,
                created_at: now,
            })
        }
        async fn unbind_idp(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            idp_id: Uuid,
        ) -> Result<bool, DomainError> {
            let mut guard = self.idps.lock().unwrap();
            let before = guard.len();
            guard.retain(|(t, o, i, ..)| !(*t == tenant_id && *o == org_id && *i == idp_id));
            Ok(guard.len() < before)
        }
        async fn create_invitation(
            &self,
            inv: &rciam_domain::models::organization::OrganizationInvitation,
        ) -> Result<rciam_domain::models::organization::OrganizationInvitation, DomainError>
        {
            self.invitations.lock().unwrap().push(inv.clone());
            Ok(inv.clone())
        }
        async fn find_invitation_by_id(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            invitation_id: Uuid,
        ) -> Result<Option<rciam_domain::models::organization::OrganizationInvitation>, DomainError>
        {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .find(|i| {
                    i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
                })
                .cloned())
        }
        async fn find_invitation_by_token_hash(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
        ) -> Result<Option<rciam_domain::models::organization::OrganizationInvitation>, DomainError>
        {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.tenant_id == tenant_id && i.token_hash == token_hash)
                .cloned())
        }
        async fn list_invitations(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
        ) -> Result<Vec<rciam_domain::models::organization::OrganizationInvitation>, DomainError>
        {
            Ok(self
                .invitations
                .lock()
                .unwrap()
                .iter()
                .filter(|i| i.tenant_id == tenant_id && i.organization_id == org_id)
                .cloned()
                .collect())
        }
        async fn mark_invitation_accepted(
            &self,
            tenant_id: TenantId,
            invitation_id: Uuid,
            now: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.invitations.lock().unwrap();
            let Some(inv) = guard
                .iter_mut()
                .find(|i| i.tenant_id == tenant_id && i.id == invitation_id)
            else {
                return Ok(false);
            };
            if !inv.is_pending_at(now) {
                return Ok(false);
            }
            inv.accepted_at = Some(now);
            Ok(true)
        }
        async fn accept_invitation_atomic(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            invitation_id: Uuid,
            user_id: UserId,
            invite_roles: &[String],
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<rciam_domain::models::organization::OrganizationMember>, DomainError>
        {
            let mut invs = self.invitations.lock().unwrap();
            let Some(inv) = invs.iter_mut().find(|i| {
                i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
            }) else {
                return Ok(None);
            };
            if !inv.is_pending_at(now) {
                return Ok(None);
            }
            let mut members = self.members.lock().unwrap();
            let mut merged: std::collections::BTreeSet<String> = members
                .iter()
                .find(|m| {
                    m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
                })
                .map(|m| m.roles.iter().cloned().collect())
                .unwrap_or_default();
            merged.extend(invite_roles.iter().cloned());
            if merged.len() > rciam_domain::models::organization::MAX_ROLES_PER_MEMBER {
                return Err(DomainError::Validation(format!(
                    "at most {} roles may be assigned per organization member",
                    rciam_domain::models::organization::MAX_ROLES_PER_MEMBER
                )));
            }
            inv.accepted_at = Some(now);
            let roles: Vec<String> = merged.into_iter().collect();
            let member = if let Some(existing) = members.iter_mut().find(|m| {
                m.tenant_id == tenant_id && m.organization_id == org_id && m.user_id == user_id
            }) {
                existing.roles = roles;
                existing.updated_at = now;
                existing.clone()
            } else {
                let m = rciam_domain::models::organization::OrganizationMember {
                    tenant_id,
                    organization_id: org_id,
                    user_id,
                    roles,
                    created_at: now,
                    updated_at: now,
                };
                members.push(m.clone());
                m
            };
            Ok(Some(member))
        }
        async fn revoke_invitation(
            &self,
            tenant_id: TenantId,
            org_id: rciam_domain::values::ids::OrganizationId,
            invitation_id: Uuid,
            now: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.invitations.lock().unwrap();
            let Some(inv) = guard.iter_mut().find(|i| {
                i.tenant_id == tenant_id && i.organization_id == org_id && i.id == invitation_id
            }) else {
                return Ok(false);
            };
            if inv.accepted_at.is_some() || inv.revoked_at.is_some() {
                return Ok(false);
            }
            inv.revoked_at = Some(now);
            Ok(true)
        }
    }

    #[tokio::test]
    async fn admin_organizations_crud_members_invitations_and_oauth_modes() {
        let h = setup_security_harness().await;
        let app = h.app.clone();
        let slug = h.tenant.slug.as_str();
        let now_ts = Utc::now().timestamp();
        let key_primary = h.keys.ensure_active_key(h.tenant.id).await.unwrap();
        let admin_tok = h
            .crypto
            .sign_jwt(
                &key_primary,
                &serde_json::json!({
                    "iss": h.tenant.issuer.as_str(),
                    "sub": "admin-1",
                    "aud": h.tenant.issuer.as_str(),
                    "tenant_id": h.tenant.id.as_uuid().to_string(),
                    "tenant_slug": slug,
                    "scope": "openid rciam:admin",
                    "iat": now_ts,
                    "exp": now_ts + 300,
                }),
            )
            .await
            .unwrap();

        // 1. Create org with verified domain & partial branding override.
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/organizations"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "acme-b2b",
                            "display_name": "Acme B2B",
                            "verified_domains": ["Acme-B2B.TEST"],
                            "branding_override": {
                                "display_name": "Acme Portal",
                                "primary_color": "#0f766e"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(create_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let org_id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(
            created["verified_domains"],
            serde_json::json!(["acme-b2b.test"])
        );

        // 2. Duplicate verified domain rejected (400).
        let dup_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/organizations"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "slug": "acme-dup",
                            "display_name": "Dup",
                            "verified_domains": ["acme-b2b.test"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_res.status(), StatusCode::CONFLICT);

        // 3. Add member with roles.
        let add_mem_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/t/{slug}/admin/organizations/{org_id}/members"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "user_id": h.user.id.as_uuid(),
                            "roles": ["org_admin", "billing"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_mem_res.status(), StatusCode::CREATED);

        // 4. Create invitation (one-time token) and confirm GET redacts token/token_hash.
        let inv_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/t/{slug}/admin/organizations/{org_id}/invitations"
                    ))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newbie@acme-b2b.test",
                            "roles": ["viewer"],
                            "send_email": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inv_res.status(), StatusCode::CREATED);
        let inv_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(inv_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(inv_body["token"].as_str().unwrap().starts_with("orginv_"));

        let list_inv_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/t/{slug}/admin/organizations/{org_id}/invitations"
                    ))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_inv_res.status(), StatusCode::OK);
        let inv_list: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_inv_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(inv_list[0].get("token").is_none());
        assert!(inv_list[0].get("token_hash").is_none());

        // 5. Disable org and verify admin can still GET & DELETE by slug.
        let upd_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/t/{slug}/admin/organizations/acme-b2b"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "enabled": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd_res.status(), StatusCode::OK);

        let get_disabled = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/t/{slug}/admin/organizations/acme-b2b"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_disabled.status(), StatusCode::OK);

        let del_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/t/{slug}/admin/organizations/acme-b2b"))
                    .header("Authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

        // 6. Client with default organization_mode=disabled rejects ?organization=...
        let disabled_auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/t/{slug}/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://localhost:3000/callback&scope=openid&organization=acme-b2b",
                        h.client.id.as_str()
                    ))
                    .header("Accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled_auth.status(), StatusCode::BAD_REQUEST);
    }
}
