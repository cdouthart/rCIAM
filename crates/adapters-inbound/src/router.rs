use axum::extract::FromRef;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use rciam_application::{
    AdminService, AuthService, DeviceAuthorizationService, DynamicClientRegistrationService,
    FederationService, KeyManagerService, MfaService, RegistrationService, TenantService,
    TokenService,
};

use crate::dto::{
    DeviceAuthorizationResponseDto, DiscoveryResponse, HealthResponse, JwksResponse,
    TokenResponseDto,
};
use crate::error::ErrorResponseBody;
use crate::handlers::admin::{
    BootstrapImportSummaryDto, ClientSummaryDto, CreateUserRequest, EffectiveScopesDto,
    GroupSummaryDto, IdpSummaryDto, KeyOperationRequestDto, KeySummaryDto, OidcIdpSummaryDto,
    SetUserGroupsRequest, SetUserTagsRequest, TenantSummaryDto, TestTokenContractRequest,
    TestTokenContractResponse, TokenContractDto, UpsertClientRequest, UpsertGlobalScopeRequest,
    UpsertGroupRequest, UpsertIdpRequest, UpsertTenantRequest, UpsertTokenContractRequest,
    UserSummaryDto,
};
use crate::handlers::auth_ui::{LoginRequest, LoginResponse};
use crate::handlers::oauth::{
    DeviceAuthFormRequest, DynamicClientRegistrationRequest, DynamicClientRegistrationResponse,
    RevokeFormRequest, TokenFormRequest,
};
use crate::handlers::registration::{
    RegisterApiRequest, RegisterApiResponse, VerifyEmailApiRequest, VerifyEmailApiResponse,
};
use crate::handlers::{admin, auth_ui, discovery, federation, health, jwks, oauth, registration};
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
        jwks::jwks,
        auth_ui::login,
        auth_ui::logout,
        registration::register_api,
        registration::verify_email_api,
        oauth::authorize,
        oauth::device_authorization,
        oauth::token,
        oauth::revoke,
        oauth::userinfo,
        oauth::register_client,
        admin::list_clients,
        admin::upsert_client,
        admin::list_users,
        admin::create_user,
        admin::set_user_groups,
        admin::set_user_tags,
        admin::list_groups,
        admin::upsert_group,
        admin::list_keys,
        admin::generate_key,
        admin::deactivate_key,
        admin::rotate_key,
        admin::list_idps,
        admin::upsert_idp,
        admin::get_hooks,
        admin::update_hooks,
        admin::list_tenants,
        admin::upsert_tenant,
        admin::get_tenant_settings,
        admin::update_tenant_settings,
        admin::list_effective_scopes,
        admin::list_global_scopes,
        admin::upsert_global_scope,
        admin::delete_global_scope,
        admin::import_config,
        admin::export_config,
        admin::list_contracts,
        admin::list_global_contracts,
        admin::upsert_contract,
        admin::upsert_global_contract,
        admin::delete_contract,
        admin::test_contract,
        admin::list_resources,
        admin::upsert_resource,
        admin::delete_resource,
    ),
    components(schemas(
        HealthResponse,
        DiscoveryResponse,
        JwksResponse,
        DeviceAuthFormRequest,
        DeviceAuthorizationResponseDto,
        LoginRequest,
        LoginResponse,
        RegisterApiRequest,
        RegisterApiResponse,
        VerifyEmailApiRequest,
        VerifyEmailApiResponse,
        TokenFormRequest,
        RevokeFormRequest,
        DynamicClientRegistrationRequest,
        DynamicClientRegistrationResponse,
        TokenResponseDto,
        ErrorResponseBody,
        ClientSummaryDto,
        UpsertClientRequest,
        UserSummaryDto,
        CreateUserRequest,
        SetUserGroupsRequest,
        SetUserTagsRequest,
        GroupSummaryDto,
        UpsertGroupRequest,
        KeyOperationRequestDto,
        KeySummaryDto,
        OidcIdpSummaryDto,
        IdpSummaryDto,
        UpsertIdpRequest,
        TenantSummaryDto,
        UpsertTenantRequest,
        UpsertGlobalScopeRequest,
        EffectiveScopesDto,
        BootstrapImportSummaryDto,
        TokenContractDto,
        UpsertTokenContractRequest,
        TestTokenContractRequest,
        TestTokenContractResponse,
        admin::ResourceDto,
        admin::UpsertResourceRequest
    ))
)]
pub struct ApiDoc;

/// Builds the Axum HTTP router with OpenAPI 3.1 spec at `/openapi.json`.
pub fn build_router<S>(state: S) -> Router
where
    S: Clone + Send + Sync + 'static,
    TenantService: FromRef<S>,
    KeyManagerService: FromRef<S>,
    TokenService: FromRef<S>,
    AuthService: FromRef<S>,
    MfaService: FromRef<S>,
    DeviceAuthorizationService: FromRef<S>,
    FederationService: FromRef<S>,
    AdminService: FromRef<S>,
    DynamicClientRegistrationService: FromRef<S>,
    RegistrationService: FromRef<S>,
    TemplateEngine: FromRef<S>,
{
    let rate_limiter = crate::rate_limit::RateLimiter::new(120, std::time::Duration::from_secs(60));
    let rate_limited_routes = Router::new()
        .route("/auth/login", get(auth_ui::login_page).post(auth_ui::login))
        .route("/auth/login/form", post(auth_ui::login_form))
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
        .route("/oauth/token", post(oauth::token))
        .route(
            "/t/{tenant_slug}/auth/login",
            get(auth_ui::login_page).post(auth_ui::login),
        )
        .route(
            "/t/{tenant_slug}/auth/login/form",
            post(auth_ui::login_form),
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
        .route("/t/{tenant_slug}/oauth/token", post(oauth::token))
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
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .route("/auth/mfa/verify", post(auth_ui::mfa_verify_form))
        .route("/auth/logout", post(auth_ui::logout))
        .route("/auth/passkey/start", post(auth_ui::passkey_login_start))
        .route("/auth/passkey/finish", post(auth_ui::passkey_login_finish))
        .route(
            "/account/password",
            get(auth_ui::password_page).post(auth_ui::password_change),
        )
        .route("/account/security", get(auth_ui::security_page))
        .route("/account/mfa/totp/start", post(auth_ui::totp_start))
        .route("/account/mfa/totp/confirm", post(auth_ui::totp_confirm))
        .route(
            "/account/passkeys/register/start",
            post(auth_ui::passkey_reg_start),
        )
        .route(
            "/account/passkeys/register/finish",
            post(auth_ui::passkey_reg_finish),
        )
        .route("/oauth/authorize", get(oauth::authorize))
        .route("/oauth/consent", post(oauth::consent_submit))
        .route(
            "/oauth/device_authorization",
            post(oauth::device_authorization),
        )
        .route(
            "/oauth/device",
            get(oauth::device_page).post(oauth::device_verify),
        )
        .route("/oauth/revoke", post(oauth::revoke))
        .route("/oauth/userinfo", get(oauth::userinfo))
        .route("/oauth/register", post(oauth::register_client))
        .route(
            "/federation/oidc/{idp_slug}/login",
            get(federation::oidc_login),
        )
        .route(
            "/federation/oidc/{idp_slug}/callback",
            get(federation::oidc_callback),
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
            "/federation/saml/{idp_slug}/metadata",
            get(federation::saml_metadata),
        )
        .route(
            "/admin/clients",
            get(admin::list_clients).post(admin::upsert_client),
        )
        .route(
            "/admin/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/admin/users/{user_id}/groups",
            axum::routing::put(admin::set_user_groups),
        )
        .route(
            "/admin/users/{user_id}/tags",
            axum::routing::put(admin::set_user_tags),
        )
        .route(
            "/admin/groups",
            get(admin::list_groups).post(admin::upsert_group),
        )
        .route("/admin/keys", get(admin::list_keys))
        .route("/admin/keys/generate", post(admin::generate_key))
        .route(
            "/admin/keys/{key_id}/deactivate",
            post(admin::deactivate_key),
        )
        .route("/admin/keys/rotate", post(admin::rotate_key))
        .route("/admin/idps", get(admin::list_idps).post(admin::upsert_idp))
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
        .route("/admin/contracts", get(admin::list_contracts))
        .route(
            "/admin/contracts/{slug}",
            axum::routing::put(admin::upsert_contract).delete(admin::delete_contract),
        )
        .route("/admin/contracts/{slug}/test", post(admin::test_contract))
        .route("/admin/global-contracts", get(admin::list_global_contracts))
        .route(
            "/admin/global-contracts/{slug}",
            axum::routing::put(admin::upsert_global_contract),
        )
        .route(
            "/t/{tenant_slug}/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route(
            "/t/{tenant_slug}/.well-known/oauth-authorization-server",
            get(discovery::oauth_authorization_server),
        )
        .route("/t/{tenant_slug}/.well-known/jwks.json", get(jwks::jwks))
        .route(
            "/t/{tenant_slug}/auth/mfa/verify",
            post(auth_ui::mfa_verify_form),
        )
        .route("/t/{tenant_slug}/auth/logout", post(auth_ui::logout))
        .route(
            "/t/{tenant_slug}/auth/passkey/start",
            post(auth_ui::passkey_login_start),
        )
        .route(
            "/t/{tenant_slug}/auth/passkey/finish",
            post(auth_ui::passkey_login_finish),
        )
        .route(
            "/t/{tenant_slug}/account/password",
            get(auth_ui::password_page).post(auth_ui::password_change),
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
            "/t/{tenant_slug}/account/mfa/totp/confirm",
            post(auth_ui::totp_confirm),
        )
        .route(
            "/t/{tenant_slug}/account/passkeys/register/start",
            post(auth_ui::passkey_reg_start),
        )
        .route(
            "/t/{tenant_slug}/account/passkeys/register/finish",
            post(auth_ui::passkey_reg_finish),
        )
        .route("/t/{tenant_slug}/oauth/authorize", get(oauth::authorize))
        .route(
            "/t/{tenant_slug}/oauth/consent",
            post(oauth::consent_submit),
        )
        .route(
            "/t/{tenant_slug}/oauth/device_authorization",
            post(oauth::device_authorization),
        )
        .route(
            "/t/{tenant_slug}/oauth/device",
            get(oauth::device_page).post(oauth::device_verify),
        )
        .route("/t/{tenant_slug}/oauth/revoke", post(oauth::revoke))
        .route("/t/{tenant_slug}/oauth/userinfo", get(oauth::userinfo))
        .route(
            "/t/{tenant_slug}/oauth/register",
            post(oauth::register_client),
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
            "/t/{tenant_slug}/federation/saml/{idp_slug}/login",
            get(federation::saml_login),
        )
        .route(
            "/t/{tenant_slug}/federation/saml/{idp_slug}/acs",
            post(federation::saml_acs),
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
            "/t/{tenant_slug}/admin/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/groups",
            axum::routing::put(admin::set_user_groups),
        )
        .route(
            "/t/{tenant_slug}/admin/users/{user_id}/tags",
            axum::routing::put(admin::set_user_tags),
        )
        .route(
            "/t/{tenant_slug}/admin/groups",
            get(admin::list_groups).post(admin::upsert_group),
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
        .route("/openapi.json", get(|| async { Json(ApiDoc::openapi()) }))
        .route("/openapi.yaml", get(openapi_yaml))
        .route("/rapidoc", get(rapidoc_ui))
        .with_state(state)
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

async fn rapidoc_ui() -> axum::response::Html<&'static str> {
    axum::response::Html(
        r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>rCIAM API Reference — RapiDoc</title>
    <script type="module" src="https://unpkg.com/rapidoc/dist/rapidoc-min.js"></script>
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
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
    use axum::http::{Request, StatusCode};
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use chrono::{DateTime, Utc};
    use rciam_adapters_outbound::{
        CryptoProvider, HttpOidcFederationClient, HttpRestHookClient, LoggingEmailSender,
        QuickJsScriptEngine, Saml2SpClient, TotpAdapter, WebAuthnPasskeyProvider,
    };
    use rciam_application::{
        AuthorizationCodeGrantHandler, ClientCredentialsGrantHandler, DeviceCodeGrantHandler,
        GrantRegistry, HookPipeline, JwtBearerGrantHandler, RefreshTokenGrantHandler,
        Saml2BearerGrantHandler, TokenExchangeGrantHandler,
    };
    use rciam_domain::error::DomainError;
    use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind};
    use rciam_domain::models::federation::{
        AttributeMappingRule, FederationAuthState, FederationProtocol, IdentityProvider,
        SamlIdpConfig,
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
        AuthorizationCode, DeviceCodeRecord, DeviceCodeStatus, RefreshTokenRecord,
    };
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
    use rciam_domain::ports::repositories::{
        CacheInvalidator, CimdResolver, ClientRepository, FederationRepository, KeyRepository,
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
        device: DeviceAuthorizationService,
        federation: FederationService,
        admin: AdminService,
        dcr: DynamicClientRegistrationService,
        registration: RegistrationService,
        templates: TemplateEngine,
    }

    struct InMemoryTenantRepo(RwLock<Vec<Tenant>>);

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
    struct InMemoryClientRepo(RwLock<HashMap<(TenantId, String), Client>>);

    #[async_trait::async_trait]
    impl ClientRepository for InMemoryClientRepo {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .get(&(tenant_id, client_id.as_str().to_owned()))
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .values()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            self.0.write().await.insert(
                (client.tenant_id, client.id.as_str().to_owned()),
                client.clone(),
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
        async fn upsert_group(&self, group: &Group) -> Result<(), DomainError> {
            let mut guard = self.groups.write().await;
            guard.retain(|g| !(g.tenant_id == group.tenant_id && g.name == group.name));
            guard.push(group.clone());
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
    }

    #[derive(Default)]
    struct InMemorySessionRepo(RwLock<HashMap<SessionId, Session>>);

    #[async_trait::async_trait]
    impl SessionRepository for InMemorySessionRepo {
        async fn create(&self, session: &Session) -> Result<(), DomainError> {
            self.0.write().await.insert(session.id, session.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .read()
                .await
                .get(&session_id)
                .filter(|s| {
                    s.tenant_id == tenant_id && s.revoked_at.is_none() && s.expires_at > Utc::now()
                })
                .cloned())
        }
        async fn revoke(
            &self,
            _tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<(), DomainError> {
            if let Some(s) = self.0.write().await.get_mut(&session_id) {
                s.revoked_at = Some(Utc::now());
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
        async fn mark_refresh_token_used(
            &self,
            id: Uuid,
            used_at: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            for t in self.refresh_tokens.write().await.iter_mut() {
                if t.id == id {
                    t.used_at = Some(used_at);
                }
            }
            Ok(())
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
            user_id: UserId,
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
                    d.user_id = Some(user_id);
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
        async fn mark_totp_verified(&self, id: Uuid) -> Result<(), DomainError> {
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
            self.idps.write().await.push(idp.clone());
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
    }

    struct NoopCacheInvalidator;

    #[async_trait::async_trait]
    impl CacheInvalidator for NoopCacheInvalidator {
        async fn notify(&self, _topic: &str, _tenant_id: TenantId) -> Result<(), DomainError> {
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

    async fn setup_app_with_email_capture() -> (
        Router,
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
            software_id: None,
            client_secret_expires_at: None,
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
            software_id: None,
            client_secret_expires_at: None,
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
            display_name: Some("Alice".into()),
            password_hash: Some(pw_hash),
            attributes: serde_json::Map::new(),
            tags: std::collections::BTreeMap::new(),
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        user_repo.upsert(&alice).await.unwrap();

        let keys = KeyManagerService::new(key_repo.clone(), crypto.clone());
        keys.ensure_active_key(tenant.id).await.unwrap();
        let hooks = HookPipeline::new(Arc::new(QuickJsScriptEngine::new()))
            .with_rest_client(Arc::new(HttpRestHookClient::new()))
            .with_token_issuer(keys.clone(), crypto.clone());

        let mut registry = GrantRegistry::new();
        registry.register(Arc::new(ClientCredentialsGrantHandler::new(
            keys.clone(),
            crypto.clone(),
        )));
        registry.register(Arc::new(AuthorizationCodeGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
            hooks.clone(),
        )));
        registry.register(Arc::new(RefreshTokenGrantHandler::new(
            token_repo.clone(),
            user_repo.clone(),
            keys.clone(),
            crypto.clone(),
        )));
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
        registry.register(Arc::new(Saml2BearerGrantHandler::new(
            keys.clone(),
            crypto.clone(),
        )));

        let resource_repo = Arc::new(InMemoryResourceRepo::default());
        let tokens = TokenService::new(
            client_repo.clone(),
            cimd.clone(),
            token_repo.clone(),
            crypto.clone(),
            crypto.clone(),
            registry,
        )
        .with_resources(resource_repo.clone());
        let consent_repo = Arc::new(InMemoryConsentRepo::default());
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
        .with_resources(resource_repo.clone());
        let device = DeviceAuthorizationService::new(
            client_repo.clone(),
            session_repo.clone(),
            token_repo,
            crypto.clone(),
        )
        .with_consents(consent_repo)
        .with_resources(resource_repo.clone());
        let mfa_repo = Arc::new(InMemoryMfaRepo::default());
        let mfa = MfaService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo,
            Arc::new(TotpAdapter::new()),
            Arc::new(LoggingEmailSender::new()),
            Arc::new(WebAuthnPasskeyProvider::new()),
            crypto.clone(),
            crypto.clone(),
        );
        let fed_repo = Arc::new(InMemoryFederationRepo::default());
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
                    idp_certificate_pem: String::new(),
                }),
                attribute_mapping: vec![AttributeMappingRule {
                    source_claim: "department".into(),
                    target_attribute: "dept".into(),
                }],
                tags: std::collections::BTreeMap::new(),
                enabled: true,
                created_at: now,
            })
            .await
            .unwrap();
        let tenant_repo = Arc::new(InMemoryTenantRepo(RwLock::new(vec![tenant.clone()])));
        let federation = FederationService::new(
            fed_repo.clone(),
            user_repo.clone(),
            session_repo,
            Arc::new(HttpOidcFederationClient::new()),
            Arc::new(Saml2SpClient::new()),
            hooks,
        );
        let tenants = TenantService::new(tenant_repo.clone());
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
        .with_resources(resource_repo.clone());
        let email_sender = Arc::new(CapturingEmailSender::default());
        let registration = RegistrationService::new(
            user_repo,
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

        let app = build_router(TestState {
            tenants,
            keys,
            tokens,
            auth,
            mfa,
            device,
            federation,
            admin,
            dcr,
            registration,
            templates: TemplateEngine::new(None),
        });
        (app, tenant, crypto, client_repo, email_sender)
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
            allowed_grants: grants,
            allowed_scopes: ScopeSet::from_scopes([Scope::parse("read:users").unwrap()]),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: true,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            software_id: None,
            client_secret_expires_at: None,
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
                        "current_password=password123&new_password=newpassword456",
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
                        r#"{"email":"alice@example.com","password":"newpassword456"}"#,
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

        // 5. SAML 2.0 Bearer assertion grant
        let saml_xml = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject><saml:NameID>saml-user@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{}" /></saml:Assertion>"#,
            (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339()
        );
        let saml_b64 = URL_SAFE_NO_PAD.encode(saml_xml.as_bytes());
        let saml_res = app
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
        assert_eq!(saml_res.status(), StatusCode::OK);
        let _ = (tenant, crypto);
    }

    #[tokio::test]
    async fn saml_federation_login_acs_and_metadata_work() {
        let (app, _tenant, _crypto, _clients) = setup_app().await;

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
        let url = Url::parse(loc).unwrap();
        let relay_state = url
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();

        let exp = (Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let resp_xml = format!(
            r#"<samlp:Response><saml:Assertion><saml:Subject><saml:NameID>fed-bob@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="{exp}" /><saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>platform</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        );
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
        assert_eq!(unauth.status(), StatusCode::FORBIDDEN);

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

        // 4. Local user tag enforcement: untagged alice cannot log in when siteId=site1 is required; tagged bob can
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
        assert_eq!(bearer_ui.status(), StatusCode::BAD_REQUEST);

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
        assert_eq!(acme["clients"][0]["id"], "acme-api");
        assert!(acme["clients"][0].get("secret").is_none());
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

        let hp_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .header("x-forwarded-for", "203.0.113.5")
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
                    .header("x-forwarded-for", "198.51.100.99")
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
                    .header("x-forwarded-for", "203.0.113.5")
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

        let weak_pw_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .header("x-forwarded-for", "203.0.113.5")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "newuser@acme.com",
                            "password": "weak",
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
        assert_eq!(weak_pw_res.status(), StatusCode::BAD_REQUEST);

        let ok_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .header("x-forwarded-for", "203.0.113.5")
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
                            "captcha_response": captcha_ans,
                            "captcha_token": captcha_token,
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

        let dup_reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/t/dev/auth/register")
                    .header("x-forwarded-for", "203.0.113.5")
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
                        .header("x-forwarded-for", "203.0.113.5")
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
                    .header("x-forwarded-for", "203.0.113.5")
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
                    .body(Body::from("grant_type=client_credentials&scope=rciam:admin"))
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
                    .body(Body::from("grant_type=client_credentials&scope=rciam:admin"))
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
}
