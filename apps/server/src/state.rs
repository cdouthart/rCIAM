use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRef;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use rciam_adapters_inbound::TemplateEngine;
use rciam_adapters_outbound::postgres::auth_flow_repo::{
    PostgresAuthFlowRepository, PostgresAuthFlowSessionRepository,
};
use rciam_adapters_outbound::{
    CompositeUserStoreProvider, CryptoProvider, HibpKAnonymityChecker,
    HttpBackchannelLogoutDispatcher, HttpCaptchaVerifier, HttpCimdResolver, HttpClientJwksFetcher,
    HttpEventWebhookDispatcher, HttpOidcFederationClient, HttpRestHookClient,
    HttpWebhookDispatcher, LoggingEmailSender, PostgresAuditEventRepository,
    PostgresAuthenticatorRepository, PostgresCacheInvalidator, PostgresClientRepository,
    PostgresConsentRepository, PostgresEmailJobDispatcher, PostgresEmailVerificationRepository,
    PostgresFederatedIdentityRepository, PostgresFederationRepository,
    PostgresGlobalScopeRepository, PostgresGlobalSettingsRepository, PostgresKeyRepository,
    PostgresMfaRecoveryCodeRepository, PostgresMfaRepository, PostgresOrganizationRepository,
    PostgresPasswordResetRepository, PostgresRbacRepository, PostgresResourceRepository,
    PostgresSessionRepository, PostgresTenantRepository, PostgresTokenContractRepository,
    PostgresTokenRepository, PostgresUserRepository, PostgresUserStoreRepository,
    PostgresWebhookRepository, QuickJsScriptEngine, Saml2SpClient, SecretCipher, TotpAdapter,
    WebAuthnPasskeyProvider,
};
use rciam_application::audit::{HmacPiiHasher, NoopAuditPublisher};
use rciam_application::{
    AccountRecoveryService, AdminAuthenticatorService, AdminService, AuthFlowEngine, AuthService,
    AuthorizationCodeGrantHandler, BaseUrlTenantRepository, ClientCredentialsGrantHandler,
    ClientSecretRotationService, DeviceAuthorizationService, DeviceCodeGrantHandler,
    DynamicClientRegistrationService, EmailOtpService, FederationService, GrantRegistry,
    HookPipeline, InMemoryOtpRateLimitStore, JwtBearerGrantHandler, KeyManagerService, MfaService,
    OrganizationService, RbacService, RefreshTokenGrantHandler, RegistrationService,
    Saml2BearerGrantHandler, SelfServiceAuthenticatorService, TenantService, TokenContractService,
    TokenExchangeGrantHandler, TokenService, UserStoreService, WebAuthnService, WebhookService,
};
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::ports::repositories::{
    CacheTopic, ClientRepository, FederationStateRepository, OtpRateLimitStore,
    RegistrationChallengeStore, TenantRepository, UserRepository,
};
use rciam_domain::values::web::{IssuerUrl, TenantSlug};

/// Application dependency-injection container shared across Axum handlers.
#[derive(Clone, FromRef)]
pub struct AppState {
    pub tenant_service: TenantService,
    pub key_manager: KeyManagerService,
    pub token_service: TokenService,
    pub auth_service: AuthService,
    pub mfa_service: MfaService,
    pub email_otp_service: EmailOtpService,
    pub webauthn_service: WebAuthnService,
    pub self_service_authenticators: SelfServiceAuthenticatorService,
    pub device_service: DeviceAuthorizationService,
    pub federation_service: FederationService,
    pub auth_flow_engine: AuthFlowEngine,
    pub admin_service: AdminService,
    pub admin_authenticator_service: AdminAuthenticatorService,
    pub secret_rotation_service: ClientSecretRotationService,
    pub dcr_service: DynamicClientRegistrationService,
    pub registration_service: RegistrationService,
    pub token_contract_service: TokenContractService,
    pub user_store_service: UserStoreService,
    pub recovery_service: AccountRecoveryService,
    pub organization_service: OrganizationService,
    pub rbac_service: RbacService,
    pub webhook_service: WebhookService,
    pub templates: TemplateEngine,
    #[from_ref(skip)]
    hooks: HookPipeline,
}

impl AppState {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self::new_with_audit(
            pool,
            Arc::new(NoopAuditPublisher),
            Arc::new(HmacPiiHasher::ephemeral()),
        )
    }

    #[must_use]
    pub fn new_with_audit(
        pool: PgPool,
        audit_publisher: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
    ) -> Self {
        Self::new_with_audit_and_email(
            pool,
            audit_publisher,
            pii_hasher,
            Arc::new(LoggingEmailSender::new()),
        )
    }

    #[must_use]
    pub fn new_with_audit_and_email(
        pool: PgPool,
        audit_publisher: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
        email_sender: Arc<dyn EmailSender>,
    ) -> Self {
        Self::new_with_federation_state(pool, audit_publisher, pii_hasher, email_sender, None)
    }

    #[must_use]
    pub fn new_with_federation_state(
        pool: PgPool,
        audit_publisher: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
        email_sender: Arc<dyn EmailSender>,
        federation_state: Option<(Arc<dyn FederationStateRepository>, bool)>,
    ) -> Self {
        Self::new_with_options(
            pool,
            audit_publisher,
            pii_hasher,
            email_sender,
            federation_state,
            None,
            None,
        )
    }

    #[must_use]
    pub fn new_with_options(
        pool: PgPool,
        audit_publisher: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
        email_sender: Arc<dyn EmailSender>,
        federation_state: Option<(Arc<dyn FederationStateRepository>, bool)>,
        config_base_url: Option<IssuerUrl>,
        global_admin_tenant: Option<TenantSlug>,
    ) -> Self {
        let env_secret = std::env::var("RCIAM_SECURITY__DPOP_NONCE_SECRET").ok();
        Self::new_with_security_options(
            pool,
            audit_publisher,
            pii_hasher,
            email_sender,
            federation_state,
            config_base_url,
            global_admin_tenant,
            env_secret.as_deref(),
            None,
            None,
            None,
            None,
            SecretCipher::noop(),
            false,
            None,
            None,
        )
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_security_options(
        pool: PgPool,
        audit_publisher: Arc<dyn AuditPublisher>,
        pii_hasher: Arc<dyn PiiHasher>,
        email_sender: Arc<dyn EmailSender>,
        federation_state: Option<(Arc<dyn FederationStateRepository>, bool)>,
        config_base_url: Option<IssuerUrl>,
        global_admin_tenant: Option<TenantSlug>,
        configured_dpop_nonce_secret: Option<&str>,
        configured_registration_hmac_secret: Option<&str>,
        configured_email_otp_hmac_secret: Option<&str>,
        registration_challenge_store: Option<Arc<dyn RegistrationChallengeStore>>,
        otp_rate_limit_store: Option<Arc<dyn OtpRateLimitStore>>,
        secret_cipher: SecretCipher,
        allow_localhost_outbound_http: bool,
        hibp_api_base_url: Option<&str>,
        webhook_service_override: Option<WebhookService>,
    ) -> Self {
        let base_url_repo = BaseUrlTenantRepository::new(
            Arc::new(
                PostgresTenantRepository::new(pool.clone()).with_cipher(secret_cipher.clone()),
            ),
            config_base_url,
        );
        let tenant_repo: Arc<dyn TenantRepository> = Arc::new(base_url_repo.clone());
        let global_scope_repo = Arc::new(PostgresGlobalScopeRepository::new(pool.clone()));
        let global_settings_repo = Arc::new(PostgresGlobalSettingsRepository::new(pool.clone()));
        let client_repo: Arc<dyn ClientRepository> = Arc::new(
            PostgresClientRepository::new(pool.clone()).with_cipher(secret_cipher.clone()),
        );
        let key_repo =
            Arc::new(PostgresKeyRepository::new(pool.clone()).with_cipher(secret_cipher.clone()));
        let user_repo: Arc<dyn UserRepository> =
            Arc::new(PostgresUserRepository::new(pool.clone()));
        let session_repo = Arc::new(PostgresSessionRepository::new(pool.clone()));
        let token_repo = Arc::new(PostgresTokenRepository::new(pool.clone()));
        let mfa_repo =
            Arc::new(PostgresMfaRepository::new(pool.clone()).with_cipher(secret_cipher.clone()));
        let fed_repo = Arc::new(
            PostgresFederationRepository::new(pool.clone()).with_cipher(secret_cipher.clone()),
        );
        let consent_repo = Arc::new(PostgresConsentRepository::new(pool.clone()));
        let email_verification_repo =
            Arc::new(PostgresEmailVerificationRepository::new(pool.clone()));
        let contract_repo = Arc::new(PostgresTokenContractRepository::new(pool.clone()));
        let resource_repo = Arc::new(PostgresResourceRepository::new(pool.clone()));
        let auth_flow_repo = Arc::new(PostgresAuthFlowRepository::new(pool.clone()));
        let auth_flow_session_repo = Arc::new(PostgresAuthFlowSessionRepository::new(pool.clone()));
        let token_contract_service = TokenContractService::new(contract_repo.clone());
        let invalidator = Arc::new(PostgresCacheInvalidator::new(pool.clone()));
        let cimd = Arc::new(
            HttpCimdResolver::new(Duration::from_secs(300))
                .with_allow_localhost(allow_localhost_outbound_http),
        );
        let jwks_fetcher = Arc::new(
            HttpClientJwksFetcher::new(Duration::from_secs(300))
                .with_allow_localhost(allow_localhost_outbound_http),
        );
        let crypto = Arc::new(CryptoProvider::new());
        let totp = Arc::new(TotpAdapter::new());
        let passkeys = Arc::new(WebAuthnPasskeyProvider::new());
        let tenant_service = TenantService::new(tenant_repo.clone());
        let key_manager = KeyManagerService::new(key_repo.clone(), crypto.clone());
        let hooks = HookPipeline::new(Arc::new(
            QuickJsScriptEngine::new().with_allow_localhost(allow_localhost_outbound_http),
        ))
        .with_rest_client(Arc::new(
            HttpRestHookClient::new().with_allow_localhost(allow_localhost_outbound_http),
        ))
        .with_token_issuer(key_manager.clone(), crypto.clone())
        .with_audit_publisher(audit_publisher.clone());

        let dpop_nonce_secret = match configured_dpop_nonce_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => rciam_application::grants::derive_dpop_nonce_secret(raw),
            None => {
                tracing::warn!(
                    "security.dpop_nonce_secret (RCIAM_SECURITY__DPOP_NONCE_SECRET) is unset; generating ephemeral DPoP-Nonce HMAC secret"
                );
                rciam_application::grants::generate_dpop_nonce_secret()
            }
        };

        let org_repo = Arc::new(PostgresOrganizationRepository::new(pool.clone()));
        let organization_service =
            OrganizationService::new(org_repo, user_repo.clone(), fed_repo.clone())
                .with_email_sender(email_sender.clone())
                .with_audit_publisher(audit_publisher.clone());

        let rbac_repo = Arc::new(PostgresRbacRepository::new(pool.clone()));
        let rbac_service =
            RbacService::new(rbac_repo.clone()).with_audit_publisher(audit_publisher.clone());

        let mut registry = GrantRegistry::new();
        registry.register(Arc::new(
            ClientCredentialsGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_token_contracts(token_contract_service.clone())
                .with_rbac(rbac_service.clone()),
        ));
        registry.register(Arc::new(
            AuthorizationCodeGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                key_manager.clone(),
                crypto.clone(),
                hooks.clone(),
            )
            .with_sessions(session_repo.clone())
            .with_token_contracts(token_contract_service.clone())
            .with_organizations(organization_service.clone())
            .with_rbac(rbac_service.clone()),
        ));
        registry.register(Arc::new(
            RefreshTokenGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                key_manager.clone(),
                crypto.clone(),
            )
            .with_sessions(session_repo.clone())
            .with_token_contracts(token_contract_service.clone())
            .with_hooks(hooks.clone())
            .with_organizations(organization_service.clone())
            .with_rbac(rbac_service.clone()),
        ));
        registry.register(Arc::new(
            DeviceCodeGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                key_manager.clone(),
                crypto.clone(),
            )
            .with_sessions(session_repo.clone())
            .with_token_contracts(token_contract_service.clone())
            .with_rbac(rbac_service.clone()),
        ));
        registry.register(Arc::new(
            TokenExchangeGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_sessions(session_repo.clone())
                .with_users(user_repo.clone())
                .with_token_contracts(token_contract_service.clone())
                .with_rbac(rbac_service.clone()),
        ));
        registry.register(Arc::new(
            JwtBearerGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_tokens(token_repo.clone())
                .with_token_contracts(token_contract_service.clone()),
        ));
        let saml_fed_client = Arc::new(Saml2SpClient::new());
        registry.register(Arc::new(
            Saml2BearerGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_saml_verifier(saml_fed_client.clone())
                .with_federation_repo(fed_repo.clone())
                .with_token_contracts(token_contract_service.clone()),
        ));

        let token_service = TokenService::new(
            client_repo.clone(),
            cimd.clone(),
            token_repo.clone(),
            crypto.clone(),
            crypto.clone(),
            registry,
        )
        .with_sessions(session_repo.clone())
        .with_keys(key_manager.clone())
        .with_resources(resource_repo.clone())
        .with_jwks_fetcher(jwks_fetcher.clone())
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_audit_publisher(audit_publisher.clone());

        let auth_service = AuthService::new(
            user_repo.clone(),
            session_repo.clone(),
            client_repo.clone(),
            cimd,
            token_repo.clone(),
            key_manager.clone(),
            crypto.clone(),
            crypto.clone(),
            hooks.clone(),
        )
        .with_consents(consent_repo.clone())
        .with_resources(resource_repo.clone())
        .with_organizations(organization_service.clone())
        .with_rbac(rbac_service.clone())
        .with_jwks_fetcher(jwks_fetcher)
        .with_backchannel_logout_dispatcher(Arc::new(
            HttpBackchannelLogoutDispatcher::new()
                .with_allow_localhost(allow_localhost_outbound_http),
        ))
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let mut hibp =
            HibpKAnonymityChecker::new().with_allow_localhost(allow_localhost_outbound_http);
        if let Some(url) = hibp_api_base_url.map(str::trim).filter(|s| !s.is_empty()) {
            hibp = hibp.with_base_url(url);
        }
        let breach_checker = Arc::new(hibp);

        let mfa_service = MfaService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            totp.clone(),
            email_sender.clone(),
            passkeys.clone(),
            crypto.clone(),
            crypto.clone(),
        )
        .with_clients(client_repo.clone())
        .with_tenants(tenant_repo.clone())
        .with_federation(fed_repo.clone())
        .with_breach_checker(breach_checker.clone())
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let mut registration_service = RegistrationService::new(
            user_repo.clone(),
            email_verification_repo,
            crypto.clone(),
            email_sender.clone(),
            Arc::new(HttpCaptchaVerifier::new()),
        )
        .with_hmac_secret(configured_registration_hmac_secret.or(configured_dpop_nonce_secret))
        .with_breach_checker(breach_checker.clone())
        .with_audit_publisher(audit_publisher.clone());
        if let Some(store) = registration_challenge_store {
            registration_service = registration_service.with_challenge_store(store);
        }

        let device_service = DeviceAuthorizationService::new(
            client_repo.clone(),
            session_repo.clone(),
            token_repo.clone(),
            crypto.clone(),
        )
        .with_users(user_repo.clone())
        .with_consents(consent_repo)
        .with_resources(resource_repo.clone())
        .with_audit_publisher(audit_publisher.clone());

        let federated_identity_repo =
            Arc::new(PostgresFederatedIdentityRepository::new(pool.clone()));
        let authenticator_repo = Arc::new(PostgresAuthenticatorRepository::new(pool.clone()));
        let pending_link_hmac_secret = {
            let mut material = String::from("rciam-pending-link-hmac-v1:");
            for b in dpop_nonce_secret {
                use std::fmt::Write;
                let _ = write!(&mut material, "{b:02x}");
            }
            rciam_application::grants::derive_dpop_nonce_secret(&material)
        };
        let oidc_fed_client = Arc::new(
            HttpOidcFederationClient::new().with_allow_localhost(allow_localhost_outbound_http),
        );
        let mut federation_service = FederationService::new(
            fed_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            oidc_fed_client.clone(),
            saml_fed_client,
            hooks.clone(),
        )
        .with_federated_identities(federated_identity_repo)
        .with_rbac_repo(rbac_repo)
        .with_authenticators(authenticator_repo.clone())
        .with_secret_hasher(crypto.clone())
        .with_pending_link_hmac_secret(pending_link_hmac_secret)
        .with_key_manager(key_manager.clone())
        .with_tokens(token_repo.clone())
        .with_audit_publisher(audit_publisher.clone());
        if let Some((store, write_valkey_state)) = federation_state {
            federation_service = federation_service.with_state_store(store, write_valkey_state);
        }

        let user_store_repo = Arc::new(
            PostgresUserStoreRepository::new(pool.clone()).with_cipher(secret_cipher.clone()),
        );
        let password_reset_repo = Arc::new(PostgresPasswordResetRepository::new(pool.clone()));
        let recovery_code_repo = Arc::new(PostgresMfaRecoveryCodeRepository::new(pool.clone()));
        let user_store_provider = Arc::new(CompositeUserStoreProvider::new());
        let user_store_service = UserStoreService::new(
            user_store_repo,
            user_repo.clone(),
            user_store_provider,
            crypto.clone(),
        )
        .with_audit_publisher(audit_publisher.clone());
        let recovery_service = AccountRecoveryService::new(
            user_repo.clone(),
            password_reset_repo,
            recovery_code_repo,
            user_store_service.clone(),
            session_repo.clone(),
            token_repo.clone(),
            email_sender.clone(),
            crypto.clone(),
        )
        .with_breach_checker(breach_checker)
        .with_audit_publisher(audit_publisher.clone());

        let email_otp_hmac_secret = match configured_email_otp_hmac_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => rciam_application::grants::derive_dpop_nonce_secret(raw),
            None => {
                tracing::warn!(
                    "security.email_otp_hmac_secret (RCIAM_SECURITY__EMAIL_OTP_HMAC_SECRET) is unset; deriving domain-separated key from DPoP-Nonce secret"
                );
                let mut material = String::from("rciam-email-otp-hmac-v1:");
                for b in dpop_nonce_secret {
                    use std::fmt::Write;
                    let _ = write!(&mut material, "{b:02x}");
                }
                rciam_application::grants::derive_dpop_nonce_secret(&material)
            }
        };
        let otp_rate_limit_store =
            otp_rate_limit_store.unwrap_or_else(|| Arc::new(InMemoryOtpRateLimitStore::new()));
        let email_otp_service = EmailOtpService::new(
            user_repo.clone(),
            mfa_repo.clone(),
            email_sender.clone(),
            otp_rate_limit_store.clone(),
            email_otp_hmac_secret,
        )
        .with_job_dispatcher(Arc::new(PostgresEmailJobDispatcher::new(
            pool.clone(),
            secret_cipher.clone(),
        )))
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let webauthn_service = WebAuthnService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            authenticator_repo.clone(),
            passkeys.clone(),
        )
        .with_audit_publisher(audit_publisher.clone());

        let self_service_authenticators = SelfServiceAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            mfa_repo.clone(),
            authenticator_repo.clone(),
            authenticator_repo.clone(),
            totp.clone(),
            passkeys.clone(),
            email_sender.clone(),
            email_otp_hmac_secret,
        )
        .with_tokens(token_repo.clone())
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let admin_authenticator_service = AdminAuthenticatorService::new(
            user_repo.clone(),
            session_repo.clone(),
            mfa_repo.clone(),
            authenticator_repo,
            email_sender.clone(),
            email_otp_hmac_secret,
        )
        .with_tokens(token_repo.clone())
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let auth_flow_engine = AuthFlowEngine::new(
            auth_flow_repo.clone(),
            auth_flow_session_repo,
            client_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            federation_service.clone(),
            mfa_repo.clone(),
            mfa_repo,
            totp,
            email_sender.clone(),
            passkeys,
            crypto.clone(),
            crypto.clone(),
            hooks.clone(),
        )
        .with_user_store_service(user_store_service.clone())
        .with_recovery_service(recovery_service.clone())
        .with_organizations(organization_service.clone())
        .with_rbac(rbac_service.clone())
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher);

        let secret_rotation_service = ClientSecretRotationService::new(
            tenant_repo.clone(),
            client_repo.clone(),
            crypto.clone(),
            invalidator.clone(),
        )
        .with_email_sender(email_sender.clone())
        .with_webhook_dispatcher(Arc::new(
            HttpWebhookDispatcher::new().with_allow_localhost(allow_localhost_outbound_http),
        ))
        .with_audit_publisher(audit_publisher.clone());

        let admin_service = AdminService::new(
            tenant_repo.clone(),
            client_repo.clone(),
            user_repo.clone(),
            key_repo,
            fed_repo,
            key_manager.clone(),
            crypto.clone(),
            crypto.clone(),
            invalidator.clone(),
        )
        .with_tenant_service(tenant_service.clone())
        .with_global_scope_repo(global_scope_repo.clone())
        .with_global_settings(global_settings_repo, base_url_repo)
        .with_global_admin_tenant(global_admin_tenant)
        .with_token_contracts(contract_repo, token_contract_service.clone())
        .with_resources(resource_repo.clone())
        .with_session_repos(session_repo.clone(), token_repo.clone())
        .with_tokens(token_repo.clone())
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_oidc_client(oidc_fed_client)
        .with_auth_flows(auth_flow_repo)
        .with_secret_rotation(secret_rotation_service.clone())
        .with_rbac(rbac_service.clone())
        .with_audit_publisher(audit_publisher.clone())
        .with_audit_events(Arc::new(PostgresAuditEventRepository::new(pool.clone())));

        let dcr_service = DynamicClientRegistrationService::new(
            tenant_repo,
            client_repo.clone(),
            key_manager.clone(),
            crypto.clone(),
            crypto.clone(),
            invalidator,
        )
        .with_resources(resource_repo)
        .with_global_scopes(global_scope_repo)
        .with_tokens(token_repo)
        .with_dpop_nonce_secret(dpop_nonce_secret)
        .with_audit_publisher(audit_publisher.clone());

        let webhook_service = webhook_service_override.unwrap_or_else(|| {
            WebhookService::new(
                Arc::new(PostgresWebhookRepository::new(pool).with_cipher(secret_cipher)),
                Arc::new(
                    HttpEventWebhookDispatcher::new()
                        .with_allow_localhost(allow_localhost_outbound_http),
                ),
                audit_publisher,
                allow_localhost_outbound_http,
            )
        });

        Self {
            tenant_service,
            key_manager,
            token_service,
            auth_service,
            mfa_service,
            email_otp_service,
            webauthn_service,
            self_service_authenticators,
            device_service,
            federation_service,
            auth_flow_engine,
            admin_service,
            admin_authenticator_service,
            secret_rotation_service,
            dcr_service,
            registration_service,
            token_contract_service,
            user_store_service,
            recovery_service,
            organization_service,
            rbac_service,
            webhook_service,
            templates: TemplateEngine::default(),
            hooks,
        }
    }

    /// Spawns the PostgreSQL `LISTEN rciam_cache_invalidation` task managed by `shutdown`.
    pub fn spawn_cache_invalidation_listener(
        &self,
        pool: PgPool,
        shutdown: CancellationToken,
    ) -> JoinHandle<()> {
        spawn_state_cache_invalidation_listener(
            pool,
            self.tenant_service.clone(),
            self.key_manager.clone(),
            self.token_contract_service.clone(),
            self.admin_service.clone(),
            self.hooks.clone(),
            shutdown,
        )
    }
}

#[derive(serde::Deserialize)]
struct CacheInvalidationPayload {
    topic: String,
    tenant_id: rciam_domain::values::ids::TenantId,
    published_at_ms: Option<i64>,
}

async fn sleep_or_shutdown(duration: Duration, shutdown: &CancellationToken) -> bool {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => true,
        () = tokio::time::sleep(duration) => false,
    }
}

fn spawn_state_cache_invalidation_listener(
    pool: PgPool,
    tenant_service: TenantService,
    key_manager: KeyManagerService,
    token_contract_service: TokenContractService,
    admin_service: AdminService,
    hooks: HookPipeline,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        'outer: loop {
            if shutdown.is_cancelled() {
                break;
            }
            tenant_service.invalidate_all();
            key_manager.invalidate_all();
            token_contract_service.invalidate_all();
            admin_service.invalidate_discovery();
            hooks.invalidate_all_client_credentials();
            let mut listener = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                res = sqlx::postgres::PgListener::connect_with(&pool) => match res {
                    Ok(listener) => listener,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to connect cache invalidation listener");
                        if sleep_or_shutdown(Duration::from_secs(2), &shutdown).await {
                            break;
                        }
                        continue;
                    }
                }
            };
            listener.eager_reconnect(false);
            let listened = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                res = listener.listen("rciam_cache_invalidation") => res,
            };
            if let Err(e) = listened {
                tracing::warn!(error = %e, "failed to LISTEN on cache invalidation channel");
                if sleep_or_shutdown(Duration::from_secs(2), &shutdown).await {
                    break;
                }
                continue;
            }
            if let Err(err) = admin_service.reload_global_settings().await {
                tracing::warn!(error = %err, "failed to reload global settings");
            }
            tenant_service.invalidate_all();
            key_manager.invalidate_all();
            token_contract_service.invalidate_all();
            admin_service.invalidate_discovery();
            hooks.invalidate_all_client_credentials();
            tracing::info!("listening for cluster cache invalidation events");

            loop {
                let notif = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        tracing::info!("cache invalidation listener shutting down");
                        break 'outer;
                    }
                    res = listener.try_recv() => match res {
                        Ok(Some(notif)) => notif,
                        Ok(None) => {
                            tracing::warn!("cache invalidation listener disconnected");
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "cache invalidation listener failed");
                            break;
                        }
                    }
                };
                match serde_json::from_str::<CacheInvalidationPayload>(notif.payload()) {
                    Ok(payload) => {
                        let parsed_topic = CacheTopic::from_wire(&payload.topic);
                        #[cfg(feature = "metrics")]
                        if let Some(topic) = parsed_topic {
                            metrics::counter!(
                                "rciam_cache_invalidations_total",
                                "topic" => topic.as_str(),
                            )
                            .increment(1);
                        }
                        match parsed_topic {
                            Some(CacheTopic::Tenant) => {
                                if let Err(err) = admin_service.reload_global_settings().await {
                                    tracing::warn!(error = %err, "failed to reload global settings");
                                }
                                tenant_service.invalidate_all();
                                admin_service.invalidate_discovery();
                                if payload.tenant_id.as_uuid().is_nil() {
                                    hooks.invalidate_all_client_credentials();
                                } else {
                                    hooks.invalidate_tenant_client_credentials(payload.tenant_id);
                                }
                                tracing::debug!(tenant_id = %payload.tenant_id, "invalidated tenant cache");
                            }
                            Some(CacheTopic::Jwks) => {
                                key_manager.invalidate_tenant(payload.tenant_id);
                                if payload.tenant_id.as_uuid().is_nil() {
                                    hooks.invalidate_all_client_credentials();
                                } else {
                                    hooks.invalidate_tenant_client_credentials(payload.tenant_id);
                                }
                                tracing::debug!(tenant_id = %payload.tenant_id, "invalidated key manager cache");
                            }
                            Some(CacheTopic::Clients) => {
                                if payload.tenant_id.as_uuid().is_nil() {
                                    hooks.invalidate_all_client_credentials();
                                } else {
                                    hooks.invalidate_tenant_client_credentials(payload.tenant_id);
                                }
                                tracing::debug!(tenant_id = %payload.tenant_id, "invalidated hook client credentials cache");
                            }
                            Some(CacheTopic::TokenContracts) => {
                                token_contract_service.invalidate_all();
                                tracing::debug!(tenant_id = %payload.tenant_id, "invalidated token contract cache");
                            }
                            Some(CacheTopic::AuthFlows | CacheTopic::GlobalScopes) => {
                                admin_service.invalidate_discovery();
                            }
                            _ => {
                                tracing::debug!(
                                    topic = payload.topic,
                                    "ignored cache invalidation topic"
                                );
                            }
                        }
                        if let Some(delay_ms) = payload.published_at_ms.and_then(|published| {
                            chrono::Utc::now().timestamp_millis().checked_sub(published)
                        }) {
                            tracing::debug!(delay_ms, "cache invalidation applied");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, payload = notif.payload(), "invalid cache invalidation payload");
                    }
                }
            }
            tenant_service.invalidate_all();
            key_manager.invalidate_all();
            token_contract_service.invalidate_all();
            admin_service.invalidate_discovery();
            hooks.invalidate_all_client_credentials();
            if sleep_or_shutdown(Duration::from_secs(2), &shutdown).await {
                break;
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::str::FromStr;

    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::values::ids::TenantId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    use super::*;

    #[test]
    fn invalidation_payload_accepts_old_and_timestamped_messages() {
        let tenant_id = "00000000-0000-4000-8000-000000000001";
        let old = serde_json::json!({"topic": "tenant", "tenant_id": tenant_id});
        let new =
            serde_json::json!({"topic": "tenant", "tenant_id": tenant_id, "published_at_ms": 123});
        assert_eq!(
            serde_json::from_value::<CacheInvalidationPayload>(old)
                .unwrap()
                .published_at_ms,
            None
        );
        assert_eq!(
            serde_json::from_value::<CacheInvalidationPayload>(new)
                .unwrap()
                .published_at_ms,
            Some(123)
        );
        assert_eq!(CacheTopic::from_wire("keys"), Some(CacheTopic::Jwks));
        assert_eq!(
            CacheTopic::from_wire(CacheTopic::Jwks.as_str()),
            Some(CacheTopic::Jwks)
        );
        assert_eq!(CacheTopic::from_wire("unknown"), None);
    }

    #[tokio::test]
    async fn http_client_jwks_fetcher_and_private_key_jwt_e2e_resolves_jwks_uri_and_blocks_ssrf() {
        use rciam_application::audit::NoopAuditPublisher;
        use rciam_application::client_auth::{
            JWT_BEARER_ASSERTION_TYPE, authenticate_client_with_options,
        };
        use rciam_domain::error::{DomainError, OAuthErrorCode};
        use rciam_domain::models::audit::TenantRef;
        use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
        use rciam_domain::models::key::SigningAlgorithm;
        use rciam_domain::models::resource::ClientResourcePolicy;
        use rciam_domain::ports::crypto::TokenSigner;
        use rciam_domain::values::ids::{ClientId, KeyId};
        use rciam_domain::values::oauth::ScopeSet;
        use std::collections::BTreeSet;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let crypto = CryptoProvider::new();
        let tenant_id = TenantId::new();
        let key = crypto
            .generate_signing_key(
                tenant_id,
                KeyId::parse("client-ed-1").unwrap(),
                SigningAlgorithm::EdDSA,
            )
            .await
            .unwrap();
        let jwks_payload = serde_json::json!({ "keys": [key.public_jwk] }).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    jwks_payload.len(),
                    jwks_payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let now = chrono::Utc::now();
        let client_id = ClientId::parse("jwks-uri-svc").unwrap();
        let aud = "https://auth.example.com/t/acme/oauth/token".to_owned();
        let assertion = crypto
            .sign_jwt(
                &key,
                &serde_json::json!({
                    "iss": client_id.as_str(),
                    "sub": client_id.as_str(),
                    "aud": aud,
                    "iat": now.timestamp(),
                    "exp": now.timestamp() + 60,
                    "jti": "test-jti-jwks-uri-1",
                }),
            )
            .await
            .unwrap();

        let mut client = Client {
            id: client_id,
            tenant_id,
            name: "JWKS URI Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            secret_hash: None,
            jwks: None,
            jwks_uri: Some(format!("http://{addr}/jwks.json")),
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: ScopeSet::default(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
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

        let fetcher =
            HttpClientJwksFetcher::new(Duration::from_secs(300)).with_allow_localhost(true);
        authenticate_client_with_options(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some(&assertion),
            std::slice::from_ref(&aud),
            &crypto,
            &crypto,
            TenantRef::system(),
            &NoopAuditPublisher,
            None,
            Some(&fetcher),
        )
        .await
        .unwrap();

        // SSRF check: cloud metadata endpoint 169.254.169.254 is blocked even when allow_localhost=true.
        client.jwks_uri = Some("http://169.254.169.254/latest/meta-data/jwks.json".into());
        let err = authenticate_client_with_options(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some(&assertion),
            std::slice::from_ref(&aud),
            &crypto,
            &crypto,
            TenantRef::system(),
            &NoopAuditPublisher,
            None,
            Some(&fetcher),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                ..
            }
        ));
    }

    #[tokio::test]
    #[ignore = "requires a dedicated PostgreSQL database with permission to terminate its own connections"]
    async fn discovery_invalidation_reaches_replicas_and_recovers_after_disconnect() {
        let url = std::env::var("RCIAM_TEST_DATABASE_URL").unwrap();
        let tenant_id = TenantId::new();
        let app_a = format!("rciam-invalidation-a-{tenant_id}");
        let app_b = format!("rciam-invalidation-b-{tenant_id}");
        let pool_a = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(
                PgConnectOptions::from_str(&url)
                    .unwrap()
                    .application_name(&app_a),
            )
            .await
            .unwrap();
        let pool_b = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(
                PgConnectOptions::from_str(&url)
                    .unwrap()
                    .application_name(&app_b),
            )
            .await
            .unwrap();
        sqlx::migrate!("../../migrations")
            .run(&pool_a)
            .await
            .unwrap();
        let shutdown = CancellationToken::new();
        let first = AppState::new(pool_a.clone());
        let second = AppState::new(pool_b.clone());
        let first_listener =
            first.spawn_cache_invalidation_listener(pool_a.clone(), shutdown.clone());
        let second_listener =
            second.spawn_cache_invalidation_listener(pool_b.clone(), shutdown.clone());

        async fn listener_pid(pool: &PgPool, name: &str, previous: Option<i32>) -> i32 {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let pid: Option<i32> = sqlx::query_scalar(
                        "SELECT pid FROM pg_stat_activity WHERE application_name = $1 \
                         AND state = 'idle' AND query LIKE 'LISTEN%rciam_cache_invalidation%'",
                    )
                    .bind(name)
                    .fetch_optional(pool)
                    .await
                    .unwrap();
                    if let Some(pid) = pid
                        && Some(pid) != previous
                    {
                        break pid;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap()
        }

        listener_pid(&pool_a, &app_a, None).await;
        let old_pid = listener_pid(&pool_a, &app_b, None).await;
        let now = chrono::Utc::now();
        let tenant = Tenant {
            id: tenant_id,
            slug: TenantSlug::parse("invalidation-test").unwrap(),
            display_name: "invalidation test".into(),
            issuer: IssuerUrl::parse("https://test.invalid/t/invalidation-test").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let scope = format!("invalidation-{}", tenant_id.as_uuid());
        let missed_scope = format!("missed-{}", tenant_id.as_uuid());
        assert!(
            !second
                .admin_service
                .discovery_document(&tenant)
                .await
                .unwrap()
                .scopes_supported
                .contains(&scope)
        );
        let admin_ctx = rciam_domain::models::security::RequestContext::new(
            tenant.clone(),
            rciam_domain::models::security::PrincipalClaims::from_jwt_claims(serde_json::json!({
                "sub": "invalidation-test-admin",
                "iss": tenant.issuer.as_str(),
                "tenant_id": tenant.id.as_uuid().to_string(),
                "tenant_slug": tenant.slug.as_str(),
                "scope": "rciam:admin:global"
            })),
        );
        first
            .admin_service
            .upsert_global_scope(&admin_ctx, scope.clone(), String::new())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if second
                    .admin_service
                    .discovery_document(&tenant)
                    .await
                    .unwrap()
                    .scopes_supported
                    .contains(&scope)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        sqlx::query("SELECT pg_terminate_backend($1)")
            .bind(old_pid)
            .execute(&pool_a)
            .await
            .unwrap();
        sqlx::query("INSERT INTO global_scopes (name, description) VALUES ($1, '')")
            .bind(&missed_scope)
            .execute(&pool_a)
            .await
            .unwrap();
        listener_pid(&pool_a, &app_b, Some(old_pid)).await;
        assert!(
            second
                .admin_service
                .discovery_document(&tenant)
                .await
                .unwrap()
                .scopes_supported
                .contains(&missed_scope)
        );
        first
            .admin_service
            .delete_global_scope(&admin_ctx, &scope)
            .await
            .unwrap();
        first
            .admin_service
            .delete_global_scope(&admin_ctx, &missed_scope)
            .await
            .unwrap();
        shutdown.cancel();
        first_listener.await.unwrap();
        second_listener.await.unwrap();
    }
}
