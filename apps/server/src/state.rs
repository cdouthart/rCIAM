use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRef;
use sqlx::PgPool;

use rciam_adapters_inbound::TemplateEngine;
use rciam_adapters_outbound::postgres::auth_flow_repo::{
    PostgresAuthFlowRepository, PostgresAuthFlowSessionRepository,
};
use rciam_adapters_outbound::{
    CryptoProvider, HttpCaptchaVerifier, HttpCimdResolver, HttpOidcFederationClient,
    HttpRestHookClient, LoggingEmailSender, PostgresCacheInvalidator, PostgresClientRepository,
    PostgresConsentRepository, PostgresEmailVerificationRepository, PostgresFederationRepository,
    PostgresGlobalScopeRepository, PostgresKeyRepository, PostgresMfaRepository,
    PostgresResourceRepository, PostgresSessionRepository, PostgresTenantRepository,
    PostgresTokenContractRepository, PostgresTokenRepository, PostgresUserRepository,
    QuickJsScriptEngine, Saml2SpClient, TotpAdapter, WebAuthnPasskeyProvider,
};
use rciam_application::audit::{HmacPiiHasher, NoopAuditPublisher};
use rciam_application::{
    AdminService, AuthFlowEngine, AuthService, AuthorizationCodeGrantHandler,
    ClientCredentialsGrantHandler, DeviceAuthorizationService, DeviceCodeGrantHandler,
    DynamicClientRegistrationService, FederationService, GrantRegistry, HookPipeline,
    JwtBearerGrantHandler, KeyManagerService, MfaService, RefreshTokenGrantHandler,
    RegistrationService, Saml2BearerGrantHandler, TenantService, TokenContractService,
    TokenExchangeGrantHandler, TokenService,
};
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::SecretHasher;
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::ports::repositories::{ClientRepository, UserRepository};

/// Application dependency-injection container shared across Axum handlers.
#[derive(Clone, FromRef)]
pub struct AppState {
    pub tenant_service: TenantService,
    pub key_manager: KeyManagerService,
    pub token_service: TokenService,
    pub auth_service: AuthService,
    pub mfa_service: MfaService,
    pub device_service: DeviceAuthorizationService,
    pub federation_service: FederationService,
    pub auth_flow_engine: AuthFlowEngine,
    pub admin_service: AdminService,
    pub dcr_service: DynamicClientRegistrationService,
    pub registration_service: RegistrationService,
    pub token_contract_service: TokenContractService,
    pub templates: TemplateEngine,
    pub client_repo: Arc<dyn ClientRepository>,
    pub user_repo: Arc<dyn UserRepository>,
    pub secret_hasher: Arc<dyn SecretHasher>,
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
        let tenant_repo = Arc::new(PostgresTenantRepository::new(pool.clone()));
        let global_scope_repo = Arc::new(PostgresGlobalScopeRepository::new(pool.clone()));
        let client_repo: Arc<dyn ClientRepository> =
            Arc::new(PostgresClientRepository::new(pool.clone()));
        let key_repo = Arc::new(PostgresKeyRepository::new(pool.clone()));
        let user_repo: Arc<dyn UserRepository> =
            Arc::new(PostgresUserRepository::new(pool.clone()));
        let session_repo = Arc::new(PostgresSessionRepository::new(pool.clone()));
        let token_repo = Arc::new(PostgresTokenRepository::new(pool.clone()));
        let mfa_repo = Arc::new(PostgresMfaRepository::new(pool.clone()));
        let fed_repo = Arc::new(PostgresFederationRepository::new(pool.clone()));
        let consent_repo = Arc::new(PostgresConsentRepository::new(pool.clone()));
        let email_verification_repo =
            Arc::new(PostgresEmailVerificationRepository::new(pool.clone()));
        let contract_repo = Arc::new(PostgresTokenContractRepository::new(pool.clone()));
        let resource_repo = Arc::new(PostgresResourceRepository::new(pool.clone()));
        let auth_flow_repo = Arc::new(PostgresAuthFlowRepository::new(pool.clone()));
        let auth_flow_session_repo = Arc::new(PostgresAuthFlowSessionRepository::new(pool.clone()));
        let token_contract_service = TokenContractService::new(contract_repo.clone());
        let invalidator = Arc::new(PostgresCacheInvalidator::new(pool.clone()));
        let cimd = Arc::new(HttpCimdResolver::new(Duration::from_secs(300)));
        let crypto = Arc::new(CryptoProvider::new());
        let totp = Arc::new(TotpAdapter::new());
        let passkeys = Arc::new(WebAuthnPasskeyProvider::new());
        let tenant_service = TenantService::new(tenant_repo.clone());
        let key_manager = KeyManagerService::new(key_repo.clone(), crypto.clone());
        let hooks = HookPipeline::new(Arc::new(QuickJsScriptEngine::new()))
            .with_rest_client(Arc::new(HttpRestHookClient::new()))
            .with_token_issuer(key_manager.clone(), crypto.clone())
            .with_audit_publisher(audit_publisher.clone());

        let mut registry = GrantRegistry::new();
        registry.register(Arc::new(
            ClientCredentialsGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_token_contracts(token_contract_service.clone()),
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
            .with_token_contracts(token_contract_service.clone()),
        ));
        registry.register(Arc::new(
            RefreshTokenGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                key_manager.clone(),
                crypto.clone(),
            )
            .with_sessions(session_repo.clone())
            .with_token_contracts(token_contract_service.clone()),
        ));
        registry.register(Arc::new(
            DeviceCodeGrantHandler::new(
                token_repo.clone(),
                user_repo.clone(),
                key_manager.clone(),
                crypto.clone(),
            )
            .with_token_contracts(token_contract_service.clone()),
        ));
        registry.register(Arc::new(
            TokenExchangeGrantHandler::new(key_manager.clone(), crypto.clone())
                .with_token_contracts(token_contract_service.clone()),
        ));
        registry.register(Arc::new(JwtBearerGrantHandler::new(
            key_manager.clone(),
            crypto.clone(),
        )));
        registry.register(Arc::new(Saml2BearerGrantHandler::new(
            key_manager.clone(),
            crypto.clone(),
        )));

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
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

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
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher.clone());

        let registration_service = RegistrationService::new(
            user_repo.clone(),
            email_verification_repo,
            crypto.clone(),
            email_sender.clone(),
            Arc::new(HttpCaptchaVerifier::new()),
        )
        .with_audit_publisher(audit_publisher.clone());

        let device_service = DeviceAuthorizationService::new(
            client_repo.clone(),
            session_repo.clone(),
            token_repo.clone(),
            crypto.clone(),
        )
        .with_consents(consent_repo)
        .with_resources(resource_repo.clone())
        .with_audit_publisher(audit_publisher.clone());

        let oidc_fed_client = Arc::new(HttpOidcFederationClient::new());
        let federation_service = FederationService::new(
            fed_repo.clone(),
            user_repo.clone(),
            session_repo.clone(),
            oidc_fed_client.clone(),
            Arc::new(Saml2SpClient::new()),
            hooks.clone(),
        )
        .with_key_manager(key_manager.clone())
        .with_tokens(token_repo.clone())
        .with_audit_publisher(audit_publisher.clone());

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
            email_sender,
            passkeys,
            crypto.clone(),
            crypto.clone(),
            hooks,
        )
        .with_audit_publisher(audit_publisher.clone())
        .with_pii_hasher(pii_hasher);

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
        .with_global_scope_repo(global_scope_repo)
        .with_token_contracts(contract_repo, token_contract_service.clone())
        .with_resources(resource_repo.clone())
        .with_session_repos(session_repo.clone(), token_repo.clone())
        .with_oidc_client(oidc_fed_client)
        .with_auth_flows(auth_flow_repo)
        .with_audit_publisher(audit_publisher.clone());

        let dcr_service = DynamicClientRegistrationService::new(
            tenant_repo,
            client_repo.clone(),
            key_manager.clone(),
            crypto.clone(),
            crypto.clone(),
            invalidator,
        )
        .with_resources(resource_repo)
        .with_audit_publisher(audit_publisher);

        spawn_state_cache_invalidation_listener(
            pool,
            tenant_service.clone(),
            key_manager.clone(),
            token_contract_service.clone(),
        );

        Self {
            tenant_service,
            key_manager,
            token_service,
            auth_service,
            mfa_service,
            device_service,
            federation_service,
            auth_flow_engine,
            admin_service,
            dcr_service,
            registration_service,
            token_contract_service,
            templates: TemplateEngine::default(),
            client_repo,
            user_repo,
            secret_hasher: crypto,
        }
    }
}

#[derive(serde::Deserialize)]
struct CacheInvalidationPayload {
    topic: String,
    tenant_id: rciam_domain::values::ids::TenantId,
}

fn spawn_state_cache_invalidation_listener(
    pool: PgPool,
    tenant_service: TenantService,
    key_manager: KeyManagerService,
    token_contract_service: TokenContractService,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };

    handle.spawn(async move {
        let Ok(mut listener) = sqlx::postgres::PgListener::connect_with(&pool).await else {
            tracing::warn!("failed to start PgListener for state cache invalidation");
            return;
        };
        if let Err(e) = listener.listen("rciam_cache_invalidation").await {
            tracing::warn!(error = %e, "failed to LISTEN on rciam_cache_invalidation channel");
            return;
        }
        tracing::info!("listening for cluster cache invalidation events");

        while let Ok(notif) = listener.recv().await {
            match serde_json::from_str::<CacheInvalidationPayload>(notif.payload()) {
                Ok(payload) => match payload.topic.as_str() {
                    "tenant" => {
                        tenant_service.invalidate_all();
                        tracing::debug!(tenant_id = %payload.tenant_id, "invalidated tenant cache");
                    }
                    "keys" => {
                        key_manager.invalidate_tenant(payload.tenant_id);
                        tracing::debug!(tenant_id = %payload.tenant_id, "invalidated key manager cache");
                    }
                    "token_contracts" => {
                        token_contract_service.invalidate_all();
                        tracing::debug!(tenant_id = %payload.tenant_id, "invalidated token contract cache");
                    }
                    other => {
                        tracing::debug!(topic = other, "ignored cache invalidation topic");
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, payload = notif.payload(), "invalid cache invalidation payload");
                }
            }
        }
    });
}
