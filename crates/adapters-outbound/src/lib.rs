//! Outbound infrastructure adapters: PostgreSQL, crypto, HTTP clients, and scripting.

pub mod audit;
pub mod captcha;
pub mod cimd;
pub mod crypto;
pub mod federation;
pub mod http_ssrf;
pub mod mfa;
pub mod postgres;
pub mod scripting;
pub mod secret_cipher;
pub mod user_stores;
pub mod webhook;

pub use audit::{
    InMemoryAuditTransport, StructuredAuditLogConsumer, ValkeyStreamsConfig, ValkeyStreamsTransport,
};
pub use captcha::HttpCaptchaVerifier;
pub use cimd::HttpCimdResolver;
pub use crypto::{CryptoProvider, HibpKAnonymityChecker, HttpClientJwksFetcher};
pub use federation::state::ValkeyFederationStateRepository;
pub use federation::{HttpOidcFederationClient, Saml2SpClient};
pub use mfa::{
    FidoMdsEntry, FidoMdsPolicyVerifier, LoggingEmailSender, SmtpEmailConfig, SmtpEmailSender,
    SmtpTlsMode, TotpAdapter, WebAuthnPasskeyProvider,
};
pub use postgres::audit_repo::{
    AuditHashInput, GENESIS_AUDIT_HASH, PgChainedAuditTee, PostgresAuditEventRepository,
    compute_audit_event_hash,
};
pub use postgres::authenticator_repo::PostgresAuthenticatorRepository;
pub use postgres::client_repo::PostgresClientRepository;
pub use postgres::clustering::{
    AAD_EMAIL_JOB_CODE, PostgresCacheInvalidator, PostgresEmailJobDispatcher,
    ValkeyOtpRateLimitStore, ValkeyRateLimitStore, claim_next_job, claim_next_job_of_types,
    cleanup_expired_records, enqueue_job, mark_job_done, retry_or_fail_job,
    with_secret_rotation_lock,
};
pub use postgres::consent_repo::PostgresConsentRepository;
pub use postgres::email_verification_repo::PostgresEmailVerificationRepository;
pub use postgres::federated_identity_repo::PostgresFederatedIdentityRepository;
pub use postgres::federation_repo::PostgresFederationRepository;
pub use postgres::global_settings_repo::PostgresGlobalSettingsRepository;
pub use postgres::key_repo::PostgresKeyRepository;
pub use postgres::mfa_recovery_repo::PostgresMfaRecoveryCodeRepository;
pub use postgres::mfa_repo::PostgresMfaRepository;
pub use postgres::organization_repo::PostgresOrganizationRepository;
pub use postgres::password_reset_repo::PostgresPasswordResetRepository;
pub use postgres::rbac_repo::PostgresRbacRepository;
pub use postgres::resource_repo::PostgresResourceRepository;
pub use postgres::session_repo::PostgresSessionRepository;
pub use postgres::tenant_repo::{PostgresGlobalScopeRepository, PostgresTenantRepository};
pub use postgres::token_contract_repo::PostgresTokenContractRepository;
pub use postgres::token_repo::PostgresTokenRepository;
pub use postgres::user_repo::PostgresUserRepository;
pub use postgres::user_store_repo::PostgresUserStoreRepository;
pub use postgres::webhook_repo::{
    AAD_WEBHOOK_SIGNING_SECRET, JOB_TYPE_DELIVER_WEBHOOK, PostgresWebhookRepository,
};
pub use scripting::{HttpRestHookClient, QuickJsScriptEngine};
pub use secret_cipher::SecretCipher;
pub use user_stores::{CompositeUserStoreProvider, ExternalPostgresUserStore, LdapUserStore};
pub use webhook::{
    HttpBackchannelLogoutDispatcher, HttpEventWebhookDispatcher, HttpWebhookDispatcher,
    compute_webhook_signature,
};
