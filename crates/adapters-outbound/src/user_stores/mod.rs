pub mod external_postgres;
pub mod ldap;

pub use external_postgres::ExternalPostgresUserStore;
pub use ldap::{LdapUserStore, escape_ldap_filter_value, extract_cn_from_dn};

use async_trait::async_trait;
use secrecy::SecretString;

use rciam_domain::error::DomainError;
use rciam_domain::models::user_store::{
    AuthenticatedStoreUser, PasswordResetCapability, UserStore, UserStoreKind, UserStoreTestResult,
};
use rciam_domain::ports::user_store::UserStoreProvider;

/// Composite dispatcher routing `UserStoreProvider` operations to the concrete
/// backend adapter (`LdapUserStore` or `ExternalPostgresUserStore`).
#[derive(Clone)]
pub struct CompositeUserStoreProvider {
    ldap: LdapUserStore,
    external_postgres: ExternalPostgresUserStore,
}

impl Default for CompositeUserStoreProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositeUserStoreProvider {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ldap: LdapUserStore::new(),
            external_postgres: ExternalPostgresUserStore::new(),
        }
    }
}

#[async_trait]
impl UserStoreProvider for CompositeUserStoreProvider {
    async fn authenticate(
        &self,
        store: &UserStore,
        identifier: &str,
        password: &SecretString,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        match store.kind {
            UserStoreKind::Ldap => self.ldap.authenticate(store, identifier, password).await,
            UserStoreKind::ExternalPostgres => {
                self.external_postgres
                    .authenticate(store, identifier, password)
                    .await
            }
            UserStoreKind::LocalPostgres => Err(DomainError::Validation(
                "local_postgres is handled directly by UserStoreService".into(),
            )),
        }
    }

    async fn lookup_user(
        &self,
        store: &UserStore,
        identifier: &str,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        match store.kind {
            UserStoreKind::Ldap => self.ldap.lookup_user(store, identifier).await,
            UserStoreKind::ExternalPostgres => {
                self.external_postgres.lookup_user(store, identifier).await
            }
            UserStoreKind::LocalPostgres => Err(DomainError::Validation(
                "local_postgres is handled directly by UserStoreService".into(),
            )),
        }
    }

    fn password_reset_capability(&self, store: &UserStore) -> PasswordResetCapability {
        match store.kind {
            UserStoreKind::Ldap => self.ldap.password_reset_capability(store),
            UserStoreKind::ExternalPostgres => {
                self.external_postgres.password_reset_capability(store)
            }
            UserStoreKind::LocalPostgres => PasswordResetCapability::Writable,
        }
    }

    async fn reset_password(
        &self,
        store: &UserStore,
        external_id: &str,
        username: Option<&str>,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        match store.kind {
            UserStoreKind::Ldap => {
                self.ldap
                    .reset_password(store, external_id, username, new_password)
                    .await
            }
            UserStoreKind::ExternalPostgres => {
                self.external_postgres
                    .reset_password(store, external_id, username, new_password)
                    .await
            }
            UserStoreKind::LocalPostgres => Err(DomainError::Validation(
                "local_postgres is handled directly by UserStoreService".into(),
            )),
        }
    }

    async fn test_connection(
        &self,
        store: &UserStore,
        test_identifier: Option<&str>,
    ) -> Result<UserStoreTestResult, DomainError> {
        match store.kind {
            UserStoreKind::Ldap => self.ldap.test_connection(store, test_identifier).await,
            UserStoreKind::ExternalPostgres => {
                self.external_postgres
                    .test_connection(store, test_identifier)
                    .await
            }
            UserStoreKind::LocalPostgres => Ok(UserStoreTestResult {
                success: true,
                latency_ms: 0,
                message: "Built-in local Postgres user store is available".into(),
                sample_user: None,
                resolved_dn: None,
            }),
        }
    }
}
