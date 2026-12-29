use async_trait::async_trait;
use secrecy::SecretString;

use crate::error::DomainError;
use crate::models::user_store::{
    AuthenticatedStoreUser, PasswordResetCapability, UserStore, UserStoreTestResult,
};

/// Outbound port for authenticating, looking up, and resetting passwords against
/// an external user store (LDAP, external PostgreSQL, etc.).
#[async_trait]
pub trait UserStoreProvider: Send + Sync {
    /// Verifies `identifier` and `password` against `store`.
    /// Returns `Ok(Some(user))` on valid credentials for an enabled user, or `Ok(None)` if not found / invalid credentials.
    async fn authenticate(
        &self,
        store: &UserStore,
        identifier: &str,
        password: &SecretString,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError>;

    /// Looks up a user by `identifier` (username or email) without verifying a password.
    async fn lookup_user(
        &self,
        store: &UserStore,
        identifier: &str,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError>;

    /// Reports whether `store` supports direct password reset write-back, a self-service URL redirect, or neither.
    fn password_reset_capability(&self, store: &UserStore) -> PasswordResetCapability;

    /// Resets the password for the identified user inside `store`.
    async fn reset_password(
        &self,
        store: &UserStore,
        external_id: &str,
        username: Option<&str>,
        new_password: &SecretString,
    ) -> Result<(), DomainError>;

    /// Tests connectivity, bind/authentication, and optionally looks up `test_identifier`.
    async fn test_connection(
        &self,
        store: &UserStore,
        test_identifier: Option<&str>,
    ) -> Result<UserStoreTestResult, DomainError>;
}
