use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash as Argon2PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use scrypt::password_hash::rand_core::OsRng;
use scrypt::password_hash::{
    PasswordHash as V5PasswordHash, PasswordHasher as V5PasswordHasher,
    PasswordVerifier as V5PasswordVerifier, SaltString,
};
use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool, Row};
use tokio::sync::RwLock;
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::user_store::{
    AuthenticatedStoreUser, ExternalPostgresHashAlgorithm, ExternalPostgresUserStoreConfig,
    PasswordResetCapability, UserStore, UserStoreTestResult,
};
use rciam_domain::ports::user_store::UserStoreProvider;

fn pg_config(store: &UserStore) -> Result<&ExternalPostgresUserStoreConfig, DomainError> {
    store.external_postgres.as_ref().ok_or_else(|| {
        DomainError::Validation(format!(
            "external_postgres config missing for user store '{}'",
            store.slug
        ))
    })
}

/// Verifies a plaintext password against a stored hash using the configured algorithm (or auto-detection).
pub fn verify_external_password(
    algorithm: ExternalPostgresHashAlgorithm,
    password: &str,
    stored_hash: &str,
) -> bool {
    let trimmed = stored_hash.trim();
    if trimmed.is_empty() || password.is_empty() {
        return false;
    }

    let effective = match algorithm {
        ExternalPostgresHashAlgorithm::Auto => {
            if trimmed.starts_with("$argon2") {
                ExternalPostgresHashAlgorithm::Argon2
            } else if trimmed.starts_with("$2a$")
                || trimmed.starts_with("$2b$")
                || trimmed.starts_with("$2y$")
            {
                ExternalPostgresHashAlgorithm::Bcrypt
            } else if trimmed.starts_with("$scrypt$") {
                ExternalPostgresHashAlgorithm::Scrypt
            } else if trimmed.starts_with("$pbkdf2") {
                ExternalPostgresHashAlgorithm::Pbkdf2
            } else {
                ExternalPostgresHashAlgorithm::Argon2
            }
        }
        other => other,
    };

    match effective {
        ExternalPostgresHashAlgorithm::Argon2 => {
            Argon2PasswordHash::new(trimmed).ok().is_some_and(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
        }
        ExternalPostgresHashAlgorithm::Bcrypt => bcrypt::verify(password, trimmed).unwrap_or(false),
        ExternalPostgresHashAlgorithm::Scrypt => {
            V5PasswordHash::new(trimmed).ok().is_some_and(|parsed| {
                scrypt::Scrypt
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
        }
        ExternalPostgresHashAlgorithm::Pbkdf2 => {
            V5PasswordHash::new(trimmed).ok().is_some_and(|parsed| {
                pbkdf2::Pbkdf2
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
        }
        ExternalPostgresHashAlgorithm::Auto => false,
    }
}

/// Hashes a new password for write-back to an external Postgres user store.
pub fn hash_external_password(
    algorithm: ExternalPostgresHashAlgorithm,
    password: &str,
) -> Result<String, DomainError> {
    let effective = if matches!(algorithm, ExternalPostgresHashAlgorithm::Auto) {
        ExternalPostgresHashAlgorithm::Argon2
    } else {
        algorithm
    };

    match effective {
        ExternalPostgresHashAlgorithm::Argon2 | ExternalPostgresHashAlgorithm::Auto => {
            Argon2::default()
                .hash_password(password.as_bytes())
                .map(|h| h.to_string())
                .map_err(|e| DomainError::Internal(format!("argon2 hash failed: {e}")))
        }
        ExternalPostgresHashAlgorithm::Bcrypt => bcrypt::hash(password, bcrypt::DEFAULT_COST)
            .map_err(|e| DomainError::Internal(format!("bcrypt hash failed: {e}"))),
        ExternalPostgresHashAlgorithm::Scrypt => {
            let salt = SaltString::generate(&mut OsRng);
            scrypt::Scrypt
                .hash_password(password.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| DomainError::Internal(format!("scrypt hash failed: {e}")))
        }
        ExternalPostgresHashAlgorithm::Pbkdf2 => {
            let salt = SaltString::generate(&mut OsRng);
            pbkdf2::Pbkdf2
                .hash_password(password.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| DomainError::Internal(format!("pbkdf2 hash failed: {e}")))
        }
    }
}

type PoolCache = Arc<RwLock<HashMap<(Uuid, DateTime<Utc>), PgPool>>>;

#[derive(Clone, Default)]
pub struct ExternalPostgresUserStore {
    pools: PoolCache,
}

impl ExternalPostgresUserStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn get_or_open_pool(&self, store: &UserStore) -> Result<PgPool, DomainError> {
        let key = (store.id, store.updated_at);
        {
            let guard = self.pools.read().await;
            if let Some(pool) = guard.get(&key) {
                return Ok(pool.clone());
            }
        }
        let cfg = pg_config(store)?;
        let pool = self.open_pool(cfg).await?;
        let mut guard = self.pools.write().await;
        // Evict any stale pool entries for the same store_id from earlier updates.
        guard.retain(|(id, _), _| *id != store.id);
        guard.insert(key, pool.clone());
        Ok(pool)
    }

    async fn open_pool(
        &self,
        cfg: &ExternalPostgresUserStoreConfig,
    ) -> Result<PgPool, DomainError> {
        let url = cfg
            .connection_url
            .as_ref()
            .map(|s| s.expose_secret())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::Validation("connection_url is required for external_postgres".into())
            })?;
        let timeout = Duration::from_secs(cfg.connect_timeout_secs.clamp(1, 60));
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(timeout)
            .connect(url)
            .await
            .map_err(|e| DomainError::Internal(format!("external postgres connect failed: {e}")))
    }

    async fn fetch_user_and_hash(
        &self,
        pool: &PgPool,
        cfg: &ExternalPostgresUserStoreConfig,
        identifier: &str,
    ) -> Result<Option<(AuthenticatedStoreUser, Option<String>)>, DomainError> {
        // Admin-configured parameterized SQL template; user input is bound via `$1`.
        let row = sqlx::query(AssertSqlSafe(cfg.lookup_query.as_str()))
            .bind(identifier.trim())
            .fetch_optional(pool)
            .await
            .map_err(|e| DomainError::Internal(format!("external postgres lookup failed: {e}")))?;

        let Some(row) = row else {
            return Ok(None);
        };

        let external_id: String = row
            .try_get("external_id")
            .map_err(|e| DomainError::Internal(format!("missing external_id column: {e}")))?;
        let username: Option<String> = row.try_get("username").ok().flatten();
        let email: Option<String> = row.try_get("email").ok().flatten();
        let display_name: Option<String> = row.try_get("display_name").ok().flatten();
        let password_hash: Option<String> = row.try_get("password_hash").ok().flatten();
        let enabled: bool = row.try_get("enabled").unwrap_or(true);

        let mut groups = Vec::new();
        if let Some(groups_query) = cfg.groups_query.as_deref().filter(|s| !s.trim().is_empty()) {
            // Admin-configured parameterized SQL template; external_id is bound via `$1`.
            let group_rows = sqlx::query(AssertSqlSafe(groups_query))
                .bind(&external_id)
                .fetch_all(pool)
                .await
                .map_err(|e| {
                    DomainError::Internal(format!("external postgres groups query failed: {e}"))
                })?;
            for g_row in group_rows {
                if let Ok(name) = g_row.try_get::<String, _>(0)
                    && !name.trim().is_empty()
                {
                    groups.push(name);
                }
            }
        }

        Ok(Some((
            AuthenticatedStoreUser {
                external_id,
                username,
                email,
                display_name,
                enabled,
                attributes: serde_json::Map::new(),
                groups,
            },
            password_hash,
        )))
    }
}

#[async_trait]
impl UserStoreProvider for ExternalPostgresUserStore {
    async fn authenticate(
        &self,
        store: &UserStore,
        identifier: &str,
        password: &SecretString,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        let cfg = pg_config(store)?;
        let pool = self.get_or_open_pool(store).await?;
        let fetched = self.fetch_user_and_hash(&pool, cfg, identifier).await;

        let Some((user, Some(hash))) = fetched? else {
            return Ok(None);
        };
        if !user.enabled {
            return Ok(None);
        }

        let alg = cfg.hash_algorithm;
        let pw = password.expose_secret().to_owned();
        let ok = tokio::task::spawn_blocking(move || verify_external_password(alg, &pw, &hash))
            .await
            .map_err(|e| DomainError::Internal(format!("password verify task failed: {e}")))?;

        if ok { Ok(Some(user)) } else { Ok(None) }
    }

    async fn lookup_user(
        &self,
        store: &UserStore,
        identifier: &str,
    ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
        let cfg = pg_config(store)?;
        let pool = self.get_or_open_pool(store).await?;
        let fetched = self.fetch_user_and_hash(&pool, cfg, identifier).await;
        Ok(fetched?.map(|(user, _)| user))
    }

    fn password_reset_capability(&self, store: &UserStore) -> PasswordResetCapability {
        let Some(cfg) = store.external_postgres.as_ref() else {
            return PasswordResetCapability::Unsupported;
        };
        if cfg
            .update_query
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return PasswordResetCapability::Writable;
        }
        if let Some(url) = cfg
            .self_service_reset_url
            .clone()
            .filter(|s| !s.trim().is_empty())
        {
            return PasswordResetCapability::SelfServiceRedirect { url };
        }
        PasswordResetCapability::Unsupported
    }

    async fn reset_password(
        &self,
        store: &UserStore,
        external_id: &str,
        _username: Option<&str>,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        let cfg = pg_config(store)?;
        let update_query = cfg
            .update_query
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DomainError::Validation(
                    "password_update_query is not configured for this external_postgres store"
                        .into(),
                )
            })?;

        let alg = cfg.hash_algorithm;
        let pw = new_password.expose_secret().to_owned();
        let new_hash = tokio::task::spawn_blocking(move || hash_external_password(alg, &pw))
            .await
            .map_err(|e| DomainError::Internal(format!("password hash task failed: {e}")))??;

        let pool = self.get_or_open_pool(store).await?;
        // Admin-configured parameterized SQL template; external_id and password hash are bound via `$1`/`$2`.
        let res = sqlx::query(AssertSqlSafe(update_query))
            .bind(external_id)
            .bind(&new_hash)
            .execute(&pool)
            .await;

        let done = res.map_err(|e| {
            DomainError::Internal(format!("external postgres password update failed: {e}"))
        })?;
        if done.rows_affected() == 0 {
            return Err(DomainError::NotFound(format!(
                "external user '{external_id}' not found"
            )));
        }
        Ok(())
    }

    async fn test_connection(
        &self,
        store: &UserStore,
        test_identifier: Option<&str>,
    ) -> Result<UserStoreTestResult, DomainError> {
        let cfg = pg_config(store)?;
        let started = Instant::now();
        let pool = match self.open_pool(cfg).await {
            Ok(p) => p,
            Err(err) => {
                return Ok(UserStoreTestResult {
                    success: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: err.to_string(),
                    sample_user: None,
                    resolved_dn: None,
                });
            }
        };

        let mut sample_user = None;
        let mut message = "External Postgres connection succeeded".to_owned();
        if let Some(id) = test_identifier.filter(|s| !s.trim().is_empty()) {
            match self.fetch_user_and_hash(&pool, cfg, id).await {
                Ok(Some((user, _))) => {
                    message = format!(
                        "Connected and found '{}' ({} group(s) resolved)",
                        id,
                        user.groups.len()
                    );
                    sample_user = Some(user);
                }
                Ok(None) => {
                    message = format!("Connected, but no user matched '{id}'");
                }
                Err(err) => {
                    pool.close().await;
                    return Ok(UserStoreTestResult {
                        success: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: format!("Connected, but lookup query failed: {err}"),
                        sample_user: None,
                        resolved_dn: None,
                    });
                }
            }
        }
        pool.close().await;
        Ok(UserStoreTestResult {
            success: true,
            latency_ms: started.elapsed().as_millis() as u64,
            message,
            sample_user,
            resolved_dn: None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn verifies_argon2_bcrypt_scrypt_and_pbkdf2_with_auto() {
        let valid_input = Uuid::new_v4().to_string();
        let invalid_input = Uuid::new_v4().to_string();
        for alg in [
            ExternalPostgresHashAlgorithm::Argon2,
            ExternalPostgresHashAlgorithm::Bcrypt,
            ExternalPostgresHashAlgorithm::Scrypt,
            ExternalPostgresHashAlgorithm::Pbkdf2,
        ] {
            let hash = hash_external_password(alg, &valid_input).unwrap();
            assert!(verify_external_password(
                ExternalPostgresHashAlgorithm::Auto,
                &valid_input,
                &hash
            ));
            assert!(!verify_external_password(
                ExternalPostgresHashAlgorithm::Auto,
                &invalid_input,
                &hash
            ));
        }
    }
}
