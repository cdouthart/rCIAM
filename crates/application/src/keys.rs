use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::key::{EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::{CacheTopic, KeyRepository};
use rciam_domain::values::ids::{KeyId, TenantId};

use crate::cache::TtlCache;

const KEY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const KEY_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<serde_json::Value>,
}

/// Manages per-tenant signing and encryption key sets (multiple `Active` keys, deactivation with
/// grace period, and JWKS).
#[derive(Clone)]
pub struct KeyManagerService {
    keys: Arc<dyn KeyRepository>,
    signer: Arc<dyn TokenSigner>,
    active_key_cache: TtlCache<TenantId, SigningKey>,
    jwks_cache: TtlCache<TenantId, JwksDocument>,
}

impl KeyManagerService {
    #[must_use]
    pub fn new(keys: Arc<dyn KeyRepository>, signer: Arc<dyn TokenSigner>) -> Self {
        Self {
            keys,
            signer,
            active_key_cache: TtlCache::with_topic(
                KEY_CACHE_TTL,
                KEY_CACHE_MAX_ENTRIES,
                CacheTopic::Jwks.as_str(),
            ),
            jwks_cache: TtlCache::with_topic(
                KEY_CACHE_TTL,
                KEY_CACHE_MAX_ENTRIES,
                CacheTopic::Jwks.as_str(),
            ),
        }
    }

    /// Returns an active signing key for `tenant_id`, generating an `EdDSA` key if none exist.
    pub async fn ensure_active_key(&self, tenant_id: TenantId) -> Result<SigningKey, DomainError> {
        if let Some(active) = self.active_key_cache.get(&tenant_id) {
            return Ok(active);
        }
        let generation = self.active_key_cache.generation();
        if let Some(active) = self.keys.get_active(tenant_id).await? {
            self.active_key_cache
                .insert_if_current(tenant_id, active.clone(), generation);
            return Ok(active);
        }
        self.generate_active_key(tenant_id).await
    }

    /// Returns an active signing key for `tenant`, generating one with `tenant.settings.default_signing_algorithm`
    /// if none exist.
    pub async fn ensure_active_key_for_tenant(
        &self,
        tenant: &Tenant,
    ) -> Result<SigningKey, DomainError> {
        if let Some(active) = self.active_key_cache.get(&tenant.id) {
            return Ok(active);
        }
        let generation = self.active_key_cache.generation();
        if let Some(active) = self.keys.get_active(tenant.id).await? {
            self.active_key_cache
                .insert_if_current(tenant.id, active.clone(), generation);
            return Ok(active);
        }
        self.generate_active_key_with_algorithm(
            tenant.id,
            tenant.settings.default_signing_algorithm,
        )
        .await
    }

    /// Generates and saves a new `Active` `EdDSA` signing key, adding it to the tenant's active key set.
    pub async fn generate_active_key(
        &self,
        tenant_id: TenantId,
    ) -> Result<SigningKey, DomainError> {
        self.generate_active_key_with_algorithm(tenant_id, SigningAlgorithm::EdDSA)
            .await
    }

    /// Generates and saves a new `Active` signing key for the requested `algorithm`.
    pub async fn generate_active_key_with_algorithm(
        &self,
        tenant_id: TenantId,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        let kid = KeyId::parse(format!("k-{}", Uuid::new_v4().simple()))?;
        let new_key = self
            .signer
            .generate_signing_key(tenant_id, kid, algorithm)
            .await?;
        self.keys.save(&new_key).await?;
        self.invalidate_tenant(tenant_id);
        Ok(new_key)
    }

    /// Generates and saves a new `Active` post-quantum encryption (ML-KEM) key.
    pub async fn generate_encryption_key(
        &self,
        tenant_id: TenantId,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        let kid = KeyId::parse(format!("enc-{}", Uuid::new_v4().simple()))?;
        let new_key = self
            .signer
            .generate_encryption_key(tenant_id, kid, algorithm)
            .await?;
        self.keys.save_encryption_key(&new_key).await?;
        self.invalidate_tenant(tenant_id);
        Ok(new_key)
    }

    /// Returns an active encryption key for `tenant_id`, generating one with `algorithm` if none exist.
    pub async fn ensure_active_encryption_key(
        &self,
        tenant_id: TenantId,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        if let Some(active) = self.keys.get_active_encryption_key(tenant_id).await? {
            return Ok(active);
        }
        self.generate_encryption_key(tenant_id, algorithm).await
    }

    /// Lists all `Active` and grace-period `Retiring` encryption keys for `tenant_id`.
    pub async fn list_valid_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError> {
        self.keys.list_valid_encryption_keys(tenant_id).await
    }

    /// Deactivates a specific `Active` signing or encryption key, transitioning it to `Retiring`
    /// for the tenant's grace period.
    pub async fn deactivate_key(&self, tenant: &Tenant, key_id: &KeyId) -> Result<(), DomainError> {
        let grace = i64::try_from(tenant.settings.key_grace_period_secs).unwrap_or(86_400);
        let retires_at = Utc::now() + Duration::seconds(grace);
        let updated_sig = self.keys.deactivate(tenant.id, key_id, retires_at).await?;
        let updated_enc = if !updated_sig {
            self.keys
                .deactivate_encryption_key(tenant.id, key_id, retires_at)
                .await?
        } else {
            false
        };
        if !updated_sig && !updated_enc {
            return Err(DomainError::Validation(format!(
                "key '{key_id}' not found or not active"
            )));
        }
        self.invalidate_tenant(tenant.id);
        Ok(())
    }

    /// Rotates the tenant's active signing keys using `tenant.settings.default_signing_algorithm`.
    pub async fn rotate_key(&self, tenant: &Tenant) -> Result<SigningKey, DomainError> {
        self.rotate_key_with_algorithm(tenant, tenant.settings.default_signing_algorithm)
            .await
    }

    /// Rotates the tenant's active signing keys and generates a new key with `algorithm`.
    pub async fn rotate_key_with_algorithm(
        &self,
        tenant: &Tenant,
        algorithm: SigningAlgorithm,
    ) -> Result<SigningKey, DomainError> {
        let grace = i64::try_from(tenant.settings.key_grace_period_secs).unwrap_or(86_400);
        let retires_at = Utc::now() + Duration::seconds(grace);
        for active in self.keys.list_active(tenant.id).await? {
            let _ = self
                .keys
                .deactivate(tenant.id, &active.id, retires_at)
                .await?;
        }
        self.invalidate_tenant(tenant.id);
        self.generate_active_key_with_algorithm(tenant.id, algorithm)
            .await
    }

    /// Rotates the tenant's active encryption keys and generates a new key with `algorithm`.
    pub async fn rotate_encryption_key(
        &self,
        tenant: &Tenant,
        algorithm: EncryptionAlgorithm,
    ) -> Result<EncryptionKey, DomainError> {
        let grace = i64::try_from(tenant.settings.key_grace_period_secs).unwrap_or(86_400);
        let retires_at = Utc::now() + Duration::seconds(grace);
        for active in self.keys.list_active_encryption_keys(tenant.id).await? {
            let _ = self
                .keys
                .deactivate_encryption_key(tenant.id, &active.id, retires_at)
                .await?;
        }
        self.invalidate_tenant(tenant.id);
        self.generate_encryption_key(tenant.id, algorithm).await
    }

    /// Returns the public JWKS document (`Active` + `Retiring` signing and encryption keys within
    /// their grace period).
    pub async fn jwks_document(&self, tenant_id: TenantId) -> Result<JwksDocument, DomainError> {
        if let Some(cached) = self.jwks_cache.get(&tenant_id) {
            return Ok(cached);
        }
        let generation = self.jwks_cache.generation();
        let valid_sig = self.keys.list_valid(tenant_id).await?;
        let valid_enc = self.keys.list_valid_encryption_keys(tenant_id).await?;
        let mut keys: Vec<serde_json::Value> =
            valid_sig.into_iter().map(|k| k.public_jwk).collect();
        keys.extend(valid_enc.into_iter().map(|k| k.public_jwk));
        let doc = JwksDocument { keys };
        self.jwks_cache
            .insert_if_current(tenant_id, doc.clone(), generation);
        Ok(doc)
    }

    /// Invalidates cached active signing key and JWKS document for `tenant_id`.
    pub fn invalidate_tenant(&self, tenant_id: TenantId) {
        self.active_key_cache.invalidate(&tenant_id);
        self.jwks_cache.invalidate(&tenant_id);
    }

    /// Invalidates all cached keys after a listener disconnect.
    pub fn invalidate_all(&self) {
        self.active_key_cache.clear();
        self.jwks_cache.clear();
    }
}
