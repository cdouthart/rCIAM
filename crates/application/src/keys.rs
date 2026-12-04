use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::key::{SigningAlgorithm, SigningKey};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::repositories::KeyRepository;
use rciam_domain::values::ids::{KeyId, TenantId};

use crate::cache::TtlCache;

const KEY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const KEY_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<serde_json::Value>,
}

/// Manages per-tenant signing key sets (multiple `Active` keys, deactivation with grace period, and JWKS).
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
            active_key_cache: TtlCache::new(KEY_CACHE_TTL, KEY_CACHE_MAX_ENTRIES),
            jwks_cache: TtlCache::new(KEY_CACHE_TTL, KEY_CACHE_MAX_ENTRIES),
        }
    }

    /// Returns an active signing key for `tenant_id`, generating one if none exist.
    pub async fn ensure_active_key(&self, tenant_id: TenantId) -> Result<SigningKey, DomainError> {
        if let Some(active) = self.active_key_cache.get(&tenant_id) {
            return Ok(active);
        }
        if let Some(active) = self.keys.get_active(tenant_id).await? {
            self.active_key_cache.insert(tenant_id, active.clone());
            return Ok(active);
        }
        self.generate_active_key(tenant_id).await
    }

    /// Generates and saves a new `Active` key, adding it to the tenant's active key set.
    pub async fn generate_active_key(
        &self,
        tenant_id: TenantId,
    ) -> Result<SigningKey, DomainError> {
        let kid = KeyId::parse(format!("k-{}", Uuid::new_v4().simple()))?;
        let new_key = self
            .signer
            .generate_signing_key(tenant_id, kid, SigningAlgorithm::EdDSA)
            .await?;
        self.keys.save(&new_key).await?;
        self.invalidate_tenant(tenant_id);
        Ok(new_key)
    }

    /// Deactivates a specific `Active` key, transitioning it to `Retiring` for the tenant's grace period.
    /// It will no longer be used to sign tokens, but remains in JWKS until `retires_at`.
    pub async fn deactivate_key(&self, tenant: &Tenant, key_id: &KeyId) -> Result<(), DomainError> {
        let grace = i64::try_from(tenant.settings.key_grace_period_secs).unwrap_or(86_400);
        let retires_at = Utc::now() + Duration::seconds(grace);
        let updated = self.keys.deactivate(tenant.id, key_id, retires_at).await?;
        if !updated {
            return Err(DomainError::Validation(format!(
                "key '{key_id}' not found or not active"
            )));
        }
        self.invalidate_tenant(tenant.id);
        Ok(())
    }

    /// Rotates the tenant's active keys: deactivates all current `Active` keys with the tenant's
    /// grace period and generates a new `Active` key.
    pub async fn rotate_key(&self, tenant: &Tenant) -> Result<SigningKey, DomainError> {
        let grace = i64::try_from(tenant.settings.key_grace_period_secs).unwrap_or(86_400);
        let retires_at = Utc::now() + Duration::seconds(grace);
        for active in self.keys.list_active(tenant.id).await? {
            let _ = self
                .keys
                .deactivate(tenant.id, &active.id, retires_at)
                .await?;
        }
        self.invalidate_tenant(tenant.id);
        self.generate_active_key(tenant.id).await
    }

    /// Returns the public JWKS document (`Active` keys + `Retiring` keys within their grace period).
    pub async fn jwks_document(&self, tenant_id: TenantId) -> Result<JwksDocument, DomainError> {
        if let Some(cached) = self.jwks_cache.get(&tenant_id) {
            return Ok(cached);
        }
        let valid = self.keys.list_valid(tenant_id).await?;
        let doc = JwksDocument {
            keys: valid.into_iter().map(|k| k.public_jwk).collect(),
        };
        self.jwks_cache.insert(tenant_id, doc.clone());
        Ok(doc)
    }

    /// Invalidates cached active signing key and JWKS document for `tenant_id`.
    pub fn invalidate_tenant(&self, tenant_id: TenantId) {
        self.active_key_cache.invalidate(&tenant_id);
        self.jwks_cache.invalidate(&tenant_id);
    }
}
