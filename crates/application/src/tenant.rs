use std::sync::Arc;
use std::time::Duration;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::repositories::TenantRepository;
use rciam_domain::values::web::{IssuerUrl, TenantSlug};

use crate::cache::TtlCache;

const TENANT_CACHE_TTL: Duration = Duration::from_secs(30);
const TENANT_CACHE_MAX_ENTRIES: usize = 1024;

/// Application service for resolving and managing tenants.
#[derive(Clone)]
pub struct TenantService {
    repo: Arc<dyn TenantRepository>,
    by_slug: TtlCache<TenantSlug, Tenant>,
    by_issuer: TtlCache<IssuerUrl, Tenant>,
}

impl TenantService {
    #[must_use]
    pub fn new(repo: Arc<dyn TenantRepository>) -> Self {
        Self {
            repo,
            by_slug: TtlCache::new(TENANT_CACHE_TTL, TENANT_CACHE_MAX_ENTRIES),
            by_issuer: TtlCache::new(TENANT_CACHE_TTL, TENANT_CACHE_MAX_ENTRIES),
        }
    }

    /// Resolves an active tenant by slug, returning `TenantNotFound` or `TenantDisabled`.
    pub async fn resolve_active_by_slug(&self, slug: &TenantSlug) -> Result<Tenant, DomainError> {
        let tenant = if let Some(cached) = self.by_slug.get(slug) {
            cached
        } else {
            let generation = self.by_slug.generation();
            let fetched = self
                .repo
                .find_by_slug(slug)
                .await?
                .ok_or(DomainError::TenantNotFound)?;
            self.by_slug
                .insert_if_current(slug.clone(), fetched.clone(), generation);
            fetched
        };

        if !tenant.enabled {
            return Err(DomainError::TenantDisabled);
        }
        Ok(tenant)
    }

    /// Resolves an active tenant by issuer URL.
    pub async fn resolve_active_by_issuer(
        &self,
        issuer: &IssuerUrl,
    ) -> Result<Tenant, DomainError> {
        let tenant = if let Some(cached) = self.by_issuer.get(issuer) {
            cached
        } else {
            let generation = self.by_issuer.generation();
            let fetched = self
                .repo
                .find_by_issuer(issuer)
                .await?
                .ok_or(DomainError::TenantNotFound)?;
            self.by_issuer
                .insert_if_current(issuer.clone(), fetched.clone(), generation);
            fetched
        };

        if !tenant.enabled {
            return Err(DomainError::TenantDisabled);
        }
        Ok(tenant)
    }

    pub async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
        self.repo.upsert(tenant).await?;
        self.by_slug.invalidate(&tenant.slug);
        self.by_issuer.invalidate(&tenant.issuer);
        Ok(())
    }

    /// Clears all cached tenant entries.
    pub fn invalidate_all(&self) {
        self.by_slug.clear();
        self.by_issuer.clear();
    }

    pub async fn health_check(&self) -> Result<(), DomainError> {
        self.repo.health_check().await
    }
}
