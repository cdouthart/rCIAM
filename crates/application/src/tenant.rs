use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::repositories::TenantRepository;
use rciam_domain::values::ids::TenantId;
use rciam_domain::values::web::{IssuerUrl, TenantSlug};

use crate::cache::TtlCache;

const TENANT_CACHE_TTL: Duration = Duration::from_secs(30);
const TENANT_CACHE_MAX_ENTRIES: usize = 1024;

/// Decorator around [`TenantRepository`] that rewrites each tenant's advertised
/// issuer origin using a configured server base URL (`scheme://host[:port]`).
///
/// Precedence: static config override (`RCIAM_SERVER__BASE_URL` / `config/*.toml`)
/// takes priority over the database-backed global setting.
///
/// Reads rewrite `tenant.issuer` in memory while keeping the tenant's path (e.g. `/t/dev`)
/// intact; writes pass through unchanged so stored tenant rows remain portable across
/// port/host changes.
#[derive(Clone)]
pub struct BaseUrlTenantRepository {
    inner: Arc<dyn TenantRepository>,
    config_base_url: Option<IssuerUrl>,
    db_base_url: Arc<RwLock<Option<IssuerUrl>>>,
}

impl BaseUrlTenantRepository {
    #[must_use]
    pub fn new(inner: Arc<dyn TenantRepository>, config_base_url: Option<IssuerUrl>) -> Self {
        Self {
            inner,
            config_base_url,
            db_base_url: Arc::new(RwLock::new(None)),
        }
    }

    #[must_use]
    pub fn config_base_url(&self) -> Option<IssuerUrl> {
        self.config_base_url.clone()
    }

    #[must_use]
    pub fn db_base_url(&self) -> Option<IssuerUrl> {
        self.db_base_url.read().ok().and_then(|guard| guard.clone())
    }

    #[must_use]
    pub fn effective_base_url(&self) -> Option<IssuerUrl> {
        self.config_base_url.clone().or_else(|| self.db_base_url())
    }

    pub fn set_db_base_url(&self, base_url: Option<IssuerUrl>) {
        if let Ok(mut guard) = self.db_base_url.write() {
            *guard = base_url;
        }
    }

    fn rewrite_tenant(&self, mut tenant: Tenant) -> Result<Tenant, DomainError> {
        if let Some(base) = self.effective_base_url() {
            tenant.issuer = tenant.issuer.with_base_url(&base)?;
        }
        Ok(tenant)
    }
}

#[async_trait]
impl TenantRepository for BaseUrlTenantRepository {
    async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
        self.inner
            .find_by_id(id)
            .await?
            .map(|t| self.rewrite_tenant(t))
            .transpose()
    }

    async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
        self.inner
            .find_by_slug(slug)
            .await?
            .map(|t| self.rewrite_tenant(t))
            .transpose()
    }

    async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
        if let Some(found) = self.inner.find_by_issuer(issuer).await? {
            return Ok(Some(self.rewrite_tenant(found)?));
        }
        if let Some(base) = self.effective_base_url() {
            for tenant in self.inner.list_all().await? {
                if let Ok(rewritten) = tenant.issuer.with_base_url(&base)
                    && &rewritten == issuer
                {
                    let mut out = tenant;
                    out.issuer = rewritten;
                    return Ok(Some(out));
                }
            }
        }
        Ok(None)
    }

    async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
        self.inner
            .list_all()
            .await?
            .into_iter()
            .map(|t| self.rewrite_tenant(t))
            .collect()
    }

    async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
        self.inner.upsert(tenant).await
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        self.inner.health_check().await
    }
}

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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;
    use rciam_domain::models::tenant::TenantSettings;

    use super::*;

    struct MemoryTenantRepo(RwLock<Vec<Tenant>>);

    #[async_trait]
    impl TenantRepository for MemoryTenantRepo {
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(self.0.read().unwrap().iter().find(|t| t.id == id).cloned())
        }

        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .unwrap()
                .iter()
                .find(|t| &t.slug == slug)
                .cloned())
        }

        async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .unwrap()
                .iter()
                .find(|t| &t.issuer == issuer)
                .cloned())
        }

        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(self.0.read().unwrap().clone())
        }

        async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
            let mut guard = self.0.write().unwrap();
            if let Some(existing) = guard.iter_mut().find(|t| t.id == tenant.id) {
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

    #[tokio::test]
    async fn base_url_repo_rewrites_issuer_with_config_precedence() {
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
        let inner = Arc::new(MemoryTenantRepo(RwLock::new(vec![tenant.clone()])));

        let db_only = BaseUrlTenantRepository::new(inner.clone(), None);
        let original = db_only.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(original.issuer.as_str(), "http://localhost:8080/t/dev");

        let db_base = IssuerUrl::parse_base_url("http://localhost:8081").unwrap();
        db_only.set_db_base_url(Some(db_base.clone()));
        let rewritten = db_only.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(rewritten.issuer.as_str(), "http://localhost:8081/t/dev");

        // find_by_issuer resolves the rewritten external issuer back to the tenant.
        let by_ext = db_only
            .find_by_issuer(&IssuerUrl::parse("http://localhost:8081/t/dev").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_ext.id, tenant.id);

        // Static config override takes precedence over database value.
        let cfg_base = IssuerUrl::parse_base_url("http://localhost:9090").unwrap();
        let with_cfg = BaseUrlTenantRepository::new(inner, Some(cfg_base));
        with_cfg.set_db_base_url(Some(db_base));
        let overridden = with_cfg.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(overridden.issuer.as_str(), "http://localhost:9090/t/dev");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;
    use rciam_domain::models::tenant::TenantSettings;

    use super::*;

    struct MemoryTenantRepo(RwLock<Vec<Tenant>>);

    #[async_trait]
    impl TenantRepository for MemoryTenantRepo {
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .unwrap()
                .iter()
                .find(|t| t.id == id)
                .cloned())
        }

        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .unwrap()
                .iter()
                .find(|t| &t.slug == slug)
                .cloned())
        }

        async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .read()
                .unwrap()
                .iter()
                .find(|t| &t.issuer == issuer)
                .cloned())
        }

        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(self.0.read().unwrap().clone())
        }

        async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
            let mut guard = self.0.write().unwrap();
            if let Some(existing) = guard.iter_mut().find(|t| t.id == tenant.id) {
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

    #[tokio::test]
    async fn base_url_repo_rewrites_issuer_with_config_precedence() {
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
        let inner = Arc::new(MemoryTenantRepo(RwLock::new(vec![tenant.clone()])));

        let db_only = BaseUrlTenantRepository::new(inner.clone(), None);
        let original = db_only.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(original.issuer.as_str(), "http://localhost:8080/t/dev");

        let db_base = IssuerUrl::parse_base_url("http://localhost:8081").unwrap();
        db_only.set_db_base_url(Some(db_base.clone()));
        let rewritten = db_only.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(rewritten.issuer.as_str(), "http://localhost:8081/t/dev");

        // find_by_issuer resolves the rewritten external issuer back to the tenant.
        let by_ext = db_only
            .find_by_issuer(&IssuerUrl::parse("http://localhost:8081/t/dev").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_ext.id, tenant.id);

        // Static config override takes precedence over database value.
        let cfg_base = IssuerUrl::parse_base_url("http://localhost:9090").unwrap();
        let with_cfg = BaseUrlTenantRepository::new(inner, Some(cfg_base));
        with_cfg.set_db_base_url(Some(db_base));
        let overridden = with_cfg.find_by_slug(&tenant.slug).await.unwrap().unwrap();
        assert_eq!(overridden.issuer.as_str(), "http://localhost:9090/t/dev");
    }
}
