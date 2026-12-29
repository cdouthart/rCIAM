use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use secrecy::SecretString;
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::TagMap;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditOutcome, TenantRef, UserCreationSource,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::models::user_store::{
    AuthenticatedStoreUser, LOCAL_USER_STORE_SLUG, PasswordResetCapability, UserStore,
    UserStoreKind, UserStoreTestResult,
};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::SecretHasher;
use rciam_domain::ports::repositories::{UserRepository, UserStoreRepository};
use rciam_domain::ports::user_store::UserStoreProvider;
use rciam_domain::values::ids::TenantId;
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;

fn validate_slug(slug: &str) -> Result<(), DomainError> {
    let trimmed = slug.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Validation(
            "user store slug is required".into(),
        ));
    }
    if trimmed.eq_ignore_ascii_case(LOCAL_USER_STORE_SLUG) {
        return Err(DomainError::Validation(format!(
            "slug '{LOCAL_USER_STORE_SLUG}' is reserved for the built-in local Postgres store"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DomainError::Validation(
            "user store slug must contain only ASCII letters, digits, '-' or '_'".into(),
        ));
    }
    Ok(())
}

fn validate_store(store: &UserStore) -> Result<(), DomainError> {
    validate_slug(&store.slug)?;
    if store.display_name.trim().is_empty() {
        return Err(DomainError::Validation("display_name is required".into()));
    }
    match store.kind {
        UserStoreKind::LocalPostgres => {}
        UserStoreKind::Ldap => {
            let cfg = store.ldap.as_ref().ok_or_else(|| {
                DomainError::Validation("ldap configuration is required for kind 'ldap'".into())
            })?;
            if cfg.url.trim().is_empty()
                || (!cfg.url.starts_with("ldap://") && !cfg.url.starts_with("ldaps://"))
            {
                return Err(DomainError::Validation(
                    "ldap url must start with ldap:// or ldaps://".into(),
                ));
            }
            if cfg.user_search_base.trim().is_empty() {
                return Err(DomainError::Validation(
                    "ldap user_search_base is required".into(),
                ));
            }
            if !cfg.user_search_filter.contains("{0}") {
                return Err(DomainError::Validation(
                    "ldap user_search_filter must contain '{0}' placeholder".into(),
                ));
            }
        }
        UserStoreKind::ExternalPostgres => {
            let cfg = store.external_postgres.as_ref().ok_or_else(|| {
                DomainError::Validation(
                    "external_postgres configuration is required for kind 'external_postgres'"
                        .into(),
                )
            })?;
            if cfg.lookup_query.trim().is_empty() {
                return Err(DomainError::Validation(
                    "external_postgres lookup_query is required".into(),
                ));
            }
        }
    }
    Ok(())
}

fn synthesize_email(
    store_slug: &str,
    external_id: &str,
    username: Option<&str>,
) -> Result<EmailAddress, DomainError> {
    let raw_local = username.unwrap_or(external_id);
    let sanitized: String = raw_local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let local = if sanitized.is_empty() {
        "user".to_owned()
    } else {
        sanitized
    };
    let domain_slug: String = store_slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    EmailAddress::parse(format!("{local}@{domain_slug}.store.local"))
}

/// Orchestrates tenant-scoped pluggable user stores, multi-store authentication,
/// JIT shadow user materialization, and source-tracked group synchronization.
#[derive(Clone)]
pub struct UserStoreService {
    stores: Arc<dyn UserStoreRepository>,
    users: Arc<dyn UserRepository>,
    provider: Arc<dyn UserStoreProvider>,
    hasher: Arc<dyn SecretHasher>,
    audit: Arc<dyn AuditPublisher>,
}

impl UserStoreService {
    #[must_use]
    pub fn new(
        stores: Arc<dyn UserStoreRepository>,
        users: Arc<dyn UserRepository>,
        provider: Arc<dyn UserStoreProvider>,
        hasher: Arc<dyn SecretHasher>,
    ) -> Self {
        Self {
            stores,
            users,
            provider,
            hasher,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    pub async fn list(&self, tenant_id: TenantId) -> Result<Vec<UserStore>, DomainError> {
        self.stores.list_for_tenant(tenant_id).await
    }

    pub async fn get(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<UserStore>, DomainError> {
        self.stores.find_by_slug(tenant_id, slug).await
    }

    pub async fn get_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<UserStore>, DomainError> {
        self.stores.find_by_id(tenant_id, id).await
    }

    pub async fn slug_map(
        &self,
        tenant_id: TenantId,
    ) -> Result<HashMap<Uuid, String>, DomainError> {
        let stores = self.stores.list_for_tenant(tenant_id).await?;
        Ok(stores.into_iter().map(|s| (s.id, s.slug)).collect())
    }

    pub async fn create(
        &self,
        tenant: &Tenant,
        mut store: UserStore,
        actor: Option<ActorRef>,
    ) -> Result<UserStore, DomainError> {
        validate_store(&store)?;
        if self
            .stores
            .find_by_slug(tenant.id, &store.slug)
            .await?
            .is_some()
        {
            return Err(DomainError::Conflict(format!(
                "user store '{}' already exists",
                store.slug
            )));
        }
        let now = Utc::now();
        store.id = Uuid::now_v7();
        store.tenant_id = tenant.id;
        store.created_at = now;
        store.updated_at = now;
        self.stores.upsert(&store).await?;

        self.audit
            .publish(rciam_domain::models::audit::AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                actor,
                AuditDetails::UserStoreCreated {
                    store_id: store.id,
                    slug: store.slug.clone(),
                    kind: store.kind.as_str().to_owned(),
                },
            ));
        Ok(store)
    }

    pub async fn update(
        &self,
        tenant: &Tenant,
        slug: &str,
        mut store: UserStore,
        actor: Option<ActorRef>,
    ) -> Result<UserStore, DomainError> {
        let existing = self
            .stores
            .find_by_slug(tenant.id, slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("user store '{slug}' not found")))?;

        store.id = existing.id;
        store.tenant_id = tenant.id;
        store.slug = existing.slug.clone();
        store.created_at = existing.created_at;
        store.updated_at = Utc::now();

        // Preserve existing encrypted secrets when secret fields are omitted in the update payload.
        if let (Some(new_ldap), Some(old_ldap)) = (store.ldap.as_mut(), existing.ldap.as_ref()) {
            if new_ldap.bind_password.is_none() {
                new_ldap.bind_password = old_ldap.bind_password.clone();
            }
            if new_ldap.lldap_admin_password.is_none() {
                new_ldap.lldap_admin_password = old_ldap.lldap_admin_password.clone();
            }
        }
        if let (Some(new_pg), Some(old_pg)) = (
            store.external_postgres.as_mut(),
            existing.external_postgres.as_ref(),
        ) && new_pg.connection_url.is_none()
        {
            new_pg.connection_url = old_pg.connection_url.clone();
        }

        validate_store(&store)?;
        self.stores.upsert(&store).await?;

        self.audit
            .publish(rciam_domain::models::audit::AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                actor,
                AuditDetails::UserStoreUpdated {
                    store_id: store.id,
                    slug: store.slug.clone(),
                    kind: store.kind.as_str().to_owned(),
                },
            ));
        Ok(store)
    }

    pub async fn delete(
        &self,
        tenant: &Tenant,
        slug: &str,
        actor: Option<ActorRef>,
    ) -> Result<bool, DomainError> {
        let deleted = self.stores.delete(tenant.id, slug).await?;
        if deleted {
            self.audit
                .publish(rciam_domain::models::audit::AuditEventDraft::new(
                    AuditOutcome::Success,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    actor,
                    AuditDetails::UserStoreDeleted {
                        slug: slug.to_owned(),
                    },
                ));
        }
        Ok(deleted)
    }

    pub async fn test_connection(
        &self,
        tenant: &Tenant,
        slug: &str,
        test_identifier: Option<&str>,
        actor: Option<ActorRef>,
    ) -> Result<UserStoreTestResult, DomainError> {
        let store = self
            .stores
            .find_by_slug(tenant.id, slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("user store '{slug}' not found")))?;
        let result = self
            .provider
            .test_connection(&store, test_identifier)
            .await?;

        self.audit
            .publish(rciam_domain::models::audit::AuditEventDraft::new(
                if result.success {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                },
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                actor,
                AuditDetails::UserStoreTested {
                    slug: slug.to_owned(),
                    success: result.success,
                },
            ));
        Ok(result)
    }

    #[must_use]
    pub fn password_reset_capability(&self, store: &UserStore) -> PasswordResetCapability {
        self.provider.password_reset_capability(store)
    }

    pub async fn reset_external_password(
        &self,
        store: &UserStore,
        external_id: &str,
        username: Option<&str>,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        self.provider
            .reset_password(store, external_id, username, new_password)
            .await
    }

    /// Authenticates `identifier` (username or email) and `password` across allowed enabled stores.
    ///
    /// - Enforces strict store binding for users already linked to a store.
    /// - Performs JIT user upsert and source-tracked group sync on external store login.
    /// - Returns `Ok(Some((user, matched_store_slug)))` on success, `Ok(None)` on invalid credentials.
    pub async fn authenticate_identifier(
        &self,
        tenant: &Tenant,
        identifier: &str,
        password: &SecretString,
        allowed_store_slugs: &[String],
    ) -> Result<Option<(User, String)>, DomainError> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let all_stores = self.stores.list_for_tenant(tenant.id).await?;
        let enabled_external: Vec<&UserStore> = all_stores
            .iter()
            .filter(|s| s.enabled && s.kind != UserStoreKind::LocalPostgres)
            .filter(|s| {
                allowed_store_slugs.is_empty() || allowed_store_slugs.iter().any(|a| a == &s.slug)
            })
            .collect();
        let allow_local = allowed_store_slugs.is_empty()
            || allowed_store_slugs
                .iter()
                .any(|a| a == LOCAL_USER_STORE_SLUG);

        // 1. Strict store binding: if an existing user matches this identifier and is bound
        //    to a specific external store, authenticate ONLY against that store.
        if let Some(existing) = self.users.find_by_identifier(tenant.id, trimmed).await? {
            if let Some(bound_store_id) = existing.user_store_id {
                let Some(bound_store) = all_stores
                    .iter()
                    .find(|s| s.id == bound_store_id && s.enabled)
                else {
                    return Ok(None);
                };
                if !allowed_store_slugs.is_empty()
                    && !allowed_store_slugs.iter().any(|a| a == &bound_store.slug)
                {
                    return Ok(None);
                }
                if !existing.enabled {
                    return Ok(None);
                }
                let lookup_id = existing.username.as_deref().unwrap_or(trimmed);
                let Some(store_user) = self
                    .provider
                    .authenticate(bound_store, lookup_id, password)
                    .await?
                else {
                    return Ok(None);
                };
                let synced = self
                    .upsert_and_sync_store_user(tenant, bound_store, store_user)
                    .await?;
                return Ok(Some((synced, bound_store.slug.clone())));
            }

            // Local unlinked user: verify locally if local store is allowed.
            if allow_local
                && existing.enabled
                && let Some(ref hash) = existing.password_hash
                && self.hasher.verify_secret(password, hash).await?
            {
                return Ok(Some((existing, LOCAL_USER_STORE_SLUG.to_owned())));
            }
            // Do not silently hijack an unlinked local user from an external store unless opted in.
            if !enabled_external.iter().any(|s| s.allow_email_linking) {
                return Ok(None);
            }
        }

        // 2. Try enabled external stores in priority order.
        for store in enabled_external {
            if let Some(store_user) = self.provider.authenticate(store, trimmed, password).await? {
                if !store_user.enabled {
                    continue;
                }
                let synced = self
                    .upsert_and_sync_store_user(tenant, store, store_user)
                    .await?;
                return Ok(Some((synced, store.slug.clone())));
            }
        }

        Ok(None)
    }

    /// Looks up a user by `identifier` across allowed stores without verifying a password.
    pub async fn lookup_identifier(
        &self,
        tenant: &Tenant,
        identifier: &str,
        allowed_store_slugs: &[String],
    ) -> Result<Option<(User, String)>, DomainError> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let all_stores = self.stores.list_for_tenant(tenant.id).await?;
        let allow_local = allowed_store_slugs.is_empty()
            || allowed_store_slugs
                .iter()
                .any(|a| a == LOCAL_USER_STORE_SLUG);

        if let Some(existing) = self.users.find_by_identifier(tenant.id, trimmed).await? {
            if let Some(bound_store_id) = existing.user_store_id {
                if let Some(store) = all_stores
                    .iter()
                    .find(|s| s.id == bound_store_id && s.enabled)
                    && (allowed_store_slugs.is_empty()
                        || allowed_store_slugs.iter().any(|a| a == &store.slug))
                {
                    return Ok(Some((existing, store.slug.clone())));
                }
                return Ok(None);
            }
            if allow_local {
                return Ok(Some((existing, LOCAL_USER_STORE_SLUG.to_owned())));
            }
        }

        for store in all_stores
            .iter()
            .filter(|s| s.enabled && s.kind != UserStoreKind::LocalPostgres)
            .filter(|s| {
                allowed_store_slugs.is_empty() || allowed_store_slugs.iter().any(|a| a == &s.slug)
            })
        {
            if let Some(store_user) = self.provider.lookup_user(store, trimmed).await? {
                let synced = self
                    .upsert_and_sync_store_user(tenant, store, store_user)
                    .await?;
                return Ok(Some((synced, store.slug.clone())));
            }
        }

        Ok(None)
    }

    async fn upsert_and_sync_store_user(
        &self,
        tenant: &Tenant,
        store: &UserStore,
        store_user: AuthenticatedStoreUser,
    ) -> Result<User, DomainError> {
        let email = match store_user.email.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(raw) => EmailAddress::parse(raw).unwrap_or(synthesize_email(
                &store.slug,
                &store_user.external_id,
                store_user.username.as_deref(),
            )?),
            None => synthesize_email(
                &store.slug,
                &store_user.external_id,
                store_user.username.as_deref(),
            )?,
        };

        let existing_by_ext = self
            .users
            .find_by_external_id(tenant.id, store.id, &store_user.external_id)
            .await?;

        let now = Utc::now();
        let (user, is_new) = if let Some(mut u) = existing_by_ext {
            u.email = email;
            u.username = store_user.username.or(u.username);
            u.display_name = store_user.display_name.or(u.display_name);
            for (k, v) in store_user.attributes {
                u.attributes.insert(k, v);
            }
            u.enabled = store_user.enabled;
            u.updated_at = now;
            self.users.update_user(&u).await?;
            (u, false)
        } else {
            // Check email collision with unlinked local user or different store.
            if let Some(mut by_email) = self.users.find_by_email(tenant.id, &email).await? {
                if by_email.user_store_id.is_some() && by_email.user_store_id != Some(store.id) {
                    return Err(DomainError::Conflict(
                        "email is already bound to a different user store".into(),
                    ));
                }
                if by_email.user_store_id.is_none() && !store.allow_email_linking {
                    return Err(DomainError::Conflict(
                        "email belongs to an existing local user and allow_email_linking is disabled"
                            .into(),
                    ));
                }
                by_email.user_store_id = Some(store.id);
                by_email.external_id = Some(store_user.external_id.clone());
                by_email.username = store_user.username.or(by_email.username);
                by_email.display_name = store_user.display_name.or(by_email.display_name);
                by_email.password_hash = None;
                for (k, v) in store_user.attributes {
                    by_email.attributes.insert(k, v);
                }
                by_email.updated_at = now;
                self.users.update_user(&by_email).await?;
                (by_email, false)
            } else {
                let u = User {
                    id: rciam_domain::values::ids::UserId::new(),
                    tenant_id: tenant.id,
                    email,
                    email_verified: true,
                    username: store_user.username,
                    user_store_id: Some(store.id),
                    external_id: Some(store_user.external_id),
                    display_name: store_user.display_name,
                    password_hash: None,
                    attributes: store_user.attributes,
                    tags: TagMap::new(),
                    enabled: store_user.enabled,
                    created_at: now,
                    updated_at: now,
                };
                self.users.upsert(&u).await?;
                (u, true)
            }
        };

        if is_new {
            self.audit
                .publish(rciam_domain::models::audit::AuditEventDraft::new(
                    AuditOutcome::Success,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    Some(ActorRef::system("user_store_jit")),
                    AuditDetails::UserCreated {
                        user_id: user.id,
                        source: UserCreationSource::Jit,
                        email_verified: user.email_verified,
                    },
                ));
        }

        // Source-tracked group sync: preserves manually assigned local memberships.
        self.users
            .sync_store_groups(tenant.id, user.id, store.id, &store_user.groups)
            .await?;

        Ok(user)
    }
}
