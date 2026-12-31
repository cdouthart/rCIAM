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
    AuthenticatedStoreUser, LOCAL_USER_STORE_SLUG, LdapTlsMode, PasswordResetCapability, UserStore,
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

fn validate_http_url(field_name: &str, raw: &str) -> Result<(), DomainError> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| {
        DomainError::Validation(format!("{field_name} must be a valid HTTP(S) URL: {e}"))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(DomainError::Validation(format!(
            "{field_name} must use http:// or https://"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(DomainError::Validation(format!(
            "{field_name} must include a host"
        )));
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
            let trimmed_url = cfg.url.trim();
            if trimmed_url.is_empty()
                || (!trimmed_url.starts_with("ldap://") && !trimmed_url.starts_with("ldaps://"))
            {
                return Err(DomainError::Validation(
                    "ldap url must start with ldap:// or ldaps://".into(),
                ));
            }
            match cfg.tls_mode {
                LdapTlsMode::Ldaps if !trimmed_url.starts_with("ldaps://") => {
                    return Err(DomainError::Validation(
                        "ldap tls_mode 'ldaps' requires an ldaps:// url".into(),
                    ));
                }
                LdapTlsMode::StartTls | LdapTlsMode::None
                    if !trimmed_url.starts_with("ldap://") =>
                {
                    return Err(DomainError::Validation(
                        "ldap tls_mode 'start_tls' or 'none' requires an ldap:// url".into(),
                    ));
                }
                _ => {}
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
            if let Some(ref url) = cfg.self_service_reset_url
                && !url.trim().is_empty()
            {
                validate_http_url("ldap self_service_reset_url", url)?;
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
            if let Some(ref url) = cfg.self_service_reset_url
                && !url.trim().is_empty()
            {
                validate_http_url("external_postgres self_service_reset_url", url)?;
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
        if let (Some(new_ldap), Some(old_ldap)) = (store.ldap.as_mut(), existing.ldap.as_ref())
            && new_ldap.bind_password.is_none()
        {
            new_ldap.bind_password = old_ldap.bind_password.clone();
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
        let mut matched_unlinked_local = false;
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
                crate::threat_protection::enforce_not_locked(
                    tenant,
                    &existing,
                    self.audit.as_ref(),
                    self.hasher.as_ref(),
                    password,
                    None,
                    "invalid username/email or password",
                )
                .await?;
                let lookup_id = existing.username.as_deref().unwrap_or(trimmed);
                let Some(store_user) = self
                    .provider
                    .authenticate(bound_store, lookup_id, password)
                    .await?
                else {
                    let _ = crate::threat_protection::record_failed_password_attempt(
                        tenant,
                        existing.id,
                        self.users.as_ref(),
                        self.audit.as_ref(),
                    )
                    .await?;
                    return Ok(None);
                };
                crate::threat_protection::clear_failed_password_attempts(
                    tenant,
                    existing.id,
                    self.users.as_ref(),
                )
                .await?;
                let synced = match self
                    .upsert_and_sync_store_user(tenant, bound_store, store_user)
                    .await
                {
                    Ok(u) => u,
                    Err(DomainError::Conflict(msg)) => {
                        tracing::warn!(
                            tenant = tenant.slug.as_str(),
                            store = bound_store.slug.as_str(),
                            reason = msg.as_str(),
                            "suppressed user store conflict during authentication"
                        );
                        return Ok(None);
                    }
                    Err(err) => return Err(err),
                };
                return Ok(Some((synced, bound_store.slug.clone())));
            }

            // Local unlinked user: verify locally if local store is allowed.
            if allow_local && existing.enabled {
                crate::threat_protection::enforce_not_locked(
                    tenant,
                    &existing,
                    self.audit.as_ref(),
                    self.hasher.as_ref(),
                    password,
                    existing.password_hash.as_ref(),
                    "invalid username/email or password",
                )
                .await?;
                if let Some(ref hash) = existing.password_hash {
                    if self.hasher.verify_secret(password, hash).await? {
                        crate::threat_protection::clear_failed_password_attempts(
                            tenant,
                            existing.id,
                            self.users.as_ref(),
                        )
                        .await?;
                        return Ok(Some((existing, LOCAL_USER_STORE_SLUG.to_owned())));
                    }
                    let _ = crate::threat_protection::record_failed_password_attempt(
                        tenant,
                        existing.id,
                        self.users.as_ref(),
                        self.audit.as_ref(),
                    )
                    .await?;
                }
            }
            // Do not silently hijack an unlinked local user from an external store unless opted in.
            if !enabled_external.iter().any(|s| s.allow_email_linking) {
                return Ok(None);
            }
            matched_unlinked_local = true;
        }

        // 2. Try enabled external stores in priority order.
        //    When an unlinked local user already exists, only try stores that explicitly opt in
        //    to email linking so other stores cannot collide or leak account existence.
        for store in enabled_external {
            if matched_unlinked_local && !store.allow_email_linking {
                continue;
            }
            if let Some(store_user) = self.provider.authenticate(store, trimmed, password).await? {
                if !store_user.enabled {
                    continue;
                }
                let synced = match self
                    .upsert_and_sync_store_user(tenant, store, store_user)
                    .await
                {
                    Ok(u) => u,
                    Err(DomainError::Conflict(msg)) => {
                        tracing::warn!(
                            tenant = tenant.slug.as_str(),
                            store = store.slug.as_str(),
                            reason = msg.as_str(),
                            "suppressed user store conflict during authentication"
                        );
                        return Ok(None);
                    }
                    Err(err) => return Err(err),
                };
                return Ok(Some((synced, store.slug.clone())));
            }
        }

        Ok(None)
    }

    /// Looks up an already-materialized user by `identifier` in the local database.
    ///
    /// This method is strictly read-only: it NEVER creates shadow users, links local
    /// accounts, wipes local password hashes, or mutates group memberships.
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

        Ok(None)
    }

    /// Read-only lookup against enabled external stores without mutating the local database.
    /// Used during unauthenticated flows (e.g. identifier-first login, username reminders,
    /// self-service password reset redirects) prior to credential verification.
    pub async fn lookup_external_readonly(
        &self,
        tenant: &Tenant,
        identifier: &str,
        allowed_store_slugs: &[String],
    ) -> Result<Option<(AuthenticatedStoreUser, UserStore)>, DomainError> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let all_stores = self.stores.list_for_tenant(tenant.id).await?;
        for store in all_stores
            .into_iter()
            .filter(|s| s.enabled && s.kind != UserStoreKind::LocalPostgres)
            .filter(|s| {
                allowed_store_slugs.is_empty() || allowed_store_slugs.iter().any(|a| a == &s.slug)
            })
        {
            if let Some(store_user) = self.provider.lookup_user(&store, trimmed).await? {
                return Ok(Some((store_user, store)));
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
                    failed_login_attempts: 0,
                    last_failed_login_at: None,
                    locked_until: None,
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::models::user_store::{
        ExternalPostgresHashAlgorithm, ExternalPostgresUserStoreConfig, LdapGroupResolutionMode,
        LdapPasswordResetMode, LdapUserStoreConfig,
    };
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use std::sync::Mutex;

    fn sample_tenant() -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.example/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_ldap_store(tenant_id: TenantId, url: &str, tls_mode: LdapTlsMode) -> UserStore {
        let now = Utc::now();
        UserStore {
            id: Uuid::now_v7(),
            tenant_id,
            slug: "corp-ldap".into(),
            display_name: "Corp LDAP".into(),
            kind: UserStoreKind::Ldap,
            priority: 10,
            enabled: true,
            allow_email_linking: false,
            ldap: Some(LdapUserStoreConfig {
                url: url.into(),
                tls_mode,
                ca_cert_pem: None,
                connect_timeout_secs: 5,
                bind_dn: "cn=svc,dc=example,dc=com".into(),
                bind_password: Some(SecretString::from("secret".to_owned())),
                user_search_base: "ou=people,dc=example,dc=com".into(),
                user_search_filter: "(|(uid={0})(mail={0}))".into(),
                external_id_attribute: "entryUUID".into(),
                username_attribute: "uid".into(),
                email_attribute: "mail".into(),
                display_name_attribute: "displayName".into(),
                extra_attributes: vec![],
                group_resolution_mode: LdapGroupResolutionMode::MemberOfAttribute,
                member_of_attribute: "memberOf".into(),
                group_search_base: None,
                group_search_filter: None,
                group_name_attribute: "cn".into(),
                extract_cn_from_dn: true,
                password_reset_mode: LdapPasswordResetMode::Disabled,
                self_service_reset_url: None,
            }),
            external_postgres: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[derive(Default)]
    struct MemStoreRepo(Mutex<Vec<UserStore>>);

    #[async_trait]
    impl UserStoreRepository for MemStoreRepo {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<UserStore>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id)
                .cloned())
        }
        async fn find_by_slug(
            &self,
            tenant_id: TenantId,
            slug: &str,
        ) -> Result<Option<UserStore>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.slug == slug)
                .cloned())
        }
        async fn list_for_tenant(
            &self,
            tenant_id: TenantId,
        ) -> Result<Vec<UserStore>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, store: &UserStore) -> Result<(), DomainError> {
            let mut g = self.0.lock().unwrap();
            g.retain(|s| !(s.tenant_id == store.tenant_id && s.slug == store.slug));
            g.push(store.clone());
            Ok(())
        }
        async fn delete(&self, tenant_id: TenantId, slug: &str) -> Result<bool, DomainError> {
            let mut g = self.0.lock().unwrap();
            let before = g.len();
            g.retain(|s| !(s.tenant_id == tenant_id && s.slug == slug));
            Ok(g.len() < before)
        }
    }

    #[derive(Default)]
    struct MemUsers {
        users: Mutex<Vec<User>>,
        sync_calls: Mutex<usize>,
    }

    #[async_trait]
    impl UserRepository for MemUsers {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            user_id: rciam_domain::values::ids::UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.id == user_id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            tenant_id: TenantId,
            email: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.email == *email)
                .cloned())
        }
        async fn find_by_username(
            &self,
            tenant_id: TenantId,
            username: &str,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| {
                    u.tenant_id == tenant_id
                        && u.username
                            .as_deref()
                            .is_some_and(|un| un.eq_ignore_ascii_case(username))
                })
                .cloned())
        }
        async fn find_by_external_id(
            &self,
            tenant_id: TenantId,
            user_store_id: Uuid,
            external_id: &str,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| {
                    u.tenant_id == tenant_id
                        && u.user_store_id == Some(user_store_id)
                        && u.external_id.as_deref() == Some(external_id)
                })
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .filter(|u| u.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            let mut g = self.users.lock().unwrap();
            g.retain(|u| u.id != user.id);
            g.push(user.clone());
            Ok(())
        }
        async fn update_user(&self, user: &User) -> Result<(), DomainError> {
            self.upsert(user).await
        }
        async fn update_password(
            &self,
            _tenant_id: TenantId,
            _user_id: rciam_domain::values::ids::UserId,
            _password_hash: SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(
            &self,
            _tenant_id: TenantId,
            _user_id: rciam_domain::values::ids::UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups(
            &self,
            _tenant_id: TenantId,
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(vec![])
        }
        async fn list_groups_for_user(
            &self,
            _tenant_id: TenantId,
            _user_id: rciam_domain::values::ids::UserId,
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(vec![])
        }
        async fn list_groups_for_users(
            &self,
            _tenant_id: TenantId,
            _user_ids: &[rciam_domain::values::ids::UserId],
        ) -> Result<
            HashMap<rciam_domain::values::ids::UserId, Vec<rciam_domain::models::user::Group>>,
            DomainError,
        > {
            Ok(HashMap::new())
        }
        async fn count_group_members(
            &self,
            _tenant_id: TenantId,
        ) -> Result<HashMap<rciam_domain::values::ids::GroupId, usize>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(
            &self,
            _group: &rciam_domain::models::user::Group,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_group(
            &self,
            _group: &rciam_domain::models::user::Group,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn set_user_groups(
            &self,
            _tenant_id: TenantId,
            _user_id: rciam_domain::values::ids::UserId,
            _group_ids: &[rciam_domain::values::ids::GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_group_members(
            &self,
            _tenant_id: TenantId,
            _group_id: rciam_domain::values::ids::GroupId,
            _user_ids: &[rciam_domain::values::ids::UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn sync_store_groups(
            &self,
            _tenant_id: TenantId,
            _user_id: rciam_domain::values::ids::UserId,
            _store_id: Uuid,
            _group_names: &[String],
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            *self.sync_calls.lock().unwrap() += 1;
            Ok(vec![])
        }
    }

    struct StubProvider {
        ext_user: Option<AuthenticatedStoreUser>,
    }

    #[async_trait]
    impl UserStoreProvider for StubProvider {
        async fn authenticate(
            &self,
            _store: &UserStore,
            _identifier: &str,
            _password: &SecretString,
        ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
            Ok(self.ext_user.clone())
        }
        async fn lookup_user(
            &self,
            _store: &UserStore,
            _identifier: &str,
        ) -> Result<Option<AuthenticatedStoreUser>, DomainError> {
            Ok(self.ext_user.clone())
        }
        fn password_reset_capability(&self, _store: &UserStore) -> PasswordResetCapability {
            PasswordResetCapability::Unsupported
        }
        async fn reset_password(
            &self,
            _store: &UserStore,
            _external_id: &str,
            _username: Option<&str>,
            _new_password: &SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn test_connection(
            &self,
            _store: &UserStore,
            _test_identifier: Option<&str>,
        ) -> Result<UserStoreTestResult, DomainError> {
            Ok(UserStoreTestResult {
                success: true,
                latency_ms: 1,
                message: "ok".into(),
                sample_user: self.ext_user.clone(),
                resolved_dn: None,
            })
        }
    }

    struct PlainHasher;

    #[async_trait]
    impl SecretHasher for PlainHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(secret.clone())
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            use secrecy::ExposeSecret;
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    #[test]
    fn validate_store_enforces_reserved_slug_tls_scheme_and_http_urls() {
        let tenant_id = TenantId::new();
        let mut local = sample_ldap_store(tenant_id, "ldap://dir.example:389", LdapTlsMode::None);
        local.slug = "local".into();
        assert!(validate_store(&local).is_err());

        let mismatch_ldaps =
            sample_ldap_store(tenant_id, "ldap://dir.example:389", LdapTlsMode::Ldaps);
        assert!(validate_store(&mismatch_ldaps).is_err());

        let mismatch_starttls =
            sample_ldap_store(tenant_id, "ldaps://dir.example:636", LdapTlsMode::StartTls);
        assert!(validate_store(&mismatch_starttls).is_err());

        let mut bad_url =
            sample_ldap_store(tenant_id, "ldaps://dir.example:636", LdapTlsMode::Ldaps);
        bad_url.ldap.as_mut().unwrap().self_service_reset_url = Some("javascript:alert(1)".into());
        assert!(validate_store(&bad_url).is_err());

        bad_url.ldap.as_mut().unwrap().self_service_reset_url =
            Some("https://reset.example.com".into());
        assert!(validate_store(&bad_url).is_ok());

        let pg = UserStore {
            id: Uuid::now_v7(),
            tenant_id,
            slug: "ext-pg".into(),
            display_name: "External PG".into(),
            kind: UserStoreKind::ExternalPostgres,
            priority: 20,
            enabled: true,
            allow_email_linking: false,
            ldap: None,
            external_postgres: Some(ExternalPostgresUserStoreConfig {
                connection_url: None,
                lookup_query: "SELECT 1".into(),
                groups_query: None,
                update_query: None,
                hash_algorithm: ExternalPostgresHashAlgorithm::Auto,
                connect_timeout_secs: 5,
                self_service_reset_url: Some("ftp://bad.example.com".into()),
            }),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert!(validate_store(&pg).is_err());
    }

    #[tokio::test]
    async fn lookup_identifier_is_strictly_readonly_and_does_not_wipe_local_password() {
        let tenant = sample_tenant();
        let mut store = sample_ldap_store(tenant.id, "ldap://dir.example:389", LdapTlsMode::None);
        store.allow_email_linking = true;
        let stores = Arc::new(MemStoreRepo(Mutex::new(vec![store])));
        let users = Arc::new(MemUsers::default());
        let local_user = User {
            id: rciam_domain::values::ids::UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@acme.example").unwrap(),
            email_verified: true,
            username: Some("alice".into()),
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some(SecretString::from("local-secret".to_owned())),
            attributes: serde_json::Map::new(),
            tags: TagMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        users.upsert(&local_user).await.unwrap();

        let provider = Arc::new(StubProvider {
            ext_user: Some(AuthenticatedStoreUser {
                external_id: "ext-123".into(),
                username: Some("alice".into()),
                email: Some("alice@acme.example".into()),
                display_name: Some("Alice LDAP".into()),
                enabled: true,
                attributes: serde_json::Map::new(),
                groups: vec!["engineering".into()],
            }),
        });
        let svc = UserStoreService::new(stores, users.clone(), provider, Arc::new(PlainHasher));

        // Unmaterialized external user lookup returns None and creates no shadow user.
        let ext_only = svc
            .lookup_identifier(&tenant, "ghost-user", &[])
            .await
            .unwrap();
        assert!(ext_only.is_none());
        assert_eq!(users.users.lock().unwrap().len(), 1);
        assert_eq!(*users.sync_calls.lock().unwrap(), 0);

        // Existing local user retains its local password_hash and no store binding.
        let found = svc
            .lookup_identifier(&tenant, "alice", &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.1, LOCAL_USER_STORE_SLUG);
        let stored = users
            .find_by_id(tenant.id, local_user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.user_store_id.is_none());
        assert!(stored.password_hash.is_some());
    }

    #[tokio::test]
    async fn authenticate_identifier_suppresses_conflict_on_disabled_email_linking() {
        let tenant = sample_tenant();
        let mut linking_store =
            sample_ldap_store(tenant.id, "ldap://dir1.example:389", LdapTlsMode::None);
        linking_store.slug = "ldap-link".into();
        linking_store.priority = 1;
        linking_store.allow_email_linking = false;
        let mut other_store =
            sample_ldap_store(tenant.id, "ldap://dir2.example:389", LdapTlsMode::None);
        other_store.slug = "ldap-other".into();
        other_store.priority = 2;
        other_store.allow_email_linking = true;

        let stores = Arc::new(MemStoreRepo(Mutex::new(vec![linking_store, other_store])));
        let users = Arc::new(MemUsers::default());
        let stored_secret = Uuid::new_v4().to_string();
        let wrong_secret = Uuid::new_v4().to_string();
        let local_user = User {
            id: rciam_domain::values::ids::UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@acme.example").unwrap(),
            email_verified: true,
            username: Some("alice".into()),
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some(SecretString::from(stored_secret)),
            attributes: serde_json::Map::new(),
            tags: TagMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        users.upsert(&local_user).await.unwrap();

        let provider = Arc::new(StubProvider {
            ext_user: Some(AuthenticatedStoreUser {
                external_id: "ext-123".into(),
                username: Some("alice".into()),
                email: Some("alice@acme.example".into()),
                display_name: Some("Alice LDAP".into()),
                enabled: true,
                attributes: serde_json::Map::new(),
                groups: vec![],
            }),
        });
        let svc = UserStoreService::new(stores, users, provider, Arc::new(PlainHasher));

        // Wrong local password falls through ONLY to allow_email_linking=true store (ldap-other).
        let res = svc
            .authenticate_identifier(&tenant, "alice", &SecretString::from(wrong_secret), &[])
            .await
            .unwrap();
        assert_eq!(res.unwrap().1, "ldap-other");
    }
}
