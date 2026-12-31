use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;

use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::client::{
    Client, ClientAuthMethod, ClientKind, ClientSecretRotationPolicy, validate_webhook_url,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::SecretHasher;
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::ports::repositories::{
    CacheInvalidator, CacheTopic, ClientRepository, TenantRepository,
};
use rciam_domain::ports::webhook::{ClientSecretWebhookDispatcher, ClientSecretWebhookPayload};
use rciam_domain::values::ids::{ClientId, TenantId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;

/// Advance notice window (in days) before automatic `client_secret` rotation.
pub const WARNING_LEAD_DAYS: i64 = 7;

/// Event name sent in webhook payloads and the `X-rCIAM-Event` header.
pub const WEBHOOK_EVENT_SECRET_ROTATED: &str = "client.secret_rotated";

/// Outcome returned when a client's secret is rotated.
#[derive(Debug, Clone)]
pub struct SecretRotationResult {
    pub client_id: String,
    pub client_secret: String,
    pub policy: ClientSecretRotationPolicy,
    pub trigger: String,
    pub rotated_at: DateTime<Utc>,
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    pub next_rotation_at: Option<DateTime<Utc>>,
    pub email_notified: bool,
    pub webhook_dispatched: bool,
}

/// Summary of a single scheduled rotation sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationSweepSummary {
    pub warnings_sent: usize,
    pub secrets_rotated: usize,
}

/// Computes the effective rotation policy for a client, falling back to the tenant default.
#[must_use]
pub fn effective_rotation_policy(tenant: &Tenant, client: &Client) -> ClientSecretRotationPolicy {
    client
        .secret_rotation_policy
        .unwrap_or(tenant.settings.client_secret_rotation.policy)
}

/// Returns whether a client uses a symmetric `client_secret` eligible for rotation.
#[must_use]
pub fn supports_secret_rotation(client: &Client) -> bool {
    client.kind == ClientKind::Confidential
        && matches!(
            client.auth_method,
            ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost
        )
}

/// Computes the next rotation due timestamp for a client given its effective policy.
#[must_use]
pub fn compute_next_rotation_at(tenant: &Tenant, client: &Client) -> Option<DateTime<Utc>> {
    if !supports_secret_rotation(client) {
        return None;
    }
    let policy = effective_rotation_policy(tenant, client);
    policy.days()?;
    let base = client.client_secret_rotated_at.unwrap_or(client.created_at);
    policy.next_rotation_from(base)
}

/// Generates a cryptographically secure random `client_secret`.
pub fn generate_client_secret() -> Result<String, DomainError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| DomainError::Internal(format!("failed to generate client secret: {e}")))?;
    Ok(format!("cs_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Resolves the admin email to notify for a client rotation event.
fn effective_admin_email<'a>(tenant: &'a Tenant, client: &'a Client) -> Option<&'a str> {
    client
        .admin_email
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            tenant
                .settings
                .client_secret_rotation
                .default_admin_email
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })
}

/// Resolves the webhook URL and optional signing secret as a single pair from the same scope.
///
/// If the client configures its own webhook URL, its signing secret is ONLY taken from the client
/// (never from the tenant's fallback secret), preventing cross-scope secret disclosure/confusion.
fn effective_webhook(tenant: &Tenant, client: &Client) -> (Option<String>, Option<SecretString>) {
    if let Some(url) = client
        .secret_rotation_webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return (
            Some(url.to_owned()),
            client.secret_rotation_webhook_secret.clone(),
        );
    }

    let url = tenant
        .settings
        .client_secret_rotation
        .default_webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let secret = url.as_ref().and_then(|_| {
        tenant
            .settings
            .client_secret_rotation
            .default_webhook_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| SecretString::from(s.to_owned()))
    });

    (url, secret)
}

/// Application service orchestrating `client_secret` rotation policies, notifications, and webhooks.
#[derive(Clone)]
pub struct ClientSecretRotationService {
    tenants: Arc<dyn TenantRepository>,
    clients: Arc<dyn ClientRepository>,
    hasher: Arc<dyn SecretHasher>,
    invalidator: Arc<dyn CacheInvalidator>,
    email_sender: Option<Arc<dyn EmailSender>>,
    webhook_dispatcher: Option<Arc<dyn ClientSecretWebhookDispatcher>>,
    audit: Arc<dyn AuditPublisher>,
}

impl ClientSecretRotationService {
    #[must_use]
    pub fn new(
        tenants: Arc<dyn TenantRepository>,
        clients: Arc<dyn ClientRepository>,
        hasher: Arc<dyn SecretHasher>,
        invalidator: Arc<dyn CacheInvalidator>,
    ) -> Self {
        Self {
            tenants,
            clients,
            hasher,
            invalidator,
            email_sender: None,
            webhook_dispatcher: None,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_email_sender(mut self, email_sender: Arc<dyn EmailSender>) -> Self {
        self.email_sender = Some(email_sender);
        self
    }

    #[must_use]
    pub fn with_webhook_dispatcher(
        mut self,
        webhook_dispatcher: Arc<dyn ClientSecretWebhookDispatcher>,
    ) -> Self {
        self.webhook_dispatcher = Some(webhook_dispatcher);
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    /// Validates rotation settings (`admin_email` and `webhook_url`) before persistence.
    pub fn validate_settings(
        admin_email: Option<&str>,
        webhook_url: Option<&str>,
    ) -> Result<(), DomainError> {
        if let Some(email) = admin_email
            && !email.trim().is_empty()
        {
            EmailAddress::parse(email.trim())?;
        }
        if let Some(url) = webhook_url
            && !url.trim().is_empty()
        {
            validate_webhook_url(url).map_err(DomainError::Validation)?;
        }
        Ok(())
    }

    /// Rotates a client's secret immediately (for either `"manual"` or `"scheduled"` triggers).
    pub async fn rotate_client_secret(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        trigger: &str,
        actor: ActorRef,
        now: DateTime<Utc>,
    ) -> Result<SecretRotationResult, DomainError> {
        let mut client = self
            .clients
            .find(tenant.id, client_id)
            .await?
            .ok_or(DomainError::ClientNotFound)?;

        self.rotate_loaded_client(tenant, &mut client, trigger, actor, now)
            .await
    }

    async fn rotate_loaded_client(
        &self,
        tenant: &Tenant,
        client: &mut Client,
        trigger: &str,
        actor: ActorRef,
        now: DateTime<Utc>,
    ) -> Result<SecretRotationResult, DomainError> {
        if !supports_secret_rotation(client) {
            return Err(DomainError::Validation(format!(
                "client '{}' uses auth_method {:?} and cannot rotate a client_secret",
                client.id, client.auth_method
            )));
        }

        let (webhook_url, _) = effective_webhook(tenant, client);
        let has_webhook_target = webhook_url.is_some() && self.webhook_dispatcher.is_some();
        if trigger == "scheduled" && !has_webhook_target {
            return Err(DomainError::Validation(format!(
                "scheduled secret rotation skipped for client '{}': no rotation webhook configured",
                client.id
            )));
        }

        let policy = effective_rotation_policy(tenant, client);
        let new_plain = generate_client_secret()?;
        let new_hash = self
            .hasher
            .hash_secret(&SecretString::from(new_plain.clone()))
            .await?;
        let next_rotation_at = policy.next_rotation_from(now);

        // Snapshot pre-rotation state so scheduled rotations can roll back if webhook delivery fails.
        let prev_secret_hash_snap = client.secret_hash.clone();
        let prev_grace_hash_snap = client.previous_secret_hash.clone();
        let prev_grace_expires_snap = client.previous_secret_expires_at;
        let prev_rotated_at_snap = client.client_secret_rotated_at;
        let prev_expires_at_snap = client.client_secret_expires_at;
        let prev_notified_at_snap = client.client_secret_rotation_notified_at;
        let prev_updated_at_snap = client.updated_at;

        let grace_secs = i64::try_from(tenant.settings.client_secret_rotation.grace_period_secs)
            .unwrap_or(i64::MAX);
        let previous_secret_expires_at = if grace_secs > 0 && prev_secret_hash_snap.is_some() {
            client.previous_secret_hash = prev_secret_hash_snap.clone();
            let exp = now + Duration::seconds(grace_secs);
            client.previous_secret_expires_at = Some(exp);
            Some(exp)
        } else {
            client.previous_secret_hash = None;
            client.previous_secret_expires_at = None;
            None
        };

        client.secret_hash = Some(new_hash);
        client.client_secret_rotated_at = Some(now);
        client.client_secret_expires_at = next_rotation_at;
        client.client_secret_rotation_notified_at = None;
        client.updated_at = now;

        self.clients.upsert(client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant.id)
            .await?;

        let webhook_result = self
            .dispatch_rotated_webhook(
                tenant,
                client,
                &new_plain,
                now,
                previous_secret_expires_at,
                next_rotation_at,
                policy,
                trigger,
            )
            .await;

        let webhook_dispatched = match webhook_result {
            Ok(dispatched) => dispatched,
            Err(err) => {
                if trigger == "scheduled" {
                    // Roll back the rotated secret so clients are never permanently locked out
                    // when a scheduled webhook delivery fails.
                    client.secret_hash = prev_secret_hash_snap;
                    client.previous_secret_hash = prev_grace_hash_snap;
                    client.previous_secret_expires_at = prev_grace_expires_snap;
                    client.client_secret_rotated_at = prev_rotated_at_snap;
                    client.client_secret_expires_at = prev_expires_at_snap;
                    client.client_secret_rotation_notified_at = prev_notified_at_snap;
                    client.updated_at = prev_updated_at_snap;
                    let _ = self.clients.upsert(client).await;
                    let _ = self
                        .invalidator
                        .notify(CacheTopic::Clients, tenant.id)
                        .await;
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Failure,
                        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                        Some(actor),
                        AuditDetails::ClientSecretRotated {
                            client_id: client.id.clone(),
                            policy: policy.as_str().to_owned(),
                            trigger: trigger.to_owned(),
                            next_rotation_at: prev_expires_at_snap,
                            webhook_dispatched: false,
                            email_notified: false,
                        },
                    ));
                    return Err(err);
                }
                tracing::warn!(
                    tenant = %tenant.slug,
                    client_id = %client.id,
                    error = %err,
                    "failed to dispatch client_secret rotation webhook for manual rotation"
                );
                false
            }
        };

        let email_notified = self
            .send_rotated_email(tenant, client, now, next_rotation_at, policy, trigger)
            .await;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(actor),
            AuditDetails::ClientSecretRotated {
                client_id: client.id.clone(),
                policy: policy.as_str().to_owned(),
                trigger: trigger.to_owned(),
                next_rotation_at,
                webhook_dispatched,
                email_notified,
            },
        ));

        Ok(SecretRotationResult {
            client_id: client.id.as_str().to_owned(),
            client_secret: new_plain,
            policy,
            trigger: trigger.to_owned(),
            rotated_at: now,
            previous_secret_expires_at,
            next_rotation_at,
            email_notified,
            webhook_dispatched,
        })
    }

    async fn send_rotated_email(
        &self,
        tenant: &Tenant,
        client: &Client,
        rotated_at: DateTime<Utc>,
        next_rotation_at: Option<DateTime<Utc>>,
        policy: ClientSecretRotationPolicy,
        trigger: &str,
    ) -> bool {
        let Some(sender) = &self.email_sender else {
            return false;
        };
        let Some(raw_email) = effective_admin_email(tenant, client) else {
            return false;
        };
        let Ok(to) = EmailAddress::parse(raw_email.trim()) else {
            tracing::warn!(
                tenant = %tenant.slug,
                client_id = %client.id,
                admin_email = raw_email,
                "invalid client admin email; skipping secret rotation notification"
            );
            return false;
        };
        match sender
            .send_client_secret_rotated(
                &to,
                &tenant.display_name,
                client.id.as_str(),
                &client.name,
                rotated_at,
                next_rotation_at,
                policy.as_str(),
                trigger,
            )
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    tenant = %tenant.slug,
                    client_id = %client.id,
                    error = %e,
                    "failed to send client_secret rotated notification email"
                );
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_rotated_webhook(
        &self,
        tenant: &Tenant,
        client: &Client,
        new_plain_secret: &str,
        rotated_at: DateTime<Utc>,
        previous_secret_expires_at: Option<DateTime<Utc>>,
        next_rotation_at: Option<DateTime<Utc>>,
        policy: ClientSecretRotationPolicy,
        trigger: &str,
    ) -> Result<bool, DomainError> {
        let Some(dispatcher) = &self.webhook_dispatcher else {
            return Ok(false);
        };
        let (Some(url), signing_secret) = effective_webhook(tenant, client) else {
            return Ok(false);
        };
        let payload = ClientSecretWebhookPayload {
            event: WEBHOOK_EVENT_SECRET_ROTATED.to_owned(),
            tenant_id: tenant.id.to_string(),
            tenant_slug: tenant.slug.as_str().to_owned(),
            client_id: client.id.as_str().to_owned(),
            client_name: client.name.clone(),
            client_secret: new_plain_secret.to_owned(),
            policy: policy.as_str().to_owned(),
            trigger: trigger.to_owned(),
            rotated_at,
            previous_secret_expires_at,
            next_rotation_at,
        };
        dispatcher
            .dispatch(&url, signing_secret.as_ref(), &payload)
            .await
            .map(|()| true)
    }

    /// Sweeps all enabled tenants and clients to send 7-day rotation warnings and
    /// automatically rotate due `client_secret`s.
    pub async fn run_scheduled_sweep(
        &self,
        now: DateTime<Utc>,
    ) -> Result<RotationSweepSummary, DomainError> {
        let mut summary = RotationSweepSummary::default();
        let tenants = self.tenants.list_all().await?;

        for tenant in tenants {
            if !tenant.enabled {
                continue;
            }
            let clients = self.clients.list_for_tenant(tenant.id).await?;
            for mut client in clients {
                if !client.enabled || !supports_secret_rotation(&client) {
                    continue;
                }
                let policy = effective_rotation_policy(&tenant, &client);
                let Some(_) = policy.days() else {
                    continue;
                };
                let Some(due_at) = compute_next_rotation_at(&tenant, &client) else {
                    continue;
                };

                if now >= due_at {
                    match self
                        .rotate_loaded_client(
                            &tenant,
                            &mut client,
                            "scheduled",
                            ActorRef::system("secret-rotation-worker"),
                            now,
                        )
                        .await
                    {
                        Ok(_) => {
                            summary.secrets_rotated += 1;
                            tracing::info!(
                                tenant = %tenant.slug,
                                client_id = %client.id,
                                policy = %policy,
                                "automatically rotated client_secret"
                            );
                        }
                        Err(DomainError::Validation(msg)) => {
                            tracing::warn!(
                                tenant = %tenant.slug,
                                client_id = %client.id,
                                reason = %msg,
                                "skipped automatic client_secret rotation"
                            );
                        }
                        Err(e) => {
                            tracing::error!(
                                tenant = %tenant.slug,
                                client_id = %client.id,
                                error = %e,
                                "automatic client_secret rotation failed"
                            );
                        }
                    }
                    continue;
                }

                let warn_at = due_at - Duration::days(WARNING_LEAD_DAYS);
                if now >= warn_at
                    && client.client_secret_rotation_notified_at.is_none()
                    && self
                        .send_warning_email(&tenant, &client, due_at, policy)
                        .await
                {
                    client.client_secret_rotation_notified_at = Some(now);
                    if client.client_secret_expires_at.is_none() {
                        client.client_secret_expires_at = Some(due_at);
                    }
                    client.updated_at = now;
                    self.clients.upsert(&client).await?;
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Success,
                        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                        Some(ActorRef::system("secret-rotation-worker")),
                        AuditDetails::ClientSecretRotationWarningSent {
                            client_id: client.id.clone(),
                            policy: policy.as_str().to_owned(),
                            rotation_due_at: due_at,
                        },
                    ));
                    summary.warnings_sent += 1;
                }
            }
        }

        Ok(summary)
    }

    async fn send_warning_email(
        &self,
        tenant: &Tenant,
        client: &Client,
        due_at: DateTime<Utc>,
        policy: ClientSecretRotationPolicy,
    ) -> bool {
        let Some(sender) = &self.email_sender else {
            return false;
        };
        let Some(raw_email) = effective_admin_email(tenant, client) else {
            return false;
        };
        let Ok(to) = EmailAddress::parse(raw_email.trim()) else {
            tracing::warn!(
                tenant = %tenant.slug,
                client_id = %client.id,
                admin_email = raw_email,
                "invalid client admin email; skipping rotation warning"
            );
            return false;
        };
        match sender
            .send_client_secret_rotation_warning(
                &to,
                &tenant.display_name,
                client.id.as_str(),
                &client.name,
                due_at,
                policy.as_str(),
            )
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    tenant = %tenant.slug,
                    client_id = %client.id,
                    error = %e,
                    "failed to send client_secret rotation warning email"
                );
                false
            }
        }
    }

    /// Updates the client's rotation policy, admin email, and optional webhook registration.
    ///
    /// Each field is tri-state: `None` leaves the existing value unchanged, `Some(None)` clears
    /// it (for `policy`, resets back to inheriting the tenant policy), and `Some(Some(val))` sets it.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_client_rotation_config(
        &self,
        tenant: &Tenant,
        client_id: &ClientId,
        policy: Option<Option<ClientSecretRotationPolicy>>,
        admin_email: Option<Option<String>>,
        webhook_url: Option<Option<String>>,
        webhook_secret: Option<Option<String>>,
    ) -> Result<Client, DomainError> {
        if let Some(Some(ref email)) = admin_email {
            Self::validate_settings(Some(email), None)?;
        }
        if let Some(Some(ref url)) = webhook_url {
            Self::validate_settings(None, Some(url))?;
        }

        let mut client = self
            .clients
            .find(tenant.id, client_id)
            .await?
            .ok_or(DomainError::ClientNotFound)?;

        let now = Utc::now();
        if let Some(p) = policy {
            client.secret_rotation_policy = p;
        }
        if let Some(email) = admin_email {
            client.admin_email = email.filter(|s| !s.trim().is_empty());
        }
        let mut webhook_cleared = false;
        if let Some(url) = webhook_url {
            let normalized = url.filter(|s| !s.trim().is_empty());
            if normalized.is_none() {
                webhook_cleared = true;
            }
            client.secret_rotation_webhook_url = normalized;
        }
        if matches!(webhook_secret, Some(Some(ref s)) if !s.is_empty())
            && client.secret_rotation_webhook_url.is_none()
        {
            return Err(DomainError::Validation(
                "webhook_url is required when setting webhook_secret".into(),
            ));
        }
        if let Some(secret) = webhook_secret {
            client.secret_rotation_webhook_secret =
                secret.filter(|s| !s.is_empty()).map(SecretString::from);
        } else if webhook_cleared {
            client.secret_rotation_webhook_secret = None;
        }

        // Recompute next rotation timestamp based on the new effective policy.
        let effective = effective_rotation_policy(tenant, &client);
        let base = client.client_secret_rotated_at.unwrap_or(client.created_at);
        client.client_secret_expires_at = if supports_secret_rotation(&client) {
            effective.next_rotation_from(base)
        } else {
            None
        };
        client.client_secret_rotation_notified_at = None;
        client.updated_at = now;

        self.clients.upsert(&client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant.id)
            .await?;

        Ok(client)
    }

    /// Unregisters a client's secret rotation webhook URL and signing secret.
    pub async fn clear_client_webhook(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<(), DomainError> {
        let mut client = self
            .clients
            .find(tenant_id, client_id)
            .await?
            .ok_or(DomainError::ClientNotFound)?;
        client.secret_rotation_webhook_url = None;
        client.secret_rotation_webhook_secret = None;
        client.updated_at = Utc::now();
        self.clients.upsert(&client).await?;
        self.invalidator
            .notify(CacheTopic::Clients, tenant_id)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use secrecy::ExposeSecret;

    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::values::oauth::ScopeSet;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    struct MemTenants(Mutex<Vec<Tenant>>);
    #[async_trait]
    impl TenantRepository for MemTenants {
        async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
            Ok(self.0.lock().unwrap().iter().find(|t| t.id == id).cloned())
        }
        async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|t| &t.slug == slug)
                .cloned())
        }
        async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|t| &t.issuer == issuer)
                .cloned())
        }
        async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
            Ok(self.0.lock().unwrap().clone())
        }
        async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
            let mut g = self.0.lock().unwrap();
            if let Some(slot) = g.iter_mut().find(|t| t.id == tenant.id) {
                *slot = tenant.clone();
            } else {
                g.push(tenant.clone());
            }
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct MemClients(Mutex<HashMap<(TenantId, ClientId), Client>>);
    #[async_trait]
    impl ClientRepository for MemClients {
        async fn find(
            &self,
            tenant_id: TenantId,
            client_id: &ClientId,
        ) -> Result<Option<Client>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(tenant_id, client_id.clone()))
                .cloned())
        }
        async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .values()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
        async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
            self.0
                .lock()
                .unwrap()
                .insert((client.tenant_id, client.id.clone()), client.clone());
            Ok(())
        }
    }

    struct FakeHasher;
    #[async_trait]
    impl SecretHasher for FakeHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(SecretString::from(format!(
                "hash:{}",
                secret.expose_secret()
            )))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(hash.expose_secret() == format!("hash:{}", secret.expose_secret()))
        }
    }

    struct NoopInvalidator;
    #[async_trait]
    impl CacheInvalidator for NoopInvalidator {
        async fn notify(
            &self,
            _topic: CacheTopic,
            _tenant_id: TenantId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct SpyEmail {
        warnings: Mutex<Vec<(String, String)>>,
        rotated: Mutex<Vec<(String, String, String)>>,
    }
    #[async_trait]
    impl EmailSender for SpyEmail {
        async fn send_otp(
            &self,
            _to: &EmailAddress,
            _tenant_name: &str,
            _code: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn send_client_secret_rotation_warning(
            &self,
            to: &EmailAddress,
            _tenant_name: &str,
            client_id: &str,
            _client_name: &str,
            _rotation_due_at: DateTime<Utc>,
            policy: &str,
        ) -> Result<(), DomainError> {
            self.warnings
                .lock()
                .unwrap()
                .push((to.as_str().to_owned(), format!("{client_id}:{policy}")));
            Ok(())
        }
        async fn send_client_secret_rotated(
            &self,
            to: &EmailAddress,
            _tenant_name: &str,
            client_id: &str,
            _client_name: &str,
            _rotated_at: DateTime<Utc>,
            _next_rotation_at: Option<DateTime<Utc>>,
            policy: &str,
            trigger: &str,
        ) -> Result<(), DomainError> {
            self.rotated.lock().unwrap().push((
                to.as_str().to_owned(),
                client_id.to_owned(),
                format!("{policy}:{trigger}"),
            ));
            Ok(())
        }
    }

    #[derive(Default)]
    struct SpyWebhook {
        calls: Mutex<Vec<(String, Option<String>, ClientSecretWebhookPayload)>>,
        fail: Mutex<bool>,
    }
    #[async_trait]
    impl ClientSecretWebhookDispatcher for SpyWebhook {
        async fn dispatch(
            &self,
            webhook_url: &str,
            signing_secret: Option<&SecretString>,
            payload: &ClientSecretWebhookPayload,
        ) -> Result<(), DomainError> {
            self.calls.lock().unwrap().push((
                webhook_url.to_owned(),
                signing_secret.map(|s| s.expose_secret().to_owned()),
                payload.clone(),
            ));
            if *self.fail.lock().unwrap() {
                return Err(DomainError::Internal("simulated webhook outage".into()));
            }
            Ok(())
        }
    }

    fn make_tenant(policy: ClientSecretRotationPolicy, now: DateTime<Utc>) -> Tenant {
        let mut settings = TenantSettings::default();
        settings.client_secret_rotation.policy = policy;
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme Corp".into(),
            issuer: IssuerUrl::parse("https://auth.acme.example/t/acme").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_client(tenant_id: TenantId, now: DateTime<Utc>) -> Client {
        Client {
            id: ClientId::parse("svc-client").unwrap(),
            tenant_id,
            name: "Service Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(SecretString::from("hash:initial-secret")),
            jwks: None,
            jwks_uri: None,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: ScopeSet::default(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: Default::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: Some("admin@acme.example".into()),
            secret_rotation_policy: None,
            secret_rotation_webhook_url: Some("https://hooks.acme.example/secret-rotated".into()),
            secret_rotation_webhook_secret: Some(SecretString::from("whsec_test")),
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: Some(now),
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn sweep_warns_7_days_before_and_auto_rotates_when_due() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        let client = make_client(tenant.id, base);

        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let clients = Arc::new(MemClients(Mutex::new(HashMap::from([(
            (tenant.id, client.id.clone()),
            client.clone(),
        )]))));
        let email = Arc::new(SpyEmail::default());
        let webhook = Arc::new(SpyWebhook::default());

        let svc = ClientSecretRotationService::new(
            tenants,
            clients.clone(),
            Arc::new(FakeHasher),
            Arc::new(NoopInvalidator),
        )
        .with_email_sender(email.clone())
        .with_webhook_dispatcher(webhook.clone());

        // Day 20: before the 7-day warning window.
        let s1 = svc
            .run_scheduled_sweep(base + Duration::days(20))
            .await
            .unwrap();
        assert_eq!(s1.warnings_sent, 0);
        assert_eq!(s1.secrets_rotated, 0);

        // Day 23: enters the 7-day warning window -> sends email once.
        let s2 = svc
            .run_scheduled_sweep(base + Duration::days(23))
            .await
            .unwrap();
        assert_eq!(s2.warnings_sent, 1);
        assert_eq!(s2.secrets_rotated, 0);

        // Day 25: already warned for this cycle -> deduplicated.
        let s3 = svc
            .run_scheduled_sweep(base + Duration::days(25))
            .await
            .unwrap();
        assert_eq!(s3.warnings_sent, 0);
        assert_eq!(s3.secrets_rotated, 0);
        assert_eq!(email.warnings.lock().unwrap().len(), 1);

        // Day 30: rotation is due -> rotates secret, sends email, dispatches webhook.
        let s4 = svc
            .run_scheduled_sweep(base + Duration::days(30))
            .await
            .unwrap();
        assert_eq!(s4.warnings_sent, 0);
        assert_eq!(s4.secrets_rotated, 1);

        assert_eq!(email.rotated.lock().unwrap().len(), 1);
        let (wh_url, wh_secret, wh_secret_val, wh_trigger) = {
            let wh_calls = webhook.calls.lock().unwrap();
            assert_eq!(wh_calls.len(), 1);
            (
                wh_calls[0].0.clone(),
                wh_calls[0].1.clone(),
                wh_calls[0].2.client_secret.clone(),
                wh_calls[0].2.trigger.clone(),
            )
        };
        assert_eq!(wh_url, "https://hooks.acme.example/secret-rotated");
        assert_eq!(wh_secret.as_deref(), Some("whsec_test"));
        assert!(wh_secret_val.starts_with("cs_"));
        assert_eq!(wh_trigger, "scheduled");

        let updated = clients.find(tenant.id, &client.id).await.unwrap().unwrap();
        assert_eq!(
            updated.secret_hash.unwrap().expose_secret(),
            format!("hash:{wh_secret_val}")
        );
        assert_eq!(updated.client_secret_rotation_notified_at, None);
        assert_eq!(
            updated.client_secret_expires_at,
            Some(base + Duration::days(60))
        );
        assert_eq!(
            updated.previous_secret_hash.unwrap().expose_secret(),
            "hash:initial-secret"
        );
        assert_eq!(
            updated.previous_secret_expires_at,
            Some(
                base + Duration::days(30)
                    + Duration::seconds(
                        rciam_domain::models::tenant::DEFAULT_SECRET_ROTATION_GRACE_PERIOD_SECS
                            as i64
                    )
            )
        );
    }

    #[tokio::test]
    async fn scheduled_rotation_rolls_back_on_webhook_failure() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        let client = make_client(tenant.id, base);

        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let clients = Arc::new(MemClients(Mutex::new(HashMap::from([(
            (tenant.id, client.id.clone()),
            client.clone(),
        )]))));
        let webhook = Arc::new(SpyWebhook::default());
        *webhook.fail.lock().unwrap() = true;

        let svc = ClientSecretRotationService::new(
            tenants,
            clients.clone(),
            Arc::new(FakeHasher),
            Arc::new(NoopInvalidator),
        )
        .with_webhook_dispatcher(webhook.clone());

        let summary = svc
            .run_scheduled_sweep(base + Duration::days(30))
            .await
            .unwrap();
        assert_eq!(summary.secrets_rotated, 0);
        assert_eq!(webhook.calls.lock().unwrap().len(), 1);

        let after = clients.find(tenant.id, &client.id).await.unwrap().unwrap();
        assert_eq!(
            after.secret_hash.unwrap().expose_secret(),
            "hash:initial-secret"
        );
        assert!(after.previous_secret_hash.is_none());
        assert!(after.previous_secret_expires_at.is_none());
        assert_eq!(after.client_secret_rotated_at, Some(base));
    }

    #[tokio::test]
    async fn scheduled_rotation_skips_client_without_webhook() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        let mut client = make_client(tenant.id, base);
        client.secret_rotation_webhook_url = None;
        client.secret_rotation_webhook_secret = None;

        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let clients = Arc::new(MemClients(Mutex::new(HashMap::from([(
            (tenant.id, client.id.clone()),
            client.clone(),
        )]))));
        let webhook = Arc::new(SpyWebhook::default());

        let svc = ClientSecretRotationService::new(
            tenants,
            clients.clone(),
            Arc::new(FakeHasher),
            Arc::new(NoopInvalidator),
        )
        .with_webhook_dispatcher(webhook);

        let summary = svc
            .run_scheduled_sweep(base + Duration::days(30))
            .await
            .unwrap();
        assert_eq!(summary.secrets_rotated, 0);

        let after = clients.find(tenant.id, &client.id).await.unwrap().unwrap();
        assert_eq!(
            after.secret_hash.unwrap().expose_secret(),
            "hash:initial-secret"
        );
    }

    #[test]
    fn effective_webhook_does_not_cross_wire_client_and_tenant_secrets() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let mut tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        tenant.settings.client_secret_rotation.default_webhook_url =
            Some("https://tenant.example/hook".into());
        tenant
            .settings
            .client_secret_rotation
            .default_webhook_secret = Some("tenant-secret".into());

        // Case 1: client sets URL without secret -> must NOT inherit tenant signing secret.
        let mut c1 = make_client(tenant.id, base);
        c1.secret_rotation_webhook_url = Some("https://client.example/hook".into());
        c1.secret_rotation_webhook_secret = None;
        let (url1, sec1) = effective_webhook(&tenant, &c1);
        assert_eq!(url1.as_deref(), Some("https://client.example/hook"));
        assert!(sec1.is_none());

        // Case 2: client has orphaned secret with no URL -> must NOT send client secret to tenant URL.
        let mut c2 = make_client(tenant.id, base);
        c2.secret_rotation_webhook_url = None;
        c2.secret_rotation_webhook_secret = Some(SecretString::from("client-secret"));
        let (url2, sec2) = effective_webhook(&tenant, &c2);
        assert_eq!(url2.as_deref(), Some("https://tenant.example/hook"));
        assert_eq!(
            sec2.as_ref().map(ExposeSecret::expose_secret),
            Some("tenant-secret")
        );
    }

    #[test]
    fn compute_next_rotation_at_reflects_tenant_policy_change_over_stale_expiry() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        let mut client = make_client(tenant.id, base);
        client.secret_rotation_policy = None;
        // Stale persisted expiry from an older 365_days policy
        client.client_secret_expires_at = Some(base + Duration::days(365));

        assert_eq!(
            compute_next_rotation_at(&tenant, &client),
            Some(base + Duration::days(30))
        );
    }

    #[tokio::test]
    async fn client_manual_override_disables_tenant_auto_rotation() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Days30, base);
        let mut client = make_client(tenant.id, base);
        client.secret_rotation_policy = Some(ClientSecretRotationPolicy::Manual);

        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let clients = Arc::new(MemClients(Mutex::new(HashMap::from([(
            (tenant.id, client.id.clone()),
            client,
        )]))));

        let svc = ClientSecretRotationService::new(
            tenants,
            clients,
            Arc::new(FakeHasher),
            Arc::new(NoopInvalidator),
        );

        let s = svc
            .run_scheduled_sweep(base + Duration::days(400))
            .await
            .unwrap();
        assert_eq!(s.warnings_sent, 0);
        assert_eq!(s.secrets_rotated, 0);
    }

    #[tokio::test]
    async fn update_client_rotation_config_rejects_webhook_secret_without_url() {
        let base = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let tenant = make_tenant(ClientSecretRotationPolicy::Manual, base);
        let mut client = make_client(tenant.id, base);
        client.secret_rotation_webhook_url = None;
        client.secret_rotation_webhook_secret = None;

        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let clients = Arc::new(MemClients(Mutex::new(HashMap::from([(
            (tenant.id, client.id.clone()),
            client.clone(),
        )]))));

        let svc = ClientSecretRotationService::new(
            tenants,
            clients.clone(),
            Arc::new(FakeHasher),
            Arc::new(NoopInvalidator),
        );

        let err = svc
            .update_client_rotation_config(
                &tenant,
                &client.id,
                None,
                None,
                None,
                Some(Some("whsec_orphan".into())),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));

        let err_clear = svc
            .update_client_rotation_config(
                &tenant,
                &client.id,
                None,
                None,
                Some(None),
                Some(Some("whsec_orphan".into())),
            )
            .await
            .unwrap_err();
        assert!(matches!(err_clear, DomainError::Validation(_)));

        let stored = clients.find(tenant.id, &client.id).await.unwrap().unwrap();
        assert_eq!(stored.secret_rotation_webhook_url, None);
        assert!(stored.secret_rotation_webhook_secret.is_none());
    }

    #[test]
    fn all_supported_policies_roundtrip_and_days() {
        let cases = [
            (ClientSecretRotationPolicy::Manual, "manual", None),
            (ClientSecretRotationPolicy::Days30, "30_days", Some(30)),
            (ClientSecretRotationPolicy::Days60, "60_days", Some(60)),
            (ClientSecretRotationPolicy::Days90, "90_days", Some(90)),
            (ClientSecretRotationPolicy::Days180, "180_days", Some(180)),
            (ClientSecretRotationPolicy::Days365, "365_days", Some(365)),
        ];
        for (policy, wire, days) in cases {
            assert_eq!(policy.as_str(), wire);
            assert_eq!(policy.days(), days);
            let json = serde_json::to_string(&policy).unwrap();
            assert_eq!(json, format!(r#""{wire}""#));
            let decoded: ClientSecretRotationPolicy = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, policy);
        }
    }
}
