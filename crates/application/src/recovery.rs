use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::{MfaRecoveryCode, PasswordResetToken};
use rciam_domain::models::user_store::{LOCAL_USER_STORE_SLUG, PasswordResetCapability};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{NoopPasswordBreachChecker, PasswordBreachChecker, SecretHasher};
use rciam_domain::ports::mfa::EmailSender;
use rciam_domain::ports::repositories::{
    MfaRecoveryCodeRepository, PasswordResetRepository, SessionRepository, TokenRepository,
    UserRepository,
};
use rciam_domain::values::ids::{TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;
use crate::user_stores::UserStoreService;

const RESET_TOKEN_TTL_MINS: i64 = 30;
const RECOVERY_CODE_COUNT: usize = 10;
const MIN_PASSWORD_LEN: usize = 8;

fn sha256_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().fold(String::with_capacity(64), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

fn generate_random_token() -> Result<String, DomainError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| DomainError::Internal(format!("csprng error: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.trim().to_ascii_uppercase().replace(['-', ' ', '_'], "")
}

fn generate_formatted_recovery_code() -> Result<String, DomainError> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| DomainError::Internal(format!("csprng error: {e}")))?;
    let mut chars = String::with_capacity(9);
    for (i, b) in bytes.iter().enumerate() {
        if i == 4 {
            chars.push('-');
        }
        let idx = (*b as usize) % ALPHABET.len();
        chars.push(ALPHABET[idx] as char);
    }
    Ok(chars)
}

/// Orchestrates password reset, forgot-username reminders, and single-use MFA recovery codes.
#[derive(Clone)]
pub struct AccountRecoveryService {
    users: Arc<dyn UserRepository>,
    reset_tokens: Arc<dyn PasswordResetRepository>,
    recovery_codes: Arc<dyn MfaRecoveryCodeRepository>,
    user_stores: UserStoreService,
    sessions: Arc<dyn SessionRepository>,
    tokens: Arc<dyn TokenRepository>,
    email_sender: Arc<dyn EmailSender>,
    hasher: Arc<dyn SecretHasher>,
    audit: Arc<dyn AuditPublisher>,
    breach_checker: Arc<dyn PasswordBreachChecker>,
}

impl AccountRecoveryService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        reset_tokens: Arc<dyn PasswordResetRepository>,
        recovery_codes: Arc<dyn MfaRecoveryCodeRepository>,
        user_stores: UserStoreService,
        sessions: Arc<dyn SessionRepository>,
        tokens: Arc<dyn TokenRepository>,
        email_sender: Arc<dyn EmailSender>,
        hasher: Arc<dyn SecretHasher>,
    ) -> Self {
        Self {
            users,
            reset_tokens,
            recovery_codes,
            user_stores,
            sessions,
            tokens,
            email_sender,
            hasher,
            audit: Arc::new(NoopAuditPublisher),
            breach_checker: Arc::new(NoopPasswordBreachChecker),
        }
    }

    #[must_use]
    pub fn with_breach_checker(mut self, checker: Arc<dyn PasswordBreachChecker>) -> Self {
        self.breach_checker = checker;
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    /// Initiates a password reset for `identifier` (username or email).
    /// Always returns `Ok(())` to avoid user enumeration.
    pub async fn request_password_reset(
        &self,
        tenant: &Tenant,
        identifier: &str,
    ) -> Result<(), DomainError> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Ok(());
        }

        let found = self
            .user_stores
            .lookup_identifier(tenant, trimmed, &[])
            .await
            .ok()
            .flatten();

        let Some((user, store_slug)) = found else {
            // Read-only fallback for unmaterialized external users with a self-service reset URL.
            if let Some((ext_user, store)) = self
                .user_stores
                .lookup_external_readonly(tenant, trimmed, &[])
                .await
                .ok()
                .flatten()
                && let PasswordResetCapability::SelfServiceRedirect { url } =
                    self.user_stores.password_reset_capability(&store)
                && let Some(raw_email) = ext_user.email.as_deref()
                && let Ok(email) = EmailAddress::parse(raw_email)
            {
                let _ = self
                    .email_sender
                    .send_password_reset_email(
                        &email,
                        &tenant.display_name,
                        &url,
                        RESET_TOKEN_TTL_MINS,
                    )
                    .await;
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                    None,
                    AuditDetails::PasswordResetRequested {
                        user_id: None,
                        store_slug: Some(store.slug),
                    },
                ));
                return Ok(());
            }
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                None,
                AuditDetails::PasswordResetRequested {
                    user_id: None,
                    store_slug: None,
                },
            ));
            return Ok(());
        };

        // Determine password reset capability for this user's store.
        let capability = if let Some(store_id) = user.user_store_id {
            match self.user_stores.get_by_id(tenant.id, store_id).await? {
                Some(store) => self.user_stores.password_reset_capability(&store),
                None => PasswordResetCapability::Unsupported,
            }
        } else {
            PasswordResetCapability::Writable
        };

        match capability {
            PasswordResetCapability::Writable => {
                let raw_token = generate_random_token()?;
                let token_hash = sha256_hex(&raw_token);
                let now = Utc::now();
                let record = PasswordResetToken {
                    id: Uuid::now_v7(),
                    tenant_id: tenant.id,
                    user_id: user.id,
                    token_hash,
                    expires_at: now + Duration::minutes(RESET_TOKEN_TTL_MINS),
                    consumed_at: None,
                    created_at: now,
                };
                self.reset_tokens
                    .invalidate_for_user(tenant.id, user.id)
                    .await?;
                self.reset_tokens.save(&record).await?;

                let issuer = tenant.issuer.as_str().trim_end_matches('/');
                let reset_url = format!("{issuer}/auth/password-reset/confirm?token={raw_token}");
                let _ = self
                    .email_sender
                    .send_password_reset_email(
                        &user.email,
                        &tenant.display_name,
                        &reset_url,
                        RESET_TOKEN_TTL_MINS,
                    )
                    .await;
            }
            PasswordResetCapability::SelfServiceRedirect { url } => {
                let _ = self
                    .email_sender
                    .send_password_reset_email(
                        &user.email,
                        &tenant.display_name,
                        &url,
                        RESET_TOKEN_TTL_MINS,
                    )
                    .await;
            }
            PasswordResetCapability::Unsupported => {}
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::PasswordResetRequested {
                user_id: Some(user.id),
                store_slug: Some(store_slug),
            },
        ));
        Ok(())
    }

    /// Completes a password reset using a single-use token, updating either the local DB
    /// or the bound external user store, and revokes all active sessions & refresh tokens.
    pub async fn complete_password_reset(
        &self,
        tenant: &Tenant,
        raw_token: &str,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        let trimmed_token = raw_token.trim();
        if trimmed_token.is_empty() {
            return Err(DomainError::Validation("reset token is required".into()));
        }
        if new_password.expose_secret().len() < MIN_PASSWORD_LEN {
            return Err(DomainError::Validation(format!(
                "password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }

        let token_hash = sha256_hex(trimmed_token);
        let now = Utc::now();
        // Validate token before calling the external store so transient failures do not burn it.
        let active = self
            .reset_tokens
            .find_active_by_hash(tenant.id, &token_hash, now)
            .await?
            .ok_or_else(|| {
                DomainError::Validation("password reset token is invalid or expired".into())
            })?;

        let user = self
            .users
            .find_by_id(tenant.id, active.user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))?;

        crate::threat_protection::enforce_breached_password_policy(
            tenant,
            new_password,
            self.breach_checker.as_ref(),
            self.audit.as_ref(),
            None,
            Some(user.id),
            Some(user.email.as_str()),
            "password_reset",
        )
        .await?;

        let was_locked = user.is_locked_at(now);

        let store_slug = if let Some(store_id) = user.user_store_id {
            let store = self
                .user_stores
                .get_by_id(tenant.id, store_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("bound user store not found".into()))?;
            let ext_id = user.external_id.as_deref().unwrap_or_default();
            self.user_stores
                .reset_external_password(&store, ext_id, user.username.as_deref(), new_password)
                .await?;
            store.slug
        } else {
            let hashed = self.hasher.hash_secret(new_password).await?;
            self.users
                .update_password(tenant.id, user.id, hashed)
                .await?;
            LOCAL_USER_STORE_SLUG.to_owned()
        };

        // Atomically consume the token only after the password update has succeeded.
        self.reset_tokens
            .consume(tenant.id, &token_hash, now)
            .await?
            .ok_or_else(|| {
                DomainError::Validation("password reset token is invalid or expired".into())
            })?;

        // Clear any persisted failed login lockout state after a successful password reset.
        let _ = self.users.reset_failed_logins(tenant.id, user.id).await;
        if was_locked {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                Some(ActorRef::user(user.id)),
                AuditDetails::AccountUnlocked {
                    user_id: user.id,
                    reason: "password_reset".into(),
                },
            ));
        }

        // Revoke all active sessions and refresh token families for the user.
        let _ = self.sessions.revoke_all_for_user(tenant.id, user.id).await;
        let _ = self
            .tokens
            .revoke_refresh_token_families_by_user(tenant.id, user.id)
            .await;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::PasswordResetCompleted {
                user_id: user.id,
                store_slug: Some(store_slug),
            },
        ));
        Ok(())
    }

    /// Sends an email reminder containing the user's login username(s) if an account matches `email`.
    /// Always returns `Ok(())` to avoid user enumeration.
    pub async fn request_username_reminder(
        &self,
        tenant: &Tenant,
        email_raw: &str,
    ) -> Result<(), DomainError> {
        let Ok(email) = EmailAddress::parse(email_raw.trim()) else {
            return Ok(());
        };

        let local_user = self.users.find_by_email(tenant.id, &email).await?;
        let (matched, username_opt) = if let Some(user) = local_user {
            (
                true,
                Some(
                    user.username
                        .unwrap_or_else(|| user.email.as_str().to_owned()),
                ),
            )
        } else if let Some((ext_user, _)) = self
            .user_stores
            .lookup_external_readonly(tenant, email.as_str(), &[])
            .await
            .ok()
            .flatten()
        {
            (
                true,
                ext_user
                    .username
                    .or(ext_user.email)
                    .or_else(|| Some(email.as_str().to_owned())),
            )
        } else {
            (false, None)
        };

        if let Some(username_display) = username_opt {
            let _ = self
                .email_sender
                .send_username_reminder_email(&email, &tenant.display_name, &username_display)
                .await;
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            None,
            AuditDetails::UsernameReminderRequested { matched },
        ));
        Ok(())
    }

    /// Generates a fresh set of single-use MFA recovery codes, replacing any previous codes.
    /// Returns the plaintext codes exactly once for the user to save.
    pub async fn generate_recovery_codes(
        &self,
        tenant: &Tenant,
        user_id: UserId,
    ) -> Result<Vec<String>, DomainError> {
        let now = Utc::now();
        let mut plaintext = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut records = Vec::with_capacity(RECOVERY_CODE_COUNT);

        for _ in 0..RECOVERY_CODE_COUNT {
            let code = generate_formatted_recovery_code()?;
            let normalized = normalize_recovery_code(&code);
            records.push(MfaRecoveryCode {
                id: Uuid::now_v7(),
                tenant_id: tenant.id,
                user_id,
                code_hash: sha256_hex(&normalized),
                used_at: None,
                created_at: now,
            });
            plaintext.push(code);
        }

        self.recovery_codes
            .replace_for_user(tenant.id, user_id, &records)
            .await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user_id)),
            AuditDetails::MfaRecoveryCodesGenerated {
                user_id,
                count: plaintext.len(),
            },
        ));
        Ok(plaintext)
    }

    /// Returns the count of unused MFA recovery codes for `user_id`.
    pub async fn count_unused_recovery_codes(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<usize, DomainError> {
        self.recovery_codes.count_unused(tenant_id, user_id).await
    }

    /// Attempts to consume a single-use MFA recovery code for `user_id`.
    pub async fn consume_recovery_code(
        &self,
        tenant: &Tenant,
        user_id: UserId,
        raw_code: &str,
    ) -> Result<bool, DomainError> {
        let normalized = normalize_recovery_code(raw_code);
        if normalized.len() < 6 {
            return Ok(false);
        }
        let code_hash = sha256_hex(&normalized);
        let consumed = self
            .recovery_codes
            .consume(tenant.id, user_id, &code_hash, Utc::now())
            .await?;
        if consumed {
            let remaining = self
                .recovery_codes
                .count_unused(tenant.id, user_id)
                .await
                .unwrap_or(0);
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                Some(ActorRef::user(user_id)),
                AuditDetails::MfaRecoveryCodeUsed { user_id, remaining },
            ));
        }
        Ok(consumed)
    }
}
