use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::mfa::{
    AuthenticatorKind, AuthenticatorStatus, EmailOtpChallenge, EmailOtpPurpose,
    EnrollmentInvitation,
};
use rciam_domain::models::security::{
    GLOBAL_ADMIN_SCOPE, PERM_AUTHENTICATORS_MANAGE_PRIVILEGED, PERM_AUTHENTICATORS_READ,
    PERM_AUTHENTICATORS_RECOVER, PERM_AUTHENTICATORS_REVOKE, PERM_AUTHENTICATORS_WRITE,
    PrincipalClaims, PrivilegeTier, RequestContext,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::mfa::{EmailOtpTemplateContext, EmailSender};
use rciam_domain::ports::repositories::{
    AuthenticatorRepository, MfaRepository, SessionRepository, TokenRepository, UserRepository,
};
use rciam_domain::values::ids::UserId;
use rciam_domain::values::web::EmailAddress;

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};
use crate::email_otp::{compute_otp_hmac, generate_numeric_otp};

/// Maximum number of users permitted in a single bulk authenticator operation.
pub const MAX_BULK_AUTHENTICATOR_USERS: usize = 100;

/// Metadata-only admin view of a user's authenticator. Never exposes secrets, seeds, or keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuthenticatorSummary {
    pub id: Uuid,
    pub user_id: UserId,
    pub kind: AuthenticatorKind,
    pub name: String,
    pub status: AuthenticatorStatus,
    pub synced: Option<bool>,
    pub device_bound: Option<bool>,
    pub sign_count: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub suspended_at: Option<DateTime<Utc>>,
    pub suspended_by: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<String>,
    pub status_reason: Option<String>,
}

/// Outcome of an admin single-device or revoke-all operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRevokeOutcome {
    pub revoked_count: u32,
    pub sessions_revoked: bool,
    pub entered_recovery_state: bool,
}

/// Supported bulk admin authenticator actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkActionKind {
    RevokeAll,
    RequireReenrollment,
}

/// Preview result for a bulk admin authenticator action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkPreviewOutcome {
    pub action: BulkActionKind,
    pub requested_count: usize,
    pub eligible_user_ids: Vec<UserId>,
    pub skipped_not_found: Vec<UserId>,
    pub skipped_privilege: Vec<UserId>,
}

/// Per-user execution outcome for a bulk admin authenticator action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkExecuteItem {
    pub user_id: UserId,
    pub ok: bool,
    pub error: Option<String>,
}

/// Result of executing a bulk admin authenticator action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkExecuteOutcome {
    pub action: BulkActionKind,
    pub succeeded: usize,
    pub failed: usize,
    pub results: Vec<BulkExecuteItem>,
}

/// Tenant admin authenticator management service enforcing:
/// - strict server-side tenant scoping (`404 Not Found` on cross-tenant IDs)
/// - granular least-privilege permissions (`authenticators:{read,write,revoke,recover,manage_privileged}`)
/// - phishing-resistant step-up (`amr` contains `fido`/`hwk` and recent `auth_time`) on every mutation
/// - 3-tier privilege hierarchy & no self-weakening
/// - recovery state when last strong factor is revoked
/// - mandatory non-suppressible user notifications
/// - bulk preview, size cap (`100`), and per-user audit records.
#[derive(Clone)]
pub struct AdminAuthenticatorService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    tokens: Option<Arc<dyn TokenRepository>>,
    mfa_repo: Arc<dyn MfaRepository>,
    authenticators: Arc<dyn AuthenticatorRepository>,
    email_sender: Arc<dyn EmailSender>,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    hmac_secret: Arc<[u8; 32]>,
}

impl AdminAuthenticatorService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        mfa_repo: Arc<dyn MfaRepository>,
        authenticators: Arc<dyn AuthenticatorRepository>,
        email_sender: Arc<dyn EmailSender>,
        hmac_secret: [u8; 32],
    ) -> Self {
        Self {
            users,
            sessions,
            tokens: None,
            mfa_repo,
            authenticators,
            email_sender,
            audit: Arc::new(NoopAuditPublisher),
            pii_hasher: Arc::new(HmacPiiHasher::ephemeral()),
            hmac_secret: Arc::new(hmac_secret),
        }
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenRepository>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    #[must_use]
    pub fn with_pii_hasher(mut self, pii_hasher: Arc<dyn PiiHasher>) -> Self {
        self.pii_hasher = pii_hasher;
        self
    }

    fn tenant_ref(tenant: &Tenant) -> TenantRef {
        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()))
    }

    fn require_permission(principal: &PrincipalClaims, perm: &str) -> Result<(), DomainError> {
        if principal.permissions.contains(perm) {
            return Ok(());
        }
        // Backward compatibility for coarse `rciam:admin` / `rciam:admin:global` tokens
        // when no fine-grained `permissions` claim is issued.
        if principal.permissions.is_empty()
            && (principal.scopes.contains("rciam:admin")
                || principal.scopes.contains(GLOBAL_ADMIN_SCOPE))
        {
            return Ok(());
        }
        Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: format!("missing required permission '{perm}'"),
        })
    }

    fn require_phishing_resistant_step_up(
        tenant: &Tenant,
        principal: &PrincipalClaims,
    ) -> Result<(), DomainError> {
        let amr_has = |vals: &[&str]| {
            principal
                .raw
                .get("amr")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .any(|m| vals.contains(&m))
                })
        };
        let has_phishing_resistant_amr = amr_has(&["fido", "hwk"]);
        let has_uv_or_mfa = amr_has(&["uv", "mfa"])
            || matches!(
                principal.raw.get("acr").and_then(|v| v.as_str()),
                Some("urn:rciam:aal2" | "urn:rciam:aal3")
            );
        if !(has_phishing_resistant_amr && has_uv_or_mfa) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description:
                    "phishing-resistant step-up authentication (passkey or security key with user verification) is required"
                        .into(),
            });
        }
        let Some(auth_time) = principal
            .raw
            .get("auth_time")
            .and_then(serde_json::Value::as_i64)
        else {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "recent auth_time claim is required for admin authenticator changes"
                    .into(),
            });
        };
        let now = Utc::now().timestamp();
        let window =
            i64::try_from(tenant.settings.authenticators.step_up_window_secs).unwrap_or(300);
        if auth_time > now || now.saturating_sub(auth_time) > window {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "admin step-up authentication has expired".into(),
            });
        }
        Ok(())
    }

    async fn enforce_target_privilege(
        &self,
        ctx: &RequestContext,
        target: &User,
    ) -> Result<(), DomainError> {
        let actor_tier = if ctx.principal.scopes.contains(GLOBAL_ADMIN_SCOPE) {
            PrivilegeTier::GlobalAdmin
        } else {
            PrivilegeTier::TenantAdmin
        };
        let groups = self
            .users
            .list_groups_for_user(ctx.tenant.id, target.id)
            .await?;
        let is_target_admin = groups.iter().any(|g| {
            let n = g.name.to_ascii_lowercase();
            n == "admins" || n == "admin" || n == "tenant-admins"
        }) || target.tags.get("role").is_some_and(|vals| {
            vals.iter()
                .any(|r| r.eq_ignore_ascii_case("admin") || r.eq_ignore_ascii_case("tenant_admin"))
        });
        let target_tier = if target
            .tags
            .get("role")
            .is_some_and(|vals| vals.iter().any(|r| r.eq_ignore_ascii_case("global_admin")))
        {
            PrivilegeTier::GlobalAdmin
        } else if is_target_admin {
            PrivilegeTier::TenantAdmin
        } else {
            PrivilegeTier::StandardUser
        };
        let is_self = ctx.principal.subject == target.id.to_string();
        let has_manage_priv = ctx
            .principal
            .permissions
            .contains(PERM_AUTHENTICATORS_MANAGE_PRIVILEGED);
        PrivilegeTier::can_manage(actor_tier, target_tier, has_manage_priv, is_self)
    }

    fn require_reason(reason: &str) -> Result<String, DomainError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() || trimmed.len() > 500 {
            return Err(DomainError::Validation(
                "reason is required and must be 1..=500 characters".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    async fn find_tenant_user(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
    ) -> Result<User, DomainError> {
        self.users
            .find_by_id(ctx.tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))
    }

    async fn notify_user(&self, tenant: &Tenant, user: &User, subject: &str, body: &str) {
        // Non-suppressible mandatory user notification.
        let _ = self
            .email_sender
            .send_security_notice(&user.email, &tenant.display_name, subject, body)
            .await;
    }

    /// Lists metadata-only authenticators for a user scoped to `ctx.tenant.id`.
    pub async fn list_user_authenticators(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
    ) -> Result<Vec<AdminAuthenticatorSummary>, DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_READ)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        let auths = self
            .authenticators
            .list_for_user(ctx.tenant.id, user.id)
            .await?;
        let creds = self
            .authenticators
            .list_webauthn_for_user(ctx.tenant.id, user.id)
            .await?;

        Ok(auths
            .into_iter()
            .map(|a| {
                let cred = creds.iter().find(|c| c.authenticator_id == a.id);
                AdminAuthenticatorSummary {
                    id: a.id,
                    user_id: a.user_id,
                    kind: a.kind,
                    name: a.name,
                    status: a.status,
                    synced: cred.map(|c| c.backup_eligible),
                    device_bound: cred.map(|c| !c.backup_eligible),
                    sign_count: cred.map(|c| c.sign_count),
                    created_at: a.created_at,
                    activated_at: a.activated_at,
                    last_used_at: a.last_used_at,
                    suspended_at: a.suspended_at,
                    suspended_by: a.suspended_by,
                    revoked_at: a.revoked_at,
                    revoked_by: a.revoked_by,
                    status_reason: a.status_reason,
                }
            })
            .collect())
    }

    /// Renames a user's authenticator (audited).
    pub async fn rename_authenticator(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        authenticator_id: Uuid,
        new_name: &str,
    ) -> Result<AdminAuthenticatorSummary, DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_WRITE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        let trimmed = new_name.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(DomainError::Validation(
                "name must be 1..=128 characters".into(),
            ));
        }
        let existing = self
            .authenticators
            .find_by_id(ctx.tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;
        let updated = self
            .authenticators
            .rename(ctx.tenant.id, existing.id, trimmed)
            .await?
            .ok_or_else(|| {
                DomainError::Validation("revoked authenticator cannot be renamed".into())
            })?;

        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "rename",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthenticatorRenamed {
                user_id: user.id,
                authenticator_id: updated.id,
                method: updated.kind.as_str().to_owned(),
            },
        ));
        Ok(AdminAuthenticatorSummary {
            id: updated.id,
            user_id: updated.user_id,
            kind: updated.kind,
            name: updated.name,
            status: updated.status,
            synced: None,
            device_bound: None,
            sign_count: None,
            created_at: updated.created_at,
            activated_at: updated.activated_at,
            last_used_at: updated.last_used_at,
            suspended_at: updated.suspended_at,
            suspended_by: updated.suspended_by,
            revoked_at: updated.revoked_at,
            revoked_by: updated.revoked_by,
            status_reason: updated.status_reason,
        })
    }

    /// Temporarily suspends an active authenticator (reason required, notifies user).
    pub async fn suspend_authenticator(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        authenticator_id: Uuid,
        reason: &str,
    ) -> Result<(), DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_WRITE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        let existing = self
            .authenticators
            .find_by_id(ctx.tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;
        if existing.status != AuthenticatorStatus::Active {
            return Err(DomainError::Validation(
                "only active authenticators can be suspended".into(),
            ));
        }

        self.authenticators
            .update_status(
                ctx.tenant.id,
                existing.id,
                AuthenticatorStatus::Suspended,
                &ctx.principal.subject,
                Some(&reason),
                Utc::now(),
            )
            .await?;

        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "suspend",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthenticatorSuspended {
                user_id: user.id,
                authenticator_id: existing.id,
                method: existing.kind.as_str().to_owned(),
                reason: reason.clone(),
            },
        ));
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: Security device suspended", ctx.tenant.display_name),
            &format!(
                "An administrator suspended your authenticator '{}' ({}). Reason: {}.",
                existing.name,
                existing.kind.as_str(),
                reason
            ),
        )
        .await;
        Ok(())
    }

    /// Reactivates a suspended authenticator (revoked devices can never be reactivated).
    pub async fn reactivate_authenticator(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        authenticator_id: Uuid,
        reason: &str,
    ) -> Result<(), DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_WRITE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        let existing = self
            .authenticators
            .find_by_id(ctx.tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;
        if existing.status != AuthenticatorStatus::Suspended {
            return Err(DomainError::Validation(
                "only suspended authenticators can be reactivated".into(),
            ));
        }

        self.authenticators
            .update_status(
                ctx.tenant.id,
                existing.id,
                AuthenticatorStatus::Active,
                &ctx.principal.subject,
                Some(&reason),
                Utc::now(),
            )
            .await?;

        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "reactivate",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthenticatorReactivated {
                user_id: user.id,
                authenticator_id: existing.id,
                method: existing.kind.as_str().to_owned(),
                reason: reason.clone(),
            },
        ));
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: Security device reactivated", ctx.tenant.display_name),
            &format!(
                "An administrator reactivated your authenticator '{}' ({}). Reason: {}.",
                existing.name,
                existing.kind.as_str(),
                reason
            ),
        )
        .await;
        Ok(())
    }

    /// Revokes one authenticator. Revoking the last active strong factor places the account
    /// into recovery state (never password-only or email-only).
    pub async fn revoke_authenticator(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        authenticator_id: Uuid,
        reason: &str,
        confirm: bool,
        revoke_sessions: bool,
    ) -> Result<AdminRevokeOutcome, DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_REVOKE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        if !confirm {
            return Err(DomainError::Validation(
                "explicit confirm=true is required to revoke an authenticator".into(),
            ));
        }
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        let existing = self
            .authenticators
            .find_by_id(ctx.tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;
        if existing.status == AuthenticatorStatus::Revoked {
            return Err(DomainError::Validation(
                "authenticator is already revoked".into(),
            ));
        }

        let now = Utc::now();
        self.authenticators
            .update_status(
                ctx.tenant.id,
                existing.id,
                AuthenticatorStatus::Revoked,
                &ctx.principal.subject,
                Some(&reason),
                now,
            )
            .await?;

        if revoke_sessions {
            self.sessions
                .revoke_all_for_user(ctx.tenant.id, user.id)
                .await?;
            if let Some(tokens) = self.tokens.as_ref() {
                tokens
                    .revoke_refresh_token_families_by_user(ctx.tenant.id, user.id)
                    .await?;
            }
        }

        let remaining_strong = self
            .authenticators
            .list_for_user(ctx.tenant.id, user.id)
            .await?
            .into_iter()
            .filter(|a| a.status == AuthenticatorStatus::Active && a.kind.is_strong_mfa_device())
            .count();

        let entered_recovery_state = remaining_strong == 0 && existing.kind.is_strong_mfa_device();
        if entered_recovery_state {
            self.authenticators
                .set_user_recovery_required(ctx.tenant.id, user.id, now)
                .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                Self::tenant_ref(&ctx.tenant),
                Some(ActorRef::admin(&ctx.principal.subject)),
                AuditDetails::RecoveryStateEntered {
                    user_id: user.id,
                    reason: reason.clone(),
                },
            ));
        }

        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "revoke",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthenticatorRevoked {
                user_id: user.id,
                authenticator_id: existing.id,
                method: existing.kind.as_str().to_owned(),
                reason: reason.clone(),
                sessions_revoked: revoke_sessions,
            },
        ));
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: Security device revoked", ctx.tenant.display_name),
            &format!(
                "An administrator revoked your authenticator '{}' ({}). Reason: {}.",
                existing.name,
                existing.kind.as_str(),
                reason
            ),
        )
        .await;

        Ok(AdminRevokeOutcome {
            revoked_count: 1,
            sessions_revoked: revoke_sessions,
            entered_recovery_state,
        })
    }

    /// Revokes all non-revoked authenticators for a user and places the account in recovery state.
    pub async fn revoke_all_authenticators(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        reason: &str,
        confirm: bool,
        revoke_sessions: bool,
    ) -> Result<AdminRevokeOutcome, DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_REVOKE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        if !confirm {
            return Err(DomainError::Validation(
                "explicit confirm=true is required to revoke all authenticators".into(),
            ));
        }
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        let now = Utc::now();
        let list = self
            .authenticators
            .list_for_user(ctx.tenant.id, user.id)
            .await?;
        let mut revoked_count = 0_u32;
        for auth in list {
            if auth.status != AuthenticatorStatus::Revoked {
                self.authenticators
                    .update_status(
                        ctx.tenant.id,
                        auth.id,
                        AuthenticatorStatus::Revoked,
                        &ctx.principal.subject,
                        Some(&reason),
                        now,
                    )
                    .await?;
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    Self::tenant_ref(&ctx.tenant),
                    Some(ActorRef::admin(&ctx.principal.subject)),
                    AuditDetails::AuthenticatorRevoked {
                        user_id: user.id,
                        authenticator_id: auth.id,
                        method: auth.kind.as_str().to_owned(),
                        reason: reason.clone(),
                        sessions_revoked: revoke_sessions,
                    },
                ));
                revoked_count += 1;
            }
        }

        if revoke_sessions {
            self.sessions
                .revoke_all_for_user(ctx.tenant.id, user.id)
                .await?;
            if let Some(tokens) = self.tokens.as_ref() {
                tokens
                    .revoke_refresh_token_families_by_user(ctx.tenant.id, user.id)
                    .await?;
            }
        }

        self.authenticators
            .set_user_recovery_required(ctx.tenant.id, user.id, now)
            .await?;
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "revoke_all",
            count = revoked_count,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::RecoveryStateEntered {
                user_id: user.id,
                reason: reason.clone(),
            },
        ));
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: All security devices revoked", ctx.tenant.display_name),
            &format!(
                "An administrator revoked all security devices on your account. Reason: {}. \
                 Your account is now in recovery state.",
                reason
            ),
        )
        .await;

        Ok(AdminRevokeOutcome {
            revoked_count,
            sessions_revoked: revoke_sessions,
            entered_recovery_state: true,
        })
    }

    /// Requires a user to re-enroll a strong authenticator before their next full session.
    pub async fn require_reenrollment(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        reason: &str,
    ) -> Result<(), DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_RECOVER)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        self.authenticators
            .set_user_reenrollment_required(ctx.tenant.id, user.id, Utc::now())
            .await?;
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "require_reenrollment",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::AuthenticatorReenrollmentRequired {
                user_id: user.id,
                reason: reason.clone(),
            },
        ));
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: Authenticator re-enrollment required", ctx.tenant.display_name),
            &format!(
                "An administrator requires you to re-enroll your security devices before your next sign-in. Reason: {}.",
                reason
            ),
        )
        .await;
        Ok(())
    }

    /// Initiates an admin-triggered Email OTP address change (verifies new address, notifies old; no silent change).
    pub async fn initiate_email_otp_change(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        new_email: &EmailAddress,
        reason: &str,
    ) -> Result<(), DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_WRITE)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;
        if let Some(existing) = self.users.find_by_email(ctx.tenant.id, new_email).await?
            && existing.id != user.id
        {
            return Err(DomainError::Conflict(
                "email address is already assigned to another user".into(),
            ));
        }

        let otp_policy = &ctx.tenant.settings.authenticators.email_otp;
        let ttl_secs = otp_policy.ttl_secs.clamp(60, 600);
        let norm_new = new_email.as_str().trim().to_ascii_lowercase();
        let code = generate_numeric_otp(otp_policy.digits)?;
        let code_hash = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            ctx.tenant.id,
            user.id,
            EmailOtpPurpose::EmailChange,
            &norm_new,
            None,
            &code,
        );
        let now = Utc::now();
        self.mfa_repo
            .invalidate_active_email_otps(ctx.tenant.id, user.id, EmailOtpPurpose::EmailChange, now)
            .await?;
        self.mfa_repo
            .save_email_otp(&EmailOtpChallenge {
                id: Uuid::new_v4(),
                tenant_id: ctx.tenant.id,
                user_id: user.id,
                purpose: EmailOtpPurpose::EmailChange,
                destination_email: Some(norm_new.clone()),
                login_tx_id: None,
                code_hash,
                attempt_count: 0,
                max_attempts: otp_policy.max_attempts_per_code,
                invalidated_at: None,
                expires_at: now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(300)),
                consumed_at: None,
                created_at: now,
            })
            .await?;

        let tpl = EmailOtpTemplateContext {
            tenant_name: ctx.tenant.display_name.clone(),
            purpose: EmailOtpPurpose::EmailChange,
            code,
            expires_in_minutes: ttl_secs.div_ceil(60),
            locale: None,
        };
        self.email_sender
            .send_email_otp_templated(new_email, &tpl)
            .await?;
        self.notify_user(
            &ctx.tenant,
            &user,
            &format!("{}: Email change initiated", ctx.tenant.display_name),
            &format!(
                "An administrator initiated an email address change for your account (reason: {reason}). \
                 The new address must be verified before any change takes effect."
            ),
        )
        .await;
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "change_email",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::EmailChangeInitiated {
                user_id: user.id,
                new_email_hash: self.pii_hasher.hash_principal(&norm_new),
            },
        ));
        Ok(())
    }

    /// Issues a single-use, short-lived (15 min) enrollment invitation sent to a verified channel.
    pub async fn issue_enrollment_invitation(
        &self,
        ctx: &RequestContext,
        user_id: UserId,
        reason: &str,
    ) -> Result<Uuid, DomainError> {
        Self::require_permission(&ctx.principal, PERM_AUTHENTICATORS_RECOVER)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        let reason = Self::require_reason(reason)?;
        let user = self.find_tenant_user(ctx, user_id).await?;
        self.enforce_target_privilege(ctx, &user).await?;

        if !user.email_verified {
            return Err(DomainError::Validation(
                "cannot issue enrollment invitation to an unverified email address".into(),
            ));
        }

        let now = Utc::now();
        let inv_id = Uuid::new_v4();
        let raw_token = Uuid::new_v4().to_string();
        let token_hmac = {
            use hmac::{Hmac, KeyInit, Mac};
            use sha2::Sha256;
            let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_secret.as_slice())
                .map_err(|_| DomainError::Internal("invalid HMAC key".into()))?;
            mac.update(b"rciam-enrollment-invite-v1:");
            mac.update(ctx.tenant.id.as_uuid().as_bytes());
            mac.update(user.id.as_uuid().as_bytes());
            mac.update(raw_token.as_bytes());
            let digest = mac.finalize().into_bytes();
            let mut out = String::with_capacity(digest.len() * 2);
            for b in digest {
                use std::fmt::Write;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        };
        self.authenticators
            .save_enrollment_invitation(&EnrollmentInvitation {
                id: inv_id,
                tenant_id: ctx.tenant.id,
                user_id: user.id,
                channel: "email".into(),
                destination: user.email.as_str().to_owned(),
                token_hmac,
                issued_by: ctx.principal.subject.clone(),
                reason: Some(reason.clone()),
                expires_at: now + Duration::minutes(15),
                consumed_at: None,
                created_at: now,
            })
            .await?;

        self.notify_user(
            &ctx.tenant,
            &user,
            &format!(
                "{}: Security device enrollment invitation",
                ctx.tenant.display_name
            ),
            &format!(
                "An administrator issued a single-use enrollment invitation (valid for 15 minutes). \
                 Invitation token: {raw_token}\n\n\
                 Sign in and complete enrollment of your required authenticator."
            ),
        )
        .await;
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "enrollment_invitation",
            count = 1u64,
            "authenticator metric"
        );
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(&ctx.tenant),
            Some(ActorRef::admin(&ctx.principal.subject)),
            AuditDetails::EnrollmentInvitationIssued {
                user_id: user.id,
                invitation_id: inv_id,
                channel: "email".into(),
                reason: Some(reason),
            },
        ));
        Ok(inv_id)
    }

    /// Previews a size-limited bulk admin authenticator action.
    pub async fn bulk_preview(
        &self,
        ctx: &RequestContext,
        user_ids: &[UserId],
        action: BulkActionKind,
    ) -> Result<BulkPreviewOutcome, DomainError> {
        let perm = match action {
            BulkActionKind::RevokeAll => PERM_AUTHENTICATORS_REVOKE,
            BulkActionKind::RequireReenrollment => PERM_AUTHENTICATORS_RECOVER,
        };
        Self::require_permission(&ctx.principal, perm)?;
        if user_ids.len() > MAX_BULK_AUTHENTICATOR_USERS {
            return Err(DomainError::Validation(format!(
                "bulk action exceeds maximum limit of {MAX_BULK_AUTHENTICATOR_USERS} users"
            )));
        }

        let mut eligible = Vec::new();
        let mut not_found = Vec::new();
        let mut priv_blocked = Vec::new();
        for &uid in user_ids {
            match self.users.find_by_id(ctx.tenant.id, uid).await? {
                None => not_found.push(uid),
                Some(user) => {
                    if self.enforce_target_privilege(ctx, &user).await.is_ok() {
                        eligible.push(uid);
                    } else {
                        priv_blocked.push(uid);
                    }
                }
            }
        }
        Ok(BulkPreviewOutcome {
            action,
            requested_count: user_ids.len(),
            eligible_user_ids: eligible,
            skipped_not_found: not_found,
            skipped_privilege: priv_blocked,
        })
    }

    /// Executes a size-limited bulk admin authenticator action with per-user audit & notice.
    pub async fn bulk_execute(
        &self,
        ctx: &RequestContext,
        user_ids: &[UserId],
        action: BulkActionKind,
        reason: &str,
        confirm: bool,
        revoke_sessions: bool,
    ) -> Result<BulkExecuteOutcome, DomainError> {
        let required_perm = match action {
            BulkActionKind::RevokeAll => {
                rciam_domain::models::security::PERM_AUTHENTICATORS_RECOVER
            }
            BulkActionKind::RequireReenrollment => {
                rciam_domain::models::security::PERM_AUTHENTICATORS_WRITE
            }
        };
        Self::require_permission(&ctx.principal, required_perm)?;
        Self::require_phishing_resistant_step_up(&ctx.tenant, &ctx.principal)?;
        if !confirm {
            return Err(DomainError::Validation(
                "explicit confirm=true is required for bulk execution".into(),
            ));
        }
        if user_ids.len() > MAX_BULK_AUTHENTICATOR_USERS {
            return Err(DomainError::Validation(format!(
                "bulk action exceeds maximum limit of {MAX_BULK_AUTHENTICATOR_USERS} users"
            )));
        }

        let mut results = Vec::with_capacity(user_ids.len());
        let mut succeeded = 0_usize;
        let mut failed = 0_usize;
        for &uid in user_ids {
            let res = match action {
                BulkActionKind::RevokeAll => self
                    .revoke_all_authenticators(ctx, uid, reason, true, revoke_sessions)
                    .await
                    .map(|_| ()),
                BulkActionKind::RequireReenrollment => {
                    self.require_reenrollment(ctx, uid, reason).await
                }
            };
            match res {
                Ok(()) => {
                    succeeded += 1;
                    results.push(BulkExecuteItem {
                        user_id: uid,
                        ok: true,
                        error: None,
                    });
                }
                Err(e) => {
                    failed += 1;
                    let safe_err = match &e {
                        DomainError::Internal(_) => "internal error".to_owned(),
                        other => other.to_string(),
                    };
                    results.push(BulkExecuteItem {
                        user_id: uid,
                        ok: false,
                        error: Some(safe_err),
                    });
                }
            }
        }
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.admin.action",
            tenant_id = %ctx.tenant.id,
            action = "bulk_execute",
            count = succeeded as u64,
            "authenticator metric"
        );
        Ok(BulkExecuteOutcome {
            action,
            succeeded,
            failed,
            results,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rciam_domain::models::mfa::{
        Authenticator, MfaPendingSession, TotpEnrollment, WebAuthnCredential,
    };
    use rciam_domain::models::session::Session;
    use rciam_domain::models::tenant::{SessionPolicy, TenantSettings};
    use rciam_domain::models::user::Group;
    use rciam_domain::values::ids::SessionId;
    use rciam_domain::values::ids::TenantId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemUsers(Mutex<Vec<User>>);
    #[async_trait]
    impl UserRepository for MemUsers {
        async fn upsert(&self, u: &User) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(u.clone());
            Ok(())
        }
        async fn find_by_id(&self, t: TenantId, id: UserId) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == t && u.id == id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            _: TenantId,
            _: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(Vec::new())
        }
        async fn update_user(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_password(
            &self,
            _: TenantId,
            _: UserId,
            _: secrecy::SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn list_groups_for_users(
            &self,
            _: TenantId,
            _: &[UserId],
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
        }
        async fn list_groups(&self, _: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(Vec::new())
        }
        async fn count_group_members(
            &self,
            _: TenantId,
        ) -> Result<HashMap<rciam_domain::values::ids::GroupId, usize>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_group(&self, _: &Group) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn set_group_members(
            &self,
            _: TenantId,
            _: rciam_domain::values::ids::GroupId,
            _: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn patch_group_members(
            &self,
            _: TenantId,
            _: rciam_domain::values::ids::GroupId,
            _: &[UserId],
            _: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_user_groups(
            &self,
            _: TenantId,
            _: UserId,
            _: &[rciam_domain::values::ids::GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemSessions;
    #[async_trait]
    impl SessionRepository for MemSessions {
        async fn create(&self, _: &Session) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active(
            &self,
            _: TenantId,
            _: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn find_by_id(
            &self,
            _: TenantId,
            _: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn list_active_for_tenant(&self, _: TenantId) -> Result<Vec<Session>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_active_by_upstream(
            &self,
            _: TenantId,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            Ok(Vec::new())
        }
        async fn touch_activity(
            &self,
            _: TenantId,
            _: SessionId,
            _: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn touch_if_active(
            &self,
            _: TenantId,
            _: SessionId,
            _: DateTime<Utc>,
            _: &SessionPolicy,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn extend(
            &self,
            _: TenantId,
            _: SessionId,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_all_for_user(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemMfa;
    #[async_trait]
    impl MfaRepository for MemMfa {
        async fn save_totp(&self, _: &TotpEnrollment) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_totp_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Option<TotpEnrollment>, DomainError> {
            Ok(None)
        }
        async fn mark_totp_verified(&self, _: TenantId, _: Uuid) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_email_otp(&self, _: &EmailOtpChallenge) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_email_otp(
            &self,
            _: TenantId,
            _: UserId,
            _: &str,
        ) -> Result<Option<EmailOtpChallenge>, DomainError> {
            Ok(None)
        }
        async fn save_pending_mfa(&self, _: &MfaPendingSession) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_pending_mfa(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<Option<MfaPendingSession>, DomainError> {
            Ok(None)
        }
    }

    #[derive(Default)]
    struct MemAuths {
        list: Mutex<Vec<Authenticator>>,
        recovery_marked: Mutex<Vec<UserId>>,
    }
    #[async_trait]
    impl AuthenticatorRepository for MemAuths {
        async fn create(&self, a: &Authenticator) -> Result<(), DomainError> {
            self.list.lock().unwrap().push(a.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            t: TenantId,
            id: Uuid,
        ) -> Result<Option<Authenticator>, DomainError> {
            Ok(self
                .list
                .lock()
                .unwrap()
                .iter()
                .find(|a| a.tenant_id == t && a.id == id)
                .cloned())
        }
        async fn list_for_user(
            &self,
            t: TenantId,
            u: UserId,
        ) -> Result<Vec<Authenticator>, DomainError> {
            Ok(self
                .list
                .lock()
                .unwrap()
                .iter()
                .filter(|a| a.tenant_id == t && a.user_id == u)
                .cloned()
                .collect())
        }
        async fn count_active_by_kind(
            &self,
            _: TenantId,
            _: UserId,
            _: AuthenticatorKind,
        ) -> Result<u32, DomainError> {
            Ok(0)
        }
        async fn rename(
            &self,
            t: TenantId,
            id: Uuid,
            name: &str,
        ) -> Result<Option<Authenticator>, DomainError> {
            let mut g = self.list.lock().unwrap();
            let Some(a) = g.iter_mut().find(|a| {
                a.tenant_id == t && a.id == id && a.status != AuthenticatorStatus::Revoked
            }) else {
                return Ok(None);
            };
            a.name = name.to_owned();
            Ok(Some(a.clone()))
        }
        async fn update_status(
            &self,
            t: TenantId,
            id: Uuid,
            status: AuthenticatorStatus,
            _: &str,
            reason: Option<&str>,
            now: DateTime<Utc>,
        ) -> Result<Option<Authenticator>, DomainError> {
            let mut g = self.list.lock().unwrap();
            let Some(a) = g.iter_mut().find(|a| a.tenant_id == t && a.id == id) else {
                return Ok(None);
            };
            a.status = status;
            if status == AuthenticatorStatus::Revoked {
                a.revoked_at = Some(now);
            }
            a.status_reason = reason.map(str::to_owned);
            Ok(Some(a.clone()))
        }
        async fn touch_last_used(
            &self,
            _: TenantId,
            _: Uuid,
            _: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_webauthn_credential(
            &self,
            _: &WebAuthnCredential,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_webauthn_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
            _: &[u8],
        ) -> Result<Option<WebAuthnCredential>, DomainError> {
            Ok(None)
        }
        async fn list_webauthn_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<WebAuthnCredential>, DomainError> {
            Ok(Vec::new())
        }
        async fn update_webauthn_counter_and_backup(
            &self,
            _: TenantId,
            _: Uuid,
            _: i64,
            _: bool,
            _: &serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_user_recovery_required(
            &self,
            _: TenantId,
            u: UserId,
            _: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            self.recovery_marked.lock().unwrap().push(u);
            Ok(())
        }
    }

    #[derive(Default)]
    struct CaptureMail(Mutex<Vec<String>>);
    #[async_trait]
    impl EmailSender for CaptureMail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
        async fn send_security_notice(
            &self,
            to: &EmailAddress,
            _: &str,
            subject: &str,
            _: &str,
        ) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(format!("{to}:{subject}"));
            Ok(())
        }
    }

    fn admin_ctx(
        tenant: &Tenant,
        sub: &str,
        amr: &[&str],
        auth_time: i64,
        perms: &[&str],
    ) -> RequestContext {
        let mut claims = serde_json::json!({
            "sub": sub,
            "iss": tenant.issuer.as_str(),
            "tenant_id": tenant.id.to_string(),
            "tenant_slug": tenant.slug.as_str(),
            "scope": "rciam:admin",
            "amr": amr,
            "auth_time": auth_time,
        });
        if !perms.is_empty() {
            claims["permissions"] = serde_json::json!(perms);
        }
        RequestContext::new(tenant.clone(), PrincipalClaims::from_jwt_claims(claims))
    }

    #[tokio::test]
    async fn enforces_step_up_self_block_recovery_state_and_revoked_immutability() {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let target = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("user@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: None,
            attributes: serde_json::Map::new(),
            tags: std::collections::BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let users = Arc::new(MemUsers(Mutex::new(vec![target.clone()])));
        let auths = Arc::new(MemAuths::default());
        let mail = Arc::new(CaptureMail::default());
        let a = Authenticator {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: target.id,
            kind: AuthenticatorKind::Totp,
            name: "TOTP".into(),
            status: AuthenticatorStatus::Active,
            created_at: now,
            activated_at: Some(now),
            last_used_at: None,
            suspended_at: None,
            suspended_by: None,
            revoked_at: None,
            revoked_by: None,
            status_reason: None,
            metadata: serde_json::json!({}),
        };
        auths.create(&a).await.unwrap();
        let svc = AdminAuthenticatorService::new(
            users,
            Arc::new(MemSessions),
            Arc::new(MemMfa),
            auths.clone(),
            mail.clone(),
            [5_u8; 32],
        );

        // Missing phishing-resistant AMR rejected.
        let weak_ctx = admin_ctx(&tenant, "admin-1", &["pwd", "otp"], now.timestamp(), &[]);
        assert!(
            svc.suspend_authenticator(&weak_ctx, target.id, a.id, "suspected")
                .await
                .is_err()
        );

        // Self-weakening rejected.
        let self_ctx = admin_ctx(
            &tenant,
            &target.id.to_string(),
            &["fido", "uv"],
            now.timestamp(),
            &[],
        );
        assert!(
            svc.revoke_authenticator(&self_ctx, target.id, a.id, "test", true, false)
                .await
                .is_err()
        );

        // Valid admin revoke puts user in recovery state and notifies user.
        let ok_ctx = admin_ctx(&tenant, "admin-1", &["fido", "uv"], now.timestamp(), &[]);
        let out = svc
            .revoke_authenticator(&ok_ctx, target.id, a.id, "compromised", true, true)
            .await
            .unwrap();
        assert!(out.entered_recovery_state);
        assert_eq!(auths.recovery_marked.lock().unwrap().len(), 1);
        assert_eq!(mail.0.lock().unwrap().len(), 1);

        // Revoked device cannot be reactivated.
        assert!(
            svc.reactivate_authenticator(&ok_ctx, target.id, a.id, "mistake")
                .await
                .is_err()
        );

        // Bulk cap > 100 rejected.
        let too_many: Vec<UserId> = (0..101).map(|_| UserId::new()).collect();
        assert!(
            svc.bulk_preview(&ok_ctx, &too_many, BulkActionKind::RevokeAll)
                .await
                .is_err()
        );
    }
}
