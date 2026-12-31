use std::time::Duration;

use chrono::Utc;
use secrecy::SecretString;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, LoginMethod, TenantRef,
};
use rciam_domain::models::tenant::{BreachedPasswordMode, Tenant};
use rciam_domain::models::user::{FailedLoginResult, User};
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::{BreachCheckResult, PasswordBreachChecker, SecretHasher};
use rciam_domain::ports::repositories::UserRepository;
use rciam_domain::values::ids::UserId;

/// Returns `Err(AccessDenied)` if `tenant.settings.lockout_policy.enabled` and `user`
/// is currently locked, emitting a `Login.Failure` audit event with `reason_code = "account_locked"`.
fn check_account_locked(
    tenant: &Tenant,
    user: &User,
    audit: &dyn AuditPublisher,
) -> Result<(), DomainError> {
    if !tenant.settings.lockout_policy.enabled {
        return Ok(());
    }
    let now = Utc::now();
    if user.is_locked_at(now) {
        metrics::counter!("rciam_account_lockouts_total", "outcome" => "blocked_while_locked")
            .increment(1);
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        audit.publish(AuditEventDraft::new(
            AuditOutcome::Denied,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::LoginFailure {
                user_id: Some(user.id),
                principal_hash: None,
                reason_code: "account_locked".into(),
                method: LoginMethod::Password,
            },
        ));
        // The externally visible error is deliberately identical to a wrong-password failure
        // (see `enforce_not_locked`); the lock reason is only recorded in the audit log.
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: String::new(),
        });
    }
    Ok(())
}

/// Rejects `user` when currently locked, without revealing the lock to the caller.
///
/// To avoid an account-enumeration oracle, the returned error is identical to the generic
/// invalid-credentials error (`invalid_description`) and, when a stored hash exists, a password
/// verification is still performed so locked and unlocked accounts take comparable time. The
/// real reason (`account_locked`) is only written to the audit log.
pub async fn enforce_not_locked(
    tenant: &Tenant,
    user: &User,
    audit: &dyn AuditPublisher,
    hasher: &dyn SecretHasher,
    password: &SecretString,
    stored_hash: Option<&SecretString>,
    invalid_description: &str,
) -> Result<(), DomainError> {
    if check_account_locked(tenant, user, audit).is_ok() {
        return Ok(());
    }
    if let Some(hash) = stored_hash {
        let _ = hasher.verify_secret(password, hash).await;
    }
    Err(DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: invalid_description.to_owned(),
    })
}

/// Atomically records a failed password attempt and emits `Account.Locked` if the attempt
/// transitioned the account into a locked state.
pub async fn record_failed_password_attempt(
    tenant: &Tenant,
    user_id: UserId,
    users: &dyn UserRepository,
    audit: &dyn AuditPublisher,
) -> Result<FailedLoginResult, DomainError> {
    let now = Utc::now();
    let result = users
        .record_failed_login(tenant.id, user_id, &tenant.settings.lockout_policy, now)
        .await?;
    if result.newly_locked
        && let Some(locked_until) = result.locked_until
    {
        metrics::counter!("rciam_account_lockouts_total", "outcome" => "locked").increment(1);
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        audit.publish(AuditEventDraft::new(
            AuditOutcome::Denied,
            tenant_ref,
            Some(ActorRef::user(user_id)),
            AuditDetails::AccountLocked {
                user_id,
                failed_attempts: result.failed_login_attempts,
                locked_until,
            },
        ));
    }
    Ok(result)
}

/// Clears persisted failed login counters after a successful password authentication.
pub async fn clear_failed_password_attempts(
    tenant: &Tenant,
    user_id: UserId,
    users: &dyn UserRepository,
) -> Result<(), DomainError> {
    users.reset_failed_logins(tenant.id, user_id).await
}

/// Evaluates `password` against `tenant.settings.breached_password_policy` using `checker`.
#[allow(clippy::too_many_arguments)]
pub async fn enforce_breached_password_policy(
    tenant: &Tenant,
    password: &SecretString,
    checker: &dyn PasswordBreachChecker,
    audit: &dyn AuditPublisher,
    pii_hasher: Option<&dyn PiiHasher>,
    user_id: Option<UserId>,
    principal_hint: Option<&str>,
    flow: &str,
) -> Result<(), DomainError> {
    let policy = &tenant.settings.breached_password_policy;
    if !policy.enabled {
        return Ok(());
    }
    let timeout = Duration::from_millis(policy.timeout_ms.clamp(100, 15_000));
    match checker.check_password(password, timeout).await {
        BreachCheckResult::NotBreached => {
            metrics::counter!("rciam_hibp_checks_total", "outcome" => "clean").increment(1);
            Ok(())
        }
        BreachCheckResult::Breached { count } => {
            let (outcome, mode_str, metric_outcome) = match policy.mode {
                BreachedPasswordMode::Block => (AuditOutcome::Denied, "block", "breached_blocked"),
                BreachedPasswordMode::Warn => (AuditOutcome::Success, "warn", "breached_warned"),
            };
            metrics::counter!("rciam_hibp_checks_total", "outcome" => metric_outcome).increment(1);
            let principal_hash = principal_hint
                .and_then(|hint| pii_hasher.map(|hasher| hasher.hash_principal(hint)));
            let actor = user_id.map(ActorRef::user);
            let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
            audit.publish(AuditEventDraft::new(
                outcome,
                tenant_ref,
                actor,
                AuditDetails::PasswordBreachDetected {
                    user_id,
                    principal_hash,
                    flow: flow.to_owned(),
                    mode: mode_str.to_owned(),
                    breach_count: count,
                },
            ));
            if policy.mode == BreachedPasswordMode::Block {
                Err(DomainError::Validation(
                    "Password has appeared in a known data breach; please choose a different password"
                        .into(),
                ))
            } else {
                Ok(())
            }
        }
        BreachCheckResult::Unavailable => {
            if policy.fail_open {
                metrics::counter!("rciam_hibp_checks_total", "outcome" => "error_fail_open")
                    .increment(1);
                Ok(())
            } else {
                metrics::counter!("rciam_hibp_checks_total", "outcome" => "error_fail_closed")
                    .increment(1);
                Err(DomainError::Validation(
                    "Password breach verification service is temporarily unavailable; please try again"
                        .into(),
                ))
            }
        }
    }
}
