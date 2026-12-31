use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, MfaFactor, TenantRef,
};
use rciam_domain::models::mfa::{EmailOtpChallenge, EmailOtpPurpose, EmailOtpVerifyResult};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::mfa::{EmailOtpTemplateContext, EmailSender};
use rciam_domain::ports::repositories::{
    EmailJobDispatcher, MfaRepository, OtpRateLimitStore, UserRepository,
};
use rciam_domain::values::ids::{TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};

type HmacSha256 = Hmac<Sha256>;

const MAX_IN_MEMORY_RATE_KEYS: usize = 20_000;
const IP_SEND_LIMIT_PER_HOUR: u32 = 30;
const TENANT_SEND_LIMIT_PER_HOUR: u32 = 1_000;
const IP_VERIFY_LIMIT_PER_HOUR: u32 = 60;

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Generates an unbiased numeric OTP code of length `digits` (`6..=8`) using the OS CSPRNG
/// (`getrandom`) with rejection sampling to eliminate modulo bias.
pub fn generate_numeric_otp(digits: u8) -> Result<String, DomainError> {
    if !(6..=8).contains(&digits) {
        return Err(DomainError::Validation(
            "OTP digit count must be between 6 and 8".into(),
        ));
    }
    let modulus = 10_u32.pow(u32::from(digits));
    let limit = (u32::MAX / modulus) * modulus;
    let mut buf = [0_u8; 4];
    loop {
        getrandom::fill(&mut buf)
            .map_err(|e| DomainError::Internal(format!("CSPRNG failure: {e}")))?;
        let candidate = u32::from_le_bytes(buf);
        if candidate < limit {
            let value = candidate % modulus;
            return Ok(format!("{value:0width$}", width = usize::from(digits)));
        }
    }
}

/// Computes a server-keyed HMAC-SHA256 digest binding tenant, user, purpose, normalized
/// destination email, optional login transaction ID, and OTP code.
#[must_use]
pub fn compute_otp_hmac(
    secret: &[u8],
    tenant_id: TenantId,
    user_id: UserId,
    purpose: EmailOtpPurpose,
    destination: &str,
    login_tx_id: Option<Uuid>,
    code: &str,
) -> String {
    let normalized_dest = destination.trim().to_ascii_lowercase();
    let tx_str = login_tx_id.map_or_else(String::new, |id| id.to_string());
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        // HMAC-SHA256 accepts keys of any length; unreachable in practice.
        return String::new();
    };
    mac.update(b"rciam-email-otp-v1|");
    mac.update(tenant_id.to_string().as_bytes());
    mac.update(b"|");
    mac.update(user_id.to_string().as_bytes());
    mac.update(b"|");
    mac.update(purpose.as_str().as_bytes());
    mac.update(b"|");
    mac.update(normalized_dest.as_bytes());
    mac.update(b"|");
    mac.update(tx_str.as_bytes());
    mac.update(b"|");
    mac.update(code.trim().as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Constant-time byte-slice equality comparison.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Bounded in-memory atomic rate limiter used for tests and single-node fallback.
#[derive(Default)]
pub struct InMemoryOtpRateLimitStore {
    buckets: Mutex<HashMap<(String, String), (u32, Instant)>>,
}

impl InMemoryOtpRateLimitStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl OtpRateLimitStore for InMemoryOtpRateLimitStore {
    async fn check_and_increment(
        &self,
        namespace: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError> {
        let now = Instant::now();
        let window = StdDuration::from_secs(window_secs.max(1));
        let bucket_key = (namespace.to_owned(), key.to_owned());

        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((count, expires_at)) = map.get_mut(&bucket_key) {
            if now >= *expires_at {
                if max_requests == 0 {
                    return Ok(false);
                }
                *count = 1;
                *expires_at = now + window;
                return Ok(true);
            }
            if *count < max_requests {
                *count += 1;
                return Ok(true);
            }
            return Ok(false);
        }

        if max_requests == 0 {
            return Ok(false);
        }

        if map.len() >= MAX_IN_MEMORY_RATE_KEYS {
            map.retain(|_, (_, expires_at)| *expires_at > now);
            if map.len() >= MAX_IN_MEMORY_RATE_KEYS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (_, expires_at))| *expires_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(bucket_key, (1, now + window));
        Ok(true)
    }
}

/// Hardened Email Verification & Email OTP service enforcing NIST SP 800-63B-4 policies,
/// keyed HMAC storage, single-use invalidation, atomic attempt/consecutive limits,
/// multi-dimensional rate limiting, enumeration safety, and async encrypted mail dispatch.
#[derive(Clone)]
pub struct EmailOtpService {
    users: Arc<dyn UserRepository>,
    mfa_repo: Arc<dyn MfaRepository>,
    email_sender: Arc<dyn EmailSender>,
    job_dispatcher: Option<Arc<dyn EmailJobDispatcher>>,
    rate_limits: Arc<dyn OtpRateLimitStore>,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    hmac_secret: Arc<[u8; 32]>,
}

impl EmailOtpService {
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        mfa_repo: Arc<dyn MfaRepository>,
        email_sender: Arc<dyn EmailSender>,
        rate_limits: Arc<dyn OtpRateLimitStore>,
        hmac_secret: [u8; 32],
    ) -> Self {
        Self {
            users,
            mfa_repo,
            email_sender,
            job_dispatcher: None,
            rate_limits,
            audit: Arc::new(NoopAuditPublisher),
            pii_hasher: Arc::new(HmacPiiHasher::ephemeral()),
            hmac_secret: Arc::new(hmac_secret),
        }
    }

    #[must_use]
    pub fn with_job_dispatcher(mut self, dispatcher: Arc<dyn EmailJobDispatcher>) -> Self {
        self.job_dispatcher = Some(dispatcher);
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

    fn ensure_purpose_allowed(
        tenant: &Tenant,
        purpose: EmailOtpPurpose,
    ) -> Result<(), DomainError> {
        if purpose == EmailOtpPurpose::LoginOtp && !tenant.settings.authenticators.email_otp.enabled
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email OTP sign-in is disabled for this tenant".into(),
            });
        }
        if purpose == EmailOtpPurpose::Recovery
            && !tenant
                .settings
                .authenticators
                .recovery
                .allow_email_factor_reset
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email-based account recovery is disabled for this tenant".into(),
            });
        }
        Ok(())
    }

    /// Generates and dispatches a single-use Email OTP code.
    ///
    /// Returns `Ok(())` identically whether or not the destination account exists
    /// (or is locked out from consecutive failures) to prevent account enumeration.
    pub async fn send_code(
        &self,
        tenant: &Tenant,
        destination: &EmailAddress,
        purpose: EmailOtpPurpose,
        login_tx_id: Option<Uuid>,
        client_ip: Option<IpAddr>,
        locale: Option<&str>,
    ) -> Result<(), DomainError> {
        if let Err(err) = Self::ensure_purpose_allowed(tenant, purpose) {
            tracing::info!(
                target: "rciam::metrics",
                metric = "authenticator.otp.send",
                tenant_id = %tenant.id,
                purpose = purpose.as_str(),
                outcome = "disabled",
                "authenticator metric"
            );
            return Err(err);
        }

        let policy = &tenant.settings.authenticators.email_otp;
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let dest_norm = destination.as_str().trim().to_ascii_lowercase();
        let dest_hash = self.pii_hasher.hash_principal(&dest_norm);

        // 1. Multi-dimensional atomic abuse limits (IP, tenant, destination cooldown & hourly cap).
        if let Some(ip) = client_ip {
            let ip_hash = self.pii_hasher.hash_principal(&ip.to_string());
            if !self
                .rate_limits
                .check_and_increment("otp_send_ip", &ip_hash, IP_SEND_LIMIT_PER_HOUR, 3_600)
                .await?
            {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Denied,
                    tenant_ref,
                    None,
                    AuditDetails::RateLimitExceeded {
                        route_group: "email_otp_send_ip".into(),
                        principal_hash: ip_hash,
                    },
                ));
                tracing::warn!(
                    target: "rciam::metrics",
                    metric = "authenticator.otp.send",
                    tenant_id = %tenant.id,
                    purpose = purpose.as_str(),
                    outcome = "rate_limited",
                    "authenticator metric"
                );
                return Err(DomainError::RateLimited {
                    retry_after_secs: 60,
                });
            }
        }

        if !self
            .rate_limits
            .check_and_increment(
                "otp_send_tenant",
                &tenant.id.to_string(),
                TENANT_SEND_LIMIT_PER_HOUR,
                3_600,
            )
            .await?
        {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                None,
                AuditDetails::RateLimitExceeded {
                    route_group: "email_otp_send_tenant".into(),
                    principal_hash: dest_hash,
                },
            ));
            tracing::warn!(
                target: "rciam::metrics",
                metric = "authenticator.otp.send",
                tenant_id = %tenant.id,
                purpose = purpose.as_str(),
                outcome = "rate_limited",
                "authenticator metric"
            );
            return Err(DomainError::RateLimited {
                retry_after_secs: 60,
            });
        }

        let cooldown_key = format!("{}:{}", tenant.id, dest_hash);
        if !self
            .rate_limits
            .check_and_increment(
                "otp_send_cooldown",
                &cooldown_key,
                1,
                policy.resend_cooldown_secs.max(1),
            )
            .await?
        {
            tracing::warn!(
                target: "rciam::metrics",
                metric = "authenticator.otp.send",
                tenant_id = %tenant.id,
                purpose = purpose.as_str(),
                outcome = "rate_limited",
                "authenticator metric"
            );
            return Err(DomainError::RateLimited {
                retry_after_secs: policy.resend_cooldown_secs.max(1),
            });
        }

        if !self
            .rate_limits
            .check_and_increment(
                "otp_send_hourly",
                &cooldown_key,
                policy.max_sends_per_hour,
                3_600,
            )
            .await?
        {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                None,
                AuditDetails::RateLimitExceeded {
                    route_group: "email_otp_send_dest_hourly".into(),
                    principal_hash: dest_hash,
                },
            ));
            tracing::warn!(
                target: "rciam::metrics",
                metric = "authenticator.otp.send",
                tenant_id = %tenant.id,
                purpose = purpose.as_str(),
                outcome = "rate_limited",
                "authenticator metric"
            );
            return Err(DomainError::RateLimited {
                retry_after_secs: 300,
            });
        }

        // 2. Enumeration-safe lookup: perform dummy HMAC work if account is missing or disabled.
        let Some(user) = self
            .users
            .find_by_email(tenant.id, destination)
            .await?
            .filter(|u| u.enabled)
        else {
            let dummy_code = generate_numeric_otp(policy.digits)?;
            let _ = compute_otp_hmac(
                self.hmac_secret.as_slice(),
                tenant.id,
                UserId::new(),
                purpose,
                &dest_norm,
                login_tx_id,
                &dummy_code,
            );
            return Ok(());
        };

        // Do not send if cumulative consecutive failures exceeded; return Ok(()) to avoid oracle.
        let consecutive = self
            .mfa_repo
            .get_consecutive_otp_failures(tenant.id, user.id)
            .await?;
        if consecutive >= policy.max_consecutive_failures {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::RateLimitExceeded {
                    route_group: "email_otp_consecutive_failures".into(),
                    principal_hash: dest_hash,
                },
            ));
            return Ok(());
        }

        let now = Utc::now();
        let ttl_secs = policy.ttl_secs.clamp(60, 600);
        let code = generate_numeric_otp(policy.digits)?;
        let code_hash = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            user.id,
            purpose,
            &dest_norm,
            login_tx_id,
            &code,
        );

        // Invalidate any prior active code for this user + purpose before issuing the new one.
        // Note: resending does NOT reset `consecutive_otp_failures`.
        self.mfa_repo
            .invalidate_active_email_otps(tenant.id, user.id, purpose, now)
            .await?;

        let challenge = EmailOtpChallenge {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: user.id,
            purpose,
            destination_email: Some(dest_norm.clone()),
            login_tx_id,
            code_hash,
            attempt_count: 0,
            max_attempts: policy.max_attempts_per_code,
            invalidated_at: None,
            expires_at: now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(300)),
            consumed_at: None,
            created_at: now,
        };
        self.mfa_repo.save_email_otp(&challenge).await?;

        let expires_in_minutes = ttl_secs.div_ceil(60);
        if let Some(dispatcher) = self.job_dispatcher.as_ref() {
            dispatcher
                .enqueue_email_otp(
                    tenant.id,
                    destination.as_str(),
                    &tenant.display_name,
                    purpose,
                    &code,
                    expires_in_minutes,
                    locale,
                )
                .await?;
        } else {
            let ctx = EmailOtpTemplateContext {
                tenant_name: tenant.display_name.clone(),
                purpose,
                code,
                expires_in_minutes,
                locale: locale.map(str::to_owned),
            };
            self.email_sender
                .send_email_otp_templated(destination, &ctx)
                .await?;
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaChallengeSent {
                user_id: user.id,
                factor: MfaFactor::EmailOtp,
            },
        ));
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.otp.send",
            tenant_id = %tenant.id,
            purpose = purpose.as_str(),
            outcome = "sent",
            "authenticator metric"
        );
        Ok(())
    }

    /// Atomically verifies a single-use Email OTP code against its keyed HMAC binding
    /// and enforces per-code and account-wide consecutive failure limits.
    pub async fn verify_code(
        &self,
        tenant: &Tenant,
        destination: &EmailAddress,
        purpose: EmailOtpPurpose,
        login_tx_id: Option<Uuid>,
        code: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<UserId, DomainError> {
        Self::ensure_purpose_allowed(tenant, purpose)?;

        let policy = &tenant.settings.authenticators.email_otp;
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let dest_norm = destination.as_str().trim().to_ascii_lowercase();

        if let Some(ip) = client_ip {
            let ip_hash = self.pii_hasher.hash_principal(&ip.to_string());
            if !self
                .rate_limits
                .check_and_increment("otp_verify_ip", &ip_hash, IP_VERIFY_LIMIT_PER_HOUR, 3_600)
                .await?
            {
                return Err(DomainError::RateLimited {
                    retry_after_secs: 60,
                });
            }
        }

        let Some(user) = self
            .users
            .find_by_email(tenant.id, destination)
            .await?
            .filter(|u| u.enabled)
        else {
            let _ = compute_otp_hmac(
                self.hmac_secret.as_slice(),
                tenant.id,
                UserId::new(),
                purpose,
                &dest_norm,
                login_tx_id,
                code,
            );
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired verification code".into(),
            });
        };

        let consecutive = self
            .mfa_repo
            .get_consecutive_otp_failures(tenant.id, user.id)
            .await?;
        if consecutive >= policy.max_consecutive_failures {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::MfaChallengeFailure {
                    user_id: user.id,
                    factor: MfaFactor::EmailOtp,
                    reason_code: "consecutive_failure_limit".into(),
                },
            ));
            tracing::warn!(
                target: "rciam::metrics",
                metric = "authenticator.otp.verify",
                tenant_id = %tenant.id,
                purpose = purpose.as_str(),
                outcome = "locked_out",
                "authenticator metric"
            );
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired verification code".into(),
            });
        }

        let expected_hmac = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            user.id,
            purpose,
            &dest_norm,
            login_tx_id,
            code,
        );
        let outcome = self
            .mfa_repo
            .verify_and_consume_email_otp(
                tenant.id,
                user.id,
                purpose,
                Some(&dest_norm),
                login_tx_id,
                &expected_hmac,
                Utc::now(),
            )
            .await?;

        match outcome {
            EmailOtpVerifyResult::Verified(_) => {
                self.mfa_repo
                    .reset_consecutive_otp_failures(tenant.id, user.id)
                    .await?;
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Success,
                    tenant_ref,
                    Some(ActorRef::user(user.id)),
                    AuditDetails::MfaChallengeSuccess {
                        user_id: user.id,
                        factor: MfaFactor::EmailOtp,
                    },
                ));
                tracing::info!(
                    target: "rciam::metrics",
                    metric = "authenticator.otp.verify",
                    tenant_id = %tenant.id,
                    purpose = purpose.as_str(),
                    outcome = "verified",
                    "authenticator metric"
                );
                Ok(user.id)
            }
            EmailOtpVerifyResult::InvalidCode { .. } | EmailOtpVerifyResult::ExhaustedOrExpired => {
                self.mfa_repo
                    .increment_consecutive_otp_failures(tenant.id, user.id)
                    .await?;
                let (reason, metric_outcome) = match outcome {
                    EmailOtpVerifyResult::InvalidCode { .. } => ("invalid_code", "invalid_code"),
                    _ => ("exhausted_or_expired", "expired"),
                };
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    tenant_ref,
                    Some(ActorRef::user(user.id)),
                    AuditDetails::MfaChallengeFailure {
                        user_id: user.id,
                        factor: MfaFactor::EmailOtp,
                        reason_code: reason.into(),
                    },
                ));
                tracing::warn!(
                    target: "rciam::metrics",
                    metric = "authenticator.otp.verify",
                    tenant_id = %tenant.id,
                    purpose = purpose.as_str(),
                    outcome = metric_outcome,
                    "authenticator metric"
                );
                Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "invalid or expired verification code".into(),
                })
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rciam_domain::models::mfa::{MfaPendingSession, TotpEnrollment};
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    struct TestUsers(User);

    #[async_trait]
    impl UserRepository for TestUsers {
        async fn upsert(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_by_id(&self, t: TenantId, id: UserId) -> Result<Option<User>, DomainError> {
            Ok((self.0.tenant_id == t && self.0.id == id).then(|| self.0.clone()))
        }
        async fn find_by_email(
            &self,
            t: TenantId,
            e: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(
                (self.0.tenant_id == t && self.0.email.as_str() == e.as_str())
                    .then(|| self.0.clone()),
            )
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(vec![self.0.clone()])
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
    struct TestMfa {
        challenges: Mutex<Vec<EmailOtpChallenge>>,
        consecutive: Mutex<u32>,
    }

    #[async_trait]
    impl MfaRepository for TestMfa {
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
        async fn save_email_otp(&self, challenge: &EmailOtpChallenge) -> Result<(), DomainError> {
            self.challenges.lock().unwrap().push(challenge.clone());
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
        async fn invalidate_active_email_otps(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            purpose: EmailOtpPurpose,
            now: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            for c in self.challenges.lock().unwrap().iter_mut() {
                if c.tenant_id == tenant_id
                    && c.user_id == user_id
                    && c.purpose == purpose
                    && c.consumed_at.is_none()
                    && c.invalidated_at.is_none()
                {
                    c.invalidated_at = Some(now);
                }
            }
            Ok(())
        }
        async fn verify_and_consume_email_otp(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            purpose: EmailOtpPurpose,
            destination_email: Option<&str>,
            login_tx_id: Option<Uuid>,
            expected_hmac: &str,
            now: DateTime<Utc>,
        ) -> Result<EmailOtpVerifyResult, DomainError> {
            let mut list = self.challenges.lock().unwrap();
            let Some(c) = list.iter_mut().rev().find(|c| {
                c.tenant_id == tenant_id
                    && c.user_id == user_id
                    && c.purpose == purpose
                    && c.destination_email.as_deref() == destination_email
                    && c.login_tx_id == login_tx_id
                    && c.consumed_at.is_none()
                    && c.invalidated_at.is_none()
                    && c.expires_at > now
            }) else {
                return Ok(EmailOtpVerifyResult::ExhaustedOrExpired);
            };
            if c.attempt_count >= c.max_attempts {
                return Ok(EmailOtpVerifyResult::ExhaustedOrExpired);
            }
            c.attempt_count += 1;
            if constant_time_eq(c.code_hash.as_bytes(), expected_hmac.as_bytes()) {
                c.consumed_at = Some(now);
                return Ok(EmailOtpVerifyResult::Verified(c.clone()));
            }
            let remaining = c.max_attempts.saturating_sub(c.attempt_count);
            if remaining == 0 {
                c.invalidated_at = Some(now);
                Ok(EmailOtpVerifyResult::ExhaustedOrExpired)
            } else {
                Ok(EmailOtpVerifyResult::InvalidCode {
                    remaining_attempts: remaining,
                })
            }
        }
        async fn get_consecutive_otp_failures(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<u32, DomainError> {
            Ok(*self.consecutive.lock().unwrap())
        }
        async fn increment_consecutive_otp_failures(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<u32, DomainError> {
            let mut g = self.consecutive.lock().unwrap();
            *g += 1;
            Ok(*g)
        }
        async fn reset_consecutive_otp_failures(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<(), DomainError> {
            *self.consecutive.lock().unwrap() = 0;
            Ok(())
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
    struct CapturingEmail(Mutex<Vec<String>>);

    #[async_trait]
    impl EmailSender for CapturingEmail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, code: &str) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(code.to_owned());
            Ok(())
        }
    }

    fn fixture(
        email_otp_enabled: bool,
    ) -> (
        Tenant,
        User,
        EmailOtpService,
        Arc<TestMfa>,
        Arc<CapturingEmail>,
    ) {
        let now = Utc::now();
        let mut settings = rciam_domain::models::tenant::TenantSettings::default();
        settings.authenticators.email_otp.enabled = email_otp_enabled;
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/acme").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        };
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("alice@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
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
        let mfa = Arc::new(TestMfa::default());
        let mail = Arc::new(CapturingEmail::default());
        let mut hmac_secret = [0_u8; 32];
        getrandom::fill(&mut hmac_secret).unwrap();
        let svc = EmailOtpService::new(
            Arc::new(TestUsers(user.clone())),
            mfa.clone(),
            mail.clone(),
            Arc::new(InMemoryOtpRateLimitStore::new()),
            hmac_secret,
        );
        (tenant, user, svc, mfa, mail)
    }

    use chrono::DateTime;

    #[test]
    fn generates_unbiased_codes_and_binds_hmac() {
        for digits in 6..=8 {
            let code = generate_numeric_otp(digits).unwrap();
            assert_eq!(code.len(), usize::from(digits));
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
        assert!(generate_numeric_otp(5).is_err());
        assert!(generate_numeric_otp(9).is_err());

        let mut hmac_secret = [0_u8; 32];
        getrandom::fill(&mut hmac_secret).unwrap();
        let t1 = TenantId::new();
        let t2 = TenantId::new();
        let u1 = UserId::new();
        let tx = Uuid::new_v4();
        let base = compute_otp_hmac(
            &hmac_secret,
            t1,
            u1,
            EmailOtpPurpose::LoginOtp,
            "alice@example.com",
            Some(tx),
            "12345678",
        );
        assert!(constant_time_eq(base.as_bytes(), base.as_bytes()));
        assert_ne!(
            base,
            compute_otp_hmac(
                &hmac_secret,
                t2,
                u1,
                EmailOtpPurpose::LoginOtp,
                "alice@example.com",
                Some(tx),
                "12345678"
            )
        );
        assert_ne!(
            base,
            compute_otp_hmac(
                &hmac_secret,
                t1,
                u1,
                EmailOtpPurpose::EmailVerification,
                "alice@example.com",
                Some(tx),
                "12345678"
            )
        );
    }

    #[tokio::test]
    async fn enforces_feature_flag_and_allows_email_verification() {
        let (tenant, user, svc, _, mail) = fixture(false);
        assert!(
            svc.send_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::LoginOtp,
                None,
                None,
                None
            )
            .await
            .is_err()
        );
        assert!(
            svc.send_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::EmailVerification,
                None,
                None,
                None
            )
            .await
            .is_ok()
        );
        assert_eq!(mail.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn enumeration_safe_send_and_parallel_single_use_verify() {
        let (tenant, user, svc, _, mail) = fixture(true);
        let unknown = EmailAddress::parse("nobody@example.com").unwrap();
        assert!(
            svc.send_code(
                &tenant,
                &unknown,
                EmailOtpPurpose::LoginOtp,
                None,
                None,
                None
            )
            .await
            .is_ok()
        );
        assert!(mail.0.lock().unwrap().is_empty());

        let tx_id = Uuid::new_v4();
        svc.send_code(
            &tenant,
            &user.email,
            EmailOtpPurpose::LoginOtp,
            Some(tx_id),
            None,
            None,
        )
        .await
        .unwrap();
        let code = mail.0.lock().unwrap()[0].clone();

        let (r1, r2) = tokio::join!(
            svc.verify_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::LoginOtp,
                Some(tx_id),
                &code,
                None
            ),
            svc.verify_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::LoginOtp,
                Some(tx_id),
                &code,
                None
            )
        );
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1, "exactly one parallel verify must succeed");
    }

    #[tokio::test]
    async fn enforces_per_code_attempts_and_consecutive_failures_and_cooldown() {
        let (tenant, user, svc, mfa, mail) = fixture(true);
        svc.send_code(
            &tenant,
            &user.email,
            EmailOtpPurpose::LoginOtp,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // Immediate resend blocked by 30s cooldown.
        assert!(matches!(
            svc.send_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::LoginOtp,
                None,
                None,
                None
            )
            .await,
            Err(DomainError::RateLimited { .. })
        ));

        for _ in 0..5 {
            assert!(
                svc.verify_code(
                    &tenant,
                    &user.email,
                    EmailOtpPurpose::LoginOtp,
                    None,
                    "00000000",
                    None
                )
                .await
                .is_err()
            );
        }
        assert_eq!(*mfa.consecutive.lock().unwrap(), 5);
        // Even the real code now fails because the 5-attempt cap invalidated the challenge.
        let real_code = mail.0.lock().unwrap()[0].clone();
        assert!(
            svc.verify_code(
                &tenant,
                &user.email,
                EmailOtpPurpose::LoginOtp,
                None,
                &real_code,
                None
            )
            .await
            .is_err()
        );
    }
}
