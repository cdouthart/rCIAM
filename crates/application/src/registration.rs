use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::TagMap;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef, UserCreationSource,
};
use rciam_domain::models::tenant::{CaptchaProvider, Tenant, ip_matches_cidr};
use rciam_domain::models::user::{EmailVerificationToken, OIDC_PROFILE_ATTRIBUTE_KEYS, User};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{NoopPasswordBreachChecker, PasswordBreachChecker, SecretHasher};
use rciam_domain::ports::mfa::{CaptchaVerifier, EmailSender};
use rciam_domain::ports::repositories::{
    EmailVerificationRepository, RegistrationChallengeStore, UserRepository,
};
use rciam_domain::values::ids::{TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::NoopAuditPublisher;

const MAX_RATE_LIMIT_KEYS: usize = 10_000;
const MAX_NONCE_KEYS: usize = 10_000;
const MAX_FORM_TOKEN_AGE_SECS: i64 = 3_600;

/// Bounded in-memory default implementation of [`RegistrationChallengeStore`].
#[derive(Default)]
pub struct InMemoryRegistrationChallengeStore {
    nonces: RwLock<HashMap<(TenantId, String), Instant>>,
    rate_buckets: RwLock<HashMap<(TenantId, String), (u32, Instant)>>,
}

#[async_trait]
impl RegistrationChallengeStore for InMemoryRegistrationChallengeStore {
    async fn consume_challenge_nonce(
        &self,
        tenant_id: TenantId,
        nonce: &str,
        ttl_secs: u64,
    ) -> Result<bool, DomainError> {
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl_secs.max(1));
        let key = (tenant_id, nonce.to_owned());

        let mut map = self.nonces.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing_exp) = map.get(&key)
            && *existing_exp > now
        {
            return Ok(false);
        }

        if map.len() >= MAX_NONCE_KEYS {
            map.retain(|_, exp| *exp > now);
            if map.len() >= MAX_NONCE_KEYS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, expires_at);
        Ok(true)
    }

    async fn check_rate_limit(
        &self,
        tenant_id: TenantId,
        key: &str,
        max_attempts: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError> {
        let bucket_key = (tenant_id, key.to_owned());
        let window = Duration::from_secs(window_secs.max(1));
        let now = Instant::now();

        let mut map = self.rate_buckets.write().unwrap_or_else(|e| e.into_inner());
        if let Some((count, start)) = map.get_mut(&bucket_key) {
            let elapsed = now.saturating_duration_since(*start);
            if elapsed >= window {
                if max_attempts == 0 {
                    return Ok(false);
                }
                *count = 1;
                *start = now;
                return Ok(true);
            }
            if *count < max_attempts {
                *count += 1;
                return Ok(true);
            }
            return Ok(false);
        }

        if max_attempts == 0 {
            return Ok(false);
        }

        if map.len() >= MAX_RATE_LIMIT_KEYS {
            map.retain(|_, (_, start)| now.saturating_duration_since(*start) < window);
            if map.len() >= MAX_RATE_LIMIT_KEYS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(bucket_key, (1, now));
        Ok(true)
    }
}

/// Challenge tokens issued when rendering a self-registration form.
#[derive(Debug, Clone)]
pub struct RegistrationChallenge {
    pub form_token: String,
    pub captcha_question: Option<String>,
    pub captcha_token: Option<String>,
}

/// Input submitted by a user attempting to self-register.
#[derive(Debug, Clone)]
pub struct RegisterUserInput {
    pub email: String,
    pub password: SecretString,
    pub password_confirm: Option<String>,
    pub name: Option<String>,
    pub given_name: String,
    pub family_name: String,
    pub middle_name: Option<String>,
    pub nickname: Option<String>,
    pub preferred_username: Option<String>,
    pub profile: Option<String>,
    pub picture: Option<String>,
    pub website: Option<String>,
    pub gender: Option<String>,
    pub birthdate: Option<String>,
    pub zoneinfo: Option<String>,
    pub locale: Option<String>,
    pub client_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub honeypot: Option<String>,
    pub form_token: Option<String>,
    pub captcha_response: Option<String>,
    pub captcha_token: Option<String>,
    pub return_to: Option<String>,
}

/// Anti-enumeration outcome of self-registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterOutcome {
    PendingVerification,
}

/// Orchestrates tenant-governed user self-registration, bot/CAPTCHA/IP checks,
/// password complexity enforcement, and email verification.
#[derive(Clone)]
pub struct RegistrationService {
    users: Arc<dyn UserRepository>,
    verifications: Arc<dyn EmailVerificationRepository>,
    hasher: Arc<dyn SecretHasher>,
    email_sender: Arc<dyn EmailSender>,
    captcha: Arc<dyn CaptchaVerifier>,
    hmac_secret: [u8; 32],
    challenge_store: Arc<dyn RegistrationChallengeStore>,
    audit: Arc<dyn AuditPublisher>,
    breach_checker: Arc<dyn PasswordBreachChecker>,
}

impl RegistrationService {
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        verifications: Arc<dyn EmailVerificationRepository>,
        hasher: Arc<dyn SecretHasher>,
        email_sender: Arc<dyn EmailSender>,
        captcha: Arc<dyn CaptchaVerifier>,
    ) -> Self {
        let mut hmac_secret = [0u8; 32];
        if getrandom::fill(&mut hmac_secret).is_err() {
            let fallback = Uuid::new_v4();
            let fallback2 = Uuid::new_v4();
            hmac_secret[..16].copy_from_slice(fallback.as_bytes());
            hmac_secret[16..].copy_from_slice(fallback2.as_bytes());
        }
        Self {
            users,
            verifications,
            hasher,
            email_sender,
            captcha,
            hmac_secret,
            challenge_store: Arc::new(InMemoryRegistrationChallengeStore::default()),
            audit: Arc::new(NoopAuditPublisher),
            breach_checker: Arc::new(NoopPasswordBreachChecker),
        }
    }

    #[must_use]
    pub fn with_breach_checker(mut self, checker: Arc<dyn PasswordBreachChecker>) -> Self {
        self.breach_checker = checker;
        self
    }

    /// Configures a deterministic cluster-shared HMAC secret (derived via SHA-256)
    /// for signing and verifying form and built-in CAPTCHA challenge tokens.
    #[must_use]
    pub fn with_hmac_secret(mut self, secret: Option<&str>) -> Self {
        if let Some(s) = secret.map(str::trim).filter(|s| !s.is_empty()) {
            let digest = Sha256::digest(s.as_bytes());
            self.hmac_secret.copy_from_slice(&digest);
        }
        self
    }

    /// Configures a cluster-shared challenge nonce and rate-limit store.
    #[must_use]
    pub fn with_challenge_store(mut self, store: Arc<dyn RegistrationChallengeStore>) -> Self {
        self.challenge_store = store;
        self
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    /// Generates signed form-timing and optional built-in CAPTCHA challenge tokens.
    #[must_use]
    pub fn issue_form_challenge(&self, tenant: &Tenant) -> RegistrationChallenge {
        let now = Utc::now().timestamp();
        let nonce = Uuid::new_v4().simple().to_string();
        let form_payload = format!("form:{}:{now}:{nonce}", tenant.id.as_uuid());
        let form_token = self.sign_token(&form_payload);

        let (captcha_question, captcha_token) = if tenant.settings.self_registration.captcha.enabled
            && tenant.settings.self_registration.captcha.provider == CaptchaProvider::Builtin
        {
            let mut buf = [0u8; 2];
            if getrandom::fill(&mut buf).is_err() {
                buf = [7, 5];
            }
            let a = u16::from(buf[0] % 18) + 2;
            let b = u16::from(buf[1] % 18) + 2;
            let ans = a + b;
            let c_nonce = Uuid::new_v4().simple().to_string();
            let exp = now + MAX_FORM_TOKEN_AGE_SECS;
            let cap_payload = format!("cap:{}:{ans}:{exp}:{c_nonce}", tenant.id.as_uuid());
            (
                Some(format!("What is {a} + {b}?")),
                Some(self.sign_token(&cap_payload)),
            )
        } else {
            (None, None)
        };

        RegistrationChallenge {
            form_token,
            captcha_question,
            captcha_token,
        }
    }

    /// Registers a new user if permitted by tenant policy, returning a uniform
    /// anti-enumeration response.
    pub async fn register(
        &self,
        tenant: &Tenant,
        input: RegisterUserInput,
    ) -> Result<RegisterOutcome, DomainError> {
        let policy = &tenant.settings.self_registration;
        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user self-registration is disabled for this tenant".into(),
            });
        }

        self.check_rate_limit(
            tenant.id,
            input.client_ip,
            policy.rate_limit_max_requests,
            policy.rate_limit_window_secs,
        )
        .await?;

        Self::check_ip_cidrs(
            input.client_ip,
            &policy.allowed_ip_cidrs,
            &policy.blocked_ip_cidrs,
        )?;

        self.check_bot_detection(tenant, &input).await?;
        self.check_captcha(tenant, &input).await?;

        let email = EmailAddress::parse(&input.email)?;
        Self::check_email_domain(
            &email,
            &policy.allowed_email_domains,
            &policy.blocked_email_domains,
        )?;

        let (display_name, attributes) = Self::build_and_validate_profile_attributes(&input)?;

        if let Some(confirm) = &input.password_confirm
            && confirm != input.password.expose_secret()
        {
            return Err(DomainError::Validation(
                "password and password confirmation do not match".into(),
            ));
        }
        let pw_violations = tenant
            .settings
            .password_policy
            .check_password(input.password.expose_secret(), Some(email.as_str()));
        if !pw_violations.is_empty() {
            return Err(DomainError::Validation(pw_violations.join("; ")));
        }

        crate::threat_protection::enforce_breached_password_policy(
            tenant,
            &input.password,
            self.breach_checker.as_ref(),
            self.audit.as_ref(),
            None,
            None,
            Some(email.as_str()),
            "registration",
        )
        .await?;

        if let Some(existing) = self.users.find_by_email(tenant.id, &email).await? {
            let _ = self.hasher.hash_secret(&input.password).await?;
            if !existing.email_verified && existing.enabled {
                self.issue_and_send_verification(
                    tenant,
                    existing.id,
                    &existing.email,
                    input.return_to.as_deref(),
                )
                .await?;
            }
            return Ok(RegisterOutcome::PendingVerification);
        }

        let password_hash = self.hasher.hash_secret(&input.password).await?;
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: email.clone(),
            email_verified: false,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some(display_name),
            password_hash: Some(password_hash),
            attributes,
            tags: TagMap::default(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.users.upsert(&user).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::UserCreated {
                user_id: user.id,
                source: UserCreationSource::Registration,
                email_verified: false,
            },
        ));

        if !policy.default_groups.is_empty() {
            let tenant_groups = self.users.list_groups(tenant.id).await?;
            let group_ids: Vec<_> = tenant_groups
                .into_iter()
                .filter(|g| policy.default_groups.iter().any(|name| name == &g.name))
                .map(|g| g.id)
                .collect();
            if !group_ids.is_empty() {
                self.users
                    .set_user_groups(tenant.id, user.id, &group_ids)
                    .await?;
            }
        }

        self.issue_and_send_verification(tenant, user.id, &user.email, input.return_to.as_deref())
            .await?;

        Ok(RegisterOutcome::PendingVerification)
    }

    /// Verifies a single-use email verification token and marks the user's email as verified.
    pub async fn verify_email(
        &self,
        tenant: &Tenant,
        raw_token: &str,
    ) -> Result<EmailAddress, DomainError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation(
                "verification token is required".into(),
            ));
        }
        let token_hash = hash_token(trimmed);
        let record = self
            .verifications
            .consume(tenant.id, &token_hash, Utc::now())
            .await?
            .ok_or_else(|| {
                DomainError::Validation("invalid or expired email verification token".into())
            })?;
        let user = self
            .users
            .find_by_id(tenant.id, record.user_id)
            .await?
            .ok_or_else(|| {
                DomainError::Validation(
                    "verification token does not match current user email".into(),
                )
            })?;
        if !user
            .email
            .as_str()
            .eq_ignore_ascii_case(record.email.as_str())
        {
            return Err(DomainError::Validation(
                "verification token does not match current user email".into(),
            ));
        }
        self.users
            .mark_email_verified(tenant.id, record.user_id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(record.user_id)),
            AuditDetails::UserEmailVerified {
                user_id: record.user_id,
            },
        ));
        Ok(record.email)
    }

    /// Resends a verification email if an unverified user exists for `email`.
    /// Always returns `Ok(())` to prevent account enumeration.
    pub async fn resend_verification(
        &self,
        tenant: &Tenant,
        raw_email: &str,
        client_ip: Option<IpAddr>,
        return_to: Option<&str>,
    ) -> Result<(), DomainError> {
        let policy = &tenant.settings.self_registration;
        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user self-registration is disabled for this tenant".into(),
            });
        }
        self.check_rate_limit(
            tenant.id,
            client_ip,
            policy.rate_limit_max_requests,
            policy.rate_limit_window_secs,
        )
        .await?;
        let email = EmailAddress::parse(raw_email)?;
        if let Some(user) = self.users.find_by_email(tenant.id, &email).await?
            && !user.email_verified
            && user.enabled
        {
            self.verifications
                .invalidate_for_user(tenant.id, user.id)
                .await?;
            self.issue_and_send_verification(tenant, user.id, &user.email, return_to)
                .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                Some(ActorRef::user(user.id)),
                AuditDetails::UserEmailVerificationResent { user_id: user.id },
            ));
        }
        Ok(())
    }

    async fn issue_and_send_verification(
        &self,
        tenant: &Tenant,
        user_id: UserId,
        email: &EmailAddress,
        return_to: Option<&str>,
    ) -> Result<(), DomainError> {
        let mut raw_bytes = [0u8; 32];
        if getrandom::fill(&mut raw_bytes).is_err() {
            let u1 = Uuid::new_v4();
            let u2 = Uuid::new_v4();
            raw_bytes[..16].copy_from_slice(u1.as_bytes());
            raw_bytes[16..].copy_from_slice(u2.as_bytes());
        }
        let raw_token = URL_SAFE_NO_PAD.encode(raw_bytes);
        let token_hash = hash_token(&raw_token);
        let ttl_secs = i64::try_from(
            tenant
                .settings
                .self_registration
                .verification_token_ttl_secs
                .max(60),
        )
        .unwrap_or(86_400);
        let now = Utc::now();

        let record = EmailVerificationToken {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id,
            email: email.clone(),
            token_hash,
            expires_at: now + ChronoDuration::seconds(ttl_secs),
            consumed_at: None,
            created_at: now,
        };
        self.verifications.save(&record).await?;

        let encoded_qs = {
            let mut qs = url::form_urlencoded::Serializer::new(String::new());
            qs.append_pair("token", &raw_token);
            if let Some(rt) = return_to
                && rt.starts_with('/')
                && !rt.starts_with("//")
            {
                qs.append_pair("return_to", rt);
            }
            qs.finish()
        };
        let verify_url = tenant
            .issuer
            .endpoint(&format!("/auth/verify-email?{encoded_qs}"));

        self.email_sender
            .send_verification_email(email, &tenant.display_name, &verify_url, &raw_token)
            .await
    }

    async fn check_rate_limit(
        &self,
        tenant_id: TenantId,
        client_ip: Option<IpAddr>,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<(), DomainError> {
        let ip_key = client_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".into());
        let window = window_secs.max(1);
        let allowed = self
            .challenge_store
            .check_rate_limit(tenant_id, &ip_key, max_requests, window)
            .await?;
        if !allowed {
            return Err(DomainError::RateLimited {
                retry_after_secs: window,
            });
        }
        Ok(())
    }

    fn check_ip_cidrs(
        client_ip: Option<IpAddr>,
        allowed_cidrs: &[String],
        blocked_cidrs: &[String],
    ) -> Result<(), DomainError> {
        if allowed_cidrs.is_empty() && blocked_cidrs.is_empty() {
            return Ok(());
        }
        let Some(ip) = client_ip else {
            if !allowed_cidrs.is_empty() {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "registration is not permitted from this IP address".into(),
                });
            }
            return Ok(());
        };

        for cidr in blocked_cidrs {
            if ip_matches_cidr(ip, cidr).map_err(DomainError::Validation)? {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "registration is not permitted from this IP address".into(),
                });
            }
        }

        if !allowed_cidrs.is_empty() {
            let mut matched = false;
            for cidr in allowed_cidrs {
                if ip_matches_cidr(ip, cidr).map_err(DomainError::Validation)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "registration is not permitted from this IP address".into(),
                });
            }
        }

        Ok(())
    }

    fn check_email_domain(
        email: &EmailAddress,
        allowed_domains: &[String],
        blocked_domains: &[String],
    ) -> Result<(), DomainError> {
        let domain = email
            .as_str()
            .split_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();

        if blocked_domains
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(&domain))
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email domain is not permitted for self-registration".into(),
            });
        }

        if !allowed_domains.is_empty()
            && !allowed_domains
                .iter()
                .any(|a| a.trim().eq_ignore_ascii_case(&domain))
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email domain is not permitted for self-registration".into(),
            });
        }

        Ok(())
    }

    async fn check_bot_detection(
        &self,
        tenant: &Tenant,
        input: &RegisterUserInput,
    ) -> Result<(), DomainError> {
        let bot = &tenant.settings.self_registration.bot_detection;
        if bot.honeypot_enabled
            && let Some(hp) = &input.honeypot
            && !hp.trim().is_empty()
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "registration rejected by bot protection".into(),
            });
        }

        if bot.block_suspicious_user_agents
            && let Some(ua) = &input.user_agent
        {
            let lower = ua.trim().to_ascii_lowercase();
            let suspicious = [
                "curl/",
                "python-requests",
                "scrapy",
                "wget/",
                "go-http-client",
            ];
            if lower.is_empty() || suspicious.iter().any(|s| lower.contains(s)) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "registration rejected by bot protection".into(),
                });
            }
        }

        if bot.min_submit_secs > 0 {
            let token = input
                .form_token
                .as_deref()
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "missing anti-bot form token".into(),
                })?;
            let payload = self.verify_token(token).ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid anti-bot form token".into(),
            })?;
            let mut parts = payload.split(':');
            let kind = parts.next();
            let tid = parts.next();
            let issued_at: i64 =
                parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid anti-bot form token".into(),
                    })?;
            let nonce =
                parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "invalid anti-bot form token".into(),
                    })?;
            if kind != Some("form") || tid != Some(tenant.id.as_uuid().to_string().as_str()) {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "invalid anti-bot form token".into(),
                });
            }
            let elapsed = Utc::now().timestamp() - issued_at;
            let min_secs = i64::try_from(bot.min_submit_secs).unwrap_or(2);
            if elapsed < min_secs || elapsed > MAX_FORM_TOKEN_AGE_SECS {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "registration submitted too quickly or form expired".into(),
                });
            }
            let form_nonce_key = format!("form:{nonce}");
            let ttl_secs = u64::try_from(MAX_FORM_TOKEN_AGE_SECS).unwrap_or(3_600);
            if !self
                .challenge_store
                .consume_challenge_nonce(tenant.id, &form_nonce_key, ttl_secs)
                .await?
            {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "anti-bot form token has already been used".into(),
                });
            }
        }

        Ok(())
    }

    async fn check_captcha(
        &self,
        tenant: &Tenant,
        input: &RegisterUserInput,
    ) -> Result<(), DomainError> {
        let cap = &tenant.settings.self_registration.captcha;
        if !cap.enabled {
            return Ok(());
        }

        let response = input
            .captcha_response
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::Validation("CAPTCHA verification is required".into()))?;

        if cap.provider == CaptchaProvider::Builtin {
            let token = input
                .captcha_token
                .as_deref()
                .ok_or_else(|| DomainError::Validation("missing CAPTCHA challenge token".into()))?;
            let payload = self
                .verify_token(token)
                .ok_or_else(|| DomainError::Validation("invalid CAPTCHA challenge token".into()))?;
            let mut parts = payload.split(':');
            let kind = parts.next();
            let tid = parts.next();
            let expected_ans = parts.next();
            let exp: i64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let nonce = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| DomainError::Validation("invalid CAPTCHA challenge token".into()))?;
            if kind != Some("cap")
                || tid != Some(tenant.id.as_uuid().to_string().as_str())
                || Utc::now().timestamp() > exp
            {
                return Err(DomainError::Validation(
                    "expired or invalid CAPTCHA challenge".into(),
                ));
            }
            let cap_nonce_key = format!("cap:{nonce}");
            let ttl_secs = u64::try_from(MAX_FORM_TOKEN_AGE_SECS).unwrap_or(3_600);
            if !self
                .challenge_store
                .consume_challenge_nonce(tenant.id, &cap_nonce_key, ttl_secs)
                .await?
            {
                return Err(DomainError::Validation(
                    "CAPTCHA challenge has already been used".into(),
                ));
            }
            if expected_ans != Some(response) {
                return Err(DomainError::Validation("incorrect CAPTCHA answer".into()));
            }
            return Ok(());
        }

        let ok = self.captcha.verify(cap, response, input.client_ip).await?;
        if !ok {
            return Err(DomainError::Validation(
                "CAPTCHA verification failed".into(),
            ));
        }
        Ok(())
    }

    fn build_and_validate_profile_attributes(
        input: &RegisterUserInput,
    ) -> Result<(String, serde_json::Map<String, serde_json::Value>), DomainError> {
        let given_name = input.given_name.trim();
        let family_name = input.family_name.trim();
        if given_name.is_empty() || family_name.is_empty() {
            return Err(DomainError::Validation(
                "OIDC profile claims given_name and family_name are required".into(),
            ));
        }

        let display_name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("{given_name} {family_name}"), str::to_owned);

        let mut attrs = serde_json::Map::new();
        let mut fields: BTreeMap<&str, Option<&str>> = BTreeMap::new();
        fields.insert("given_name", Some(given_name));
        fields.insert("family_name", Some(family_name));
        fields.insert("middle_name", input.middle_name.as_deref());
        fields.insert("nickname", input.nickname.as_deref());
        fields.insert("preferred_username", input.preferred_username.as_deref());
        fields.insert("profile", input.profile.as_deref());
        fields.insert("picture", input.picture.as_deref());
        fields.insert("website", input.website.as_deref());
        fields.insert("gender", input.gender.as_deref());
        fields.insert("birthdate", input.birthdate.as_deref());
        fields.insert("zoneinfo", input.zoneinfo.as_deref());
        fields.insert("locale", input.locale.as_deref());

        for key in OIDC_PROFILE_ATTRIBUTE_KEYS {
            if let Some(Some(raw)) = fields.get(key) {
                let val = raw.trim();
                if val.is_empty() {
                    continue;
                }
                if matches!(*key, "profile" | "picture" | "website") {
                    let parsed = url::Url::parse(val).map_err(|_| {
                        DomainError::Validation(format!("invalid URL for profile claim '{key}'"))
                    })?;
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return Err(DomainError::Validation(format!(
                            "profile claim '{key}' must use http or https"
                        )));
                    }
                }
                attrs.insert((*key).to_owned(), serde_json::Value::String(val.to_owned()));
            }
        }

        Ok((display_name, attrs))
    }

    fn sign_token(&self, payload: &str) -> String {
        let mut mac = match HmacSha256::new_from_slice(&self.hmac_secret) {
            Ok(m) => m,
            Err(_) => return String::new(),
        };
        mac.update(payload.as_bytes());
        let tag = mac.finalize().into_bytes();
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(tag);
        format!("{payload_b64}.{sig_b64}")
    }

    fn verify_token(&self, token: &str) -> Option<String> {
        let (payload_b64, sig_b64) = token.split_once('.')?;
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.hmac_secret).ok()?;
        mac.update(&payload_bytes);
        mac.verify_slice(&sig_bytes).ok()?;
        String::from_utf8(payload_bytes).ok()
    }
}

fn hash_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use rciam_domain::models::tenant::{CaptchaPolicy, TenantSettings};
    use rciam_domain::models::user::Group;
    use rciam_domain::values::ids::GroupId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    #[derive(Default)]
    struct MemUsers(Mutex<Vec<User>>);
    #[async_trait]
    impl UserRepository for MemUsers {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && u.id == id)
                .cloned())
        }
        async fn find_by_email(
            &self,
            tenant_id: TenantId,
            email: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == tenant_id && &u.email == email)
                .cloned())
        }
        async fn list_for_tenant(&self, _: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(&self, user: &User) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(user.clone());
            Ok(())
        }
        async fn update_user(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_password(
            &self,
            _: TenantId,
            _: UserId,
            _: SecretString,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn mark_email_verified(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            for u in self.0.lock().unwrap().iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.email_verified = true;
                }
            }
            Ok(())
        }
        async fn list_groups_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<Group>, DomainError> {
            Ok(vec![])
        }
        async fn list_groups_for_users(
            &self,
            _: TenantId,
            _: &[UserId],
        ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
            Ok(HashMap::new())
        }
        async fn upsert_group(&self, _: &Group) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_groups(&self, _: TenantId) -> Result<Vec<Group>, DomainError> {
            Ok(vec![])
        }
        async fn count_group_members(
            &self,
            _: TenantId,
        ) -> Result<HashMap<GroupId, usize>, DomainError> {
            Ok(HashMap::new())
        }
        async fn set_user_groups(
            &self,
            _: TenantId,
            _: UserId,
            _: &[GroupId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn set_group_members(
            &self,
            _: TenantId,
            _: GroupId,
            _: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemVerifications(Mutex<Vec<EmailVerificationToken>>);
    #[async_trait]
    impl EmailVerificationRepository for MemVerifications {
        async fn save(&self, record: &EmailVerificationToken) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(record.clone());
            Ok(())
        }
        async fn consume(
            &self,
            tenant_id: TenantId,
            token_hash: &str,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<EmailVerificationToken>, DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(pos) = guard.iter().position(|r| {
                r.tenant_id == tenant_id
                    && r.token_hash == token_hash
                    && r.consumed_at.is_none()
                    && r.expires_at > now
            }) {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
        async fn invalidate_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            self.0
                .lock()
                .unwrap()
                .retain(|r| !(r.tenant_id == tenant_id && r.user_id == user_id));
            Ok(())
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(secret.clone())
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    struct StubEmail;
    #[async_trait]
    impl EmailSender for StubEmail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubCaptcha;
    #[async_trait]
    impl CaptchaVerifier for StubCaptcha {
        async fn verify(
            &self,
            _: &CaptchaPolicy,
            _: &str,
            _: Option<IpAddr>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn verify_email_rejects_when_user_email_changed_since_token_issuance() {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let user_id = UserId::new();
        let users = Arc::new(MemUsers(Mutex::new(vec![User {
            id: user_id,
            tenant_id: tenant.id,
            email: EmailAddress::parse("new@acme.com").unwrap(),
            email_verified: false,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: None,
            attributes: serde_json::Map::new(),
            tags: TagMap::default(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }])));
        let verifications = Arc::new(MemVerifications::default());
        let raw_token = "verify-token-1";
        verifications
            .save(&EmailVerificationToken {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id,
                email: EmailAddress::parse("old@acme.com").unwrap(),
                token_hash: hash_token(raw_token),
                expires_at: now + ChronoDuration::hours(1),
                consumed_at: None,
                created_at: now,
            })
            .await
            .unwrap();

        let svc = RegistrationService::new(
            users.clone(),
            verifications,
            Arc::new(StubHasher),
            Arc::new(StubEmail),
            Arc::new(StubCaptcha),
        );
        let err = svc.verify_email(&tenant, raw_token).await.unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            !users
                .find_by_id(tenant.id, user_id)
                .await
                .unwrap()
                .unwrap()
                .email_verified
        );
    }

    #[tokio::test]
    async fn verify_email_succeeds_when_user_email_matches_token_case_insensitively() {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };
        let user_id = UserId::new();
        let users = Arc::new(MemUsers(Mutex::new(vec![User {
            id: user_id,
            tenant_id: tenant.id,
            email: EmailAddress::parse("Alice@Acme.com").unwrap(),
            email_verified: false,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: None,
            password_hash: None,
            attributes: serde_json::Map::new(),
            tags: TagMap::default(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }])));
        let verifications = Arc::new(MemVerifications::default());
        let raw_token = "verify-token-2";
        verifications
            .save(&EmailVerificationToken {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id,
                email: EmailAddress::parse("alice@acme.com").unwrap(),
                token_hash: hash_token(raw_token),
                expires_at: now + ChronoDuration::hours(1),
                consumed_at: None,
                created_at: now,
            })
            .await
            .unwrap();

        let svc = RegistrationService::new(
            users.clone(),
            verifications,
            Arc::new(StubHasher),
            Arc::new(StubEmail),
            Arc::new(StubCaptcha),
        );
        let verified = svc.verify_email(&tenant, raw_token).await.unwrap();
        assert_eq!(verified.as_str(), "alice@acme.com");
        assert!(
            users
                .find_by_id(tenant.id, user_id)
                .await
                .unwrap()
                .unwrap()
                .email_verified
        );
    }

    fn make_self_reg_tenant(min_submit_secs: u64, captcha_enabled: bool) -> Tenant {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.self_registration.enabled = true;
        settings.self_registration.bot_detection.min_submit_secs = min_submit_secs;
        settings.self_registration.captcha.enabled = captcha_enabled;
        settings.self_registration.captcha.provider = CaptchaProvider::Builtin;
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse("https://auth.acme.com/t/acme").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        }
    }

    fn solve_builtin_captcha(question: &str) -> String {
        let expr = question
            .strip_prefix("What is ")
            .and_then(|s| s.strip_suffix('?'))
            .unwrap();
        let (a, b) = expr.split_once(" + ").unwrap();
        let sum = a.parse::<u32>().unwrap() + b.parse::<u32>().unwrap();
        sum.to_string()
    }

    fn sample_register_input(
        email: &str,
        form_token: Option<String>,
        captcha_token: Option<String>,
        captcha_response: Option<String>,
    ) -> RegisterUserInput {
        RegisterUserInput {
            email: email.into(),
            password: SecretString::from("StrongPass123!".to_owned()),
            password_confirm: Some("StrongPass123!".into()),
            name: None,
            given_name: "Alice".into(),
            family_name: "Smith".into(),
            middle_name: None,
            nickname: None,
            preferred_username: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zoneinfo: None,
            locale: None,
            client_ip: Some("203.0.113.10".parse().unwrap()),
            user_agent: Some("Mozilla/5.0".into()),
            honeypot: None,
            form_token,
            captcha_response,
            captcha_token,
            return_to: None,
        }
    }

    #[tokio::test]
    async fn captcha_and_form_tokens_are_single_use_and_shared_across_replicas() {
        let tenant = make_self_reg_tenant(1, true);
        let shared_store = Arc::new(InMemoryRegistrationChallengeStore::default());
        let users = Arc::new(MemUsers::default());
        let verifications = Arc::new(MemVerifications::default());

        let replica_a = RegistrationService::new(
            users.clone(),
            verifications.clone(),
            Arc::new(StubHasher),
            Arc::new(StubEmail),
            Arc::new(StubCaptcha),
        )
        .with_hmac_secret(Some("cluster-secret"))
        .with_challenge_store(shared_store.clone());

        let replica_b = RegistrationService::new(
            users.clone(),
            verifications,
            Arc::new(StubHasher),
            Arc::new(StubEmail),
            Arc::new(StubCaptcha),
        )
        .with_hmac_secret(Some("cluster-secret"))
        .with_challenge_store(shared_store);

        // Issue challenge on replica A, with timestamp backdated by 5s so min_submit_secs=1 passes immediately.
        let challenge = replica_a.issue_form_challenge(&tenant);
        let old_ts = Utc::now().timestamp() - 5;
        let form_token = replica_a.sign_token(&format!(
            "form:{}:{old_ts}:{}",
            tenant.id.as_uuid(),
            Uuid::new_v4().simple()
        ));
        let captcha_answer = solve_builtin_captcha(challenge.captcha_question.as_deref().unwrap());

        // First submission succeeds on replica B using challenge issued by replica A.
        let first = replica_b
            .register(
                &tenant,
                sample_register_input(
                    "alice1@acme.com",
                    Some(form_token.clone()),
                    challenge.captcha_token.clone(),
                    Some(captcha_answer.clone()),
                ),
            )
            .await
            .unwrap();
        assert_eq!(first, RegisterOutcome::PendingVerification);

        // Replaying the same form_token is rejected.
        let fresh_challenge = replica_a.issue_form_challenge(&tenant);
        let fresh_answer =
            solve_builtin_captcha(fresh_challenge.captcha_question.as_deref().unwrap());
        let err = replica_a
            .register(
                &tenant,
                sample_register_input(
                    "alice2@acme.com",
                    Some(form_token),
                    fresh_challenge.captcha_token,
                    Some(fresh_answer),
                ),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));

        // Replaying the same solved CAPTCHA token with a fresh form token is rejected.
        let fresh_form = replica_a.sign_token(&format!(
            "form:{}:{old_ts}:{}",
            tenant.id.as_uuid(),
            Uuid::new_v4().simple()
        ));
        let err = replica_b
            .register(
                &tenant,
                sample_register_input(
                    "alice3@acme.com",
                    Some(fresh_form),
                    challenge.captcha_token,
                    Some(captcha_answer),
                ),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }
}
