use std::sync::Arc;

use chrono::{Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, LoginMethod, MfaFactor, TenantRef,
};
use rciam_domain::models::mfa::{
    EmailOtpChallenge, MfaMethod, MfaPendingSession, PasskeyCredential, TotpEnrollment,
    WebAuthnCeremonyState,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::{SessionPolicy, Tenant};
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::{
    NoopPasswordBreachChecker, PasswordBreachChecker, SecretHasher, TokenSigner,
};
use rciam_domain::ports::mfa::{EmailSender, PasskeyProvider, TotpProvider};
use rciam_domain::ports::repositories::{
    ClientRepository, MfaRepository, PasskeyRepository, SessionRepository, TenantRepository,
    UserRepository,
};
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};

/// Result of primary credential verification.
#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(Session),
    MfaRequired(MfaPendingSession),
}

/// Orchestrates MFA (TOTP & Email OTP), self-service password change, and Passkey ceremonies.
#[derive(Clone)]
pub struct MfaService {
    users: Arc<dyn UserRepository>,
    tenants: Option<Arc<dyn TenantRepository>>,
    clients: Option<Arc<dyn ClientRepository>>,
    federation: Option<Arc<dyn rciam_domain::ports::repositories::FederationRepository>>,
    sessions: Arc<dyn SessionRepository>,
    mfa_repo: Arc<dyn MfaRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    totp: Arc<dyn TotpProvider>,
    email_sender: Arc<dyn EmailSender>,
    passkeys: Arc<dyn PasskeyProvider>,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    breach_checker: Arc<dyn PasswordBreachChecker>,
}

impl MfaService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        mfa_repo: Arc<dyn MfaRepository>,
        passkey_repo: Arc<dyn PasskeyRepository>,
        totp: Arc<dyn TotpProvider>,
        email_sender: Arc<dyn EmailSender>,
        passkeys: Arc<dyn PasskeyProvider>,
        signer: Arc<dyn TokenSigner>,
        hasher: Arc<dyn SecretHasher>,
    ) -> Self {
        Self {
            users,
            tenants: None,
            clients: None,
            federation: None,
            sessions,
            mfa_repo,
            passkey_repo,
            totp,
            email_sender,
            passkeys,
            signer,
            hasher,
            audit: Arc::new(NoopAuditPublisher),
            pii_hasher: Arc::new(HmacPiiHasher::ephemeral()),
            breach_checker: Arc::new(NoopPasswordBreachChecker),
        }
    }

    #[must_use]
    pub fn with_breach_checker(mut self, checker: Arc<dyn PasswordBreachChecker>) -> Self {
        self.breach_checker = checker;
        self
    }

    #[must_use]
    pub fn with_tenants(mut self, tenants: Arc<dyn TenantRepository>) -> Self {
        self.tenants = Some(tenants);
        self
    }

    #[must_use]
    pub fn with_clients(mut self, clients: Arc<dyn ClientRepository>) -> Self {
        self.clients = Some(clients);
        self
    }

    #[must_use]
    pub fn with_federation(
        mut self,
        federation: Arc<dyn rciam_domain::ports::repositories::FederationRepository>,
    ) -> Self {
        self.federation = Some(federation);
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

    #[must_use]
    pub fn sessions_repo(&self) -> &dyn SessionRepository {
        self.sessions.as_ref()
    }

    /// Verifies email/password and either issues a session or an `MfaPendingSession` if TOTP is enrolled.
    pub async fn login_with_mfa_check(
        &self,
        tenant: &Tenant,
        email: &EmailAddress,
        password: &SecretString,
    ) -> Result<LoginOutcome, DomainError> {
        self.login_with_mfa_check_and_tags(
            tenant,
            email,
            password,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    /// Verifies email/password and enforces that the user bears all `required_tags`.
    pub async fn login_with_mfa_check_and_tags(
        &self,
        tenant: &Tenant,
        email: &EmailAddress,
        password: &SecretString,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<LoginOutcome, DomainError> {
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let Some(user) = self.users.find_by_email(tenant.id, email).await? else {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                None,
                AuditDetails::LoginFailure {
                    user_id: None,
                    principal_hash: Some(self.pii_hasher.hash_principal(email.as_str())),
                    reason_code: "user_not_found".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        };

        if !user.enabled {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "account_disabled".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }

        let filtered_tags = crate::filter_to_defined_tags(
            tenant.id,
            self.users.as_ref(),
            self.federation.as_deref(),
            required_tags,
        )
        .await?;
        if !rciam_domain::models::tags_match_required(&user.tags, &filtered_tags) {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "missing_required_tags".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user does not match required authorization tags".into(),
            });
        }

        let Some(stored_hash) = user.password_hash.as_ref() else {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "password_login_disabled".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "password login not enabled for user".into(),
            });
        };

        crate::threat_protection::enforce_not_locked(
            tenant,
            &user,
            self.audit.as_ref(),
            self.hasher.as_ref(),
            password,
            Some(stored_hash),
            "invalid email or password",
        )
        .await?;

        if !self.hasher.verify_secret(password, stored_hash).await? {
            let _ = crate::threat_protection::record_failed_password_attempt(
                tenant,
                user.id,
                self.users.as_ref(),
                self.audit.as_ref(),
            )
            .await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "invalid_credentials".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        }

        crate::threat_protection::clear_failed_password_attempts(
            tenant,
            user.id,
            self.users.as_ref(),
        )
        .await?;

        if !user.email_verified {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user.id),
                    principal_hash: None,
                    reason_code: "email_not_verified".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before signing in".into(),
            });
        }

        let now = Utc::now();
        if let Some(totp) = self.mfa_repo.find_totp_for_user(tenant.id, user.id).await?
            && totp.verified
        {
            let pending = MfaPendingSession {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: user.id,
                methods: vec![MfaMethod::Totp, MfaMethod::EmailOtp],
                expires_at: now + Duration::minutes(5),
                created_at: now,
            };
            self.mfa_repo.save_pending_mfa(&pending).await?;
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Success,
                tenant_ref,
                Some(ActorRef::user(user.id)),
                AuditDetails::LoginSuccess {
                    user_id: user.id,
                    method: LoginMethod::Password,
                    mfa_required: true,
                },
            ));
            return Ok(LoginOutcome::MfaRequired(pending));
        }

        let session = crate::session::new_session(tenant, user.id, vec!["pwd".into()]);
        self.sessions.create(&session).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(user.id)),
            AuditDetails::LoginSuccess {
                user_id: user.id,
                method: LoginMethod::Password,
                mfa_required: false,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::SessionCreated {
                session_id: session.id,
                user_id: user.id,
                ttl_secs: tenant.settings.session_policy.max_ttl_secs,
            },
        ));
        Ok(LoginOutcome::Authenticated(session))
    }

    /// Self-service password change for an authenticated user.
    ///
    /// When a `TenantRepository` is wired via [`MfaService::with_tenants`], enforces the
    /// tenant's `session_policy` (including `inactivity_timeout_secs`) and `password_policy`.
    pub async fn change_password(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        current_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        if let Some(tenants) = &self.tenants {
            let tenant = tenants
                .find_by_id(tenant_id)
                .await?
                .ok_or(DomainError::TenantNotFound)?;
            return self
                .change_password_for_tenant(&tenant, session_id, current_password, new_password)
                .await;
        }

        let session = self
            .sessions
            .touch_if_active(tenant_id, session_id, Utc::now(), &SessionPolicy::default())
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        if new_password.expose_secret().len() < 8 {
            return Err(DomainError::Validation(
                "new password must be at least 8 characters".into(),
            ));
        }

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local password management is not available for federated users".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant_id, local_user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        if let Some(stored) = &user.password_hash
            && !self.hasher.verify_secret(current_password, stored).await?
        {
            return Err(DomainError::Validation(
                "current password is incorrect".into(),
            ));
        }

        let new_hash = self.hasher.hash_secret(new_password).await?;
        self.users
            .update_password(tenant_id, user.id, new_hash)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::user(user.id)),
            AuditDetails::UserPasswordChanged { user_id: user.id },
        ));
        Ok(())
    }

    /// Self-service password change enforcing `tenant.settings.session_policy` and
    /// `tenant.settings.password_policy`.
    pub async fn change_password_for_tenant(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        current_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        let session = self
            .sessions
            .touch_if_active(
                tenant.id,
                session_id,
                Utc::now(),
                &tenant.settings.session_policy,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local password management is not available for federated users".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant.id, local_user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        if let Some(stored) = &user.password_hash
            && !self.hasher.verify_secret(current_password, stored).await?
        {
            return Err(DomainError::Validation(
                "current password is incorrect".into(),
            ));
        }

        let violations = tenant
            .settings
            .password_policy
            .check_password(new_password.expose_secret(), Some(user.email.as_str()));
        if !violations.is_empty() {
            return Err(DomainError::Validation(violations.join("; ")));
        }

        crate::threat_protection::enforce_breached_password_policy(
            tenant,
            new_password,
            self.breach_checker.as_ref(),
            self.audit.as_ref(),
            Some(self.pii_hasher.as_ref()),
            Some(user.id),
            Some(user.email.as_str()),
            "password_change",
        )
        .await?;

        let new_hash = self.hasher.hash_secret(new_password).await?;
        self.users
            .update_password(tenant.id, user.id, new_hash)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::UserPasswordChanged { user_id: user.id },
        ));
        Ok(())
    }

    /// Validates and refreshes the session for the tenant, returning `AccessDenied` if inactive.
    pub async fn require_active_session(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<Session, DomainError> {
        self.sessions
            .touch_if_active(
                tenant.id,
                session_id,
                Utc::now(),
                &tenant.settings.session_policy,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })
    }

    /// Returns whether the active session's local user has a verified TOTP enrollment.
    pub async fn is_totp_enrolled(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<bool, DomainError> {
        let session = self.require_active_session(tenant, session_id).await?;

        let Some(local_user_id) = session.user_id else {
            return Ok(false);
        };
        let enrollment = self
            .mfa_repo
            .find_totp_for_user(tenant.id, local_user_id)
            .await?;
        Ok(enrollment.is_some_and(|e| e.verified))
    }

    /// Starts TOTP enrollment for the active session's user.
    pub async fn start_totp_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<(SecretString, String), DomainError> {
        let session = self
            .sessions
            .touch_if_active(
                tenant.id,
                session_id,
                Utc::now(),
                &tenant.settings.session_policy,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local MFA enrollment is not available for federated users".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant.id, local_user_id)
            .await?
            .ok_or(DomainError::TenantNotFound)?;

        let (secret, uri) = self
            .totp
            .generate_secret(&tenant.display_name, user.email.as_str())
            .await?;

        let enrollment = TotpEnrollment {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: user.id,
            secret_base32: secret.clone(),
            verified: false,
            last_used_step: None,
            created_at: Utc::now(),
        };
        self.mfa_repo.save_totp(&enrollment).await?;
        Ok((secret, uri))
    }

    /// Confirms TOTP enrollment by verifying the first 6-digit code.
    pub async fn confirm_totp_enrollment(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        code: &str,
    ) -> Result<(), DomainError> {
        let session_policy = if let Some(tenants) = &self.tenants {
            tenants
                .find_by_id(tenant_id)
                .await?
                .ok_or(DomainError::TenantNotFound)?
                .settings
                .session_policy
        } else {
            SessionPolicy::default()
        };
        self.confirm_totp_enrollment_with_policy(tenant_id, &session_policy, session_id, code)
            .await
    }

    /// Confirms TOTP enrollment enforcing `tenant.settings.session_policy`.
    pub async fn confirm_totp_enrollment_for_tenant(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        code: &str,
    ) -> Result<(), DomainError> {
        self.confirm_totp_enrollment_with_policy(
            tenant.id,
            &tenant.settings.session_policy,
            session_id,
            code,
        )
        .await
    }

    async fn confirm_totp_enrollment_with_policy(
        &self,
        tenant_id: TenantId,
        session_policy: &SessionPolicy,
        session_id: SessionId,
        code: &str,
    ) -> Result<(), DomainError> {
        let session = self
            .sessions
            .touch_if_active(tenant_id, session_id, Utc::now(), session_policy)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local TOTP enrollment is not available for federated users".into(),
        })?;
        let enrollment = self
            .mfa_repo
            .find_totp_for_user(tenant_id, local_user_id)
            .await?
            .ok_or_else(|| DomainError::Validation("no pending TOTP enrollment".into()))?;

        let last_used_step = self
            .mfa_repo
            .get_totp_last_used_step(tenant_id, local_user_id)
            .await?
            .or(enrollment.last_used_step);
        let matched_step = self
            .totp
            .verify_code_at_step(&enrollment.secret_base32, code, last_used_step)
            .await?;
        let valid = match matched_step {
            Some(step) => {
                self.mfa_repo
                    .record_totp_step(tenant_id, local_user_id, step)
                    .await?
            }
            None => false,
        };
        if !valid {
            return Err(DomainError::Validation(
                "invalid TOTP verification code".into(),
            ));
        }

        self.mfa_repo
            .mark_totp_verified(tenant_id, enrollment.id)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::user(local_user_id)),
            AuditDetails::MfaEnrolled {
                user_id: local_user_id,
                factor: MfaFactor::Totp,
            },
        ));
        Ok(())
    }

    /// Generates and sends a 6-digit Email OTP challenge.
    pub async fn send_email_otp(
        &self,
        tenant: &Tenant,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        if !tenant.settings.authenticators.email_otp.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email OTP sign-in is disabled for this tenant".into(),
            });
        }
        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        let numeric = u32::from_le_bytes({
            let bytes = Uuid::new_v4().into_bytes();
            [bytes[0], bytes[1], bytes[2], bytes[3]]
        }) % 1_000_000;
        let code = format!("{numeric:06}");
        let code_hash = self.signer.sha256_hex(&code);
        let now = Utc::now();

        let challenge = EmailOtpChallenge {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: user.id,
            purpose: rciam_domain::models::mfa::EmailOtpPurpose::LoginOtp,
            destination_email: Some(user.email.as_str().to_ascii_lowercase()),
            login_tx_id: None,
            code_hash,
            attempt_count: 0,
            max_attempts: tenant
                .settings
                .authenticators
                .email_otp
                .max_attempts_per_code,
            invalidated_at: None,
            expires_at: now + Duration::minutes(5),
            consumed_at: None,
            created_at: now,
        };
        self.mfa_repo.save_email_otp(&challenge).await?;
        self.email_sender
            .send_otp(&user.email, &tenant.display_name, &code)
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaChallengeSent {
                user_id: user.id,
                factor: MfaFactor::EmailOtp,
            },
        ));
        Ok(())
    }

    /// Verifies a pending MFA challenge (TOTP or Email OTP) and creates an authenticated session.
    pub async fn complete_mfa_challenge(
        &self,
        tenant: &Tenant,
        pending_id: Uuid,
        method: MfaMethod,
        code: &str,
    ) -> Result<Session, DomainError> {
        let tenant_id = tenant.id;
        let pending = self
            .mfa_repo
            .consume_pending_mfa(tenant_id, pending_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "MFA challenge expired or invalid".into(),
            })?;

        let valid = match method {
            MfaMethod::Totp => {
                let totp = self
                    .mfa_repo
                    .find_totp_for_user(tenant_id, pending.user_id)
                    .await?
                    .filter(|t| t.verified)
                    .ok_or_else(|| DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "TOTP not enrolled".into(),
                    })?;
                let last_used_step = self
                    .mfa_repo
                    .get_totp_last_used_step(tenant_id, pending.user_id)
                    .await?
                    .or(totp.last_used_step);
                let matched_step = self
                    .totp
                    .verify_code_at_step(&totp.secret_base32, code, last_used_step)
                    .await?;
                match matched_step {
                    Some(step) => {
                        self.mfa_repo
                            .record_totp_step(tenant_id, pending.user_id, step)
                            .await?
                    }
                    None => false,
                }
            }
            MfaMethod::EmailOtp => {
                if !tenant.settings.authenticators.email_otp.enabled {
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::AccessDenied,
                        description: "email OTP sign-in is disabled for this tenant".into(),
                    });
                }
                let code_hash = self.signer.sha256_hex(code.trim());
                self.mfa_repo
                    .consume_email_otp(tenant_id, pending.user_id, &code_hash)
                    .await?
                    .is_some()
            }
            MfaMethod::RecoveryCode => false,
        };

        let factor = match method {
            MfaMethod::Totp => MfaFactor::Totp,
            MfaMethod::EmailOtp => MfaFactor::EmailOtp,
            MfaMethod::RecoveryCode => MfaFactor::RecoveryCode,
        };
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));

        if !valid {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref,
                Some(ActorRef::user(pending.user_id)),
                AuditDetails::MfaChallengeFailure {
                    user_id: pending.user_id,
                    factor,
                    reason_code: "invalid_code".into(),
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid MFA code".into(),
            });
        }

        let pending_user = self
            .users
            .find_by_id(tenant_id, pending.user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;
        if !pending_user.enabled {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(pending.user_id)),
                AuditDetails::LoginFailure {
                    user_id: Some(pending.user_id),
                    principal_hash: None,
                    reason_code: "account_disabled".into(),
                    method: LoginMethod::Password,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }

        let (amr, acr, factor_key) = match method {
            MfaMethod::Totp => (
                vec!["pwd".into(), "otp".into(), "mfa".into()],
                Some("urn:rciam:aal2".into()),
                Some("aal2"),
            ),
            MfaMethod::EmailOtp => (
                vec!["pwd".into(), "otp_email".into()],
                Some("urn:rciam:aal1".into()),
                None,
            ),
            MfaMethod::RecoveryCode => (vec!["pwd".into(), "mfa".into()], None, None),
        };
        let mut session = crate::session::new_session(tenant, pending.user_id, amr);
        session.acr = acr;
        if let Some(key) = factor_key {
            session.factor_auth_times.insert(key.into(), Utc::now());
        }
        self.sessions.create(&session).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(pending.user_id)),
            AuditDetails::MfaChallengeSuccess {
                user_id: pending.user_id,
                factor,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(pending.user_id)),
            AuditDetails::SessionCreated {
                session_id: session.id,
                user_id: pending.user_id,
                ttl_secs: tenant.settings.session_policy.max_ttl_secs,
            },
        ));
        Ok(session)
    }

    /// Starts WebAuthn passkey registration for the active session's user.
    pub async fn start_passkey_registration(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        rp_id: &str,
        rp_origin: &str,
    ) -> Result<(Uuid, serde_json::Value), DomainError> {
        let session = self
            .sessions
            .touch_if_active(
                tenant.id,
                session_id,
                Utc::now(),
                &tenant.settings.session_policy,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local MFA enrollment is not available for federated users".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant.id, local_user_id)
            .await?
            .ok_or(DomainError::TenantNotFound)?;

        let existing = self
            .passkey_repo
            .list_passkeys_for_user(tenant.id, user.id)
            .await?;
        let exclude = existing.into_iter().map(|p| p.passkey_json).collect();

        let (challenge, state_json) = self
            .passkeys
            .start_registration(rp_id, rp_origin, user.id, user.email.as_str(), exclude)
            .await?;

        let now = Utc::now();
        let ceremony_id = Uuid::new_v4();
        self.passkey_repo
            .save_ceremony(&WebAuthnCeremonyState {
                id: ceremony_id,
                tenant_id: tenant.id,
                user_id: Some(user.id),
                kind: "reg".into(),
                state_json,
                expires_at: now + Duration::minutes(5),
                created_at: now,
            })
            .await?;

        Ok((ceremony_id, challenge))
    }

    /// Finishes WebAuthn passkey registration and stores the credential.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_passkey_registration(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        ceremony_id: Uuid,
        rp_id: &str,
        rp_origin: &str,
        label: String,
        response: serde_json::Value,
    ) -> Result<(), DomainError> {
        let session_policy = if let Some(tenants) = &self.tenants {
            tenants
                .find_by_id(tenant_id)
                .await?
                .ok_or(DomainError::TenantNotFound)?
                .settings
                .session_policy
        } else {
            SessionPolicy::default()
        };
        self.finish_passkey_registration_with_policy(
            tenant_id,
            &session_policy,
            session_id,
            ceremony_id,
            rp_id,
            rp_origin,
            label,
            response,
        )
        .await
    }

    /// Finishes WebAuthn passkey registration enforcing `tenant.settings.session_policy`.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_passkey_registration_for_tenant(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        ceremony_id: Uuid,
        rp_id: &str,
        rp_origin: &str,
        label: String,
        response: serde_json::Value,
    ) -> Result<(), DomainError> {
        self.finish_passkey_registration_with_policy(
            tenant.id,
            &tenant.settings.session_policy,
            session_id,
            ceremony_id,
            rp_id,
            rp_origin,
            label,
            response,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_passkey_registration_with_policy(
        &self,
        tenant_id: TenantId,
        session_policy: &SessionPolicy,
        session_id: SessionId,
        ceremony_id: Uuid,
        rp_id: &str,
        rp_origin: &str,
        label: String,
        response: serde_json::Value,
    ) -> Result<(), DomainError> {
        let session = self
            .sessions
            .touch_if_active(tenant_id, session_id, Utc::now(), session_policy)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active session required".into(),
            })?;

        let local_user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local passkey enrollment is not available for federated users".into(),
        })?;
        let ceremony = self
            .passkey_repo
            .consume_ceremony(tenant_id, ceremony_id, "reg")
            .await?
            .ok_or_else(|| DomainError::Validation("passkey ceremony expired or invalid".into()))?;

        if ceremony.user_id != Some(local_user_id) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey ceremony user mismatch".into(),
            });
        }

        let (credential_id, passkey_json) = self
            .passkeys
            .finish_registration(rp_id, rp_origin, response, ceremony.state_json)
            .await?;

        self.passkey_repo
            .save_passkey(&PasskeyCredential {
                id: Uuid::new_v4(),
                tenant_id,
                user_id: local_user_id,
                credential_id,
                label,
                passkey_json,
                created_at: Utc::now(),
            })
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::user(local_user_id)),
            AuditDetails::MfaEnrolled {
                user_id: local_user_id,
                factor: MfaFactor::Passkey,
            },
        ));
        Ok(())
    }

    /// Starts passwordless WebAuthn passkey authentication for a user by email.
    pub async fn start_passkey_login(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
        rp_id: &str,
        rp_origin: &str,
    ) -> Result<(Uuid, serde_json::Value), DomainError> {
        self.start_passkey_login_for_client(tenant_id, email, None, rp_id, rp_origin)
            .await
    }

    /// Starts passwordless WebAuthn passkey authentication for a user by email,
    /// enforcing optional per-client user/group assignment restrictions when `client_id`
    /// is provided so unassigned users receive the same error as unknown users.
    pub async fn start_passkey_login_for_client(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
        client_id: Option<&ClientId>,
        rp_id: &str,
        rp_origin: &str,
    ) -> Result<(Uuid, serde_json::Value), DomainError> {
        let user = self
            .users
            .find_by_email(tenant_id, email)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;

        if !user.enabled || !user.email_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            });
        }

        if let (Some(cid), Some(clients)) = (client_id, self.clients.as_ref())
            && !crate::session::is_user_assigned_to_client(
                clients.as_ref(),
                self.users.as_ref(),
                tenant_id,
                cid,
                Some(user.id),
            )
            .await?
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            });
        }

        let creds = self
            .passkey_repo
            .list_passkeys_for_user(tenant_id, user.id)
            .await?;
        if creds.is_empty() {
            return Err(DomainError::Validation(
                "no passkeys registered for user".into(),
            ));
        }

        let passkeys = creds.into_iter().map(|c| c.passkey_json).collect();
        let (challenge, state_json) = self
            .passkeys
            .start_authentication(rp_id, rp_origin, passkeys)
            .await?;

        let now = Utc::now();
        let ceremony_id = Uuid::new_v4();
        self.passkey_repo
            .save_ceremony(&WebAuthnCeremonyState {
                id: ceremony_id,
                tenant_id,
                user_id: Some(user.id),
                kind: "auth".into(),
                state_json,
                expires_at: now + Duration::minutes(5),
                created_at: now,
            })
            .await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaChallengeSent {
                user_id: user.id,
                factor: MfaFactor::Passkey,
            },
        ));

        Ok((ceremony_id, challenge))
    }

    /// Completes WebAuthn passkey login and issues a session (`amr: ["hwk"]`).
    pub async fn finish_passkey_login(
        &self,
        tenant: &Tenant,
        ceremony_id: Uuid,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
    ) -> Result<Session, DomainError> {
        let tenant_id = tenant.id;
        let ceremony = self
            .passkey_repo
            .consume_ceremony(tenant_id, ceremony_id, "auth")
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey ceremony expired or invalid".into(),
            })?;

        let user_id = ceremony.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "missing user in passkey ceremony".into(),
        })?;

        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));
        let stored_passkeys = self
            .passkey_repo
            .list_passkeys_for_user(tenant_id, user_id)
            .await?;
        let passkey_values = stored_passkeys
            .into_iter()
            .map(|p| p.passkey_json)
            .collect();
        let updated = match self
            .passkeys
            .finish_authentication_with_update(
                rp_id,
                rp_origin,
                response,
                ceremony.state_json,
                passkey_values,
            )
            .await
        {
            Ok(updated) => updated,
            Err(err) => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    tenant_ref.clone(),
                    Some(ActorRef::user(user_id)),
                    AuditDetails::MfaChallengeFailure {
                        user_id,
                        factor: MfaFactor::Passkey,
                        reason_code: "invalid_assertion".into(),
                    },
                ));
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    tenant_ref,
                    Some(ActorRef::user(user_id)),
                    AuditDetails::LoginFailure {
                        user_id: Some(user_id),
                        principal_hash: None,
                        reason_code: "passkey_failed".into(),
                        method: LoginMethod::Passkey,
                    },
                ));
                return Err(err);
            }
        };
        if let Some((cred_id, updated_json)) = updated {
            self.passkey_repo
                .update_passkey_credential(tenant_id, user_id, &cred_id, updated_json)
                .await?;
        }

        let user = self
            .users
            .find_by_id(tenant_id, user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;
        if !user.enabled {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user_id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user_id),
                    principal_hash: None,
                    reason_code: "account_disabled".into(),
                    method: LoginMethod::Passkey,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        if !user.email_verified {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(user_id)),
                AuditDetails::LoginFailure {
                    user_id: Some(user_id),
                    principal_hash: None,
                    reason_code: "email_not_verified".into(),
                    method: LoginMethod::Passkey,
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "email address must be verified before signing in".into(),
            });
        }

        let session = crate::session::new_session(tenant, user_id, vec!["hwk".into()]);
        self.sessions.create(&session).await?;
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(user_id)),
            AuditDetails::MfaChallengeSuccess {
                user_id,
                factor: MfaFactor::Passkey,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(user_id)),
            AuditDetails::LoginSuccess {
                user_id,
                method: LoginMethod::Passkey,
                mfa_required: false,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user_id)),
            AuditDetails::SessionCreated {
                session_id: session.id,
                user_id,
                ttl_secs: tenant.settings.session_policy.max_ttl_secs,
            },
        ));
        Ok(session)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::values::ids::{GroupId, KeyId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge};
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    #[derive(Default)]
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
            self.0.lock().unwrap().push(tenant.clone());
            Ok(())
        }
        async fn health_check(&self) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemUsers {
        users: Mutex<Vec<User>>,
    }
    #[async_trait]
    impl UserRepository for MemUsers {
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: UserId,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .users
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
                .users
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
            self.users.lock().unwrap().push(user.clone());
            Ok(())
        }
        async fn update_user(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_password(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            new_hash: SecretString,
        ) -> Result<(), DomainError> {
            for u in self.users.lock().unwrap().iter_mut() {
                if u.tenant_id == tenant_id && u.id == user_id {
                    u.password_hash = Some(new_hash.clone());
                }
            }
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
    struct MemSessions(Mutex<Vec<Session>>);
    #[async_trait]
    impl SessionRepository for MemSessions {
        async fn create(&self, session: &Session) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(session.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            tenant_id: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id && s.revoked_at.is_none())
                .cloned())
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == tenant_id && s.id == id)
                .cloned())
        }
        async fn list_active_for_tenant(&self, _: TenantId) -> Result<Vec<Session>, DomainError> {
            Ok(vec![])
        }
        async fn find_active_by_upstream(
            &self,
            _: TenantId,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            Ok(vec![])
        }
        async fn touch_activity(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
            at: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            for s in self.0.lock().unwrap().iter_mut() {
                if s.tenant_id == tenant_id && s.id == session_id {
                    s.last_activity_at = at;
                }
            }
            Ok(())
        }
        async fn extend(
            &self,
            _: TenantId,
            _: SessionId,
            _: chrono::DateTime<Utc>,
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
        }
        async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemMfa {
        totp: Mutex<Option<TotpEnrollment>>,
        pending: Mutex<Vec<MfaPendingSession>>,
        passkeys: Mutex<Vec<PasskeyCredential>>,
        ceremonies: Mutex<Vec<WebAuthnCeremonyState>>,
    }
    #[async_trait]
    impl MfaRepository for MemMfa {
        async fn save_totp(&self, enrollment: &TotpEnrollment) -> Result<(), DomainError> {
            *self.totp.lock().unwrap() = Some(enrollment.clone());
            Ok(())
        }
        async fn find_totp_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<TotpEnrollment>, DomainError> {
            Ok(self
                .totp
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
                .cloned())
        }
        async fn mark_totp_verified(
            &self,
            _tenant_id: TenantId,
            id: Uuid,
        ) -> Result<(), DomainError> {
            if let Some(t) = self.totp.lock().unwrap().as_mut().filter(|t| t.id == id) {
                t.verified = true;
            }
            Ok(())
        }
        async fn get_totp_last_used_step(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Option<i64>, DomainError> {
            Ok(self
                .totp
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
                .and_then(|t| t.last_used_step))
        }
        async fn record_totp_step(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            step: i64,
        ) -> Result<bool, DomainError> {
            let mut guard = self.totp.lock().unwrap();
            let Some(t) = guard
                .as_mut()
                .filter(|t| t.tenant_id == tenant_id && t.user_id == user_id)
            else {
                return Ok(false);
            };
            if t.last_used_step.is_some_and(|prev| prev >= step) {
                return Ok(false);
            }
            t.last_used_step = Some(step);
            t.verified = true;
            Ok(true)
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
        async fn save_pending_mfa(&self, pending: &MfaPendingSession) -> Result<(), DomainError> {
            self.pending.lock().unwrap().push(pending.clone());
            Ok(())
        }
        async fn consume_pending_mfa(
            &self,
            tenant_id: TenantId,
            id: Uuid,
        ) -> Result<Option<MfaPendingSession>, DomainError> {
            let mut guard = self.pending.lock().unwrap();
            if let Some(pos) = guard
                .iter()
                .position(|p| p.tenant_id == tenant_id && p.id == id)
            {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
    }
    #[async_trait]
    impl PasskeyRepository for MemMfa {
        async fn save_passkey(&self, cred: &PasskeyCredential) -> Result<(), DomainError> {
            self.passkeys.lock().unwrap().push(cred.clone());
            Ok(())
        }
        async fn list_passkeys_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<Vec<PasskeyCredential>, DomainError> {
            Ok(self
                .passkeys
                .lock()
                .unwrap()
                .iter()
                .filter(|p| p.tenant_id == tenant_id && p.user_id == user_id)
                .cloned()
                .collect())
        }
        async fn find_user_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<UserId>, DomainError> {
            Ok(None)
        }
        async fn update_passkey_credential(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
            credential_id: &str,
            passkey_json: serde_json::Value,
        ) -> Result<(), DomainError> {
            for p in self.passkeys.lock().unwrap().iter_mut() {
                if p.tenant_id == tenant_id
                    && p.user_id == user_id
                    && p.credential_id == credential_id
                {
                    p.passkey_json = passkey_json.clone();
                }
            }
            Ok(())
        }
        async fn save_ceremony(&self, state: &WebAuthnCeremonyState) -> Result<(), DomainError> {
            self.ceremonies.lock().unwrap().push(state.clone());
            Ok(())
        }
        async fn consume_ceremony(
            &self,
            tenant_id: TenantId,
            id: Uuid,
            kind: &str,
        ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
            let mut guard = self.ceremonies.lock().unwrap();
            if let Some(pos) = guard
                .iter()
                .position(|c| c.tenant_id == tenant_id && c.id == id && c.kind == kind)
            {
                return Ok(Some(guard.remove(pos)));
            }
            Ok(None)
        }
    }

    struct StubTotp;
    #[async_trait]
    impl TotpProvider for StubTotp {
        async fn generate_secret(
            &self,
            _: &str,
            email: &str,
        ) -> Result<(SecretString, String), DomainError> {
            Ok((
                SecretString::from("JBSWY3DPEHPK3PXP".to_owned()),
                format!("otpauth://totp/{email}"),
            ))
        }
        async fn verify_code(&self, _: &SecretString, code: &str) -> Result<bool, DomainError> {
            Ok(code == "123456")
        }
    }

    struct StubEmail;
    #[async_trait]
    impl EmailSender for StubEmail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, _: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    struct StubPasskeys;
    #[async_trait]
    impl PasskeyProvider for StubPasskeys {
        async fn start_registration(
            &self,
            _: &str,
            _: &str,
            _: UserId,
            _: &str,
            _: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({}), serde_json::json!({})))
        }
        async fn finish_registration(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
            _: serde_json::Value,
        ) -> Result<(String, serde_json::Value), DomainError> {
            Ok((String::new(), serde_json::json!({})))
        }
        async fn start_authentication(
            &self,
            _: &str,
            _: &str,
            _: Vec<serde_json::Value>,
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({}), serde_json::json!({})))
        }
        async fn finish_authentication(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
            _: serde_json::Value,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn finish_authentication_with_update(
            &self,
            _: &str,
            _: &str,
            _: serde_json::Value,
            _: serde_json::Value,
            _: Vec<serde_json::Value>,
        ) -> Result<Option<(String, serde_json::Value)>, DomainError> {
            Ok(Some((
                "\"cred-1\"".into(),
                serde_json::json!({"cred": {"counter": 99}}),
            )))
        }
    }

    struct StubSigner;
    #[async_trait]
    impl TokenSigner for StubSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            Ok(String::new())
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            Ok(String::new())
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            Ok(vec![])
        }
        async fn verify_private_key_jwt(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({}))
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unreachable!()
        }
        fn sha256_base64url(&self, v: &str) -> String {
            v.into()
        }
        fn sha256_hex(&self, v: &str) -> String {
            v.into()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            true
        }
    }

    struct StubHasher;
    #[async_trait]
    impl SecretHasher for StubHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(SecretString::from(secret.expose_secret().to_owned()))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(secret.expose_secret() == hash.expose_secret())
        }
    }

    fn make_tenant() -> Tenant {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.session_policy.inactivity_timeout_secs = Some(60);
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

    fn make_user(tenant_id: TenantId) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(),
            tenant_id,
            email: EmailAddress::parse("alice@acme.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Alice".into()),
            password_hash: Some(SecretString::from("OldPass123!".to_owned())),
            attributes: serde_json::Map::new(),
            tags: BTreeMap::new(),
            enabled: true,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn change_password_enforces_password_policy_and_idle_session_timeout() {
        let tenant = make_tenant();
        let user = make_user(tenant.id);
        let mut session = crate::session::new_session(&tenant, user.id, vec!["pwd".into()]);
        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let users = Arc::new(MemUsers {
            users: Mutex::new(vec![user.clone()]),
        });
        let sessions = Arc::new(MemSessions(Mutex::new(vec![session.clone()])));
        let mfa_repo = Arc::new(MemMfa::default());
        let svc = MfaService::new(
            users.clone(),
            sessions.clone(),
            mfa_repo.clone(),
            mfa_repo,
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
        )
        .with_tenants(tenants);

        // Weak password (no uppercase / no special char) is rejected
        let weak_err = svc
            .change_password(
                tenant.id,
                session.id,
                &SecretString::from("OldPass123!".to_owned()),
                &SecretString::from("weakpass123".to_owned()),
            )
            .await
            .unwrap_err();
        assert!(matches!(weak_err, DomainError::Validation(_)));

        // Strong password succeeds when session is active
        svc.change_password(
            tenant.id,
            session.id,
            &SecretString::from("OldPass123!".to_owned()),
            &SecretString::from("NewStr0ng!Pass".to_owned()),
        )
        .await
        .unwrap();

        // Idle-expired session is rejected
        session.last_activity_at = Utc::now() - Duration::seconds(120);
        *sessions.0.lock().unwrap() = vec![session.clone()];
        let idle_err = svc
            .change_password(
                tenant.id,
                session.id,
                &SecretString::from("NewStr0ng!Pass".to_owned()),
                &SecretString::from("AnotherStr0ng!Pass".to_owned()),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            idle_err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn totp_confirm_and_challenge_reject_same_step_replay() {
        let tenant = make_tenant();
        let user = make_user(tenant.id);
        let session = crate::session::new_session(&tenant, user.id, vec!["pwd".into()]);
        let tenants = Arc::new(MemTenants(Mutex::new(vec![tenant.clone()])));
        let users = Arc::new(MemUsers {
            users: Mutex::new(vec![user.clone()]),
        });
        let sessions = Arc::new(MemSessions(Mutex::new(vec![session.clone()])));
        let mfa_repo = Arc::new(MemMfa::default());
        let svc = MfaService::new(
            users,
            sessions,
            mfa_repo.clone(),
            mfa_repo.clone(),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
        )
        .with_tenants(tenants);

        let _ = svc
            .start_totp_enrollment(&tenant, session.id)
            .await
            .unwrap();
        svc.confirm_totp_enrollment(tenant.id, session.id, "123456")
            .await
            .unwrap();

        // Completing an MFA challenge in the exact same 30s step must fail
        let pending_id = Uuid::new_v4();
        let now = Utc::now();
        mfa_repo
            .save_pending_mfa(&MfaPendingSession {
                id: pending_id,
                tenant_id: tenant.id,
                user_id: user.id,
                methods: vec![MfaMethod::Totp],
                expires_at: now + Duration::minutes(5),
                created_at: now,
            })
            .await
            .unwrap();
        let replay_err = svc
            .complete_mfa_challenge(&tenant, pending_id, MfaMethod::Totp, "123456")
            .await
            .unwrap_err();
        assert!(matches!(
            replay_err,
            DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn finish_passkey_login_updates_credential_sign_count() {
        let tenant = make_tenant();
        let user = make_user(tenant.id);
        let now = Utc::now();
        let ceremony_id = Uuid::new_v4();
        let users = Arc::new(MemUsers {
            users: Mutex::new(vec![user.clone()]),
        });
        let sessions = Arc::new(MemSessions::default());
        let mfa_repo = Arc::new(MemMfa::default());
        mfa_repo
            .save_passkey(&PasskeyCredential {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: user.id,
                credential_id: "\"cred-1\"".into(),
                label: "Key".into(),
                passkey_json: serde_json::json!({"cred": {"counter": 0}}),
                created_at: now,
            })
            .await
            .unwrap();
        mfa_repo
            .save_ceremony(&WebAuthnCeremonyState {
                id: ceremony_id,
                tenant_id: tenant.id,
                user_id: Some(user.id),
                kind: "auth".into(),
                state_json: serde_json::json!({}),
                expires_at: now + Duration::minutes(5),
                created_at: now,
            })
            .await
            .unwrap();

        let svc = MfaService::new(
            users,
            sessions,
            mfa_repo.clone(),
            mfa_repo.clone(),
            Arc::new(StubTotp),
            Arc::new(StubEmail),
            Arc::new(StubPasskeys),
            Arc::new(StubSigner),
            Arc::new(StubHasher),
        );
        let session = svc
            .finish_passkey_login(
                &tenant,
                ceremony_id,
                "auth.acme.com",
                "https://auth.acme.com",
                serde_json::json!({}),
            )
            .await
            .unwrap();
        assert_eq!(session.amr, vec!["hwk"]);
        assert_eq!(
            mfa_repo.passkeys.lock().unwrap()[0].passkey_json["cred"]["counter"],
            99
        );
    }
}
