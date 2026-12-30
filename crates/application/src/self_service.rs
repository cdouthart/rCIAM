use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, MfaFactor, TenantRef, UserCreationSource,
};
use rciam_domain::models::mfa::{
    AssuranceLevel, Authenticator, AuthenticatorKind, AuthenticatorStatus, EmailOtpChallenge,
    EmailOtpPurpose, EmailOtpVerifyResult, RegistrationIntent, SelfRegistrationStartOutcome,
    SelfRegistrationVerifyOutcome, TotpEnrollment, WebAuthnCeremonyKind, WebAuthnChallenge,
    WebAuthnCredential,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::mfa::{
    EmailOtpTemplateContext, EmailSender, PasskeyProvider, TotpProvider,
};
use rciam_domain::ports::repositories::{
    AuthenticatorRepository, MfaRepository, PasskeyRepository, RegistrationIntentRepository,
    SessionRepository, TokenRepository, UserRepository,
};
use rciam_domain::values::ids::{SessionId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::audit::{HmacPiiHasher, NoopAuditPublisher};
use crate::email_otp::{compute_otp_hmac, generate_numeric_otp};
use crate::session::new_session;
use crate::webauthn::resolve_rp_config;

/// Metadata-only view of a user's enrolled authenticator. Never contains secrets, seeds, or keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatorSummary {
    pub id: Uuid,
    pub kind: AuthenticatorKind,
    pub name: String,
    pub status: AuthenticatorStatus,
    pub synced: Option<bool>,
    pub device_bound: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Outcome of removing/revoking a self-service authenticator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveAuthenticatorOutcome {
    pub revoked_id: Uuid,
    pub kind: AuthenticatorKind,
    pub sessions_revoked: bool,
    pub credential_id_b64u: Option<String>,
    pub rp_id: Option<String>,
}

/// Self-registration (email-first, pre-registration-takeover-safe, mandatory MFA enrollment)
/// and self-service device management service.
#[derive(Clone)]
pub struct SelfServiceAuthenticatorService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    tokens: Option<Arc<dyn TokenRepository>>,
    mfa_repo: Arc<dyn MfaRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    authenticators: Arc<dyn AuthenticatorRepository>,
    intents: Arc<dyn RegistrationIntentRepository>,
    totp: Arc<dyn TotpProvider>,
    passkeys: Arc<dyn PasskeyProvider>,
    email_sender: Arc<dyn EmailSender>,
    audit: Arc<dyn AuditPublisher>,
    pii_hasher: Arc<dyn PiiHasher>,
    hmac_secret: Arc<[u8; 32]>,
}

impl SelfServiceAuthenticatorService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        mfa_repo: Arc<dyn MfaRepository>,
        passkey_repo: Arc<dyn PasskeyRepository>,
        authenticators: Arc<dyn AuthenticatorRepository>,
        intents: Arc<dyn RegistrationIntentRepository>,
        totp: Arc<dyn TotpProvider>,
        passkeys: Arc<dyn PasskeyProvider>,
        email_sender: Arc<dyn EmailSender>,
        hmac_secret: [u8; 32],
    ) -> Self {
        Self {
            users,
            sessions,
            tokens: None,
            mfa_repo,
            passkey_repo,
            authenticators,
            intents,
            totp,
            passkeys,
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

    async fn require_active_local_session(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<(Session, User), DomainError> {
        let now = Utc::now();
        let session = self
            .sessions
            .find_active(tenant.id, session_id)
            .await?
            .filter(|s| s.is_active_at(now, &tenant.settings.session_policy))
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "active authenticated session required".into(),
            })?;
        let user_id = session.user_id.ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "local user account required".into(),
        })?;
        let user = self
            .users
            .find_by_id(tenant.id, user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".into()))?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        Ok((session, user))
    }

    fn require_step_up(tenant: &Tenant, session: &Session) -> Result<(), DomainError> {
        let window = tenant.settings.authenticators.step_up_window_secs;
        let required_level = match (
            session.acr.as_deref(),
            tenant.settings.authenticators.required_assurance,
        ) {
            (Some("urn:rciam:aal3"), _) | (_, AssuranceLevel::Aal3) => "phishing_resistant",
            _ => "aal2",
        };
        if !session.has_recent_assurance(required_level, window, Utc::now()) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "recent step-up authentication required for this security action"
                    .into(),
            });
        }
        Ok(())
    }

    async fn count_active_strong_factors(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<u32, DomainError> {
        let list = self
            .authenticators
            .list_for_user(tenant_id, user_id)
            .await?;
        let count = list
            .into_iter()
            .filter(|a| a.status == AuthenticatorStatus::Active && a.kind.is_strong_mfa_device())
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    fn recommended_mfa_methods(tenant: &Tenant) -> Vec<String> {
        let mut methods = Vec::new();
        // Offer passkey first, then TOTP. Email OTP never satisfies mandatory MFA.
        if tenant.settings.authenticators.webauthn.enabled {
            methods.push("passkey".into());
        }
        if tenant.settings.authenticators.totp.enabled {
            methods.push("totp".into());
        }
        methods
    }

    fn check_email_domain_policy(tenant: &Tenant, email: &str) -> Result<(), DomainError> {
        let domain = email
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        let policy = &tenant.settings.self_registration;
        if policy
            .blocked_email_domains
            .iter()
            .any(|b| b.eq_ignore_ascii_case(&domain))
        {
            return Err(DomainError::Validation(
                "email domain is not permitted for self-registration".into(),
            ));
        }
        if !policy.allowed_email_domains.is_empty()
            && !policy
                .allowed_email_domains
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&domain))
        {
            return Err(DomainError::Validation(
                "email domain is not permitted for self-registration".into(),
            ));
        }
        Ok(())
    }

    /// Initiates email-first self-registration.
    ///
    /// Always returns an identical `accepted: true` response whether or not an account exists
    /// (sending a sign-in notice to an existing owner instead of revealing existence).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_self_registration(
        &self,
        tenant: &Tenant,
        email: &EmailAddress,
        display_name: Option<String>,
        invitation_id: Option<Uuid>,
        browser_binding_hash: Option<String>,
        locale: Option<&str>,
    ) -> Result<SelfRegistrationStartOutcome, DomainError> {
        if !tenant.settings.self_registration.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "self-registration is disabled for this tenant".into(),
            });
        }
        Self::check_email_domain_policy(tenant, email.as_str())?;

        // Existing account: email the owner a sign-in notice and return identical response.
        if let Some(existing) = self.users.find_by_email(tenant.id, email).await? {
            let _ = self
                .email_sender
                .send_security_notice(
                    &existing.email,
                    &tenant.display_name,
                    &format!("{}: Sign-in attempt for your account", tenant.display_name),
                    "Someone attempted to register a new account using your email address. \
                     Since you already have an account, no new account was created. \
                     You can sign in normally or safely ignore this email.",
                )
                .await;
            return Ok(SelfRegistrationStartOutcome { accepted: true });
        }

        let now = Utc::now();
        if !tenant.settings.self_registration.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "self-registration is disabled for this tenant".into(),
            });
        }
        let norm_email = email.as_str().trim().to_ascii_lowercase();
        if self.users.find_by_email(tenant.id, email).await?.is_some() {
            return Err(DomainError::Conflict(
                "an account with this email address already exists".into(),
            ));
        }
        let intent_id = Uuid::new_v4();
        let intent = RegistrationIntent {
            id: intent_id,
            tenant_id: tenant.id,
            email: norm_email.clone(),
            display_name,
            attributes: serde_json::json!({}),
            invitation_id,
            browser_binding_hash,
            expires_at: now + Duration::hours(24),
            verified_at: None,
            created_at: now,
        };
        self.intents.upsert_intent(&intent).await?;

        let otp_policy = &tenant.settings.authenticators.email_otp;
        let ttl_secs = otp_policy.ttl_secs.clamp(60, 600);
        let code = generate_numeric_otp(otp_policy.digits)?;
        // Bind pre-verification challenge to the intent ID as user_id placeholder.
        let synthetic_uid = UserId::from_uuid(intent_id);
        let code_hash = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            synthetic_uid,
            EmailOtpPurpose::EmailVerification,
            &norm_email,
            None,
            &code,
        );
        self.mfa_repo
            .save_email_otp(&EmailOtpChallenge {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
                user_id: synthetic_uid,
                purpose: EmailOtpPurpose::EmailVerification,
                destination_email: Some(norm_email),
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

        let ctx = EmailOtpTemplateContext {
            tenant_name: tenant.display_name.clone(),
            purpose: EmailOtpPurpose::EmailVerification,
            code,
            expires_in_minutes: ttl_secs.div_ceil(60),
            locale: locale.map(str::to_owned),
        };
        self.email_sender
            .send_email_otp_templated(email, &ctx)
            .await?;

        Ok(SelfRegistrationStartOutcome { accepted: true })
    }

    /// Verifies the email code for a `RegistrationIntent`, creates the `User` row only after
    /// verification (preventing pre-registration takeover), and returns an onboarding session
    /// flagged with `mfa_enrollment_required` per tenant policy.
    pub async fn verify_self_registration(
        &self,
        tenant: &Tenant,
        email: &EmailAddress,
        code: &str,
        browser_binding_hash: Option<&str>,
    ) -> Result<SelfRegistrationVerifyOutcome, DomainError> {
        let now = Utc::now();
        if !tenant.settings.self_registration.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "self-registration is disabled for this tenant".into(),
            });
        }
        let norm_email = email.as_str().trim().to_ascii_lowercase();
        if self.users.find_by_email(tenant.id, email).await?.is_some() {
            return Err(DomainError::Conflict(
                "an account with this email address already exists".into(),
            ));
        }
        let intent = self
            .intents
            .find_active_intent(tenant.id, &norm_email, now)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired registration code".into(),
            })?;

        if let Some(expected_bind) = intent.browser_binding_hash.as_deref()
            && browser_binding_hash != Some(expected_bind)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "registration must be verified in the same browser".into(),
            });
        }

        let synthetic_uid = UserId::from_uuid(intent.id);
        let expected_hmac = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            synthetic_uid,
            EmailOtpPurpose::EmailVerification,
            &norm_email,
            None,
            code,
        );
        let verify_res = self
            .mfa_repo
            .verify_and_consume_email_otp(
                tenant.id,
                synthetic_uid,
                EmailOtpPurpose::EmailVerification,
                Some(&norm_email),
                None,
                &expected_hmac,
                now,
            )
            .await?;
        if !matches!(verify_res, EmailOtpVerifyResult::Verified(_)) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired registration code".into(),
            });
        }

        if !self
            .intents
            .mark_intent_verified(tenant.id, intent.id, now)
            .await?
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "registration intent already verified".into(),
            });
        }

        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: email.clone(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: intent.display_name,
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
        self.users.upsert(&user).await?;

        let mfa_required = tenant
            .settings
            .authenticators
            .require_mfa_on_self_registration;
        let mut amr = vec!["otp_email".into()];
        if mfa_required {
            amr.push("onboarding_mfa_required".into());
        }
        let mut session = new_session(tenant, user.id, amr);
        session.acr = Some("urn:rciam:aal1".into());
        self.sessions.create(&session).await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::UserCreated {
                user_id: user.id,
                source: UserCreationSource::Registration,
                email_verified: true,
            },
        ));

        Ok(SelfRegistrationVerifyOutcome {
            user_id: user.id,
            session_id: session.id,
            mfa_enrollment_required: tenant
                .settings
                .authenticators
                .require_mfa_on_self_registration,
            recommended_methods: Self::recommended_mfa_methods(tenant),
        })
    }

    /// Lists all enrolled authenticators for the authenticated user (metadata only).
    pub async fn list_authenticators(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<Vec<AuthenticatorSummary>, DomainError> {
        let (_, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let auths = self
            .authenticators
            .list_for_user(tenant.id, user.id)
            .await?;
        let webauthn_creds = self
            .authenticators
            .list_webauthn_for_user(tenant.id, user.id)
            .await?;

        let summaries = auths
            .into_iter()
            .map(|a| {
                let cred = webauthn_creds.iter().find(|c| c.authenticator_id == a.id);
                AuthenticatorSummary {
                    id: a.id,
                    kind: a.kind,
                    name: a.name,
                    status: a.status,
                    synced: cred.map(|c| c.backup_eligible),
                    device_bound: cred.map(|c| !c.backup_eligible),
                    created_at: a.created_at,
                    activated_at: a.activated_at,
                    last_used_at: a.last_used_at,
                }
            })
            .collect();
        Ok(summaries)
    }

    /// Renames a user-owned authenticator.
    pub async fn rename_authenticator(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        authenticator_id: Uuid,
        new_name: &str,
    ) -> Result<AuthenticatorSummary, DomainError> {
        let (_, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let trimmed = new_name.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(DomainError::Validation(
                "authenticator name must be between 1 and 128 characters".into(),
            ));
        }
        let existing = self
            .authenticators
            .find_by_id(tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;
        let updated = self
            .authenticators
            .rename(tenant.id, existing.id, trimmed)
            .await?
            .ok_or_else(|| {
                DomainError::Validation("revoked authenticator cannot be renamed".into())
            })?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::AuthenticatorRenamed {
                user_id: user.id,
                authenticator_id: updated.id,
                method: updated.kind.as_str().to_owned(),
            },
        ));

        Ok(AuthenticatorSummary {
            id: updated.id,
            kind: updated.kind,
            name: updated.name,
            status: updated.status,
            synced: None,
            device_bound: None,
            created_at: updated.created_at,
            activated_at: updated.activated_at,
            last_used_at: updated.last_used_at,
        })
    }

    /// Revokes a user-owned authenticator (including "lost device" session revocation).
    /// Enforces recent step-up and blocks removing the last policy-satisfying strong factor.
    pub async fn remove_authenticator(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        authenticator_id: Uuid,
        revoke_all_sessions: bool,
        reason: Option<&str>,
    ) -> Result<RemoveAuthenticatorOutcome, DomainError> {
        let (session, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        Self::require_step_up(tenant, &session)?;

        let existing = self
            .authenticators
            .find_by_id(tenant.id, authenticator_id)
            .await?
            .filter(|a| a.user_id == user.id)
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;

        if existing.status == AuthenticatorStatus::Revoked {
            return Err(DomainError::Validation(
                "authenticator is already revoked".into(),
            ));
        }

        let requires_strong = tenant.settings.authenticators.required_assurance
            >= AssuranceLevel::Aal2
            || tenant
                .settings
                .authenticators
                .require_mfa_on_self_registration;
        let webauthn_cred = self
            .authenticators
            .list_webauthn_for_user(tenant.id, user.id)
            .await?
            .into_iter()
            .find(|c| c.authenticator_id == existing.id);

        let now = Utc::now();
        let reason_str = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("user_removed");
        self.authenticators
            .revoke_unless_last_strong(
                tenant.id,
                user.id,
                existing.id,
                &user.id.to_string(),
                Some(reason_str),
                requires_strong && existing.status == AuthenticatorStatus::Active,
                now,
            )
            .await?
            .ok_or_else(|| DomainError::NotFound("authenticator not found".into()))?;

        if revoke_all_sessions {
            self.sessions
                .revoke_all_for_user(tenant.id, user.id)
                .await?;
            if let Some(tokens) = self.tokens.as_ref() {
                tokens
                    .revoke_refresh_token_families_by_user(tenant.id, user.id)
                    .await?;
            }
        }

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::AuthenticatorRevoked {
                user_id: user.id,
                authenticator_id: existing.id,
                method: existing.kind.as_str().to_owned(),
                reason: reason_str.to_owned(),
                sessions_revoked: revoke_all_sessions,
            },
        ));

        let _ = self
            .email_sender
            .send_security_notice(
                &user.email,
                &tenant.display_name,
                &format!("{}: Security device removed", tenant.display_name),
                &format!(
                    "The authenticator '{}' ({}) was removed from your account. \
                     If you did not do this, secure your account and contact support immediately.",
                    existing.name,
                    existing.kind.as_str()
                ),
            )
            .await;

        use base64::Engine;
        let credential_id_b64u = webauthn_cred
            .as_ref()
            .map(|c| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c.credential_id));
        let rp_id = webauthn_cred.map(|c| c.rp_id);

        Ok(RemoveAuthenticatorOutcome {
            revoked_id: existing.id,
            kind: existing.kind,
            sessions_revoked: revoke_all_sessions,
            credential_id_b64u,
            rp_id,
        })
    }

    /// Starts enrollment of a new TOTP authenticator (respecting policy cap and step-up).
    pub async fn start_totp_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<(Uuid, SecretString, String), DomainError> {
        if !tenant.settings.authenticators.totp.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "TOTP is disabled for this tenant".into(),
            });
        }
        let (session, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let active_strong = self.count_active_strong_factors(tenant.id, user.id).await?;
        if active_strong > 0 {
            Self::require_step_up(tenant, &session)?;
        }
        let existing_totp = self
            .authenticators
            .count_active_by_kind(tenant.id, user.id, AuthenticatorKind::Totp)
            .await?;
        if existing_totp >= tenant.settings.authenticators.totp.max_devices {
            return Err(DomainError::Validation(
                "maximum number of TOTP authenticators reached".into(),
            ));
        }

        let (secret, otpauth_uri) = self
            .totp
            .generate_secret(&tenant.display_name, user.email.as_str())
            .await?;
        let id = Uuid::new_v4();
        let now = Utc::now();
        self.mfa_repo
            .save_totp(&TotpEnrollment {
                id,
                tenant_id: tenant.id,
                user_id: user.id,
                secret_base32: secret.clone(),
                verified: false,
                last_used_step: None,
                created_at: now,
            })
            .await?;
        Ok((id, secret, otpauth_uri))
    }

    /// Confirms TOTP enrollment, activates the device, audits, and notifies the user.
    pub async fn confirm_totp_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        code: &str,
    ) -> Result<(), DomainError> {
        let (_, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let enrollment = self
            .mfa_repo
            .find_totp_for_user(tenant.id, user.id)
            .await?
            .ok_or_else(|| DomainError::Validation("no pending TOTP enrollment found".into()))?;
        let step = self
            .totp
            .verify_code_at_step(
                &enrollment.secret_base32,
                code.trim(),
                enrollment.last_used_step,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid TOTP code".into(),
            })?;
        let now = Utc::now();
        if self
            .authenticators
            .find_by_id(tenant.id, enrollment.id)
            .await?
            .is_none()
        {
            self.authenticators
                .create(&Authenticator {
                    id: enrollment.id,
                    tenant_id: tenant.id,
                    user_id: user.id,
                    kind: AuthenticatorKind::Totp,
                    name: "Authenticator App".into(),
                    status: AuthenticatorStatus::Active,
                    created_at: enrollment.created_at,
                    activated_at: Some(now),
                    last_used_at: None,
                    suspended_at: None,
                    suspended_by: None,
                    revoked_at: None,
                    revoked_by: None,
                    status_reason: None,
                    metadata: serde_json::json!({}),
                })
                .await?;
        }
        self.mfa_repo
            .mark_totp_verified(tenant.id, enrollment.id)
            .await?;
        let _ = self
            .authenticators
            .clear_user_reenrollment_required(tenant.id, user.id)
            .await;
        let _ = self
            .mfa_repo
            .record_totp_step(tenant.id, user.id, step)
            .await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaEnrolled {
                user_id: user.id,
                factor: MfaFactor::Totp,
            },
        ));
        let _ = self
            .email_sender
            .send_security_notice(
                &user.email,
                &tenant.display_name,
                &format!("{}: Authenticator app added", tenant.display_name),
                "A new authenticator app (TOTP) was added to your account. \
                 If you did not do this, secure your account immediately.",
            )
            .await;
        Ok(())
    }

    /// Starts WebAuthn L3 passkey or security-key registration (excluding all user credentials).
    pub async fn start_webauthn_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        is_security_key: bool,
        browser_binding_hash: Option<String>,
    ) -> Result<(Uuid, serde_json::Value), DomainError> {
        if !tenant.settings.authenticators.webauthn.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkeys are disabled for this tenant".into(),
            });
        }
        if is_security_key
            && !tenant
                .settings
                .authenticators
                .webauthn
                .allow_roaming_security_keys
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "roaming security keys are disabled for this tenant".into(),
            });
        }
        let (session, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let active_strong = self.count_active_strong_factors(tenant.id, user.id).await?;
        if active_strong > 0 {
            Self::require_step_up(tenant, &session)?;
        }
        let existing_creds = self
            .authenticators
            .list_webauthn_for_user(tenant.id, user.id)
            .await?;
        if existing_creds.len() >= tenant.settings.authenticators.webauthn.max_credentials as usize
        {
            return Err(DomainError::Validation(
                "maximum number of WebAuthn credentials reached".into(),
            ));
        }

        let (rp_id, rp_name, allowed_origins) = resolve_rp_config(tenant)?;
        let primary_origin = allowed_origins.first().cloned().unwrap_or_default();
        let exclude_passkeys: Vec<serde_json::Value> =
            existing_creds.into_iter().map(|c| c.passkey_json).collect();

        let (options, state_json) = self
            .passkeys
            .start_registration_l3(
                &rp_id,
                &rp_name,
                &allowed_origins,
                user.id.as_uuid(),
                user.email.as_str(),
                user.display_name.as_deref().unwrap_or(user.email.as_str()),
                exclude_passkeys,
                is_security_key,
            )
            .await?;

        let now = Utc::now();
        let challenge_id = Uuid::new_v4();
        let ceremony_kind = if is_security_key {
            WebAuthnCeremonyKind::SecurityKeyRegistration
        } else {
            WebAuthnCeremonyKind::PasskeyRegistration
        };
        self.passkey_repo
            .save_webauthn_challenge(&WebAuthnChallenge {
                id: challenge_id,
                tenant_id: tenant.id,
                user_id: Some(user.id),
                ceremony_kind,
                rp_id,
                origin: primary_origin,
                browser_binding_hash,
                state_json,
                expires_at: now + Duration::minutes(5),
                consumed_at: None,
                created_at: now,
            })
            .await?;
        Ok((challenge_id, options))
    }

    /// Completes WebAuthn L3 enrollment, persists `authenticators` + `webauthn_credentials`,
    /// audits `MfaEnrolled`, and notifies the user.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_webauthn_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        challenge_id: Uuid,
        is_security_key: bool,
        name: Option<String>,
        browser_binding_hash: Option<&str>,
        response: serde_json::Value,
    ) -> Result<AuthenticatorSummary, DomainError> {
        let (_, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        let now = Utc::now();
        let ceremony_kind = if is_security_key {
            WebAuthnCeremonyKind::SecurityKeyRegistration
        } else {
            WebAuthnCeremonyKind::PasskeyRegistration
        };
        let challenge = self
            .passkey_repo
            .consume_webauthn_challenge(
                tenant.id,
                challenge_id,
                ceremony_kind,
                browser_binding_hash,
                now,
            )
            .await?
            .filter(|c| c.user_id == Some(user.id))
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "registration challenge expired, replayed, or invalid".into(),
            })?;

        let (rp_id, rp_name, allowed_origins) = resolve_rp_config(tenant)?;
        let outcome = self
            .passkeys
            .finish_registration_l3(
                &rp_id,
                &rp_name,
                &allowed_origins,
                response,
                challenge.state_json,
                is_security_key,
            )
            .await?;

        let wa_policy = &tenant.settings.authenticators.webauthn;
        if is_security_key && !wa_policy.allow_roaming_security_keys {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "roaming security keys are disabled for this tenant".into(),
            });
        }
        if !is_security_key {
            if outcome.backup_eligible && !wa_policy.allow_synced_passkeys {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "synced passkeys are disabled by tenant policy".into(),
                });
            }
            if !outcome.backup_eligible && !wa_policy.allow_device_bound_passkeys {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "device-bound passkeys are disabled by tenant policy".into(),
                });
            }
        }
        if !wa_policy.allowed_aaguids.is_empty() {
            let Some(aaguid) = outcome.aaguid else {
                return Err(DomainError::Validation(
                    "authenticator AAGUID is required by tenant policy".into(),
                ));
            };
            let allowed = wa_policy
                .allowed_aaguids
                .iter()
                .any(|s| Uuid::parse_str(s.trim()).ok() == Some(aaguid));
            if !allowed {
                return Err(DomainError::Validation(format!(
                    "authenticator AAGUID {aaguid} is not in tenant allowlist"
                )));
            }
        }
        if wa_policy.require_fido_mds && !outcome.attestation_verified {
            return Err(DomainError::Validation(
                "FIDO MDS3 attestation verification is required by tenant policy".into(),
            ));
        }

        let kind = if is_security_key {
            AuthenticatorKind::SecurityKey
        } else {
            AuthenticatorKind::Passkey
        };
        let auth_id = Uuid::new_v4();
        let label = name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(if is_security_key {
                "Security Key"
            } else {
                "Passkey"
            })
            .to_owned();
        let authenticator = Authenticator {
            id: auth_id,
            tenant_id: tenant.id,
            user_id: user.id,
            kind,
            name: label.clone(),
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
        self.authenticators.create(&authenticator).await?;
        self.authenticators
            .save_webauthn_credential(&WebAuthnCredential {
                authenticator_id: auth_id,
                tenant_id: tenant.id,
                user_id: user.id,
                rp_id,
                credential_id: outcome.credential_id,
                public_key_cose: Vec::new(),
                passkey_json: outcome.passkey_json,
                algorithm: -7,
                sign_count: 0,
                aaguid: outcome.aaguid,
                transports: outcome.transports,
                uv_capable: true,
                backup_eligible: outcome.backup_eligible,
                backup_state: outcome.backup_state,
                attestation_format: outcome.attestation_format,
                attestation_verified: outcome.attestation_verified,
                user_handle: user.id.as_uuid().as_bytes().to_vec(),
                created_at: now,
            })
            .await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaEnrolled {
                user_id: user.id,
                factor: MfaFactor::Passkey,
            },
        ));
        let _ = self
            .email_sender
            .send_security_notice(
                &user.email,
                &tenant.display_name,
                &format!("{}: New passkey added", tenant.display_name),
                &format!(
                    "The {} '{}' was added to your account. If you did not do this, secure your account immediately.",
                    kind.as_str(),
                    label
                ),
            )
            .await;

        Ok(AuthenticatorSummary {
            id: auth_id,
            kind,
            name: label,
            status: AuthenticatorStatus::Active,
            synced: Some(outcome.backup_eligible),
            device_bound: Some(!outcome.backup_eligible),
            created_at: now,
            activated_at: Some(now),
            last_used_at: None,
        })
    }

    /// Initiates an email address change: requires step-up and sends a verification code
    /// to the **new** address.
    pub async fn start_email_change(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        new_email: &EmailAddress,
        locale: Option<&str>,
    ) -> Result<(), DomainError> {
        let (session, user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        Self::require_step_up(tenant, &session)?;

        let norm_new = new_email.as_str().trim().to_ascii_lowercase();
        let otp_policy = &tenant.settings.authenticators.email_otp;
        let ttl_secs = otp_policy.ttl_secs.clamp(60, 600);
        let code = generate_numeric_otp(otp_policy.digits)?;
        let code_hash = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            user.id,
            EmailOtpPurpose::EmailChange,
            &norm_new,
            None,
            &code,
        );
        let now = Utc::now();
        self.mfa_repo
            .invalidate_active_email_otps(tenant.id, user.id, EmailOtpPurpose::EmailChange, now)
            .await?;
        self.mfa_repo
            .save_email_otp(&EmailOtpChallenge {
                id: Uuid::new_v4(),
                tenant_id: tenant.id,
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

        let ctx = EmailOtpTemplateContext {
            tenant_name: tenant.display_name.clone(),
            purpose: EmailOtpPurpose::EmailChange,
            code,
            expires_in_minutes: ttl_secs.div_ceil(60),
            locale: locale.map(str::to_owned),
        };
        self.email_sender
            .send_email_otp_templated(new_email, &ctx)
            .await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::EmailChangeInitiated {
                user_id: user.id,
                new_email_hash: self.pii_hasher.hash_principal(&norm_new),
            },
        ));
        Ok(())
    }

    /// Verifies the new email code, updates the user's address, and notifies the **old** address.
    pub async fn verify_email_change(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
        new_email: &EmailAddress,
        code: &str,
    ) -> Result<(), DomainError> {
        let (session, mut user) = self
            .require_active_local_session(tenant, session_id)
            .await?;
        Self::require_step_up(tenant, &session)?;

        let old_email = user.email.clone();
        let norm_new = new_email.as_str().trim().to_ascii_lowercase();
        let expected_hmac = compute_otp_hmac(
            self.hmac_secret.as_slice(),
            tenant.id,
            user.id,
            EmailOtpPurpose::EmailChange,
            &norm_new,
            None,
            code,
        );
        let verify_res = self
            .mfa_repo
            .verify_and_consume_email_otp(
                tenant.id,
                user.id,
                EmailOtpPurpose::EmailChange,
                Some(&norm_new),
                None,
                &expected_hmac,
                Utc::now(),
            )
            .await?;
        if !matches!(verify_res, EmailOtpVerifyResult::Verified(_)) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired email change verification code".into(),
            });
        }

        user.email = new_email.clone();
        user.email_verified = true;
        user.updated_at = Utc::now();
        self.users.update_user(&user).await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            Self::tenant_ref(tenant),
            Some(ActorRef::user(user.id)),
            AuditDetails::EmailChangeCompleted { user_id: user.id },
        ));
        let _ = self
            .email_sender
            .send_security_notice(
                &old_email,
                &tenant.display_name,
                &format!("{}: Your email address was changed", tenant.display_name),
                "Your account email address was changed to a new verified address. \
                 If you did not request this change, contact support immediately.",
            )
            .await;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rciam_domain::models::mfa::MfaPendingSession;
    use rciam_domain::models::tenant::{SessionPolicy, TenantSettings};
    use rciam_domain::models::user::Group;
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
            t: TenantId,
            e: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.tenant_id == t && u.email.as_str().eq_ignore_ascii_case(e.as_str()))
                .cloned())
        }
        async fn list_for_tenant(&self, t: TenantId) -> Result<Vec<User>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|u| u.tenant_id == t)
                .cloned()
                .collect())
        }
        async fn update_user(&self, u: &User) -> Result<(), DomainError> {
            let mut g = self.0.lock().unwrap();
            if let Some(existing) = g.iter_mut().find(|x| x.id == u.id) {
                *existing = u.clone();
            }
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
    struct MemSessions(Mutex<Vec<Session>>);
    #[async_trait]
    impl SessionRepository for MemSessions {
        async fn create(&self, s: &Session) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(s.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            t: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == t && s.id == id && s.revoked_at.is_none())
                .cloned())
        }
        async fn find_by_id(
            &self,
            t: TenantId,
            id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.tenant_id == t && s.id == id)
                .cloned())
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
        async fn revoke(&self, t: TenantId, id: SessionId) -> Result<(), DomainError> {
            for s in self.0.lock().unwrap().iter_mut() {
                if s.tenant_id == t && s.id == id {
                    s.revoked_at = Some(Utc::now());
                }
            }
            Ok(())
        }
        async fn revoke_all_for_user(&self, t: TenantId, u: UserId) -> Result<(), DomainError> {
            for s in self.0.lock().unwrap().iter_mut() {
                if s.tenant_id == t && s.user_id == Some(u) {
                    s.revoked_at = Some(Utc::now());
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemMfa(Mutex<Vec<EmailOtpChallenge>>);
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
        async fn save_email_otp(&self, c: &EmailOtpChallenge) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(c.clone());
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
        async fn verify_and_consume_email_otp(
            &self,
            t: TenantId,
            u: UserId,
            p: EmailOtpPurpose,
            d: Option<&str>,
            _: Option<Uuid>,
            h: &str,
            now: DateTime<Utc>,
        ) -> Result<EmailOtpVerifyResult, DomainError> {
            let mut list = self.0.lock().unwrap();
            let Some(c) = list.iter_mut().rev().find(|c| {
                c.tenant_id == t
                    && c.user_id == u
                    && c.purpose == p
                    && c.destination_email.as_deref() == d
                    && c.consumed_at.is_none()
            }) else {
                return Ok(EmailOtpVerifyResult::ExhaustedOrExpired);
            };
            if c.code_hash == h {
                c.consumed_at = Some(now);
                Ok(EmailOtpVerifyResult::Verified(c.clone()))
            } else {
                Ok(EmailOtpVerifyResult::InvalidCode {
                    remaining_attempts: 4,
                })
            }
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
    struct MemPasskeys;
    #[async_trait]
    impl PasskeyRepository for MemPasskeys {
        async fn save_passkey(
            &self,
            _: &rciam_domain::models::mfa::PasskeyCredential,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_passkeys_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<rciam_domain::models::mfa::PasskeyCredential>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_user_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<UserId>, DomainError> {
            Ok(None)
        }
        async fn save_ceremony(
            &self,
            _: &rciam_domain::models::mfa::WebAuthnCeremonyState,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_ceremony(
            &self,
            _: TenantId,
            _: Uuid,
            _: &str,
        ) -> Result<Option<rciam_domain::models::mfa::WebAuthnCeremonyState>, DomainError> {
            Ok(None)
        }
    }

    #[derive(Default)]
    struct MemAuths(Mutex<Vec<Authenticator>>);
    #[async_trait]
    impl AuthenticatorRepository for MemAuths {
        async fn create(&self, a: &Authenticator) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(a.clone());
            Ok(())
        }
        async fn find_by_id(
            &self,
            t: TenantId,
            id: Uuid,
        ) -> Result<Option<Authenticator>, DomainError> {
            Ok(self
                .0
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
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|a| a.tenant_id == t && a.user_id == u)
                .cloned()
                .collect())
        }
        async fn count_active_by_kind(
            &self,
            t: TenantId,
            u: UserId,
            k: AuthenticatorKind,
        ) -> Result<u32, DomainError> {
            let n = self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|a| {
                    a.tenant_id == t
                        && a.user_id == u
                        && a.kind == k
                        && a.status == AuthenticatorStatus::Active
                })
                .count();
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        }
        async fn rename(
            &self,
            t: TenantId,
            id: Uuid,
            name: &str,
        ) -> Result<Option<Authenticator>, DomainError> {
            let mut g = self.0.lock().unwrap();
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
            let mut g = self.0.lock().unwrap();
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
    }

    #[derive(Default)]
    struct MemIntents(Mutex<Vec<RegistrationIntent>>);
    #[async_trait]
    impl RegistrationIntentRepository for MemIntents {
        async fn upsert_intent(&self, intent: &RegistrationIntent) -> Result<(), DomainError> {
            let mut g = self.0.lock().unwrap();
            g.retain(|i| !(i.tenant_id == intent.tenant_id && i.email == intent.email));
            g.push(intent.clone());
            Ok(())
        }
        async fn find_active_intent(
            &self,
            t: TenantId,
            email: &str,
            now: DateTime<Utc>,
        ) -> Result<Option<RegistrationIntent>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|i| {
                    i.tenant_id == t
                        && i.email.eq_ignore_ascii_case(email)
                        && i.verified_at.is_none()
                        && i.expires_at > now
                })
                .cloned())
        }
        async fn mark_intent_verified(
            &self,
            t: TenantId,
            id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut g = self.0.lock().unwrap();
            if let Some(i) = g
                .iter_mut()
                .find(|i| i.tenant_id == t && i.id == id && i.verified_at.is_none())
            {
                i.verified_at = Some(now);
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    struct StubTotp;
    #[async_trait]
    impl TotpProvider for StubTotp {
        async fn generate_secret(
            &self,
            _: &str,
            _: &str,
        ) -> Result<(SecretString, String), DomainError> {
            Ok((
                SecretString::from("JBSWY3DPEHPK3PXP".to_owned()),
                "otpauth://totp/test".into(),
            ))
        }
        async fn verify_code(&self, _: &SecretString, _: &str) -> Result<bool, DomainError> {
            Ok(true)
        }
    }

    struct StubPasskey;
    #[async_trait]
    impl PasskeyProvider for StubPasskey {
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
            Ok(("cid".into(), serde_json::json!({})))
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
    }

    #[derive(Default)]
    struct CaptureMail {
        otps: Mutex<Vec<String>>,
        notices: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl EmailSender for CaptureMail {
        async fn send_otp(&self, _: &EmailAddress, _: &str, code: &str) -> Result<(), DomainError> {
            self.otps.lock().unwrap().push(code.to_owned());
            Ok(())
        }
        async fn send_security_notice(
            &self,
            to: &EmailAddress,
            _: &str,
            subject: &str,
            _: &str,
        ) -> Result<(), DomainError> {
            self.notices.lock().unwrap().push(format!("{to}:{subject}"));
            Ok(())
        }
    }

    fn build_fixture() -> (
        Tenant,
        SelfServiceAuthenticatorService,
        Arc<MemUsers>,
        Arc<MemSessions>,
        Arc<MemAuths>,
        Arc<CaptureMail>,
    ) {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.self_registration.enabled = true;
        settings.authenticators.webauthn.enabled = true;
        settings.authenticators.require_mfa_on_self_registration = true;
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
        let users = Arc::new(MemUsers::default());
        let sessions = Arc::new(MemSessions::default());
        let auths = Arc::new(MemAuths::default());
        let mail = Arc::new(CaptureMail::default());
        let svc = SelfServiceAuthenticatorService::new(
            users.clone(),
            sessions.clone(),
            Arc::new(MemMfa::default()),
            Arc::new(MemPasskeys),
            auths.clone(),
            Arc::new(MemIntents::default()),
            Arc::new(StubTotp),
            Arc::new(StubPasskey),
            mail.clone(),
            [3_u8; 32],
        );
        (tenant, svc, users, sessions, auths, mail)
    }

    #[tokio::test]
    async fn self_registration_prevents_pre_reg_takeover_and_requires_mfa() {
        let (tenant, svc, users, _, _, mail) = build_fixture();
        let email = EmailAddress::parse("new@example.com").unwrap();
        let start = svc
            .start_self_registration(
                &tenant,
                &email,
                Some("New User".into()),
                None,
                Some("b1".into()),
                None,
            )
            .await
            .unwrap();
        assert!(start.accepted);
        // No user row exists prior to email verification!
        assert!(
            users
                .find_by_email(tenant.id, &email)
                .await
                .unwrap()
                .is_none()
        );

        let code = mail.otps.lock().unwrap()[0].clone();
        // Wrong browser binding rejected.
        assert!(
            svc.verify_self_registration(&tenant, &email, &code, Some("wrong"))
                .await
                .is_err()
        );

        let outcome = svc
            .verify_self_registration(&tenant, &email, &code, Some("b1"))
            .await
            .unwrap();
        assert!(outcome.mfa_enrollment_required);
        assert_eq!(outcome.recommended_methods, vec!["passkey", "totp"]);
        assert!(
            users
                .find_by_email(tenant.id, &email)
                .await
                .unwrap()
                .is_some()
        );

        // Existing owner gets a sign-in notice and identical accepted response.
        let dup = svc
            .start_self_registration(&tenant, &email, None, None, None, None)
            .await
            .unwrap();
        assert!(dup.accepted);
        assert_eq!(mail.notices.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn step_up_last_factor_guard_and_lost_device_work() {
        let (tenant, svc, users, sessions, auths, mail) = build_fixture();
        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant.id,
            email: EmailAddress::parse("bob@example.com").unwrap(),
            email_verified: true,
            username: None,
            user_store_id: None,
            external_id: None,
            display_name: Some("Bob".into()),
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
        users.upsert(&user).await.unwrap();

        let a1 = Authenticator {
            id: Uuid::new_v4(),
            tenant_id: tenant.id,
            user_id: user.id,
            kind: AuthenticatorKind::Passkey,
            name: "Key 1".into(),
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
        auths.create(&a1).await.unwrap();

        // Stale session fails step-up.
        let mut stale = new_session(&tenant, user.id, vec!["fido".into(), "uv".into()]);
        stale.acr = Some("urn:rciam:aal2".into());
        stale
            .factor_auth_times
            .insert("aal2".into(), now - Duration::seconds(600));
        sessions.create(&stale).await.unwrap();
        assert!(
            svc.remove_authenticator(&tenant, stale.id, a1.id, false, None)
                .await
                .is_err()
        );

        // Fresh session blocked by last-factor guard.
        let mut fresh = new_session(&tenant, user.id, vec!["fido".into(), "uv".into()]);
        fresh.acr = Some("urn:rciam:aal2".into());
        fresh.factor_auth_times.insert("aal2".into(), now);
        sessions.create(&fresh).await.unwrap();
        assert!(
            svc.remove_authenticator(&tenant, fresh.id, a1.id, false, None)
                .await
                .is_err()
        );

        // Adding a second device allows removing the first with "lost device" session revocation.
        let a2 = Authenticator {
            id: Uuid::new_v4(),
            name: "Key 2".into(),
            ..a1.clone()
        };
        auths.create(&a2).await.unwrap();
        let outcome = svc
            .remove_authenticator(&tenant, fresh.id, a1.id, true, Some("lost_device"))
            .await
            .unwrap();
        assert!(outcome.sessions_revoked);
        assert!(
            sessions
                .find_active(tenant.id, fresh.id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(mail.notices.lock().unwrap().len(), 1);
    }
}
