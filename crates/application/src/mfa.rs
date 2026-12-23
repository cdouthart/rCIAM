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
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::audit::{AuditPublisher, PiiHasher};
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::mfa::{EmailSender, PasskeyProvider, TotpProvider};
use rciam_domain::ports::repositories::{
    ClientRepository, MfaRepository, PasskeyRepository, SessionRepository, UserRepository,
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
    clients: Option<Arc<dyn ClientRepository>>,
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
            clients: None,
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
        }
    }

    #[must_use]
    pub fn with_clients(mut self, clients: Arc<dyn ClientRepository>) -> Self {
        self.clients = Some(clients);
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

        if !rciam_domain::models::tags_match_required(&user.tags, required_tags) {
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

        if !self.hasher.verify_secret(password, stored_hash).await? {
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
    pub async fn change_password(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        current_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<(), DomainError> {
        if new_password.expose_secret().len() < 8 {
            return Err(DomainError::Validation(
                "new password must be at least 8 characters".into(),
            ));
        }

        let session = self
            .sessions
            .find_active(tenant_id, session_id)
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

    /// Starts TOTP enrollment for the active session's user.
    pub async fn start_totp_enrollment(
        &self,
        tenant: &Tenant,
        session_id: SessionId,
    ) -> Result<(SecretString, String), DomainError> {
        let session = self
            .sessions
            .find_active(tenant.id, session_id)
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
        let session = self
            .sessions
            .find_active(tenant_id, session_id)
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

        if !self
            .totp
            .verify_code(&enrollment.secret_base32, code)
            .await?
        {
            return Err(DomainError::Validation(
                "invalid TOTP verification code".into(),
            ));
        }

        self.mfa_repo.mark_totp_verified(enrollment.id).await?;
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
            code_hash,
            expires_at: now + Duration::minutes(10),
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
                self.totp.verify_code(&totp.secret_base32, code).await?
            }
            MfaMethod::EmailOtp => {
                let code_hash = self.signer.sha256_hex(code.trim());
                self.mfa_repo
                    .consume_email_otp(tenant_id, pending.user_id, &code_hash)
                    .await?
                    .is_some()
            }
        };

        let factor = match method {
            MfaMethod::Totp => MfaFactor::Totp,
            MfaMethod::EmailOtp => MfaFactor::EmailOtp,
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

        let session =
            crate::session::new_session(tenant, pending.user_id, vec!["pwd".into(), "otp".into()]);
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
            .find_active(tenant.id, session_id)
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
        let session = self
            .sessions
            .find_active(tenant_id, session_id)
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
        if let Err(err) = self
            .passkeys
            .finish_authentication(rp_id, rp_origin, response, ceremony.state_json)
            .await
        {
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
