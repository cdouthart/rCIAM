use std::sync::Arc;

use chrono::{Duration, Utc};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::mfa::{
    EmailOtpChallenge, MfaMethod, MfaPendingSession, PasskeyCredential, TotpEnrollment,
    WebAuthnCeremonyState,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};
use rciam_domain::ports::mfa::{EmailSender, PasskeyProvider, TotpProvider};
use rciam_domain::ports::repositories::{
    MfaRepository, PasskeyRepository, SessionRepository, UserRepository,
};
use rciam_domain::values::ids::{SessionId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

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
    sessions: Arc<dyn SessionRepository>,
    mfa_repo: Arc<dyn MfaRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    totp: Arc<dyn TotpProvider>,
    email_sender: Arc<dyn EmailSender>,
    passkeys: Arc<dyn PasskeyProvider>,
    signer: Arc<dyn TokenSigner>,
    hasher: Arc<dyn SecretHasher>,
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
            sessions,
            mfa_repo,
            passkey_repo,
            totp,
            email_sender,
            passkeys,
            signer,
            hasher,
        }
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
        let user = self
            .users
            .find_by_email(tenant.id, email)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            })?;

        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }

        if !rciam_domain::models::tags_match_required(&user.tags, required_tags) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user does not match required authorization tags".into(),
            });
        }

        let stored_hash = user
            .password_hash
            .as_ref()
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "password login not enabled for user".into(),
            })?;

        if !self.hasher.verify_secret(password, stored_hash).await? {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid email or password".into(),
            });
        }

        if !user.email_verified {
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
            return Ok(LoginOutcome::MfaRequired(pending));
        }

        let session = Session {
            id: SessionId::new(),
            tenant_id: tenant.id,
            user_id: user.id,
            amr: vec!["pwd".into()],
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now,
        };
        self.sessions.create(&session).await?;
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

        let user = self
            .users
            .find_by_id(tenant_id, session.user_id)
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
            .await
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

        let user = self
            .users
            .find_by_id(tenant.id, session.user_id)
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

        let enrollment = self
            .mfa_repo
            .find_totp_for_user(tenant_id, session.user_id)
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

        self.mfa_repo.mark_totp_verified(enrollment.id).await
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
            .await
    }

    /// Verifies a pending MFA challenge (TOTP or Email OTP) and creates an authenticated session.
    pub async fn complete_mfa_challenge(
        &self,
        tenant_id: TenantId,
        pending_id: Uuid,
        method: MfaMethod,
        code: &str,
    ) -> Result<Session, DomainError> {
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

        if !valid {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid MFA code".into(),
            });
        }

        let now = Utc::now();
        let session = Session {
            id: SessionId::new(),
            tenant_id,
            user_id: pending.user_id,
            amr: vec!["pwd".into(), "otp".into()],
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now,
        };
        self.sessions.create(&session).await?;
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

        let user = self
            .users
            .find_by_id(tenant.id, session.user_id)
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

        let ceremony = self
            .passkey_repo
            .consume_ceremony(tenant_id, ceremony_id, "reg")
            .await?
            .ok_or_else(|| DomainError::Validation("passkey ceremony expired or invalid".into()))?;

        if ceremony.user_id != Some(session.user_id) {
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
                user_id: session.user_id,
                credential_id,
                label,
                passkey_json,
                created_at: Utc::now(),
            })
            .await
    }

    /// Starts passwordless WebAuthn passkey authentication for a user by email.
    pub async fn start_passkey_login(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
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

        Ok((ceremony_id, challenge))
    }

    /// Completes WebAuthn passkey login and issues a session (`amr: ["hwk"]`).
    pub async fn finish_passkey_login(
        &self,
        tenant_id: TenantId,
        ceremony_id: Uuid,
        rp_id: &str,
        rp_origin: &str,
        response: serde_json::Value,
    ) -> Result<Session, DomainError> {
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

        self.passkeys
            .finish_authentication(rp_id, rp_origin, response, ceremony.state_json)
            .await?;

        let now = Utc::now();
        let session = Session {
            id: SessionId::new(),
            tenant_id,
            user_id,
            amr: vec!["hwk".into()],
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now,
        };
        self.sessions.create(&session).await?;
        Ok(session)
    }
}
