use std::sync::Arc;

use chrono::{Duration, Utc};
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, LoginMethod, MfaFactor, TenantRef,
};
use rciam_domain::models::mfa::{
    AuthenticatorStatus, VerifiedFactor, WebAuthnCeremonyKind, WebAuthnChallenge,
    compute_amr_and_acr,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::{Tenant, UserVerificationPolicy};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::mfa::PasskeyProvider;
use rciam_domain::ports::repositories::{
    AuthenticatorRepository, PasskeyRepository, SessionRepository, UserRepository,
};
use rciam_domain::values::ids::UserId;

use crate::audit::NoopAuditPublisher;
use crate::session::new_session;

/// Resolves `(rp_id, rp_name, allowed_origins)` for a tenant, falling back to
/// the tenant's issuer host/origin when explicit WebAuthn RP settings are unset.
pub fn resolve_rp_config(tenant: &Tenant) -> Result<(String, String, Vec<String>), DomainError> {
    let policy = &tenant.settings.authenticators.webauthn;
    let parsed = url::Url::parse(tenant.issuer.as_str())
        .map_err(|e| DomainError::Internal(format!("invalid issuer URL: {e}")))?;

    let rp_id = policy
        .rp_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| parsed.host_str().map(str::to_owned))
        .ok_or_else(|| DomainError::Internal("tenant issuer missing host for RP ID".into()))?;

    let allowed_origins = if policy.allowed_origins.is_empty() {
        vec![parsed.origin().ascii_serialization()]
    } else {
        policy.allowed_origins.clone()
    };

    Ok((rp_id, tenant.display_name.clone(), allowed_origins))
}

/// Hashes an opaque browser-binding cookie token with SHA-256 for storage in `webauthn_challenges`.
#[must_use]
pub fn hash_browser_binding(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Returns `true` when a WebAuthn signature counter indicates a potential cloned authenticator.
///
/// Synced passkeys commonly report `0` on every assertion; `0 -> 0` is **not** a regression.
#[must_use]
pub const fn is_counter_regression(previous_count: i64, reported_count: i64) -> bool {
    previous_count > 0 && reported_count <= previous_count
}

/// WebAuthn Level 3 / FIDO2 service coordinating discoverable passkey sign-in,
/// browser-bound challenges, policy checks, counter regression signals, and session issuance.
#[derive(Clone)]
pub struct WebAuthnService {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    authenticators: Arc<dyn AuthenticatorRepository>,
    passkeys: Arc<dyn PasskeyProvider>,
    audit: Arc<dyn AuditPublisher>,
}

impl WebAuthnService {
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        passkey_repo: Arc<dyn PasskeyRepository>,
        authenticators: Arc<dyn AuthenticatorRepository>,
        passkeys: Arc<dyn PasskeyProvider>,
    ) -> Self {
        Self {
            users,
            sessions,
            passkey_repo,
            authenticators,
            passkeys,
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
    }

    fn ensure_enabled(tenant: &Tenant) -> Result<(), DomainError> {
        if !tenant.settings.authenticators.webauthn.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey authentication is disabled for this tenant".into(),
            });
        }
        Ok(())
    }

    /// Starts a discoverable (passwordless / conditional UI autofill) WebAuthn L3 authentication ceremony.
    pub async fn start_discoverable_authentication(
        &self,
        tenant: &Tenant,
        browser_binding_hash: Option<String>,
    ) -> Result<(Uuid, serde_json::Value), DomainError> {
        Self::ensure_enabled(tenant)?;
        let (rp_id, rp_name, allowed_origins) = resolve_rp_config(tenant)?;
        let primary_origin = allowed_origins.first().cloned().unwrap_or_default();

        let (options, state_json) = self
            .passkeys
            .start_discoverable_authentication_l3(&rp_id, &rp_name, &allowed_origins)
            .await?;

        let now = Utc::now();
        let challenge_id = Uuid::new_v4();
        let challenge = WebAuthnChallenge {
            id: challenge_id,
            tenant_id: tenant.id,
            user_id: None,
            ceremony_kind: WebAuthnCeremonyKind::DiscoverableAuthentication,
            rp_id,
            origin: primary_origin,
            browser_binding_hash,
            state_json,
            expires_at: now + Duration::minutes(5),
            consumed_at: None,
            created_at: now,
        };
        self.passkey_repo
            .save_webauthn_challenge(&challenge)
            .await?;
        Ok((challenge_id, options))
    }

    /// Finishes a discoverable WebAuthn L3 assertion, enforcing single-use browser-bound
    /// challenge consumption, cross-tenant ownership, authenticator active status, UV policy,
    /// backup policy, and counter regression risk signaling.
    pub async fn finish_discoverable_authentication(
        &self,
        tenant: &Tenant,
        challenge_id: Uuid,
        browser_binding_hash: Option<&str>,
        response: serde_json::Value,
    ) -> Result<Session, DomainError> {
        Self::ensure_enabled(tenant)?;
        let now = Utc::now();
        let tenant_ref = TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned()));

        let challenge = self
            .passkey_repo
            .consume_webauthn_challenge(
                tenant.id,
                challenge_id,
                WebAuthnCeremonyKind::DiscoverableAuthentication,
                browser_binding_hash,
                now,
            )
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey challenge expired, replayed, or invalid".into(),
            })?;

        let (rp_id, rp_name, allowed_origins) = resolve_rp_config(tenant)?;
        if challenge.rp_id != rp_id {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey RP ID mismatch".into(),
            });
        }

        let (user_handle_uuid, cred_id_bytes) =
            self.passkeys.identify_discoverable_credential(&response)?;

        let cred = self
            .authenticators
            .find_webauthn_by_credential_id(tenant.id, &rp_id, &cred_id_bytes)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "unknown passkey credential".into(),
            })?;

        // Enforce strict tenant isolation and opaque user handle binding.
        if cred.tenant_id != tenant.id || cred.user_handle != user_handle_uuid.as_bytes() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey credential does not belong to this tenant or user".into(),
            });
        }

        // Revoked or suspended authenticators must fail immediately.
        let auth_record = self
            .authenticators
            .find_by_id(tenant.id, cred.authenticator_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authenticator not found".into(),
            })?;
        if auth_record.status != AuthenticatorStatus::Active {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                tenant_ref,
                Some(ActorRef::user(cred.user_id)),
                AuditDetails::MfaChallengeFailure {
                    user_id: cred.user_id,
                    factor: MfaFactor::Passkey,
                    reason_code: "authenticator_not_active".into(),
                },
            ));
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "passkey is not active".into(),
            });
        }

        let user_creds = self
            .authenticators
            .list_webauthn_for_user(tenant.id, cred.user_id)
            .await?;
        let passkey_values: Vec<serde_json::Value> =
            user_creds.into_iter().map(|c| c.passkey_json).collect();

        let outcome = match self
            .passkeys
            .finish_discoverable_authentication_l3(
                &rp_id,
                &rp_name,
                &allowed_origins,
                response,
                challenge.state_json,
                passkey_values,
            )
            .await
        {
            Ok(out) => out,
            Err(err) => {
                self.audit.publish(AuditEventDraft::new(
                    AuditOutcome::Failure,
                    tenant_ref,
                    Some(ActorRef::user(cred.user_id)),
                    AuditDetails::MfaChallengeFailure {
                        user_id: cred.user_id,
                        factor: MfaFactor::Passkey,
                        reason_code: "invalid_assertion".into(),
                    },
                ));
                tracing::warn!(
                    target: "rciam::metrics",
                    metric = "authenticator.webauthn.verify",
                    tenant_id = %tenant.id,
                    outcome = "failed",
                    "authenticator metric"
                );
                return Err(err);
            }
        };

        let policy = &tenant.settings.authenticators.webauthn;
        if policy.user_verification_passwordless == UserVerificationPolicy::Required
            && !outcome.user_verified
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user verification is required for passwordless passkey sign-in"
                    .into(),
            });
        }
        if outcome.backup_eligible && !policy.allow_synced_passkeys {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "synced passkeys are disabled by tenant policy".into(),
            });
        }
        if !outcome.backup_eligible && !policy.allow_device_bound_passkeys {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "device-bound passkeys are disabled by tenant policy".into(),
            });
        }

        // Emit risk signal on counter regression (synced passkeys reporting 0 -> 0 are ignored).
        if is_counter_regression(cred.sign_count, outcome.sign_count) {
            tracing::warn!(
                target: "rciam::metrics",
                metric = "authenticator.webauthn.verify",
                tenant_id = %tenant.id,
                outcome = "counter_anomaly",
                "authenticator metric"
            );
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Failure,
                tenant_ref.clone(),
                Some(ActorRef::user(cred.user_id)),
                AuditDetails::AuthenticatorCounterAnomaly {
                    user_id: cred.user_id,
                    authenticator_id: cred.authenticator_id,
                    previous_count: cred.sign_count,
                    reported_count: outcome.sign_count,
                },
            ));
        }

        let updated_json = outcome
            .updated_passkey_json
            .as_ref()
            .unwrap_or(&cred.passkey_json);
        self.authenticators
            .update_webauthn_counter_and_backup(
                tenant.id,
                cred.authenticator_id,
                cred.sign_count.max(outcome.sign_count),
                outcome.backup_state,
                updated_json,
            )
            .await?;
        self.authenticators
            .touch_last_used(tenant.id, cred.authenticator_id, now)
            .await?;

        let user = self
            .users
            .find_by_id(tenant.id, cred.user_id)
            .await?
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user not found".into(),
            })?;
        if !user.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user account is disabled".into(),
            });
        }
        let (recovery_required_at, reenrollment_required_at) = self
            .authenticators
            .get_user_security_flags(tenant.id, user.id)
            .await?;
        if recovery_required_at.is_some() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "account recovery is required before signing in".into(),
            });
        }
        if reenrollment_required_at.is_some() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "authenticator re-enrollment is required before signing in".into(),
            });
        }

        let (amr, acr) = compute_amr_and_acr(&[VerifiedFactor::Passkey {
            uv: outcome.user_verified,
            device_bound: !outcome.backup_eligible,
            attested: cred.attestation_verified,
        }]);
        let required = tenant.settings.authenticators.required_assurance;
        if required >= rciam_domain::models::mfa::AssuranceLevel::Aal2 && !outcome.user_verified {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "user verification is required by tenant assurance policy".into(),
            });
        }
        if required >= rciam_domain::models::mfa::AssuranceLevel::Aal3
            && (outcome.backup_eligible || !cred.attestation_verified)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description:
                    "device-bound, attested phishing-resistant authenticator required for AAL3"
                        .into(),
            });
        }
        let mut session = new_session(tenant, user.id, amr);
        session.acr = acr;
        if outcome.user_verified {
            session.factor_auth_times.insert("aal2".into(), now);
            session
                .factor_auth_times
                .insert("phishing_resistant".into(), now);
        }
        self.sessions.create(&session).await?;

        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref.clone(),
            Some(ActorRef::user(user.id)),
            AuditDetails::MfaChallengeSuccess {
                user_id: user.id,
                factor: MfaFactor::Passkey,
            },
        ));
        self.audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            tenant_ref,
            Some(ActorRef::user(user.id)),
            AuditDetails::LoginSuccess {
                user_id: user.id,
                method: LoginMethod::Passkey,
                mfa_required: false,
            },
        ));
        tracing::info!(
            target: "rciam::metrics",
            metric = "authenticator.webauthn.verify",
            tenant_id = %tenant.id,
            outcome = "verified",
            "authenticator metric"
        );
        Ok(session)
    }

    #[must_use]
    pub fn users_repo(&self) -> &dyn UserRepository {
        self.users.as_ref()
    }

    #[must_use]
    pub fn authenticators_repo(&self) -> &dyn AuthenticatorRepository {
        self.authenticators.as_ref()
    }

    #[must_use]
    pub fn passkeys_provider(&self) -> &dyn PasskeyProvider {
        self.passkeys.as_ref()
    }

    /// Ensures a user's session ID is valid for future self-service calls.
    pub async fn get_active_user(
        &self,
        tenant_id: rciam_domain::values::ids::TenantId,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        Ok(self.users.find_by_id(tenant_id, user_id).await?.is_some())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rciam_domain::models::mfa::{
        Authenticator, AuthenticatorKind, PasskeyCredential, WebAuthnAuthOutcome,
        WebAuthnCeremonyState, WebAuthnCredential,
    };
    use rciam_domain::models::tenant::{SessionPolicy, TenantSettings};
    use rciam_domain::models::user::{Group, User};
    use rciam_domain::values::ids::{SessionId, TenantId};
    use rciam_domain::values::web::{EmailAddress, IssuerUrl, TenantSlug};
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct StubUsers(User);
    #[async_trait]
    impl UserRepository for StubUsers {
        async fn upsert(&self, _: &User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_by_id(&self, t: TenantId, id: UserId) -> Result<Option<User>, DomainError> {
            Ok((self.0.tenant_id == t && self.0.id == id).then(|| self.0.clone()))
        }
        async fn find_by_email(
            &self,
            _: TenantId,
            _: &EmailAddress,
        ) -> Result<Option<User>, DomainError> {
            Ok(Some(self.0.clone()))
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
    struct StubSessions(Mutex<Vec<Session>>);
    #[async_trait]
    impl SessionRepository for StubSessions {
        async fn create(&self, s: &Session) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(s.clone());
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
            _: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn touch_if_active(
            &self,
            _: TenantId,
            _: SessionId,
            _: chrono::DateTime<Utc>,
            _: &SessionPolicy,
        ) -> Result<Option<Session>, DomainError> {
            Ok(None)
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
        async fn revoke_all_for_user(&self, _: TenantId, _: UserId) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct StubChallenges(Mutex<Vec<WebAuthnChallenge>>);
    #[async_trait]
    impl PasskeyRepository for StubChallenges {
        async fn save_passkey(&self, _: &PasskeyCredential) -> Result<(), DomainError> {
            Ok(())
        }
        async fn list_passkeys_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<PasskeyCredential>, DomainError> {
            Ok(Vec::new())
        }
        async fn find_user_by_credential_id(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<UserId>, DomainError> {
            Ok(None)
        }
        async fn save_ceremony(&self, _: &WebAuthnCeremonyState) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_ceremony(
            &self,
            _: TenantId,
            _: Uuid,
            _: &str,
        ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
            Ok(None)
        }
        async fn save_webauthn_challenge(&self, c: &WebAuthnChallenge) -> Result<(), DomainError> {
            self.0.lock().unwrap().push(c.clone());
            Ok(())
        }
        async fn consume_webauthn_challenge(
            &self,
            t: TenantId,
            id: Uuid,
            k: WebAuthnCeremonyKind,
            b: Option<&str>,
            now: chrono::DateTime<Utc>,
        ) -> Result<Option<WebAuthnChallenge>, DomainError> {
            let mut list = self.0.lock().unwrap();
            let Some(c) = list.iter_mut().find(|c| {
                c.tenant_id == t
                    && c.id == id
                    && c.ceremony_kind == k
                    && c.consumed_at.is_none()
                    && c.expires_at > now
                    && c.browser_binding_hash.as_deref() == b
            }) else {
                return Ok(None);
            };
            c.consumed_at = Some(now);
            Ok(Some(c.clone()))
        }
    }

    struct StubAuthenticators {
        auth: Mutex<Authenticator>,
        cred: Mutex<WebAuthnCredential>,
    }
    #[async_trait]
    impl AuthenticatorRepository for StubAuthenticators {
        async fn create(&self, _: &Authenticator) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_by_id(
            &self,
            t: TenantId,
            id: Uuid,
        ) -> Result<Option<Authenticator>, DomainError> {
            let a = self.auth.lock().unwrap();
            Ok((a.tenant_id == t && a.id == id).then(|| a.clone()))
        }
        async fn list_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<Authenticator>, DomainError> {
            Ok(vec![self.auth.lock().unwrap().clone()])
        }
        async fn count_active_by_kind(
            &self,
            _: TenantId,
            _: UserId,
            _: AuthenticatorKind,
        ) -> Result<u32, DomainError> {
            Ok(1)
        }
        async fn rename(
            &self,
            _: TenantId,
            _: Uuid,
            _: &str,
        ) -> Result<Option<Authenticator>, DomainError> {
            Ok(None)
        }
        async fn update_status(
            &self,
            _: TenantId,
            _: Uuid,
            _: AuthenticatorStatus,
            _: &str,
            _: Option<&str>,
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<Authenticator>, DomainError> {
            Ok(None)
        }
        async fn touch_last_used(
            &self,
            _: TenantId,
            _: Uuid,
            _: chrono::DateTime<Utc>,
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
            tenant_id: TenantId,
            rp_id: &str,
            cid: &[u8],
        ) -> Result<Option<WebAuthnCredential>, DomainError> {
            let c = self.cred.lock().unwrap();
            Ok(
                (c.tenant_id == tenant_id && c.rp_id == rp_id && c.credential_id == cid)
                    .then(|| c.clone()),
            )
        }
        async fn list_webauthn_for_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Vec<WebAuthnCredential>, DomainError> {
            Ok(vec![self.cred.lock().unwrap().clone()])
        }
        async fn update_webauthn_counter_and_backup(
            &self,
            _: TenantId,
            _: Uuid,
            sign_count: i64,
            backup_state: bool,
            _: &serde_json::Value,
        ) -> Result<(), DomainError> {
            let mut c = self.cred.lock().unwrap();
            c.sign_count = sign_count;
            c.backup_state = backup_state;
            Ok(())
        }
    }

    struct StubPasskeyProvider {
        handle: Uuid,
        uv: bool,
        sign_count: i64,
    }
    #[async_trait]
    impl PasskeyProvider for StubPasskeyProvider {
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
        async fn start_discoverable_authentication_l3(
            &self,
            _: &str,
            _: &str,
            _: &[String],
        ) -> Result<(serde_json::Value, serde_json::Value), DomainError> {
            Ok((serde_json::json!({"publicKey":{}}), serde_json::json!({})))
        }
        fn identify_discoverable_credential(
            &self,
            _: &serde_json::Value,
        ) -> Result<(Uuid, Vec<u8>), DomainError> {
            Ok((self.handle, b"cred-1".to_vec()))
        }
        async fn finish_discoverable_authentication_l3(
            &self,
            _: &str,
            _: &str,
            _: &[String],
            _: serde_json::Value,
            _: serde_json::Value,
            _: Vec<serde_json::Value>,
        ) -> Result<WebAuthnAuthOutcome, DomainError> {
            Ok(WebAuthnAuthOutcome {
                credential_id: b"cred-1".to_vec(),
                user_handle: Some(self.handle.as_bytes().to_vec()),
                sign_count: self.sign_count,
                user_verified: self.uv,
                backup_eligible: true,
                backup_state: true,
                updated_passkey_json: None,
            })
        }
    }

    #[derive(Default)]
    struct CaptureAudit(Mutex<Vec<AuditEventDraft>>);
    impl AuditPublisher for CaptureAudit {
        fn publish(&self, event: AuditEventDraft) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn setup(
        enabled: bool,
        status: AuthenticatorStatus,
        prev_count: i64,
        new_count: i64,
        uv: bool,
    ) -> (Tenant, WebAuthnService, Arc<CaptureAudit>) {
        let now = Utc::now();
        let mut settings = TenantSettings::default();
        settings.authenticators.webauthn.enabled = enabled;
        settings.authenticators.webauthn.rp_id = Some("auth.example.com".into());
        settings.authenticators.webauthn.allowed_origins = vec!["https://auth.example.com".into()];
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
        let auth_id = Uuid::new_v4();
        let handle = Uuid::new_v4();
        let auth = Authenticator {
            id: auth_id,
            tenant_id: tenant.id,
            user_id: user.id,
            kind: AuthenticatorKind::Passkey,
            name: "Laptop".into(),
            status,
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
        let cred = WebAuthnCredential {
            authenticator_id: auth_id,
            tenant_id: tenant.id,
            user_id: user.id,
            rp_id: "auth.example.com".into(),
            credential_id: b"cred-1".to_vec(),
            public_key_cose: Vec::new(),
            passkey_json: serde_json::json!({}),
            algorithm: -7,
            sign_count: prev_count,
            aaguid: None,
            transports: Vec::new(),
            uv_capable: true,
            backup_eligible: true,
            backup_state: false,
            attestation_format: None,
            attestation_verified: false,
            user_handle: handle.as_bytes().to_vec(),
            created_at: now,
        };
        let audit = Arc::new(CaptureAudit::default());
        let svc = WebAuthnService::new(
            Arc::new(StubUsers(user)),
            Arc::new(StubSessions::default()),
            Arc::new(StubChallenges::default()),
            Arc::new(StubAuthenticators {
                auth: Mutex::new(auth),
                cred: Mutex::new(cred),
            }),
            Arc::new(StubPasskeyProvider {
                handle,
                uv,
                sign_count: new_count,
            }),
        )
        .with_audit_publisher(audit.clone());
        (tenant, svc, audit)
    }

    #[test]
    fn counter_regression_ignores_synced_zero_counters() {
        assert!(!is_counter_regression(0, 0));
        assert!(!is_counter_regression(0, 5));
        assert!(!is_counter_regression(5, 6));
        assert!(is_counter_regression(5, 5));
        assert!(is_counter_regression(5, 3));
    }

    #[tokio::test]
    async fn enforces_flag_browser_binding_revocation_uv_and_counter_anomaly() {
        let (disabled_tenant, disabled_svc, _) =
            setup(false, AuthenticatorStatus::Active, 0, 0, true);
        assert!(
            disabled_svc
                .start_discoverable_authentication(&disabled_tenant, None)
                .await
                .is_err()
        );

        let (tenant, svc, audit) = setup(true, AuthenticatorStatus::Active, 5, 3, true);
        let (cid, _) = svc
            .start_discoverable_authentication(&tenant, Some("bind-1".into()))
            .await
            .unwrap();
        // Wrong browser binding fails.
        assert!(
            svc.finish_discoverable_authentication(
                &tenant,
                cid,
                Some("wrong"),
                serde_json::json!({})
            )
            .await
            .is_err()
        );
        // Valid browser binding succeeds and records counter anomaly + verified AAL2/AMR.
        let session = svc
            .finish_discoverable_authentication(&tenant, cid, Some("bind-1"), serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(session.amr, vec!["fido", "uv"]);
        assert_eq!(session.acr.as_deref(), Some("urn:rciam:aal2"));
        assert!(
            audit
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e.details, AuditDetails::AuthenticatorCounterAnomaly { .. }))
        );
        // Replay fails immediately.
        assert!(
            svc.finish_discoverable_authentication(
                &tenant,
                cid,
                Some("bind-1"),
                serde_json::json!({})
            )
            .await
            .is_err()
        );

        // Revoked authenticator fails immediately.
        let (rev_tenant, rev_svc, _) = setup(true, AuthenticatorStatus::Revoked, 0, 0, true);
        let (cid2, _) = rev_svc
            .start_discoverable_authentication(&rev_tenant, None)
            .await
            .unwrap();
        assert!(
            rev_svc
                .finish_discoverable_authentication(&rev_tenant, cid2, None, serde_json::json!({}))
                .await
                .is_err()
        );

        // Missing UV rejected when passwordless UV is Required.
        let (uv_tenant, uv_svc, _) = setup(true, AuthenticatorStatus::Active, 0, 0, false);
        let (cid3, _) = uv_svc
            .start_discoverable_authentication(&uv_tenant, None)
            .await
            .unwrap();
        assert!(
            uv_svc
                .finish_discoverable_authentication(&uv_tenant, cid3, None, serde_json::json!({}))
                .await
                .is_err()
        );
    }
}
