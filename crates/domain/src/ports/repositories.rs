use std::collections::HashMap;

use async_trait::async_trait;

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use uuid::Uuid;

use crate::error::DomainError;
use crate::models::auth_flow::{AuthFlow, AuthFlowSession};
use crate::models::client::{Client, ClientAssignments};
use crate::models::consent::UserConsent;
use crate::models::federation::{
    FederationAuthState, FederationDryRunResult, FederationDryRunSession, FederationDryRunStatus,
    IdentityProvider, PendingFederatedLinkRecord, ProvisionUserAndLinkResult,
    UnlinkIdentityOutcome, UserFederatedIdentity,
};
use crate::models::key::{EncryptionKey, KeyStatus, SigningKey};
use crate::models::mfa::{
    Authenticator, AuthenticatorKind, AuthenticatorStatus, EmailOtpChallenge, EmailOtpPurpose,
    EmailOtpVerifyResult, EnrollmentInvitation, MfaPendingSession, PasskeyCredential,
    RegistrationIntent, TotpEnrollment, WebAuthnCeremonyKind, WebAuthnCeremonyState,
    WebAuthnChallenge, WebAuthnCredential,
};
use crate::models::organization::{
    Organization, OrganizationIdpBinding, OrganizationInvitation, OrganizationMember,
    OrganizationMemberDetail,
};
use crate::models::rbac::{Permission, Role, RoleAssignment, RoleResolutionQuery};
use crate::models::resource::Resource;
use crate::models::session::{Session, SessionClientParticipant};
use crate::models::tenant::{LockoutPolicy, ScopeDefinition, SessionPolicy, Tenant};
use crate::models::token::{
    AuthorizationCode, DeviceCodeRecord, PushedAuthorizationRequest, RefreshTokenRecord,
};
use crate::models::token_contract::TokenContract;
use crate::models::user::{
    EmailVerificationToken, FailedLoginResult, Group, MfaRecoveryCode, PasswordResetToken, User,
};
use crate::models::user_store::UserStore;
use crate::models::webhook::{
    WebhookDelivery, WebhookDeliveryFilter, WebhookDeliveryStatus, WebhookSubscription,
};
use crate::values::ids::{ClientId, GroupId, KeyId, OrganizationId, SessionId, TenantId, UserId};
use crate::values::web::{EmailAddress, IssuerUrl, TenantSlug};

/// Outbound persistence port for tenant aggregates.
#[async_trait]
pub trait TenantRepository: Send + Sync {
    async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError>;
    async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError>;
    async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError>;
    async fn list_all(&self) -> Result<Vec<Tenant>, DomainError>;
    async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError>;
    async fn health_check(&self) -> Result<(), DomainError>;
}

/// Outbound persistence port for global OAuth 2.0 / OIDC scope definitions.
#[async_trait]
pub trait GlobalScopeRepository: Send + Sync {
    async fn list_all(&self) -> Result<Vec<ScopeDefinition>, DomainError>;
    async fn upsert(&self, scope: &ScopeDefinition) -> Result<(), DomainError>;
    async fn delete(&self, name: &str) -> Result<bool, DomainError>;
}

/// Outbound persistence port for instance-wide platform settings.
#[async_trait]
pub trait GlobalSettingsRepository: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<serde_json::Value>, DomainError>;
    async fn set(&self, key: &str, value: &serde_json::Value) -> Result<(), DomainError>;
    async fn delete(&self, key: &str) -> Result<bool, DomainError>;
}

/// Outbound persistence port for tenant-scoped OAuth/OIDC clients.
#[async_trait]
pub trait ClientRepository: Send + Sync {
    async fn find(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<Option<Client>, DomainError>;
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError>;
    async fn upsert(&self, client: &Client) -> Result<(), DomainError>;

    /// Returns the optional local user and group assignments restricting login to `client_id`.
    /// Empty assignments mean access is unrestricted (all tenant users may log in).
    async fn get_assignments(
        &self,
        _tenant_id: TenantId,
        _client_id: &ClientId,
    ) -> Result<ClientAssignments, DomainError> {
        Ok(ClientAssignments::default())
    }

    /// Replaces local user and group assignments restricting login to `client_id`.
    /// Passing empty vectors removes all restrictions.
    async fn set_assignments(
        &self,
        _tenant_id: TenantId,
        _client_id: &ClientId,
        _assignments: &ClientAssignments,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Outbound persistence port for per-tenant signing keys.
#[async_trait]
pub trait KeyRepository: Send + Sync {
    /// Returns `Active` keys and `Retiring` keys still within their grace period (`retires_at > NOW()`).
    async fn list_valid(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError>;
    /// Returns all `Active` signing keys for the tenant.
    async fn list_active(&self, tenant_id: TenantId) -> Result<Vec<SigningKey>, DomainError>;
    /// Returns an `Active` signing key for the tenant.
    async fn get_active(&self, tenant_id: TenantId) -> Result<Option<SigningKey>, DomainError>;
    async fn save(&self, key: &SigningKey) -> Result<(), DomainError>;
    async fn deactivate(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        retires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn update_status(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        status: KeyStatus,
    ) -> Result<(), DomainError>;

    /// Returns `Active` and `Retiring` encryption keys still within their grace period.
    async fn list_valid_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError>;
    /// Returns all `Active` encryption keys for the tenant.
    async fn list_active_encryption_keys(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<EncryptionKey>, DomainError>;
    /// Returns an `Active` encryption key for the tenant.
    async fn get_active_encryption_key(
        &self,
        tenant_id: TenantId,
    ) -> Result<Option<EncryptionKey>, DomainError>;
    async fn save_encryption_key(&self, key: &EncryptionKey) -> Result<(), DomainError>;
    async fn deactivate_encryption_key(
        &self,
        tenant_id: TenantId,
        key_id: &KeyId,
        retires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

/// Outbound persistence port for tenant-scoped users and groups.
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<User>, DomainError>;
    async fn find_by_email(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
    ) -> Result<Option<User>, DomainError>;
    /// Finds a user by case-insensitive username within `tenant_id`.
    async fn find_by_username(
        &self,
        _tenant_id: TenantId,
        _username: &str,
    ) -> Result<Option<User>, DomainError> {
        Ok(None)
    }
    /// Finds a user by login identifier (case-insensitive username or email) within `tenant_id`.
    async fn find_by_identifier(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<User>, DomainError> {
        if let Some(u) = self.find_by_username(tenant_id, identifier).await? {
            return Ok(Some(u));
        }
        if let Ok(email) = EmailAddress::parse(identifier) {
            return self.find_by_email(tenant_id, &email).await;
        }
        Ok(None)
    }
    /// Finds a user linked to `(user_store_id, external_id)` within `tenant_id`.
    async fn find_by_external_id(
        &self,
        _tenant_id: TenantId,
        _user_store_id: Uuid,
        _external_id: &str,
    ) -> Result<Option<User>, DomainError> {
        Ok(None)
    }
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError>;
    /// Lists the distinct tag keys present on users in the tenant.
    async fn list_tag_keys_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<std::collections::BTreeSet<String>, DomainError> {
        let users = self.list_for_tenant(tenant_id).await?;
        Ok(users.into_iter().flat_map(|u| u.tags.into_keys()).collect())
    }
    /// Lists tenant users with pagination and optional case-insensitive search on email or display name.
    async fn list_for_tenant_paginated(
        &self,
        tenant_id: TenantId,
        limit: usize,
        offset: usize,
        search: Option<&str>,
    ) -> Result<(Vec<User>, u64), DomainError> {
        let users = self.list_for_tenant(tenant_id).await?;
        let needle = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let mut filtered: Vec<User> = match needle {
            Some(q) => users
                .into_iter()
                .filter(|u| {
                    u.email.as_str().to_lowercase().contains(&q)
                        || u.display_name
                            .as_deref()
                            .is_some_and(|dn| dn.to_lowercase().contains(&q))
                })
                .collect(),
            None => users,
        };
        filtered.sort_by(|a, b| a.email.as_str().cmp(b.email.as_str()));
        let total = filtered.len() as u64;
        let page = filtered.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }
    async fn upsert(&self, user: &User) -> Result<(), DomainError>;
    async fn update_user(&self, user: &User) -> Result<(), DomainError>;
    async fn update_password(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        password_hash: SecretString,
    ) -> Result<(), DomainError>;
    async fn mark_email_verified(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError>;
    /// Atomically records a failed password attempt and applies lockout when policy threshold is met.
    async fn record_failed_login(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _policy: &LockoutPolicy,
        _now: DateTime<Utc>,
    ) -> Result<FailedLoginResult, DomainError> {
        Ok(FailedLoginResult {
            failed_login_attempts: 0,
            locked_until: None,
            newly_locked: false,
        })
    }
    /// Clears persisted failed password attempts and lockout timestamps after a valid login or reset.
    async fn reset_failed_logins(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }
    /// Unlocks a user account and resets failure counters, returning the updated user if found.
    async fn unlock_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<User>, DomainError> {
        self.reset_failed_logins(tenant_id, user_id).await?;
        self.find_by_id(tenant_id, user_id).await
    }
    async fn list_groups_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<Group>, DomainError>;
    async fn list_groups_for_users(
        &self,
        tenant_id: TenantId,
        user_ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<Group>>, DomainError>;
    async fn list_groups(&self, tenant_id: TenantId) -> Result<Vec<Group>, DomainError>;
    async fn count_group_members(
        &self,
        tenant_id: TenantId,
    ) -> Result<HashMap<GroupId, usize>, DomainError>;
    async fn upsert_group(&self, group: &Group) -> Result<(), DomainError>;
    /// Updates an existing group's name and description by `(tenant_id, id)`.
    /// Returns `Ok(false)` if no matching group exists in the tenant.
    async fn update_group(&self, _group: &Group) -> Result<bool, DomainError> {
        Err(DomainError::Internal(
            "update_group not implemented for UserRepository".into(),
        ))
    }
    /// Lists all users currently assigned to `group_id` within `tenant_id`.
    async fn list_group_members(
        &self,
        _tenant_id: TenantId,
        _group_id: GroupId,
    ) -> Result<Vec<User>, DomainError> {
        Err(DomainError::Internal(
            "list_group_members not implemented for UserRepository".into(),
        ))
    }
    /// Incrementally adds and/or removes members for `group_id` without replacing existing members.
    async fn patch_group_members(
        &self,
        _tenant_id: TenantId,
        _group_id: GroupId,
        _add_user_ids: &[UserId],
        _remove_user_ids: &[UserId],
    ) -> Result<(), DomainError> {
        Err(DomainError::Internal(
            "patch_group_members not implemented for UserRepository".into(),
        ))
    }
    async fn set_user_groups(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        group_ids: &[GroupId],
    ) -> Result<(), DomainError>;
    async fn set_group_members(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
        user_ids: &[UserId],
    ) -> Result<(), DomainError>;
    /// Synchronizes store-managed group memberships for `user_id`.
    /// Creates missing tenant groups by name, inserts memberships with `source_store_id = store_id`,
    /// and removes stale memberships ONLY where `source_store_id = store_id` (preserving manual local rows).
    async fn sync_store_groups(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _store_id: Uuid,
        _group_names: &[String],
    ) -> Result<Vec<Group>, DomainError> {
        Ok(Vec::new())
    }

    /// Synchronizes IdP-managed group memberships for `user_id`.
    /// Creates missing tenant groups by name, inserts memberships with `source_idp_id = idp_id`,
    /// and removes stale memberships ONLY where `source_idp_id = idp_id` (preserving manual and user-store rows).
    async fn sync_idp_groups(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _idp_id: Uuid,
        _group_names: &[String],
    ) -> Result<Vec<Group>, DomainError> {
        Ok(Vec::new())
    }
}

/// Outbound persistence port for single-use email verification tokens.
#[async_trait]
pub trait EmailVerificationRepository: Send + Sync {
    async fn save(&self, token: &EmailVerificationToken) -> Result<(), DomainError>;
    async fn consume(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<EmailVerificationToken>, DomainError>;
    async fn invalidate_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError>;
}

/// Outbound persistence port for server-side user sessions.
#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn create(&self, session: &Session) -> Result<(), DomainError>;
    async fn find_active(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError>;
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError>;
    async fn list_active_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<Session>, DomainError>;
    async fn find_active_by_upstream(
        &self,
        tenant_id: TenantId,
        idp_slug: &str,
        upstream_sid: Option<&str>,
        upstream_subject: Option<&str>,
    ) -> Result<Vec<Session>, DomainError>;
    async fn touch_activity(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    /// Validates and touches an active session. Persistent implementations must perform
    /// the check and update atomically with respect to revocation.
    async fn touch_if_active(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        at: DateTime<Utc>,
        policy: &SessionPolicy,
    ) -> Result<Option<Session>, DomainError> {
        let Some(mut session) = self.find_by_id(tenant_id, session_id).await? else {
            return Ok(None);
        };
        if !session.is_active_at(at, policy) {
            return Ok(None);
        }
        self.touch_activity(tenant_id, session_id, at).await?;
        session.last_activity_at = at;
        Ok(Some(session))
    }
    async fn extend(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        new_expires_at: DateTime<Utc>,
        activity_at: DateTime<Utc>,
    ) -> Result<Option<Session>, DomainError>;
    async fn revoke(&self, tenant_id: TenantId, session_id: SessionId) -> Result<(), DomainError>;
    /// Revokes every active session belonging to a local user (e.g. when the user is disabled).
    async fn revoke_all_for_user(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Records that a client received tokens under `participant.session_id`.
    async fn record_client_participation(
        &self,
        _participant: &SessionClientParticipant,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Lists all relying party clients that participated in `session_id`.
    async fn list_client_participants(
        &self,
        _tenant_id: TenantId,
        _session_id: SessionId,
    ) -> Result<Vec<SessionClientParticipant>, DomainError> {
        Ok(Vec::new())
    }

    /// Marks `client_id` as having been notified of logout for `session_id`.
    async fn mark_client_logged_out(
        &self,
        _tenant_id: TenantId,
        _session_id: SessionId,
        _client_id: &ClientId,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Outbound persistence port for authorization codes and rotating refresh token families.
#[async_trait]
pub trait TokenRepository: Send + Sync {
    async fn save_auth_code(&self, code: &AuthorizationCode) -> Result<(), DomainError>;
    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_hash: &str,
    ) -> Result<Option<AuthorizationCode>, DomainError>;
    /// Returns the `session_id` of an already-consumed authorization code, if any,
    /// so callers can revoke tokens/sessions on code replay (RFC 6749 §4.1.2).
    async fn find_consumed_auth_code_session(
        &self,
        _tenant_id: TenantId,
        _code_hash: &str,
    ) -> Result<Option<SessionId>, DomainError> {
        Ok(None)
    }

    async fn save_refresh_token(&self, token: &RefreshTokenRecord) -> Result<(), DomainError>;
    async fn find_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, DomainError>;
    /// Atomically marks a refresh token as used (rotated).
    ///
    /// Returns `true` only for the single caller that transitioned the token from unused to
    /// used while it was neither revoked nor expired at `used_at`. Concurrent or repeated
    /// callers receive `false`, which callers must treat as token replay.
    async fn consume_refresh_token(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
    async fn revoke_refresh_token_family(
        &self,
        tenant_id: TenantId,
        family_id: Uuid,
    ) -> Result<(), DomainError>;
    async fn revoke_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<(), DomainError>;
    async fn revoke_refresh_token_families_by_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), DomainError>;
    /// Revokes every refresh token family issued to a local user (e.g. when the user is disabled).
    async fn revoke_refresh_token_families_by_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError>;

    async fn save_device_code(&self, record: &DeviceCodeRecord) -> Result<(), DomainError>;
    async fn find_device_code_by_hash(
        &self,
        tenant_id: TenantId,
        device_code_hash: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError>;
    async fn find_device_code_by_user_code(
        &self,
        tenant_id: TenantId,
        user_code: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError>;
    /// Atomically consumes an approved, unexpired, not-yet-consumed device code so it can be
    /// redeemed for tokens exactly once. Returns the record when this caller won the race.
    async fn consume_approved_device_code(
        &self,
        tenant_id: TenantId,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceCodeRecord>, DomainError>;
    async fn update_device_code_poll(
        &self,
        id: Uuid,
        polled_at: DateTime<Utc>,
    ) -> Result<(), DomainError>;
    async fn authorize_device_code(
        &self,
        tenant_id: TenantId,
        user_code: &str,
        user_id: Option<UserId>,
        session_id: Option<SessionId>,
        approved: bool,
    ) -> Result<bool, DomainError>;
    /// Records a DPoP proof `jti` for replay prevention; returns `false` if already seen.
    async fn consume_dpop_jti(
        &self,
        tenant_id: TenantId,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError>;

    /// Atomically records an assertion or logout `jti` for replay prevention under
    /// `(tenant_id, scope_key, jti)`. Returns `false` if an unexpired entry already exists.
    async fn consume_assertion_jti(
        &self,
        _tenant_id: TenantId,
        _scope_key: &str,
        _jti: &str,
        _expires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        Ok(true)
    }

    async fn save_par(&self, par: &PushedAuthorizationRequest) -> Result<(), DomainError>;
    async fn find_active_par(
        &self,
        tenant_id: TenantId,
        request_uri_hash: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, DomainError>;
    async fn consume_par(
        &self,
        tenant_id: TenantId,
        request_uri_hash: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, DomainError>;
}

/// Outbound persistence port for user scope consent decisions.
#[async_trait]
pub trait ConsentRepository: Send + Sync {
    async fn find_by_user_and_client(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        client_id: &ClientId,
    ) -> Result<Option<UserConsent>, DomainError>;

    async fn record(&self, consent: &UserConsent) -> Result<(), DomainError>;
}

/// Outbound port for resolving OAuth Client ID Metadata Documents (`https://` client IDs).
#[async_trait]
pub trait CimdResolver: Send + Sync {
    async fn resolve(&self, tenant: &Tenant, client_id: &ClientId) -> Result<Client, DomainError>;
}

/// Outbound persistence port for MFA enrollments, Email OTP challenges, and pending MFA logins.
#[async_trait]
pub trait MfaRepository: Send + Sync {
    async fn save_totp(&self, enrollment: &TotpEnrollment) -> Result<(), DomainError>;
    async fn find_totp_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<TotpEnrollment>, DomainError>;
    async fn mark_totp_verified(&self, tenant_id: TenantId, id: Uuid) -> Result<(), DomainError>;

    /// Returns the last accepted RFC 6238 TOTP time-step for `(tenant_id, user_id)`, if any.
    async fn get_totp_last_used_step(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<Option<i64>, DomainError> {
        Ok(None)
    }

    /// Atomically records `step` as the highest accepted TOTP step for `(tenant_id, user_id)`.
    /// Returns `Ok(true)` if recorded (strictly newer than previous), `Ok(false)` on same-step replay.
    async fn record_totp_step(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _step: i64,
    ) -> Result<bool, DomainError> {
        Ok(true)
    }

    async fn save_email_otp(&self, challenge: &EmailOtpChallenge) -> Result<(), DomainError>;
    async fn consume_email_otp(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        code_hash: &str,
    ) -> Result<Option<EmailOtpChallenge>, DomainError>;

    /// Invalidates any previously active (unconsumed, non-invalidated) Email OTP challenges
    /// for `(tenant_id, user_id, purpose)`.
    async fn invalidate_active_email_otps(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _purpose: EmailOtpPurpose,
        _now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Atomically checks attempt count, compares the keyed HMAC digest, increments
    /// `attempt_count`, and marks `consumed_at` on match.
    #[allow(clippy::too_many_arguments)]
    async fn verify_and_consume_email_otp(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        _purpose: EmailOtpPurpose,
        _destination_email: Option<&str>,
        _login_tx_id: Option<Uuid>,
        expected_hmac: &str,
        _now: DateTime<Utc>,
    ) -> Result<EmailOtpVerifyResult, DomainError> {
        match self
            .consume_email_otp(tenant_id, user_id, expected_hmac)
            .await?
        {
            Some(c) => Ok(EmailOtpVerifyResult::Verified(c)),
            None => Ok(EmailOtpVerifyResult::ExhaustedOrExpired),
        }
    }

    /// Returns cumulative consecutive Email OTP verification failures for the user.
    async fn get_consecutive_otp_failures(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<u32, DomainError> {
        Ok(0)
    }

    /// Atomically increments `consecutive_otp_failures` (resending does NOT reset it).
    async fn increment_consecutive_otp_failures(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<u32, DomainError> {
        Ok(0)
    }

    /// Resets `consecutive_otp_failures` after a valid authentication.
    async fn reset_consecutive_otp_failures(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn save_pending_mfa(&self, pending: &MfaPendingSession) -> Result<(), DomainError>;
    async fn consume_pending_mfa(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<MfaPendingSession>, DomainError>;
}

/// Outbound persistence port for WebAuthn passkeys and ceremony state.
#[async_trait]
pub trait PasskeyRepository: Send + Sync {
    async fn save_passkey(&self, cred: &PasskeyCredential) -> Result<(), DomainError>;
    async fn list_passkeys_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredential>, DomainError>;
    async fn find_user_by_credential_id(
        &self,
        tenant_id: TenantId,
        credential_id: &str,
    ) -> Result<Option<UserId>, DomainError>;

    /// Updates the serialized WebAuthn `Passkey` JSON (e.g. incremented `signCount`) after authentication.
    async fn update_passkey_credential(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _credential_id: &str,
        _passkey_json: serde_json::Value,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn save_ceremony(&self, state: &WebAuthnCeremonyState) -> Result<(), DomainError>;
    async fn consume_ceremony(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<WebAuthnCeremonyState>, DomainError>;

    /// Persists a browser-bound, single-use WebAuthn Level 3 challenge.
    async fn save_webauthn_challenge(
        &self,
        _challenge: &WebAuthnChallenge,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Atomically consumes an active, unexpired WebAuthn Level 3 challenge matching
    /// `(tenant_id, id, kind)` and optional `browser_binding_hash`.
    async fn consume_webauthn_challenge(
        &self,
        _tenant_id: TenantId,
        _id: Uuid,
        _kind: WebAuthnCeremonyKind,
        _browser_binding_hash: Option<&str>,
        _now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, DomainError> {
        Ok(None)
    }
}

/// Outbound persistence port for tenant-scoped external IdP configs and auth states.
#[async_trait]
pub trait FederationRepository: Send + Sync {
    async fn find_idp_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError>;
    async fn list_idps(&self, tenant_id: TenantId) -> Result<Vec<IdentityProvider>, DomainError>;
    async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError>;

    async fn save_state(&self, state: &FederationAuthState) -> Result<(), DomainError>;
    async fn consume_state(
        &self,
        tenant_id: TenantId,
        state: &str,
    ) -> Result<Option<FederationAuthState>, DomainError>;

    async fn save_dry_run(&self, _session: &FederationDryRunSession) -> Result<(), DomainError> {
        Err(DomainError::Internal(
            "save_dry_run not implemented for FederationRepository".into(),
        ))
    }

    async fn find_dry_run(
        &self,
        _tenant_id: TenantId,
        _dry_run_id: Uuid,
    ) -> Result<Option<FederationDryRunSession>, DomainError> {
        Err(DomainError::Internal(
            "find_dry_run not implemented for FederationRepository".into(),
        ))
    }

    async fn complete_dry_run(
        &self,
        _tenant_id: TenantId,
        _dry_run_id: Uuid,
        _status: FederationDryRunStatus,
        _result: &FederationDryRunResult,
        _completed_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        Err(DomainError::Internal(
            "complete_dry_run not implemented for FederationRepository".into(),
        ))
    }
}

/// Storage for short-lived, single-use federation login state.
#[async_trait]
pub trait FederationStateRepository: Send + Sync {
    async fn save(&self, state: &FederationAuthState) -> Result<(), DomainError>;
    async fn consume(
        &self,
        tenant_id: TenantId,
        state: &str,
    ) -> Result<Option<FederationAuthState>, DomainError>;
}

/// Outbound port for cluster-safe registration challenge replay prevention and rate limiting.
#[async_trait]
pub trait RegistrationChallengeStore: Send + Sync {
    /// Atomically marks a challenge nonce as consumed for `ttl_secs`.
    /// Returns `Ok(true)` on first use and `Ok(false)` on replay.
    async fn consume_challenge_nonce(
        &self,
        tenant_id: TenantId,
        nonce: &str,
        ttl_secs: u64,
    ) -> Result<bool, DomainError>;

    /// Increments the rate-limit counter for `(tenant_id, key)` within a fixed window.
    /// Returns `Ok(true)` if within `max_attempts`, `Ok(false)` if rate-limited.
    async fn check_rate_limit(
        &self,
        tenant_id: TenantId,
        key: &str,
        max_attempts: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError>;
}

/// Cache invalidation topics shared by publishers and listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTopic {
    Tenant,
    Jwks,
    TokenContracts,
    AuthFlows,
    GlobalScopes,
    Clients,
    Idps,
    Resources,
}

impl CacheTopic {
    /// Returns the stable wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Jwks => "jwks",
            Self::TokenContracts => "token_contracts",
            Self::AuthFlows => "auth_flows",
            Self::GlobalScopes => "global_scopes",
            Self::Clients => "clients",
            Self::Idps => "idps",
            Self::Resources => "resources",
        }
    }

    /// Parses a known wire topic, including the legacy key-cache alias.
    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "tenant" => Some(Self::Tenant),
            "jwks" | "keys" => Some(Self::Jwks),
            "token_contracts" => Some(Self::TokenContracts),
            "auth_flows" => Some(Self::AuthFlows),
            "global_scopes" => Some(Self::GlobalScopes),
            "clients" => Some(Self::Clients),
            "idps" => Some(Self::Idps),
            "resources" => Some(Self::Resources),
            _ => None,
        }
    }
}

/// Outbound port for broadcasting distributed cache invalidation events across cluster nodes.
#[async_trait]
pub trait CacheInvalidator: Send + Sync {
    async fn notify(&self, topic: CacheTopic, tenant_id: TenantId) -> Result<(), DomainError>;
}

/// Outbound persistence port for global (`tenant_id = None`) and tenant-scoped token contracts.
#[async_trait]
pub trait TokenContractRepository: Send + Sync {
    async fn find_by_slug(
        &self,
        tenant_id: Option<TenantId>,
        slug: &str,
    ) -> Result<Option<TokenContract>, DomainError>;

    async fn list_global(&self) -> Result<Vec<TokenContract>, DomainError>;

    async fn list_for_tenant(&self, tenant_id: TenantId)
    -> Result<Vec<TokenContract>, DomainError>;

    async fn upsert(&self, contract: &TokenContract) -> Result<TokenContract, DomainError>;

    async fn delete(&self, tenant_id: Option<TenantId>, slug: &str) -> Result<bool, DomainError>;
}

/// Outbound persistence port for tenant-scoped RFC 8707 Resource definitions.
#[async_trait]
pub trait ResourceRepository: Send + Sync {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Resource>, DomainError>;

    async fn find_by_identifier(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Resource>, DomainError>;

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Resource>, DomainError>;

    async fn upsert(&self, resource: &Resource) -> Result<Resource, DomainError>;

    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError>;
}

/// Outbound persistence port for tenant-scoped authentication flow definitions.
#[async_trait]
pub trait AuthFlowRepository: Send + Sync {
    async fn create(&self, flow: &AuthFlow) -> Result<(), DomainError>;
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<AuthFlow>, DomainError>;
    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<AuthFlow>, DomainError>;
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<AuthFlow>, DomainError>;
    async fn update(&self, flow: &AuthFlow) -> Result<(), DomainError>;
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError>;
}

/// Outbound persistence port for in-progress authentication flow execution sessions.
#[async_trait]
pub trait AuthFlowSessionRepository: Send + Sync {
    async fn create(&self, session: &AuthFlowSession) -> Result<(), DomainError>;
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<AuthFlowSession>, DomainError>;
    async fn update(&self, session: &AuthFlowSession) -> Result<(), DomainError>;
    /// Atomically increments `failed_attempts` for the session and returns the new value,
    /// or `None` if the session no longer exists.
    async fn increment_failed_attempts(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<u32>, DomainError> {
        let Some(mut session) = self.find_by_id(tenant_id, id).await? else {
            return Ok(None);
        };
        session.failed_attempts = session.failed_attempts.saturating_add(1);
        self.update(&session).await?;
        Ok(Some(session.failed_attempts))
    }
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError>;
    async fn cleanup_expired(&self, before: DateTime<Utc>) -> Result<u64, DomainError>;
}

/// Outbound persistence port for tenant-scoped pluggable user stores.
#[async_trait]
pub trait UserStoreRepository: Send + Sync {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<UserStore>, DomainError>;
    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<UserStore>, DomainError>;
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<UserStore>, DomainError>;
    async fn upsert(&self, store: &UserStore) -> Result<(), DomainError>;
    async fn delete(&self, tenant_id: TenantId, slug: &str) -> Result<bool, DomainError>;
}

/// Outbound persistence port for single-use password reset tokens.
#[async_trait]
pub trait PasswordResetRepository: Send + Sync {
    async fn save(&self, token: &PasswordResetToken) -> Result<(), DomainError>;
    async fn find_active_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PasswordResetToken>, DomainError>;
    async fn consume(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PasswordResetToken>, DomainError>;
    async fn invalidate_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError>;
}

/// Outbound persistence port for single-use hashed MFA recovery codes.
#[async_trait]
pub trait MfaRecoveryCodeRepository: Send + Sync {
    async fn replace_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        codes: &[MfaRecoveryCode],
    ) -> Result<(), DomainError>;
    async fn count_unused(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<usize, DomainError>;
    async fn consume(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

/// Outbound persistence port for the unified authenticator model (`authenticators`
/// and `webauthn_credentials`).
#[async_trait]
pub trait AuthenticatorRepository: Send + Sync {
    async fn create(&self, authenticator: &Authenticator) -> Result<(), DomainError>;

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Authenticator>, DomainError>;

    async fn list_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<Authenticator>, DomainError>;

    async fn count_active_by_kind(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        kind: AuthenticatorKind,
    ) -> Result<u32, DomainError>;

    async fn rename(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        name: &str,
    ) -> Result<Option<Authenticator>, DomainError>;

    async fn update_status(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        status: AuthenticatorStatus,
        actor: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<Authenticator>, DomainError>;

    async fn touch_last_used(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError>;

    async fn save_webauthn_credential(
        &self,
        credential: &WebAuthnCredential,
    ) -> Result<(), DomainError>;

    async fn find_webauthn_by_credential_id(
        &self,
        tenant_id: TenantId,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, DomainError>;

    async fn list_webauthn_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<WebAuthnCredential>, DomainError>;

    async fn update_webauthn_counter_and_backup(
        &self,
        tenant_id: TenantId,
        authenticator_id: Uuid,
        sign_count: i64,
        backup_state: bool,
        passkey_json: &serde_json::Value,
    ) -> Result<(), DomainError>;

    /// Atomically revokes an authenticator unless it is the user's last active strong factor
    /// when `require_at_least_one_strong` is true.
    ///
    /// Returns `Ok(Some(authenticator))` on revocation, `Ok(None)` if not found / already revoked,
    /// or `Err(DomainError::Validation(_))` if revoking it would remove the last active strong factor.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_unless_last_strong(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        id: Uuid,
        actor: &str,
        reason: Option<&str>,
        require_at_least_one_strong: bool,
        now: DateTime<Utc>,
    ) -> Result<Option<Authenticator>, DomainError> {
        if require_at_least_one_strong {
            let existing = self.list_for_user(tenant_id, user_id).await?;
            let active_strong = existing
                .iter()
                .filter(|a| {
                    a.status == AuthenticatorStatus::Active && a.kind.is_strong_mfa_device()
                })
                .count();
            if active_strong <= 1 {
                return Err(DomainError::Validation(
                    "cannot remove your last active strong authenticator".into(),
                ));
            }
        }
        self.update_status(
            tenant_id,
            id,
            AuthenticatorStatus::Revoked,
            actor,
            reason,
            now,
        )
        .await
    }

    /// Marks the user account as requiring recovery (e.g. after revoking the last strong factor).
    async fn set_user_recovery_required(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Requires the user to enroll a new strong authenticator before the next full session.
    async fn set_user_reenrollment_required(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Clears `recovery_required_at` on the user record after recovery completes.
    async fn clear_user_recovery_required(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Clears `reenrollment_required_at` on the user record after re-enrollment completes.
    async fn clear_user_reenrollment_required(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    /// Returns `(recovery_required_at, reenrollment_required_at)` for the user.
    async fn get_user_security_flags(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
    ) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>), DomainError> {
        Ok((None, None))
    }

    /// Persists a single-use, short-lived enrollment invitation.
    async fn save_enrollment_invitation(
        &self,
        _invitation: &EnrollmentInvitation,
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Decision returned by a distributed or local HTTP [`RateLimitStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_secs: u64,
    pub remaining: u32,
}

/// Distributed sliding-window HTTP rate limiter store (e.g., Valkey standalone/cluster or in-memory).
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    async fn check_and_record(
        &self,
        tenant_scope: &str,
        bucket: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<RateLimitDecision, DomainError>;
}

/// Atomic multi-dimensional rate limiter for Email OTP and abuse controls.
#[async_trait]
pub trait OtpRateLimitStore: Send + Sync {
    /// Atomically increments the counter for `(namespace, key)` within `window_secs`
    /// and returns `Ok(true)` if the request is permitted (`count <= max_requests`).
    async fn check_and_increment(
        &self,
        namespace: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, DomainError>;
}

/// Asynchronous outbound email job dispatcher (backed by PostgreSQL `background_jobs`).
#[async_trait]
pub trait EmailJobDispatcher: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn enqueue_email_otp(
        &self,
        tenant_id: TenantId,
        to: &str,
        tenant_name: &str,
        purpose: EmailOtpPurpose,
        code: &str,
        expires_in_minutes: u64,
        locale: Option<&str>,
    ) -> Result<(), DomainError>;

    async fn enqueue_security_notice(
        &self,
        tenant_id: TenantId,
        to: &str,
        tenant_name: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), DomainError>;
}

/// Persistence port for pre-verification self-registration intents (`registration_intents`).
#[async_trait]
pub trait RegistrationIntentRepository: Send + Sync {
    async fn upsert_intent(&self, intent: &RegistrationIntent) -> Result<(), DomainError>;

    async fn find_active_intent(
        &self,
        tenant_id: TenantId,
        email: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RegistrationIntent>, DomainError>;

    async fn mark_intent_verified(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

/// Persistence port for general-purpose event webhook subscriptions and deliveries.
#[async_trait]
pub trait WebhookRepository: Send + Sync {
    async fn list_subscriptions(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<WebhookSubscription>, DomainError>;

    async fn list_enabled_subscriptions(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<WebhookSubscription>, DomainError>;

    async fn find_subscription(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<WebhookSubscription>, DomainError>;

    /// Persists a new webhook subscription, enforcing `MAX_WEBHOOKS_PER_TENANT` atomically.
    async fn create_subscription(
        &self,
        sub: &WebhookSubscription,
    ) -> Result<WebhookSubscription, DomainError>;

    async fn update_subscription(
        &self,
        sub: &WebhookSubscription,
    ) -> Result<Option<WebhookSubscription>, DomainError>;

    async fn delete_subscription(&self, tenant_id: TenantId, id: Uuid)
    -> Result<bool, DomainError>;

    /// Persists a pending delivery row and enqueues a matching `background_jobs` entry
    /// atomically. Returns `Ok(false)` when `(subscription_id, event_id)` already exists.
    async fn enqueue_delivery(&self, delivery: &WebhookDelivery) -> Result<bool, DomainError>;

    /// Persists an already-completed delivery row (used by synchronous `/test` deliveries).
    async fn record_completed_delivery(
        &self,
        delivery: &WebhookDelivery,
    ) -> Result<WebhookDelivery, DomainError>;

    async fn find_delivery(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>, DomainError>;

    async fn find_delivery_by_id(
        &self,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>, DomainError>;

    async fn list_deliveries(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        filter: &WebhookDeliveryFilter,
    ) -> Result<(Vec<WebhookDelivery>, i64), DomainError>;

    async fn mark_delivery_succeeded(
        &self,
        delivery_id: Uuid,
        job_id: Uuid,
        http_status: i32,
    ) -> Result<(), DomainError>;

    /// Marks the underlying background job as `'done'` without modifying the delivery row.
    async fn complete_delivery_job(&self, job_id: Uuid) -> Result<(), DomainError>;

    async fn mark_delivery_retry_or_dead_letter(
        &self,
        delivery_id: Uuid,
        job_id: Uuid,
        http_status: Option<i32>,
        error: &str,
        next_retry_at: Option<DateTime<Utc>>,
    ) -> Result<WebhookDeliveryStatus, DomainError>;

    async fn redrive_delivery(
        &self,
        tenant_id: TenantId,
        subscription_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<WebhookDelivery, DomainError>;

    async fn resolve_tenant_id_by_slug(&self, slug: &str) -> Result<Option<TenantId>, DomainError>;
}

/// Persistence port for B2B organizations, memberships, IdP bindings, and invitations.
#[async_trait]
pub trait OrganizationRepository: Send + Sync {
    async fn count(&self, tenant_id: TenantId) -> Result<i64, DomainError>;

    async fn list(
        &self,
        tenant_id: TenantId,
        search: Option<&str>,
    ) -> Result<Vec<Organization>, DomainError>;

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: OrganizationId,
    ) -> Result<Option<Organization>, DomainError>;

    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<Organization>, DomainError>;

    async fn find_by_slug_or_id(
        &self,
        tenant_id: TenantId,
        identifier: &str,
    ) -> Result<Option<Organization>, DomainError>;

    async fn find_by_verified_domain(
        &self,
        tenant_id: TenantId,
        domain: &str,
    ) -> Result<Option<Organization>, DomainError>;

    async fn has_domain_conflict(
        &self,
        tenant_id: TenantId,
        domains: &[String],
        exclude_org_id: Option<OrganizationId>,
    ) -> Result<Option<String>, DomainError>;

    async fn create(&self, org: &Organization) -> Result<Organization, DomainError>;

    async fn update(&self, org: &Organization) -> Result<Option<Organization>, DomainError>;

    async fn delete(&self, tenant_id: TenantId, id: OrganizationId) -> Result<bool, DomainError>;

    async fn list_members(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<OrganizationMemberDetail>, i64), DomainError>;

    async fn find_member(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        user_id: UserId,
    ) -> Result<Option<OrganizationMember>, DomainError>;

    async fn upsert_member(
        &self,
        member: &OrganizationMember,
    ) -> Result<OrganizationMember, DomainError>;

    async fn remove_member(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        user_id: UserId,
    ) -> Result<bool, DomainError>;

    async fn list_user_organizations(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<(Organization, Vec<String>)>, DomainError>;

    async fn list_idps(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationIdpBinding>, DomainError>;

    async fn bind_idp(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        idp_id: Uuid,
        auto_redirect: bool,
    ) -> Result<OrganizationIdpBinding, DomainError>;

    async fn unbind_idp(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        idp_id: Uuid,
    ) -> Result<bool, DomainError>;

    async fn create_invitation(
        &self,
        inv: &OrganizationInvitation,
    ) -> Result<OrganizationInvitation, DomainError>;

    async fn find_invitation_by_id(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
    ) -> Result<Option<OrganizationInvitation>, DomainError>;

    async fn find_invitation_by_token_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<OrganizationInvitation>, DomainError>;

    async fn list_invitations(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
    ) -> Result<Vec<OrganizationInvitation>, DomainError>;

    /// Atomically marks a pending, unexpired invitation as accepted.
    async fn mark_invitation_accepted(
        &self,
        tenant_id: TenantId,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError>;

    /// Atomically marks a pending invitation as accepted and upserts the organization membership
    /// with merged roles in a single transaction. Returns `Ok(None)` if the invitation is no
    /// longer pending or has expired/been revoked.
    async fn accept_invitation_atomic(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
        user_id: UserId,
        invite_roles: &[String],
        now: DateTime<Utc>,
    ) -> Result<Option<OrganizationMember>, DomainError>;

    async fn revoke_invitation(
        &self,
        tenant_id: TenantId,
        org_id: OrganizationId,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError>;
}

/// Persistence port for RBAC roles, permissions, and role assignments.
#[async_trait]
pub trait RbacRepository: Send + Sync {
    async fn list_roles(&self, tenant_id: TenantId) -> Result<Vec<Role>, DomainError>;

    async fn find_role(&self, tenant_id: TenantId, id: Uuid) -> Result<Option<Role>, DomainError>;

    async fn find_role_by_name(
        &self,
        tenant_id: TenantId,
        client_id: Option<&str>,
        name: &str,
    ) -> Result<Option<Role>, DomainError>;

    async fn count_roles(&self, tenant_id: TenantId) -> Result<i64, DomainError>;

    async fn create_role(&self, role: &Role) -> Result<Role, DomainError>;

    async fn update_role(&self, role: &Role) -> Result<Option<Role>, DomainError>;

    async fn delete_role(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError>;

    async fn list_permissions(
        &self,
        tenant_id: TenantId,
        resource_id: Option<Uuid>,
    ) -> Result<Vec<Permission>, DomainError>;

    async fn find_permission(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Permission>, DomainError>;

    async fn count_permissions(&self, tenant_id: TenantId) -> Result<i64, DomainError>;

    async fn create_permission(&self, permission: &Permission) -> Result<Permission, DomainError>;

    async fn delete_permission(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError>;

    async fn list_role_permissions(
        &self,
        tenant_id: TenantId,
        role_id: Uuid,
    ) -> Result<Vec<Permission>, DomainError>;

    /// Replaces the full permission set of `role_id`.
    async fn set_role_permissions(
        &self,
        tenant_id: TenantId,
        role_id: Uuid,
        permission_ids: &[Uuid],
    ) -> Result<(), DomainError>;

    async fn list_user_roles(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<RoleAssignment>, DomainError>;

    /// Replaces the roles assigned to `user_id` within one scope
    /// (`organization_id = None` = tenant-wide).
    async fn set_user_roles(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        organization_id: Option<OrganizationId>,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError>;

    async fn list_group_roles(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
    ) -> Result<Vec<RoleAssignment>, DomainError>;

    async fn set_group_roles(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
        organization_id: Option<OrganizationId>,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError>;

    async fn list_client_roles(
        &self,
        tenant_id: TenantId,
        client_id: &str,
    ) -> Result<Vec<Role>, DomainError>;

    async fn set_client_roles(
        &self,
        tenant_id: TenantId,
        client_id: &str,
        role_ids: &[Uuid],
        granted_by: Option<&str>,
    ) -> Result<(), DomainError>;

    /// Resolves every role that applies to the principal in `query`
    /// (direct, group-inherited, org-scoped, asserted-by-name, and client-assigned).
    async fn resolve_roles(&self, query: &RoleResolutionQuery) -> Result<Vec<Role>, DomainError>;

    /// Loads all permissions attached to any of `role_ids`.
    async fn permissions_for_roles(
        &self,
        tenant_id: TenantId,
        role_ids: &[Uuid],
    ) -> Result<Vec<Permission>, DomainError>;

    /// Synchronizes tenant-scoped direct role assignments managed by an upstream IdP
    /// (`source_idp_id = idp_id`, `organization_id IS NULL`), preserving manual and org-scoped grants.
    /// Does not auto-create undefined roles.
    async fn sync_idp_roles(
        &self,
        _tenant_id: TenantId,
        _user_id: UserId,
        _idp_id: Uuid,
        _role_names: &[String],
    ) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Outbound persistence port for persistent federated account links (`user_federated_identities`).
#[async_trait]
pub trait FederatedIdentityRepository: Send + Sync {
    async fn find_by_external_subject(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<UserFederatedIdentity>, DomainError>;

    async fn list_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<UserFederatedIdentity>, DomainError>;

    async fn count_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<i64, DomainError>;

    async fn create(&self, link: &UserFederatedIdentity) -> Result<(), DomainError>;

    async fn touch_last_login(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        last_login_at: DateTime<Utc>,
        email: Option<&str>,
        email_verified: bool,
    ) -> Result<(), DomainError>;

    async fn delete_by_id(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        id: Uuid,
    ) -> Result<Option<UserFederatedIdentity>, DomainError>;

    /// Atomically inserts a JIT-provisioned local user and its federated identity link.
    /// Never overwrites an existing user row on `(tenant_id, email)` conflict.
    async fn provision_user_and_link(
        &self,
        user: &User,
        link: &UserFederatedIdentity,
    ) -> Result<ProvisionUserAndLinkResult, DomainError>;

    /// Atomically locks the user row, enforces last-auth-method protection, and deletes
    /// the federated identity link when allowed.
    async fn delete_for_user_if_allowed(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        id: Uuid,
    ) -> Result<UnlinkIdentityOutcome, DomainError>;

    /// Persists a single-use server-side pending federated account link record.
    async fn save_pending_link(
        &self,
        record: &PendingFederatedLinkRecord,
    ) -> Result<(), DomainError>;

    /// Loads an unexpired pending federated link without consuming it (for UI re-renders
    /// and password retries).
    async fn get_pending_link(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<PendingFederatedLinkRecord>, DomainError>;

    /// Atomically deletes and returns an unexpired pending federated link record.
    async fn consume_pending_link(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<PendingFederatedLinkRecord>, DomainError>;
}
