use std::collections::BTreeMap;

use chrono::{Duration, Utc};

use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, SessionRevokedBy, TenantRef,
};
use rciam_domain::models::session::{Session, TransientFederatedUser};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::repositories::{
    ClientRepository, SessionRepository, TokenRepository, UserRepository,
};
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};

use crate::audit::NoopAuditPublisher;

/// Constructs a new local-user `Session` bounded by the tenant's `session_policy.max_ttl_secs`.
#[must_use]
pub fn new_session(tenant: &Tenant, user_id: UserId, amr: Vec<String>) -> Session {
    let now = Utc::now();
    let max_ttl = i64::try_from(tenant.settings.session_policy.max_ttl_secs).unwrap_or(43_200);
    let mut factor_auth_times = BTreeMap::new();
    factor_auth_times.insert("aal1".into(), now);
    Session {
        id: SessionId::new(),
        tenant_id: tenant.id,
        user_id: Some(user_id),
        federated_identity: None,
        amr,
        acr: None,
        factor_auth_times,
        upstream_idp_slug: None,
        upstream_subject: None,
        upstream_sid: None,
        upstream_id_token: None,
        expires_at: now + Duration::seconds(max_ttl),
        last_activity_at: now,
        revoked_at: None,
        created_at: now,
    }
}

/// Constructs a new transient federated `Session` with no local `users` row.
#[must_use]
pub fn new_federated_session(
    tenant: &Tenant,
    federated_identity: TransientFederatedUser,
    amr: Vec<String>,
) -> Session {
    let now = Utc::now();
    let max_ttl = i64::try_from(tenant.settings.session_policy.max_ttl_secs).unwrap_or(43_200);
    let mut factor_auth_times = BTreeMap::new();
    factor_auth_times.insert("aal1".into(), now);
    Session {
        id: SessionId::new(),
        tenant_id: tenant.id,
        user_id: None,
        federated_identity: Some(Box::new(federated_identity)),
        amr,
        acr: None,
        factor_auth_times,
        upstream_idp_slug: None,
        upstream_subject: None,
        upstream_sid: None,
        upstream_id_token: None,
        expires_at: now + Duration::seconds(max_ttl),
        last_activity_at: now,
        revoked_at: None,
        created_at: now,
    }
}

/// Rotates an authenticated session ID on login/step-up to prevent session fixation,
/// revoking the previous session and inserting a new session carrying updated `amr`/`acr`
/// and `factor_auth_times`.
pub async fn rotate_session_with_step_up(
    sessions: &dyn SessionRepository,
    tenant: &Tenant,
    previous: &Session,
    amr: Vec<String>,
    acr: Option<String>,
    assurance_keys: &[&str],
) -> Result<Session, DomainError> {
    let now = Utc::now();
    let max_ttl = i64::try_from(tenant.settings.session_policy.max_ttl_secs).unwrap_or(43_200);
    let mut factor_auth_times = previous.factor_auth_times.clone();
    for key in assurance_keys {
        factor_auth_times.insert((*key).to_owned(), now);
    }
    let rotated = Session {
        id: SessionId::new(),
        tenant_id: tenant.id,
        user_id: previous.user_id,
        federated_identity: previous.federated_identity.clone(),
        amr,
        acr,
        factor_auth_times,
        upstream_idp_slug: previous.upstream_idp_slug.clone(),
        upstream_subject: previous.upstream_subject.clone(),
        upstream_sid: previous.upstream_sid.clone(),
        upstream_id_token: previous.upstream_id_token.clone(),
        expires_at: now + Duration::seconds(max_ttl),
        last_activity_at: now,
        revoked_at: None,
        created_at: now,
    };
    sessions.revoke(tenant.id, previous.id).await?;
    sessions.create(&rotated).await?;
    Ok(rotated)
}

/// Validates a session against `tenant.settings.session_policy` (absolute `expires_at`
/// and optional `inactivity_timeout_secs`).
///
/// - If active, updates `last_activity_at` to `now` and returns `Some(session)`.
/// - If expired or revoked, revokes the session (if not already revoked) and revokes
///   all related refresh token families, returning `None`.
pub async fn validate_and_touch_session(
    sessions: &dyn SessionRepository,
    tokens: Option<&dyn TokenRepository>,
    tenant: &Tenant,
    session_id: SessionId,
) -> Result<Option<Session>, DomainError> {
    validate_and_touch_session_with_audit(sessions, tokens, tenant, session_id, &NoopAuditPublisher)
        .await
}

/// Validates a session against `tenant.settings.session_policy`, emitting `Session.Revoked`
/// if expired or revoked.
pub async fn validate_and_touch_session_with_audit(
    sessions: &dyn SessionRepository,
    tokens: Option<&dyn TokenRepository>,
    tenant: &Tenant,
    session_id: SessionId,
    audit: &dyn AuditPublisher,
) -> Result<Option<Session>, DomainError> {
    let now = Utc::now();
    if let Some(session) = sessions
        .touch_if_active(tenant.id, session_id, now, &tenant.settings.session_policy)
        .await?
    {
        return Ok(Some(session));
    }

    let Some(session) = sessions.find_by_id(tenant.id, session_id).await? else {
        return Ok(None);
    };
    if session.is_active_at(now, &tenant.settings.session_policy) {
        return Ok(None);
    }

    if session.revoked_at.is_none() {
        sessions.revoke(tenant.id, session_id).await?;
        let principal = session.principal_id().unwrap_or_else(UserId::new);
        audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
            Some(ActorRef::user(principal)),
            AuditDetails::SessionRevoked {
                session_id,
                user_id: principal,
                revoked_by: SessionRevokedBy::Security,
            },
        ));
    }
    if let Some(token_repo) = tokens {
        token_repo
            .revoke_refresh_token_families_by_session(tenant.id, session_id)
            .await?;
    }
    Ok(None)
}

/// Revokes a session and all refresh token families linked to it.
pub async fn revoke_session_and_tokens(
    sessions: &dyn SessionRepository,
    tokens: Option<&dyn TokenRepository>,
    tenant_id: TenantId,
    session_id: SessionId,
) -> Result<(), DomainError> {
    revoke_session_and_tokens_with_audit(
        sessions,
        tokens,
        tenant_id,
        session_id,
        SessionRevokedBy::User,
        &NoopAuditPublisher,
    )
    .await
}

/// Revokes a session and all refresh token families linked to it, emitting `Session.Revoked`.
pub async fn revoke_session_and_tokens_with_audit(
    sessions: &dyn SessionRepository,
    tokens: Option<&dyn TokenRepository>,
    tenant_id: TenantId,
    session_id: SessionId,
    revoked_by: SessionRevokedBy,
    audit: &dyn AuditPublisher,
) -> Result<(), DomainError> {
    revoke_session_and_tokens_with_actor(
        sessions, tokens, tenant_id, session_id, revoked_by, None, audit,
    )
    .await
}

/// Revokes a session and all refresh token families linked to it, emitting `Session.Revoked`
/// attributed to `actor` (defaulting to the session's principal when `None`).
pub async fn revoke_session_and_tokens_with_actor(
    sessions: &dyn SessionRepository,
    tokens: Option<&dyn TokenRepository>,
    tenant_id: TenantId,
    session_id: SessionId,
    revoked_by: SessionRevokedBy,
    actor: Option<ActorRef>,
    audit: &dyn AuditPublisher,
) -> Result<(), DomainError> {
    let existing = sessions.find_by_id(tenant_id, session_id).await?;
    sessions.revoke(tenant_id, session_id).await?;
    if let Some(token_repo) = tokens {
        token_repo
            .revoke_refresh_token_families_by_session(tenant_id, session_id)
            .await?;
    }
    if let Some(session) = existing {
        let principal = session.principal_id().unwrap_or_else(UserId::new);
        let audit_actor = actor.unwrap_or_else(|| ActorRef::user(principal));
        audit.publish(AuditEventDraft::new(
            AuditOutcome::Success,
            TenantRef::by_id(tenant_id),
            Some(audit_actor),
            AuditDetails::SessionRevoked {
                session_id,
                user_id: principal,
                revoked_by,
            },
        ));
    }
    Ok(())
}

/// Checks whether a principal is permitted to complete a login flow for `client_id`.
///
/// - When the client has no local user or group assignments configured, returns `Ok(true)`.
/// - When assignments are configured, returns `Ok(true)` only if `user_id` is `Some(uid)`
///   and either `uid` is directly assigned or belongs to an assigned group.
/// - Transient federated principals (`user_id = None`) are denied whenever assignments
///   are configured.
pub async fn is_user_assigned_to_client(
    clients: &dyn ClientRepository,
    users: &dyn UserRepository,
    tenant_id: TenantId,
    client_id: &ClientId,
    user_id: Option<UserId>,
) -> Result<bool, DomainError> {
    let assignments = clients.get_assignments(tenant_id, client_id).await?;
    if !assignments.is_restricted() {
        return Ok(true);
    }
    let Some(uid) = user_id else {
        return Ok(false);
    };
    if assignments.user_ids.contains(&uid) {
        return Ok(true);
    }
    if assignments.group_ids.is_empty() {
        return Ok(false);
    }
    let groups = users.list_groups_for_user(tenant_id, uid).await?;
    Ok(groups.iter().any(|g| assignments.group_ids.contains(&g.id)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::Duration;
    use rciam_domain::models::tenant::{SessionPolicy, Tenant, TenantSettings};
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, PushedAuthorizationRequest, RefreshTokenRecord,
    };
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};
    use uuid::Uuid;

    use super::*;

    #[derive(Default)]
    struct MemSessions(Mutex<Option<Session>>);

    #[async_trait]
    impl SessionRepository for MemSessions {
        async fn create(&self, session: &Session) -> Result<(), DomainError> {
            *self.0.lock().unwrap() = Some(session.clone());
            Ok(())
        }
        async fn find_active(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self.0.lock().unwrap().clone().filter(|s| {
                s.tenant_id == tenant_id && s.id == session_id && s.revoked_at.is_none()
            }))
        }
        async fn find_by_id(
            &self,
            tenant_id: TenantId,
            session_id: SessionId,
        ) -> Result<Option<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .clone()
                .filter(|s| s.tenant_id == tenant_id && s.id == session_id))
        }
        async fn list_active_for_tenant(&self, _: TenantId) -> Result<Vec<Session>, DomainError> {
            Ok(self.0.lock().unwrap().clone().into_iter().collect())
        }
        async fn find_active_by_upstream(
            &self,
            tenant_id: TenantId,
            idp_slug: &str,
            upstream_sid: Option<&str>,
            upstream_subject: Option<&str>,
        ) -> Result<Vec<Session>, DomainError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .clone()
                .filter(|s| {
                    s.tenant_id == tenant_id
                        && s.revoked_at.is_none()
                        && s.upstream_idp_slug.as_deref() == Some(idp_slug)
                        && (upstream_sid.is_some_and(|sid| s.upstream_sid.as_deref() == Some(sid))
                            || (upstream_sid.is_none()
                                && upstream_subject
                                    .is_some_and(|sub| s.upstream_subject.as_deref() == Some(sub))))
                })
                .into_iter()
                .collect())
        }
        async fn touch_activity(
            &self,
            _: TenantId,
            _: SessionId,
            at: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            if let Some(s) = self.0.lock().unwrap().as_mut() {
                s.last_activity_at = at;
            }
            Ok(())
        }
        async fn extend(
            &self,
            _: TenantId,
            _: SessionId,
            new_expires_at: chrono::DateTime<Utc>,
            activity_at: chrono::DateTime<Utc>,
        ) -> Result<Option<Session>, DomainError> {
            let mut guard = self.0.lock().unwrap();
            if let Some(s) = guard.as_mut() {
                s.expires_at = new_expires_at;
                s.last_activity_at = activity_at;
            }
            Ok(guard.clone())
        }
        async fn revoke(&self, _: TenantId, _: SessionId) -> Result<(), DomainError> {
            if let Some(s) = self.0.lock().unwrap().as_mut() {
                s.revoked_at = Some(Utc::now());
            }
            Ok(())
        }
        async fn revoke_all_for_user(
            &self,
            tenant_id: TenantId,
            user_id: UserId,
        ) -> Result<(), DomainError> {
            if let Some(s) = self.0.lock().unwrap().as_mut()
                && s.tenant_id == tenant_id
                && s.user_id == Some(user_id)
                && s.revoked_at.is_none()
            {
                s.revoked_at = Some(Utc::now());
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingTokens {
        revoked_sessions: Mutex<Vec<SessionId>>,
    }

    #[async_trait]
    impl TokenRepository for RecordingTokens {
        async fn save_auth_code(&self, _: &AuthorizationCode) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_auth_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<AuthorizationCode>, DomainError> {
            Ok(None)
        }
        async fn save_refresh_token(&self, _: &RefreshTokenRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<RefreshTokenRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_refresh_token(
            &self,
            _: TenantId,
            _: Uuid,
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn revoke_refresh_token_family(
            &self,
            _: TenantId,
            _: Uuid,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_session(
            &self,
            _: TenantId,
            session_id: SessionId,
        ) -> Result<(), DomainError> {
            self.revoked_sessions.lock().unwrap().push(session_id);
            Ok(())
        }
        async fn revoke_refresh_token_families_by_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_device_code(&self, _: &DeviceCodeRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_device_code_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn find_device_code_by_user_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_approved_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: chrono::DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            _: Uuid,
            _: chrono::DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn authorize_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: Option<UserId>,
            _: Option<SessionId>,
            _: bool,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn consume_dpop_jti(
            &self,
            _: TenantId,
            _: &str,
            _: chrono::DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn save_par(&self, _: &PushedAuthorizationRequest) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
        async fn consume_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
    }

    fn test_tenant(policy: SessionPolicy) -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings {
                session_policy: policy,
                ..TenantSettings::default()
            },
            created_at: now,
            updated_at: now,
        }
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};
        let mut fut = Box::pin(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            match Pin::as_mut(&mut fut).poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    #[test]
    fn inactivity_timeout_invalidates_session_and_revokes_refresh_families() {
        let tenant = test_tenant(SessionPolicy {
            max_ttl_secs: 43_200,
            inactivity_timeout_secs: Some(60),
        });
        let mut session = new_session(&tenant, UserId::new(), vec!["pwd".into()]);
        session.last_activity_at = Utc::now() - Duration::seconds(120);
        let sid = session.id;

        let sessions = Arc::new(MemSessions(Mutex::new(Some(session))));
        let tokens = Arc::new(RecordingTokens::default());

        let result = block_on(validate_and_touch_session(
            sessions.as_ref(),
            Some(tokens.as_ref()),
            &tenant,
            sid,
        ))
        .unwrap();

        assert!(result.is_none());
        assert!(
            sessions
                .0
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .revoked_at
                .is_some()
        );
        assert_eq!(*tokens.revoked_sessions.lock().unwrap(), vec![sid]);
    }

    struct MemClientsForAssign {
        assignments: Mutex<rciam_domain::models::client::ClientAssignments>,
    }

    #[async_trait]
    impl ClientRepository for MemClientsForAssign {
        async fn find(
            &self,
            _: TenantId,
            _: &ClientId,
        ) -> Result<Option<rciam_domain::models::client::Client>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(
            &self,
            _: TenantId,
        ) -> Result<Vec<rciam_domain::models::client::Client>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(
            &self,
            _: &rciam_domain::models::client::Client,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn get_assignments(
            &self,
            _: TenantId,
            _: &ClientId,
        ) -> Result<rciam_domain::models::client::ClientAssignments, DomainError> {
            Ok(self.assignments.lock().unwrap().clone())
        }
        async fn set_assignments(
            &self,
            _: TenantId,
            _: &ClientId,
            assignments: &rciam_domain::models::client::ClientAssignments,
        ) -> Result<(), DomainError> {
            *self.assignments.lock().unwrap() = assignments.clone();
            Ok(())
        }
    }

    struct MemUsersForAssign {
        groups: Vec<rciam_domain::models::user::Group>,
    }

    #[async_trait]
    impl UserRepository for MemUsersForAssign {
        async fn find_by_id(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<Option<rciam_domain::models::user::User>, DomainError> {
            Ok(None)
        }
        async fn find_by_email(
            &self,
            _: TenantId,
            _: &rciam_domain::values::web::EmailAddress,
        ) -> Result<Option<rciam_domain::models::user::User>, DomainError> {
            Ok(None)
        }
        async fn list_for_tenant(
            &self,
            _: TenantId,
        ) -> Result<Vec<rciam_domain::models::user::User>, DomainError> {
            Ok(vec![])
        }
        async fn upsert(&self, _: &rciam_domain::models::user::User) -> Result<(), DomainError> {
            Ok(())
        }
        async fn update_user(
            &self,
            _: &rciam_domain::models::user::User,
        ) -> Result<(), DomainError> {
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
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(self.groups.clone())
        }
        async fn list_groups_for_users(
            &self,
            _: TenantId,
            _: &[UserId],
        ) -> Result<
            std::collections::HashMap<UserId, Vec<rciam_domain::models::user::Group>>,
            DomainError,
        > {
            Ok(std::collections::HashMap::new())
        }
        async fn list_groups(
            &self,
            _: TenantId,
        ) -> Result<Vec<rciam_domain::models::user::Group>, DomainError> {
            Ok(self.groups.clone())
        }
        async fn count_group_members(
            &self,
            _: TenantId,
        ) -> Result<std::collections::HashMap<rciam_domain::values::ids::GroupId, usize>, DomainError>
        {
            Ok(std::collections::HashMap::new())
        }
        async fn upsert_group(
            &self,
            _: &rciam_domain::models::user::Group,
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
        async fn set_group_members(
            &self,
            _: TenantId,
            _: rciam_domain::values::ids::GroupId,
            _: &[UserId],
        ) -> Result<(), DomainError> {
            Ok(())
        }
    }

    #[test]
    fn client_assignments_allow_all_when_empty_and_enforce_users_and_groups() {
        let tenant_id = TenantId::new();
        let client_id = ClientId::parse("app-1").unwrap();
        let allowed_user = UserId::new();
        let group_member = UserId::new();
        let outsider = UserId::new();
        let allowed_group = rciam_domain::models::user::Group {
            id: rciam_domain::values::ids::GroupId::new(),
            tenant_id,
            name: "staff".into(),
            description: None,
            created_at: Utc::now(),
        };
        let other_group = rciam_domain::models::user::Group {
            id: rciam_domain::values::ids::GroupId::new(),
            tenant_id,
            name: "guests".into(),
            description: None,
            created_at: Utc::now(),
        };

        let clients = MemClientsForAssign {
            assignments: Mutex::new(rciam_domain::models::client::ClientAssignments::default()),
        };
        let users_in_staff = MemUsersForAssign {
            groups: vec![allowed_group.clone()],
        };
        let users_in_guests = MemUsersForAssign {
            groups: vec![other_group],
        };

        // Empty assignments: everyone (including transient federated user_id = None) is allowed.
        assert!(
            block_on(is_user_assigned_to_client(
                &clients,
                &users_in_guests,
                tenant_id,
                &client_id,
                Some(outsider),
            ))
            .unwrap()
        );
        assert!(
            block_on(is_user_assigned_to_client(
                &clients,
                &users_in_guests,
                tenant_id,
                &client_id,
                None,
            ))
            .unwrap()
        );

        // Restrict to allowed_user and allowed_group.
        *clients.assignments.lock().unwrap() = rciam_domain::models::client::ClientAssignments {
            user_ids: vec![allowed_user],
            group_ids: vec![allowed_group.id],
        };

        assert!(
            block_on(is_user_assigned_to_client(
                &clients,
                &users_in_guests,
                tenant_id,
                &client_id,
                Some(allowed_user),
            ))
            .unwrap()
        );
        assert!(
            block_on(is_user_assigned_to_client(
                &clients,
                &users_in_staff,
                tenant_id,
                &client_id,
                Some(group_member),
            ))
            .unwrap()
        );
        assert!(
            !block_on(is_user_assigned_to_client(
                &clients,
                &users_in_guests,
                tenant_id,
                &client_id,
                Some(outsider),
            ))
            .unwrap()
        );
        assert!(
            !block_on(is_user_assigned_to_client(
                &clients,
                &users_in_staff,
                tenant_id,
                &client_id,
                None,
            ))
            .unwrap()
        );
    }

    #[test]
    fn grant_type_supports_user_assignments_only_for_interactive_grants() {
        use rciam_domain::values::oauth::GrantType;
        assert!(GrantType::AuthorizationCode.supports_user_assignments());
        assert!(GrantType::DeviceCode.supports_user_assignments());
        assert!(!GrantType::ClientCredentials.supports_user_assignments());
        assert!(!GrantType::RefreshToken.supports_user_assignments());
        assert!(!GrantType::TokenExchange.supports_user_assignments());
        assert!(!GrantType::JwtBearer.supports_user_assignments());
        assert!(!GrantType::Saml2Bearer.supports_user_assignments());
    }
}
