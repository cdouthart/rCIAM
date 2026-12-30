use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::{
    Authenticator, AuthenticatorKind, AuthenticatorStatus, EnrollmentInvitation,
    RegistrationIntent, WebAuthnCredential,
};
use rciam_domain::ports::repositories::{AuthenticatorRepository, RegistrationIntentRepository};
use rciam_domain::values::ids::{TenantId, UserId};

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

#[derive(Debug, FromRow)]
struct AuthenticatorRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    kind: String,
    name: String,
    status: String,
    created_at: DateTime<Utc>,
    activated_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    suspended_at: Option<DateTime<Utc>>,
    suspended_by: Option<String>,
    revoked_at: Option<DateTime<Utc>>,
    revoked_by: Option<String>,
    status_reason: Option<String>,
    metadata: serde_json::Value,
}

impl TryFrom<AuthenticatorRow> for Authenticator {
    type Error = DomainError;

    fn try_from(r: AuthenticatorRow) -> Result<Self, Self::Error> {
        let kind = AuthenticatorKind::parse_str(&r.kind).ok_or_else(|| {
            DomainError::Internal(format!("unknown authenticator kind: {}", r.kind))
        })?;
        let status = AuthenticatorStatus::parse_str(&r.status).ok_or_else(|| {
            DomainError::Internal(format!("unknown authenticator status: {}", r.status))
        })?;
        Ok(Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            kind,
            name: r.name,
            status,
            created_at: r.created_at,
            activated_at: r.activated_at,
            last_used_at: r.last_used_at,
            suspended_at: r.suspended_at,
            suspended_by: r.suspended_by,
            revoked_at: r.revoked_at,
            revoked_by: r.revoked_by,
            status_reason: r.status_reason,
            metadata: r.metadata,
        })
    }
}

#[derive(Debug, FromRow)]
struct WebAuthnCredentialRow {
    authenticator_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    rp_id: String,
    credential_id: Vec<u8>,
    public_key_cose: Vec<u8>,
    passkey_json: serde_json::Value,
    algorithm: i32,
    sign_count: i64,
    aaguid: Option<Uuid>,
    transports: Vec<String>,
    uv_capable: bool,
    backup_eligible: bool,
    backup_state: bool,
    attestation_format: Option<String>,
    attestation_verified: bool,
    user_handle: Vec<u8>,
    created_at: DateTime<Utc>,
}

impl From<WebAuthnCredentialRow> for WebAuthnCredential {
    fn from(r: WebAuthnCredentialRow) -> Self {
        Self {
            authenticator_id: r.authenticator_id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            rp_id: r.rp_id,
            credential_id: r.credential_id,
            public_key_cose: r.public_key_cose,
            passkey_json: r.passkey_json,
            algorithm: r.algorithm,
            sign_count: r.sign_count,
            aaguid: r.aaguid,
            transports: r.transports,
            uv_capable: r.uv_capable,
            backup_eligible: r.backup_eligible,
            backup_state: r.backup_state,
            attestation_format: r.attestation_format,
            attestation_verified: r.attestation_verified,
            user_handle: r.user_handle,
            created_at: r.created_at,
        }
    }
}

/// PostgreSQL repository implementing the unified `AuthenticatorRepository` port.
#[derive(Clone)]
pub struct PostgresAuthenticatorRepository {
    pool: PgPool,
}

impl PostgresAuthenticatorRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuthenticatorRepository for PostgresAuthenticatorRepository {
    async fn create(&self, authenticator: &Authenticator) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO authenticators ( \
               id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
               last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
               status_reason, metadata \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(authenticator.id)
        .bind(authenticator.tenant_id.as_uuid())
        .bind(authenticator.user_id.as_uuid())
        .bind(authenticator.kind.as_str())
        .bind(&authenticator.name)
        .bind(authenticator.status.as_str())
        .bind(authenticator.created_at)
        .bind(authenticator.activated_at)
        .bind(authenticator.last_used_at)
        .bind(authenticator.suspended_at)
        .bind(&authenticator.suspended_by)
        .bind(authenticator.revoked_at)
        .bind(&authenticator.revoked_by)
        .bind(&authenticator.status_reason)
        .bind(&authenticator.metadata)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<Authenticator>, DomainError> {
        let row: Option<AuthenticatorRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                    last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                    status_reason, metadata \
             FROM authenticators \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(Authenticator::try_from).transpose()
    }

    async fn list_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<Authenticator>, DomainError> {
        let rows: Vec<AuthenticatorRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                    last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                    status_reason, metadata \
             FROM authenticators \
             WHERE tenant_id = $1 AND user_id = $2 \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(Authenticator::try_from).collect()
    }

    async fn count_active_by_kind(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        kind: AuthenticatorKind,
    ) -> Result<u32, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM authenticators \
             WHERE tenant_id = $1 AND user_id = $2 AND kind = $3 AND status = 'active'",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(kind.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
    }

    async fn rename(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        name: &str,
    ) -> Result<Option<Authenticator>, DomainError> {
        let row: Option<AuthenticatorRow> = sqlx::query_as(
            "UPDATE authenticators SET name = $3 \
             WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked' \
             RETURNING id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                       last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                       status_reason, metadata",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(Authenticator::try_from).transpose()
    }

    async fn update_status(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        status: AuthenticatorStatus,
        actor: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<Authenticator>, DomainError> {
        let row: Option<AuthenticatorRow> = match status {
            AuthenticatorStatus::Active => {
                sqlx::query_as(
                    "UPDATE authenticators \
                     SET status = 'active', activated_at = COALESCE(activated_at, $3), \
                         suspended_at = NULL, suspended_by = NULL, status_reason = $4 \
                     WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked' \
                     RETURNING id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                               last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                               status_reason, metadata",
                )
                .bind(tenant_id.as_uuid())
                .bind(id)
                .bind(now)
                .bind(reason)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?
            }
            AuthenticatorStatus::Suspended => {
                sqlx::query_as(
                    "UPDATE authenticators \
                     SET status = 'suspended', suspended_at = $3, suspended_by = $4, status_reason = $5 \
                     WHERE tenant_id = $1 AND id = $2 AND status = 'active' \
                     RETURNING id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                               last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                               status_reason, metadata",
                )
                .bind(tenant_id.as_uuid())
                .bind(id)
                .bind(now)
                .bind(actor)
                .bind(reason)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?
            }
            AuthenticatorStatus::Revoked => {
                sqlx::query_as(
                    "UPDATE authenticators \
                     SET status = 'revoked', revoked_at = $3, revoked_by = $4, status_reason = $5 \
                     WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked' \
                     RETURNING id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                               last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                               status_reason, metadata",
                )
                .bind(tenant_id.as_uuid())
                .bind(id)
                .bind(now)
                .bind(actor)
                .bind(reason)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?
            }
            AuthenticatorStatus::Pending => {
                return Err(DomainError::Validation(
                    "cannot transition an authenticator back to pending".into(),
                ));
            }
        };
        row.map(Authenticator::try_from).transpose()
    }

    async fn touch_last_used(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE authenticators SET last_used_at = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn save_webauthn_credential(
        &self,
        credential: &WebAuthnCredential,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webauthn_credentials ( \
               authenticator_id, tenant_id, user_id, rp_id, credential_id, public_key_cose, \
               passkey_json, algorithm, sign_count, aaguid, transports, uv_capable, \
               backup_eligible, backup_state, attestation_format, attestation_verified, \
               user_handle, created_at \
             ) VALUES ( \
               $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18 \
             )",
        )
        .bind(credential.authenticator_id)
        .bind(credential.tenant_id.as_uuid())
        .bind(credential.user_id.as_uuid())
        .bind(&credential.rp_id)
        .bind(&credential.credential_id)
        .bind(&credential.public_key_cose)
        .bind(&credential.passkey_json)
        .bind(credential.algorithm)
        .bind(credential.sign_count)
        .bind(credential.aaguid)
        .bind(&credential.transports)
        .bind(credential.uv_capable)
        .bind(credential.backup_eligible)
        .bind(credential.backup_state)
        .bind(&credential.attestation_format)
        .bind(credential.attestation_verified)
        .bind(&credential.user_handle)
        .bind(credential.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let rows: Vec<AuthenticatorRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                    last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                    status_reason, metadata \
             FROM authenticators \
             WHERE tenant_id = $1 AND user_id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(target) = rows.iter().find(|r| r.id == id) else {
            return Ok(None);
        };
        if target.status == "revoked" {
            return Ok(None);
        }
        let target_is_active_strong = target.status == "active"
            && matches!(target.kind.as_str(), "totp" | "passkey" | "security_key");
        if require_at_least_one_strong && target_is_active_strong {
            let active_strong_count = rows
                .iter()
                .filter(|r| {
                    r.status == "active"
                        && matches!(r.kind.as_str(), "totp" | "passkey" | "security_key")
                })
                .count();
            if active_strong_count <= 1 {
                return Err(DomainError::Validation(
                    "cannot remove your last active strong authenticator".into(),
                ));
            }
        }

        let updated: Option<AuthenticatorRow> = sqlx::query_as(
            "UPDATE authenticators \
             SET status = 'revoked', revoked_at = $3, revoked_by = $4, status_reason = $5 \
             WHERE tenant_id = $1 AND user_id = $2 AND id = $6 AND status <> 'revoked' \
             RETURNING id, tenant_id, user_id, kind, name, status, created_at, activated_at, \
                       last_used_at, suspended_at, suspended_by, revoked_at, revoked_by, \
                       status_reason, metadata",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(now)
        .bind(actor)
        .bind(reason)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        updated.map(Authenticator::try_from).transpose()
    }

    async fn find_webauthn_by_credential_id(
        &self,
        tenant_id: TenantId,
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, DomainError> {
        let row: Option<WebAuthnCredentialRow> = sqlx::query_as(
            "SELECT authenticator_id, tenant_id, user_id, rp_id, credential_id, public_key_cose, \
                    passkey_json, algorithm, sign_count, aaguid, transports, uv_capable, \
                    backup_eligible, backup_state, attestation_format, attestation_verified, \
                    user_handle, created_at \
             FROM webauthn_credentials \
             WHERE tenant_id = $1 AND rp_id = $2 AND credential_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(rp_id)
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(WebAuthnCredential::from))
    }

    async fn list_webauthn_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<WebAuthnCredential>, DomainError> {
        let rows: Vec<WebAuthnCredentialRow> = sqlx::query_as(
            "SELECT authenticator_id, tenant_id, user_id, rp_id, credential_id, public_key_cose, \
                    passkey_json, algorithm, sign_count, aaguid, transports, uv_capable, \
                    backup_eligible, backup_state, attestation_format, attestation_verified, \
                    user_handle, created_at \
             FROM webauthn_credentials \
             WHERE tenant_id = $1 AND user_id = $2 \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(WebAuthnCredential::from).collect())
    }

    async fn update_webauthn_counter_and_backup(
        &self,
        tenant_id: TenantId,
        authenticator_id: Uuid,
        sign_count: i64,
        backup_state: bool,
        passkey_json: &serde_json::Value,
    ) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "UPDATE webauthn_credentials \
             SET sign_count = GREATEST(sign_count, $3), backup_state = $4, passkey_json = $5 \
             WHERE tenant_id = $1 AND authenticator_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(authenticator_id)
        .bind(sign_count)
        .bind(backup_state)
        .bind(passkey_json)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "UPDATE authenticators SET last_used_at = NOW() \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(authenticator_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn set_user_recovery_required(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE users SET recovery_required_at = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(at)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn set_user_reenrollment_required(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET reenrollment_required_at = $3 WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn clear_user_recovery_required(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET recovery_required_at = NULL WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn clear_user_reenrollment_required(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET reenrollment_required_at = NULL WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn get_user_security_flags(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>), DomainError> {
        let row: Option<(Option<DateTime<Utc>>, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT recovery_required_at, reenrollment_required_at \
             FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.unwrap_or((None, None)))
    }

    async fn save_enrollment_invitation(
        &self,
        invitation: &EnrollmentInvitation,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO enrollment_invitations ( \
               id, tenant_id, user_id, channel, destination, token_hmac, \
               issued_by, reason, expires_at, consumed_at, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(invitation.id)
        .bind(invitation.tenant_id.as_uuid())
        .bind(invitation.user_id.as_uuid())
        .bind(&invitation.channel)
        .bind(&invitation.destination)
        .bind(&invitation.token_hmac)
        .bind(&invitation.issued_by)
        .bind(&invitation.reason)
        .bind(invitation.expires_at)
        .bind(invitation.consumed_at)
        .bind(invitation.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

#[derive(Debug, FromRow)]
struct RegistrationIntentRow {
    id: Uuid,
    tenant_id: Uuid,
    email: String,
    display_name: Option<String>,
    attributes: serde_json::Value,
    invitation_id: Option<Uuid>,
    browser_binding_hash: Option<String>,
    expires_at: DateTime<Utc>,
    verified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<RegistrationIntentRow> for RegistrationIntent {
    fn from(r: RegistrationIntentRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            email: r.email,
            display_name: r.display_name,
            attributes: r.attributes,
            invitation_id: r.invitation_id,
            browser_binding_hash: r.browser_binding_hash,
            expires_at: r.expires_at,
            verified_at: r.verified_at,
            created_at: r.created_at,
        }
    }
}

#[async_trait]
impl RegistrationIntentRepository for PostgresAuthenticatorRepository {
    async fn upsert_intent(&self, intent: &RegistrationIntent) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO registration_intents ( \
               id, tenant_id, email, display_name, attributes, invitation_id, \
               browser_binding_hash, expires_at, verified_at, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (tenant_id, lower(email)) WHERE verified_at IS NULL DO UPDATE SET \
               id = EXCLUDED.id, \
               display_name = EXCLUDED.display_name, \
               attributes = EXCLUDED.attributes, \
               invitation_id = EXCLUDED.invitation_id, \
               browser_binding_hash = EXCLUDED.browser_binding_hash, \
               expires_at = EXCLUDED.expires_at, \
               created_at = EXCLUDED.created_at",
        )
        .bind(intent.id)
        .bind(intent.tenant_id.as_uuid())
        .bind(&intent.email)
        .bind(&intent.display_name)
        .bind(&intent.attributes)
        .bind(intent.invitation_id)
        .bind(&intent.browser_binding_hash)
        .bind(intent.expires_at)
        .bind(intent.verified_at)
        .bind(intent.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn find_active_intent(
        &self,
        tenant_id: TenantId,
        email: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RegistrationIntent>, DomainError> {
        let row: Option<RegistrationIntentRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, display_name, attributes, invitation_id, \
                    browser_binding_hash, expires_at, verified_at, created_at \
             FROM registration_intents \
             WHERE tenant_id = $1 AND lower(email) = lower($2) \
               AND verified_at IS NULL AND expires_at > $3 \
             LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .bind(email)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(RegistrationIntent::from))
    }

    async fn mark_intent_verified(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE registration_intents SET verified_at = $3 \
             WHERE tenant_id = $1 AND id = $2 AND verified_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
mod migration_tests {
    #[test]
    fn migration_0012_up_and_rollback_are_symmetric() {
        let up = include_str!("../../../../migrations/0012_unified_authenticators_and_audit.sql");
        let down = include_str!(
            "../../../../migrations/rollback/0012_unified_authenticators_and_audit.down.sql"
        );

        let created_tables = [
            "authenticators",
            "webauthn_credentials",
            "webauthn_challenges",
            "registration_intents",
            "enrollment_invitations",
            "audit_events",
        ];
        for table in created_tables {
            assert!(
                up.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "up migration missing CREATE TABLE for {table}"
            );
            assert!(
                down.contains(&format!("DROP TABLE IF EXISTS {table}")),
                "down migration missing DROP TABLE for {table}"
            );
        }

        // Non-destructive backfill of existing TOTP rows without re-enrollment.
        assert!(up.contains("INSERT INTO authenticators"));
        assert!(up.contains("FROM user_totp"));

        // Altered columns on existing tables are dropped on rollback.
        for col in [
            "invalidated_at",
            "max_attempts",
            "attempt_count",
            "login_tx_id",
            "destination_email",
            "purpose",
        ] {
            assert!(
                down.contains(&format!("DROP COLUMN IF EXISTS {col}")),
                "down migration missing DROP COLUMN for email_otp_challenges.{col}"
            );
        }
        assert!(down.contains("DROP COLUMN IF EXISTS factor_auth_times"));
        assert!(down.contains("DROP COLUMN IF EXISTS authenticator_id"));
    }
}
