use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::session::{Session, SessionClientParticipant, TransientFederatedUser};
use rciam_domain::models::tenant::SessionPolicy;
use rciam_domain::ports::repositories::SessionRepository;
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};

#[derive(Debug, FromRow)]
struct SessionRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    federated_identity: Option<serde_json::Value>,
    amr: Vec<String>,
    acr: Option<String>,
    factor_auth_times: serde_json::Value,
    upstream_idp_slug: Option<String>,
    upstream_subject: Option<String>,
    upstream_sid: Option<String>,
    upstream_id_token: Option<String>,
    expires_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<SessionRow> for Session {
    type Error = DomainError;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
        let federated_identity = row
            .federated_identity
            .map(serde_json::from_value::<TransientFederatedUser>)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt federated_identity: {e}")))?
            .map(Box::new);
        let factor_auth_times: BTreeMap<String, DateTime<Utc>> =
            serde_json::from_value(row.factor_auth_times).unwrap_or_default();
        Ok(Self {
            id: SessionId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            user_id: row.user_id.map(UserId::from_uuid),
            federated_identity,
            amr: row.amr,
            acr: row.acr,
            factor_auth_times,
            upstream_idp_slug: row.upstream_idp_slug,
            upstream_subject: row.upstream_subject,
            upstream_sid: row.upstream_sid,
            upstream_id_token: row.upstream_id_token,
            expires_at: row.expires_at,
            last_activity_at: row.last_activity_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresSessionRepository {
    pool: PgPool,
}

impl PostgresSessionRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SessionRepository for PostgresSessionRepository {
    async fn create(&self, session: &Session) -> Result<(), DomainError> {
        let federated_identity = session
            .federated_identity
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize federated_identity: {e}")))?;
        let factor_auth_times = serde_json::to_value(&session.factor_auth_times)
            .map_err(|e| DomainError::Internal(format!("serialize factor_auth_times: {e}")))?;
        sqlx::query(
            "INSERT INTO sessions (id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(session.id.as_uuid())
        .bind(session.tenant_id.as_uuid())
        .bind(session.user_id.map(|u| u.as_uuid()))
        .bind(federated_identity)
        .bind(&session.amr)
        .bind(&session.acr)
        .bind(factor_auth_times)
        .bind(&session.upstream_idp_slug)
        .bind(&session.upstream_subject)
        .bind(&session.upstream_sid)
        .bind(&session.upstream_id_token)
        .bind(session.expires_at)
        .bind(session.last_activity_at)
        .bind(session.revoked_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn find_active(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at \
             FROM sessions \
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Session::try_from).transpose()
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at \
             FROM sessions \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Session::try_from).transpose()
    }

    async fn list_active_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<Session>, DomainError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at \
             FROM sessions \
             WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > NOW() \
             ORDER BY last_activity_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(Session::try_from).collect()
    }

    async fn find_active_by_upstream(
        &self,
        tenant_id: TenantId,
        idp_slug: &str,
        upstream_sid: Option<&str>,
        upstream_subject: Option<&str>,
    ) -> Result<Vec<Session>, DomainError> {
        let rows: Vec<SessionRow> = match (upstream_sid, upstream_subject) {
            (Some(sid), _) => {
                sqlx::query_as(
                    "SELECT id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at \
                     FROM sessions \
                     WHERE tenant_id = $1 AND upstream_idp_slug = $2 AND upstream_sid = $3 \
                       AND revoked_at IS NULL AND expires_at > NOW()",
                )
                .bind(tenant_id.as_uuid())
                .bind(idp_slug)
                .bind(sid)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| DomainError::Internal(format!("database error: {e}")))?
            }
            (None, Some(sub)) => {
                sqlx::query_as(
                    "SELECT id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at \
                     FROM sessions \
                     WHERE tenant_id = $1 AND upstream_idp_slug = $2 AND upstream_subject = $3 \
                       AND revoked_at IS NULL AND expires_at > NOW()",
                )
                .bind(tenant_id.as_uuid())
                .bind(idp_slug)
                .bind(sub)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| DomainError::Internal(format!("database error: {e}")))?
            }
            (None, None) => Vec::new(),
        };

        rows.into_iter().map(Session::try_from).collect()
    }

    async fn touch_activity(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE sessions SET last_activity_at = $3 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn touch_if_active(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        at: DateTime<Utc>,
        policy: &SessionPolicy,
    ) -> Result<Option<Session>, DomainError> {
        let idle_cutoff = policy
            .inactivity_timeout_secs
            .map(|secs| {
                i64::try_from(secs)
                    .ok()
                    .and_then(Duration::try_seconds)
                    .and_then(|duration| at.checked_sub_signed(duration))
                    .ok_or_else(|| {
                        DomainError::Validation(
                            "session inactivity timeout is outside the supported range".into(),
                        )
                    })
            })
            .transpose()?;
        let row: Option<SessionRow> = sqlx::query_as(
            "UPDATE sessions SET last_activity_at = GREATEST(last_activity_at, $3) \
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND expires_at > $3 \
               AND ($4::timestamptz IS NULL OR last_activity_at > $4) \
             RETURNING id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(at)
        .bind(idle_cutoff)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Session::try_from).transpose()
    }

    async fn extend(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        new_expires_at: DateTime<Utc>,
        activity_at: DateTime<Utc>,
    ) -> Result<Option<Session>, DomainError> {
        let row: Option<SessionRow> = sqlx::query_as(
            "UPDATE sessions \
             SET expires_at = $3, last_activity_at = $4 \
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL \
             RETURNING id, tenant_id, user_id, federated_identity, amr, acr, factor_auth_times, upstream_idp_slug, upstream_subject, upstream_sid, upstream_id_token, expires_at, last_activity_at, revoked_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(new_expires_at)
        .bind(activity_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Session::try_from).transpose()
    }

    async fn revoke(&self, tenant_id: TenantId, session_id: SessionId) -> Result<(), DomainError> {
        sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(session_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn revoke_all_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE sessions SET revoked_at = NOW() \
             WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn record_client_participation(
        &self,
        participant: &SessionClientParticipant,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO session_clients (tenant_id, session_id, client_id, subject, created_at, logged_out_at) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (tenant_id, session_id, client_id) DO UPDATE SET \
               subject = EXCLUDED.subject, \
               logged_out_at = NULL",
        )
        .bind(participant.tenant_id.as_uuid())
        .bind(participant.session_id.as_uuid())
        .bind(participant.client_id.as_str())
        .bind(&participant.subject)
        .bind(participant.created_at)
        .bind(participant.logged_out_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn list_client_participants(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<Vec<SessionClientParticipant>, DomainError> {
        #[derive(FromRow)]
        struct ParticipantRow {
            tenant_id: Uuid,
            session_id: Uuid,
            client_id: String,
            subject: String,
            created_at: DateTime<Utc>,
            logged_out_at: Option<DateTime<Utc>>,
        }

        let rows: Vec<ParticipantRow> = sqlx::query_as(
            "SELECT tenant_id, session_id, client_id, subject, created_at, logged_out_at \
             FROM session_clients \
             WHERE tenant_id = $1 AND session_id = $2 \
             ORDER BY created_at ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|r| {
                Ok(SessionClientParticipant {
                    tenant_id: TenantId::from_uuid(r.tenant_id),
                    session_id: SessionId::from_uuid(r.session_id),
                    client_id: ClientId::parse(r.client_id)?,
                    subject: r.subject,
                    created_at: r.created_at,
                    logged_out_at: r.logged_out_at,
                })
            })
            .collect()
    }

    async fn mark_client_logged_out(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        client_id: &ClientId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE session_clients SET logged_out_at = NOW() \
             WHERE tenant_id = $1 AND session_id = $2 AND client_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .bind(client_id.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }
}

#[cfg(test)]
mod migration_tests {
    #[test]
    fn migration_0013_up_and_rollback_are_symmetric() {
        let up = include_str!("../../../../migrations/0013_oidc_op_logout.sql");
        let down = include_str!("../../../../migrations/rollback/0013_oidc_op_logout.down.sql");

        assert!(up.contains("CREATE TABLE IF NOT EXISTS session_clients"));
        assert!(down.contains("DROP TABLE IF EXISTS session_clients"));
        assert!(up.contains("CREATE INDEX IF NOT EXISTS idx_session_clients_tenant_session"));
        assert!(down.contains("DROP INDEX IF EXISTS idx_session_clients_tenant_session"));

        for col in [
            "post_logout_redirect_uris",
            "backchannel_logout_uri",
            "backchannel_logout_session_required",
            "frontchannel_logout_uri",
            "frontchannel_logout_session_required",
        ] {
            assert!(
                up.contains(&format!("ADD COLUMN IF NOT EXISTS {col}")),
                "up migration missing ADD COLUMN for clients.{col}"
            );
            assert!(
                down.contains(&format!("DROP COLUMN IF EXISTS {col}")),
                "down migration missing DROP COLUMN for clients.{col}"
            );
        }
    }
}
