use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::federation::UserFederatedIdentity;
use rciam_domain::ports::repositories::FederatedIdentityRepository;
use rciam_domain::values::ids::{TenantId, UserId};

#[derive(Debug, FromRow)]
struct FederatedIdentityRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    idp_id: Uuid,
    idp_slug: Option<String>,
    idp_display_name: Option<String>,
    external_subject: String,
    email: Option<String>,
    email_verified: bool,
    linked_at: DateTime<Utc>,
    last_login_at: DateTime<Utc>,
}

impl From<FederatedIdentityRow> for UserFederatedIdentity {
    fn from(r: FederatedIdentityRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            idp_id: r.idp_id,
            idp_slug: r.idp_slug,
            idp_display_name: r.idp_display_name,
            external_subject: r.external_subject,
            email: r.email,
            email_verified: r.email_verified,
            linked_at: r.linked_at,
            last_login_at: r.last_login_at,
        }
    }
}

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

#[derive(Clone)]
pub struct PostgresFederatedIdentityRepository {
    pool: PgPool,
}

impl PostgresFederatedIdentityRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl FederatedIdentityRepository for PostgresFederatedIdentityRepository {
    async fn find_by_external_subject(
        &self,
        tenant_id: TenantId,
        idp_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<UserFederatedIdentity>, DomainError> {
        let row: Option<FederatedIdentityRow> = sqlx::query_as(
            "SELECT ufi.id, ufi.tenant_id, ufi.user_id, ufi.idp_id, \
                    ip.slug AS idp_slug, ip.display_name AS idp_display_name, \
                    ufi.external_subject, ufi.email, ufi.email_verified, \
                    ufi.linked_at, ufi.last_login_at \
             FROM user_federated_identities ufi \
             JOIN identity_providers ip \
               ON ip.id = ufi.idp_id AND ip.tenant_id = ufi.tenant_id \
             WHERE ufi.tenant_id = $1 AND ufi.idp_id = $2 AND ufi.external_subject = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(idp_id)
        .bind(external_subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(UserFederatedIdentity::from))
    }

    async fn list_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<UserFederatedIdentity>, DomainError> {
        let rows: Vec<FederatedIdentityRow> = sqlx::query_as(
            "SELECT ufi.id, ufi.tenant_id, ufi.user_id, ufi.idp_id, \
                    ip.slug AS idp_slug, ip.display_name AS idp_display_name, \
                    ufi.external_subject, ufi.email, ufi.email_verified, \
                    ufi.linked_at, ufi.last_login_at \
             FROM user_federated_identities ufi \
             JOIN identity_providers ip \
               ON ip.id = ufi.idp_id AND ip.tenant_id = ufi.tenant_id \
             WHERE ufi.tenant_id = $1 AND ufi.user_id = $2 \
             ORDER BY ufi.linked_at ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(rows.into_iter().map(UserFederatedIdentity::from).collect())
    }

    async fn count_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<i64, DomainError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_federated_identities \
             WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(count)
    }

    async fn create(&self, link: &UserFederatedIdentity) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let user_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(link.tenant_id.as_uuid())
        .bind(link.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !user_exists {
            return Err(DomainError::NotFound(format!(
                "user {} not found",
                link.user_id
            )));
        }

        let idp_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(link.tenant_id.as_uuid())
        .bind(link.idp_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !idp_exists {
            return Err(DomainError::NotFound(format!(
                "identity provider {} not found",
                link.idp_id
            )));
        }

        sqlx::query(
            "INSERT INTO user_federated_identities \
             (id, tenant_id, user_id, idp_id, external_subject, email, email_verified, \
              linked_at, last_login_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(link.id)
        .bind(link.tenant_id.as_uuid())
        .bind(link.user_id.as_uuid())
        .bind(link.idp_id)
        .bind(&link.external_subject)
        .bind(&link.email)
        .bind(link.email_verified)
        .bind(link.linked_at)
        .bind(link.last_login_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db) = &e
                && db.code().as_deref() == Some("23505")
            {
                return DomainError::Conflict(
                    "this external identity is already linked to an account".into(),
                );
            }
            db_err(e)
        })?;

        tx.commit().await.map_err(db_err)
    }

    async fn touch_last_login(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        last_login_at: DateTime<Utc>,
        email: Option<&str>,
        email_verified: bool,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE user_federated_identities \
             SET last_login_at = $3, email = COALESCE($4, email), email_verified = $5 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(last_login_at)
        .bind(email)
        .bind(email_verified)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn delete_by_id(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        id: Uuid,
    ) -> Result<Option<UserFederatedIdentity>, DomainError> {
        let row: Option<FederatedIdentityRow> = sqlx::query_as(
            "DELETE FROM user_federated_identities ufi \
             USING identity_providers ip \
             WHERE ufi.tenant_id = $1 AND ufi.user_id = $2 AND ufi.id = $3 \
               AND ip.id = ufi.idp_id AND ip.tenant_id = ufi.tenant_id \
             RETURNING ufi.id, ufi.tenant_id, ufi.user_id, ufi.idp_id, \
                       ip.slug AS idp_slug, ip.display_name AS idp_display_name, \
                       ufi.external_subject, ufi.email, ufi.email_verified, \
                       ufi.linked_at, ufi.last_login_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(UserFederatedIdentity::from))
    }
}
