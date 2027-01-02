use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::federation::{
    PendingFederatedLinkRecord, ProvisionUserAndLinkResult, UnlinkIdentityOutcome,
    UserFederatedIdentity,
};
use rciam_domain::models::user::User;
use rciam_domain::ports::repositories::FederatedIdentityRepository;
use rciam_domain::values::ids::{TenantId, UserId};

use crate::secret_cipher::SecretCipher;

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

#[derive(Debug, FromRow)]
struct PendingFederatedLinkRow {
    token_hash: String,
    tenant_id: Uuid,
    user_id: Uuid,
    idp_id: Uuid,
    payload: serde_json::Value,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

fn pending_link_aad(tenant_id: TenantId, token_hash: &str) -> String {
    format!("pending_federated_link:{tenant_id}:{token_hash}")
}

fn encrypt_pending_payload(
    cipher: &SecretCipher,
    tenant_id: TenantId,
    token_hash: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, DomainError> {
    let mut out = payload.clone();
    if let Some(obj) = out.as_object_mut()
        && let Some(raw_tok) = obj.get("upstream_id_token").and_then(|v| v.as_str())
    {
        let enc = cipher.encrypt(pending_link_aad(tenant_id, token_hash).as_bytes(), raw_tok)?;
        obj.insert("upstream_id_token".into(), serde_json::Value::String(enc));
    }
    Ok(out)
}

fn decrypt_pending_payload(
    cipher: &SecretCipher,
    tenant_id: TenantId,
    token_hash: &str,
    mut payload: serde_json::Value,
) -> Result<serde_json::Value, DomainError> {
    if let Some(obj) = payload.as_object_mut()
        && let Some(stored) = obj.get("upstream_id_token").and_then(|v| v.as_str())
    {
        let dec = cipher.decrypt(pending_link_aad(tenant_id, token_hash).as_bytes(), stored)?;
        obj.insert("upstream_id_token".into(), serde_json::Value::String(dec));
    }
    Ok(payload)
}

#[derive(Clone)]
pub struct PostgresFederatedIdentityRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresFederatedIdentityRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cipher: SecretCipher::noop(),
        }
    }

    #[must_use]
    pub fn with_cipher(mut self, cipher: SecretCipher) -> Self {
        self.cipher = cipher;
        self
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
             SET last_login_at = $3, \
                 email = COALESCE($4, email), \
                 email_verified = CASE WHEN $4 IS NULL THEN email_verified ELSE $5 END \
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

    async fn provision_user_and_link(
        &self,
        user: &User,
        link: &UserFederatedIdentity,
    ) -> Result<ProvisionUserAndLinkResult, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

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

        let tags_json = serde_json::to_value(&user.tags)
            .map_err(|e| DomainError::Internal(format!("serialize user tags: {e}")))?;
        let inserted_user_id: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO users (id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (tenant_id, email) DO NOTHING \
             RETURNING id",
        )
        .bind(user.id.as_uuid())
        .bind(user.tenant_id.as_uuid())
        .bind(user.email.as_str())
        .bind(user.email_verified)
        .bind(&user.username)
        .bind(user.user_store_id)
        .bind(&user.external_id)
        .bind(&user.display_name)
        .bind(
            user.password_hash
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
        )
        .bind(serde_json::Value::Object(user.attributes.clone()))
        .bind(tags_json)
        .bind(user.enabled)
        .bind(user.created_at)
        .bind(user.updated_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(inserted_id) = inserted_user_id else {
            return Ok(ProvisionUserAndLinkResult::EmailConflict);
        };

        let link_res = sqlx::query(
            "INSERT INTO user_federated_identities \
             (id, tenant_id, user_id, idp_id, external_subject, email, email_verified, \
              linked_at, last_login_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(link.id)
        .bind(link.tenant_id.as_uuid())
        .bind(inserted_id)
        .bind(link.idp_id)
        .bind(&link.external_subject)
        .bind(&link.email)
        .bind(link.email_verified)
        .bind(link.linked_at)
        .bind(link.last_login_at)
        .execute(&mut *tx)
        .await;

        if let Err(e) = link_res {
            if let sqlx::Error::Database(db) = &e
                && db.code().as_deref() == Some("23505")
            {
                // Transaction rolls back on drop, preventing an orphan user row.
                return Ok(ProvisionUserAndLinkResult::IdentityConflict);
            }
            return Err(db_err(e));
        }

        tx.commit().await.map_err(db_err)?;
        Ok(ProvisionUserAndLinkResult::Created)
    }

    async fn delete_for_user_if_allowed(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        id: Uuid,
    ) -> Result<UnlinkIdentityOutcome, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let user_row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT password_hash FROM users \
             WHERE tenant_id = $1 AND id = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some((password_hash,)) = user_row else {
            return Ok(UnlinkIdentityOutcome::NotFound);
        };

        let link_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
               SELECT 1 FROM user_federated_identities \
               WHERE tenant_id = $1 AND user_id = $2 AND id = $3 \
             )",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !link_exists {
            return Ok(UnlinkIdentityOutcome::NotFound);
        }

        let active_passkeys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM authenticators \
             WHERE tenant_id = $1 AND user_id = $2 AND kind = 'passkey' AND status = 'active'",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        let linked_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM user_federated_identities \
             WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        if password_hash.is_none() && active_passkeys == 0 && linked_count <= 1 {
            return Ok(UnlinkIdentityOutcome::LastAuthMethod);
        }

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
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(match row {
            Some(r) => UnlinkIdentityOutcome::Deleted(UserFederatedIdentity::from(r)),
            None => UnlinkIdentityOutcome::NotFound,
        })
    }

    async fn save_pending_link(
        &self,
        record: &PendingFederatedLinkRecord,
    ) -> Result<(), DomainError> {
        let encrypted_payload = encrypt_pending_payload(
            &self.cipher,
            record.tenant_id,
            &record.token_hash,
            &record.payload,
        )?;
        sqlx::query(
            "INSERT INTO pending_federated_links \
             (token_hash, tenant_id, user_id, idp_id, payload, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&record.token_hash)
        .bind(record.tenant_id.as_uuid())
        .bind(record.user_id.as_uuid())
        .bind(record.idp_id)
        .bind(encrypted_payload)
        .bind(record.expires_at)
        .bind(record.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn get_pending_link(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<PendingFederatedLinkRecord>, DomainError> {
        let row: Option<PendingFederatedLinkRow> = sqlx::query_as(
            "SELECT token_hash, tenant_id, user_id, idp_id, payload, expires_at, created_at \
             FROM pending_federated_links \
             WHERE tenant_id = $1 AND token_hash = $2 AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| {
            let tid = TenantId::from_uuid(r.tenant_id);
            let payload = decrypt_pending_payload(&self.cipher, tid, &r.token_hash, r.payload)?;
            Ok(PendingFederatedLinkRecord {
                token_hash: r.token_hash,
                tenant_id: tid,
                user_id: UserId::from_uuid(r.user_id),
                idp_id: r.idp_id,
                payload,
                expires_at: r.expires_at,
                created_at: r.created_at,
            })
        })
        .transpose()
    }

    async fn consume_pending_link(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<PendingFederatedLinkRecord>, DomainError> {
        let row: Option<PendingFederatedLinkRow> = sqlx::query_as(
            "DELETE FROM pending_federated_links \
             WHERE tenant_id = $1 AND token_hash = $2 AND expires_at > NOW() \
             RETURNING token_hash, tenant_id, user_id, idp_id, payload, expires_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| {
            let tid = TenantId::from_uuid(r.tenant_id);
            let payload = decrypt_pending_payload(&self.cipher, tid, &r.token_hash, r.payload)?;
            Ok(PendingFederatedLinkRecord {
                token_hash: r.token_hash,
                tenant_id: tid,
                user_id: UserId::from_uuid(r.user_id),
                idp_id: r.idp_id,
                payload,
                expires_at: r.expires_at,
                created_at: r.created_at,
            })
        })
        .transpose()
    }
}
