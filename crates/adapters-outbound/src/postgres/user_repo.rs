use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::TagMap;
use rciam_domain::models::tenant::LockoutPolicy;
use rciam_domain::models::user::{FailedLoginResult, Group, User};
use rciam_domain::ports::repositories::UserRepository;
use rciam_domain::values::ids::{GroupId, TenantId, UserId};
use rciam_domain::values::web::EmailAddress;

#[derive(Debug, FromRow)]
struct UserRow {
    id: Uuid,
    tenant_id: Uuid,
    email: String,
    email_verified: bool,
    username: Option<String>,
    user_store_id: Option<Uuid>,
    external_id: Option<String>,
    display_name: Option<String>,
    password_hash: Option<String>,
    attributes: serde_json::Value,
    tags: serde_json::Value,
    enabled: bool,
    failed_login_attempts: i32,
    last_failed_login_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<UserRow> for User {
    type Error = DomainError;

    fn try_from(row: UserRow) -> Result<Self, Self::Error> {
        let attributes = match row.attributes {
            serde_json::Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        let tags: TagMap = serde_json::from_value(row.tags).unwrap_or_default();
        Ok(Self {
            id: UserId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            email: EmailAddress::parse(row.email)?,
            email_verified: row.email_verified,
            username: row.username,
            user_store_id: row.user_store_id,
            external_id: row.external_id,
            display_name: row.display_name,
            password_hash: row.password_hash.map(SecretString::from),
            attributes,
            tags,
            enabled: row.enabled,
            failed_login_attempts: u32::try_from(row.failed_login_attempts.max(0)).unwrap_or(0),
            last_failed_login_at: row.last_failed_login_at,
            locked_until: row.locked_until,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct GroupRow {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct UserGroupRow {
    user_id: Uuid,
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<GroupRow> for Group {
    fn from(row: GroupRow) -> Self {
        Self {
            id: GroupId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            name: row.name,
            description: row.description,
            created_at: row.created_at,
        }
    }
}

#[derive(Clone)]
pub struct PostgresUserRepository {
    pool: PgPool,
}

impl PostgresUserRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[async_trait]
impl UserRepository for PostgresUserRepository {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
             FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(User::try_from).transpose()
    }

    async fn find_by_email(
        &self,
        tenant_id: TenantId,
        email: &EmailAddress,
    ) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
             FROM users WHERE tenant_id = $1 AND email = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(email.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(User::try_from).transpose()
    }

    async fn find_by_username(
        &self,
        tenant_id: TenantId,
        username: &str,
    ) -> Result<Option<User>, DomainError> {
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let row: Option<UserRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
             FROM users WHERE tenant_id = $1 AND lower(username) = lower($2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(trimmed)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(User::try_from).transpose()
    }

    async fn find_by_external_id(
        &self,
        tenant_id: TenantId,
        user_store_id: Uuid,
        external_id: &str,
    ) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
             FROM users WHERE tenant_id = $1 AND user_store_id = $2 AND external_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_store_id)
        .bind(external_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(User::try_from).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<User>, DomainError> {
        let rows: Vec<UserRow> = sqlx::query_as(
            "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
             FROM users WHERE tenant_id = $1 ORDER BY email ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn list_tag_keys_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<std::collections::BTreeSet<String>, DomainError> {
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT jsonb_object_keys(tags) \
             FROM users \
             WHERE tenant_id = $1 AND jsonb_typeof(tags) = 'object' AND tags <> '{}'::jsonb",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("list user tag keys: {e}")))?;
        Ok(keys.into_iter().collect())
    }

    async fn list_for_tenant_paginated(
        &self,
        tenant_id: TenantId,
        limit: usize,
        offset: usize,
        search: Option<&str>,
    ) -> Result<(Vec<User>, u64), DomainError> {
        let pattern = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", escape_like(s)));
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let (total, rows): (i64, Vec<UserRow>) = match pattern {
            Some(pat) => {
                let count: (i64,) = sqlx::query_as(
                    "SELECT COUNT(*)::bigint FROM users \
                     WHERE tenant_id = $1 \
                       AND (email ILIKE $2 ESCAPE '\\' OR COALESCE(username, '') ILIKE $2 ESCAPE '\\' OR COALESCE(display_name, '') ILIKE $2 ESCAPE '\\')",
                )
                .bind(tenant_id.as_uuid())
                .bind(&pat)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

                let rows: Vec<UserRow> = sqlx::query_as(
                    "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
                     display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
                     FROM users \
                     WHERE tenant_id = $1 \
                       AND (email ILIKE $2 ESCAPE '\\' OR COALESCE(username, '') ILIKE $2 ESCAPE '\\' OR COALESCE(display_name, '') ILIKE $2 ESCAPE '\\') \
                     ORDER BY email ASC \
                     LIMIT $3 OFFSET $4",
                )
                .bind(tenant_id.as_uuid())
                .bind(&pat)
                .bind(limit_i64)
                .bind(offset_i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

                (count.0, rows)
            }
            None => {
                let count: (i64,) =
                    sqlx::query_as("SELECT COUNT(*)::bigint FROM users WHERE tenant_id = $1")
                        .bind(tenant_id.as_uuid())
                        .fetch_one(&self.pool)
                        .await
                        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

                let rows: Vec<UserRow> = sqlx::query_as(
                    "SELECT id, tenant_id, email, email_verified, username, user_store_id, external_id, \
                     display_name, password_hash, attributes, tags, enabled, failed_login_attempts, last_failed_login_at, locked_until, created_at, updated_at \
                     FROM users \
                     WHERE tenant_id = $1 \
                     ORDER BY email ASC \
                     LIMIT $2 OFFSET $3",
                )
                .bind(tenant_id.as_uuid())
                .bind(limit_i64)
                .bind(offset_i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

                (count.0, rows)
            }
        };

        let users = rows
            .into_iter()
            .map(User::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((users, u64::try_from(total).unwrap_or(0)))
    }

    async fn upsert(&self, user: &User) -> Result<(), DomainError> {
        let tags_json = serde_json::to_value(&user.tags)
            .map_err(|e| DomainError::Internal(format!("serialize user tags: {e}")))?;
        sqlx::query(
            "INSERT INTO users (id, tenant_id, email, email_verified, username, user_store_id, external_id, \
             display_name, password_hash, attributes, tags, enabled, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (tenant_id, email) DO UPDATE SET \
               email_verified = EXCLUDED.email_verified, \
               username = COALESCE(EXCLUDED.username, users.username), \
               user_store_id = COALESCE(EXCLUDED.user_store_id, users.user_store_id), \
               external_id = COALESCE(EXCLUDED.external_id, users.external_id), \
               display_name = EXCLUDED.display_name, \
               password_hash = COALESCE(EXCLUDED.password_hash, users.password_hash), \
               attributes = EXCLUDED.attributes, \
               tags = EXCLUDED.tags, \
               enabled = EXCLUDED.enabled, \
               updated_at = EXCLUDED.updated_at",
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
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn update_user(&self, user: &User) -> Result<(), DomainError> {
        let tags_json = serde_json::to_value(&user.tags)
            .map_err(|e| DomainError::Internal(format!("serialize user tags: {e}")))?;
        sqlx::query(
            "UPDATE users SET \
               email = $3, \
               email_verified = $4, \
               username = $5, \
               user_store_id = $6, \
               external_id = $7, \
               display_name = $8, \
               password_hash = $9, \
               attributes = $10, \
               tags = $11, \
               enabled = $12, \
               updated_at = $13 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(user.tenant_id.as_uuid())
        .bind(user.id.as_uuid())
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
        .bind(user.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn mark_email_verified(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET email_verified = TRUE, updated_at = $3 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(chrono::Utc::now())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn record_failed_login(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<FailedLoginResult, DomainError> {
        #[derive(FromRow)]
        struct FailedLoginRow {
            failed_login_attempts: i32,
            locked_until: Option<DateTime<Utc>>,
            newly_locked: bool,
        }

        let max_attempts = i32::try_from(policy.max_failed_attempts).unwrap_or(i32::MAX);
        let base_secs = i64::try_from(policy.base_lockout_secs).unwrap_or(i64::MAX);
        let max_secs = i64::try_from(policy.max_lockout_secs).unwrap_or(i64::MAX);
        let reset_window_secs = policy.reset_window_secs as f64;

        let row: Option<FailedLoginRow> = sqlx::query_as(
            "WITH current_state AS ( \
               SELECT id, tenant_id, failed_login_attempts, last_failed_login_at, locked_until \
               FROM users \
               WHERE tenant_id = $1 AND id = $2 \
               FOR UPDATE \
             ), \
             computed AS ( \
               SELECT \
                 id, \
                 tenant_id, \
                 locked_until AS prev_locked_until, \
                 CASE \
                   WHEN last_failed_login_at IS NULL \
                     OR last_failed_login_at < ($3 - make_interval(secs => $9)) \
                   THEN 1 \
                   ELSE failed_login_attempts + 1 \
                 END AS next_attempts \
               FROM current_state \
             ) \
             UPDATE users u \
             SET \
               failed_login_attempts = c.next_attempts, \
               last_failed_login_at = $3, \
               locked_until = CASE \
                 WHEN $4 AND c.next_attempts >= $5 THEN \
                   GREATEST( \
                     COALESCE(u.locked_until, $3), \
                     $3 + make_interval(secs => (CASE \
                       WHEN $8 THEN LEAST($7::bigint, $6::bigint * (1::bigint << LEAST(GREATEST(c.next_attempts - $5, 0), 20))) \
                       ELSE LEAST($7::bigint, $6::bigint) \
                     END)::double precision) \
                   ) \
                 ELSE u.locked_until \
               END, \
               updated_at = $3 \
             FROM computed c \
             WHERE u.tenant_id = c.tenant_id AND u.id = c.id \
             RETURNING \
               u.failed_login_attempts, \
               u.locked_until, \
               (u.locked_until IS NOT NULL AND u.locked_until > $3 AND (c.prev_locked_until IS NULL OR c.prev_locked_until <= $3)) AS newly_locked",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(now)
        .bind(policy.enabled)
        .bind(max_attempts)
        .bind(base_secs)
        .bind(max_secs)
        .bind(policy.exponential_backoff)
        .bind(reset_window_secs)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("record_failed_login failed: {e}")))?;

        Ok(match row {
            Some(r) => FailedLoginResult {
                failed_login_attempts: u32::try_from(r.failed_login_attempts.max(0)).unwrap_or(0),
                locked_until: r.locked_until,
                newly_locked: r.newly_locked,
            },
            None => FailedLoginResult {
                failed_login_attempts: 0,
                locked_until: None,
                newly_locked: false,
            },
        })
    }

    async fn reset_failed_logins(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET failed_login_attempts = 0, last_failed_login_at = NULL, locked_until = NULL, updated_at = NOW() \
             WHERE tenant_id = $1 AND id = $2 \
               AND (failed_login_attempts <> 0 OR last_failed_login_at IS NOT NULL OR locked_until IS NOT NULL)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("reset_failed_logins failed: {e}")))?;

        Ok(())
    }

    async fn unlock_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<User>, DomainError> {
        let row: Option<UserRow> = sqlx::query_as(
            "UPDATE users SET failed_login_attempts = 0, last_failed_login_at = NULL, locked_until = NULL, updated_at = NOW() \
             WHERE tenant_id = $1 AND id = $2 \
             RETURNING id, tenant_id, email, email_verified, username, user_store_id, external_id, \
               display_name, password_hash, attributes, tags, enabled, failed_login_attempts, \
               last_failed_login_at, locked_until, created_at, updated_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("unlock_user failed: {e}")))?;

        row.map(User::try_from).transpose()
    }

    async fn list_groups_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<Group>, DomainError> {
        let rows: Vec<GroupRow> = sqlx::query_as(
            "SELECT g.id, g.tenant_id, g.name, g.description, g.created_at \
             FROM groups g \
             INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.tenant_id = g.tenant_id \
             WHERE ug.tenant_id = $1 AND ug.user_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(rows.into_iter().map(Group::from).collect())
    }

    async fn list_groups_for_users(
        &self,
        tenant_id: TenantId,
        user_ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<Group>>, DomainError> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let uuids: Vec<Uuid> = user_ids.iter().map(|id| id.as_uuid()).collect();
        let rows: Vec<UserGroupRow> = sqlx::query_as(
            "SELECT ug.user_id, g.id, g.tenant_id, g.name, g.description, g.created_at \
             FROM groups g \
             INNER JOIN user_groups ug ON ug.group_id = g.id AND ug.tenant_id = g.tenant_id \
             WHERE ug.tenant_id = $1 AND ug.user_id = ANY($2) \
             ORDER BY g.name ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(&uuids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        let mut map: HashMap<UserId, Vec<Group>> = HashMap::new();
        for row in rows {
            let user_id = UserId::from_uuid(row.user_id);
            let group = Group {
                id: GroupId::from_uuid(row.id),
                tenant_id: TenantId::from_uuid(row.tenant_id),
                name: row.name,
                description: row.description,
                created_at: row.created_at,
            };
            map.entry(user_id).or_default().push(group);
        }
        Ok(map)
    }

    async fn update_password(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        password_hash: SecretString,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET password_hash = $3, updated_at = NOW() \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(password_hash.expose_secret())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn list_groups(&self, tenant_id: TenantId) -> Result<Vec<Group>, DomainError> {
        let rows: Vec<GroupRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, description, created_at \
             FROM groups WHERE tenant_id = $1 ORDER BY name ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(rows.into_iter().map(Group::from).collect())
    }

    async fn count_group_members(
        &self,
        tenant_id: TenantId,
    ) -> Result<HashMap<GroupId, usize>, DomainError> {
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT group_id, COUNT(*)::bigint \
             FROM user_groups \
             WHERE tenant_id = $1 \
             GROUP BY group_id",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        let mut map = HashMap::with_capacity(rows.len());
        for (group_id, count) in rows {
            map.insert(GroupId::from_uuid(group_id), count.max(0) as usize);
        }
        Ok(map)
    }

    async fn upsert_group(&self, group: &Group) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO groups (id, tenant_id, name, description, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (tenant_id, name) DO UPDATE SET \
               description = EXCLUDED.description",
        )
        .bind(group.id.as_uuid())
        .bind(group.tenant_id.as_uuid())
        .bind(&group.name)
        .bind(&group.description)
        .bind(group.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn update_group(&self, group: &Group) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE groups SET name = $3, description = $4 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(group.tenant_id.as_uuid())
        .bind(group.id.as_uuid())
        .bind(&group.name)
        .bind(&group.description)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db_err) = &e
                && db_err.code().as_deref() == Some("23505")
            {
                return DomainError::Conflict(format!("group '{}' already exists", group.name));
            }
            DomainError::Internal(format!("database error: {e}"))
        })?;

        Ok(res.rows_affected() > 0)
    }

    async fn list_group_members(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
    ) -> Result<Vec<User>, DomainError> {
        let rows: Vec<UserRow> = sqlx::query_as(
            "SELECT u.id, u.tenant_id, u.email, u.email_verified, u.username, u.user_store_id, u.external_id, \
             u.display_name, u.password_hash, u.attributes, u.tags, u.enabled, u.failed_login_attempts, u.last_failed_login_at, u.locked_until, u.created_at, u.updated_at \
             FROM users u \
             INNER JOIN user_groups ug ON ug.user_id = u.id AND ug.tenant_id = u.tenant_id \
             WHERE ug.tenant_id = $1 AND ug.group_id = $2 \
             ORDER BY u.email ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(group_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(User::try_from).collect()
    }

    async fn patch_group_members(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
        add_user_ids: &[UserId],
        remove_user_ids: &[UserId],
    ) -> Result<(), DomainError> {
        if add_user_ids.is_empty() && remove_user_ids.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        if !remove_user_ids.is_empty() {
            let remove_uuids: Vec<Uuid> = remove_user_ids.iter().map(|id| id.as_uuid()).collect();
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE tenant_id = $1 AND group_id = $2 AND user_id = ANY($3)",
            )
            .bind(tenant_id.as_uuid())
            .bind(group_id.as_uuid())
            .bind(&remove_uuids)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        for uid in add_user_ids {
            sqlx::query(
                "INSERT INTO user_groups (tenant_id, user_id, group_id) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(uid.as_uuid())
            .bind(group_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }

    async fn set_user_groups(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        group_ids: &[GroupId],
    ) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        sqlx::query(
            "DELETE FROM user_groups \
             WHERE tenant_id = $1 AND user_id = $2 \
               AND source_store_id IS NULL AND source_idp_id IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        for gid in group_ids {
            sqlx::query(
                "INSERT INTO user_groups (tenant_id, user_id, group_id) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(gid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }

    async fn set_group_members(
        &self,
        tenant_id: TenantId,
        group_id: GroupId,
        user_ids: &[UserId],
    ) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        sqlx::query(
            "DELETE FROM user_groups \
             WHERE tenant_id = $1 AND group_id = $2 \
               AND source_store_id IS NULL AND source_idp_id IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(group_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        for uid in user_ids {
            sqlx::query(
                "INSERT INTO user_groups (tenant_id, user_id, group_id) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(uid.as_uuid())
            .bind(group_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }

    async fn sync_store_groups(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        store_id: Uuid,
        group_names: &[String],
    ) -> Result<Vec<Group>, DomainError> {
        let mut deduped: Vec<String> = Vec::with_capacity(group_names.len());
        for name in group_names {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !deduped.iter().any(|existing| existing == trimmed) {
                deduped.push(trimmed.to_owned());
            }
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        let now = Utc::now();
        let mut target_groups: Vec<Group> = Vec::with_capacity(deduped.len());
        for name in &deduped {
            let candidate_id = Uuid::now_v7();
            let row: GroupRow = sqlx::query_as(
                "INSERT INTO groups (id, tenant_id, name, description, created_at) \
                 VALUES ($1, $2, $3, NULL, $4) \
                 ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name \
                 RETURNING id, tenant_id, name, description, created_at",
            )
            .bind(candidate_id)
            .bind(tenant_id.as_uuid())
            .bind(name)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
            target_groups.push(Group::from(row));
        }

        // Remove stale memberships managed ONLY by this user store.
        // Manually assigned local memberships (source_store_id IS NULL) are preserved.
        let target_ids: Vec<Uuid> = target_groups.iter().map(|g| g.id.as_uuid()).collect();
        if target_ids.is_empty() {
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE tenant_id = $1 AND user_id = $2 AND source_store_id = $3",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(store_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        } else {
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE tenant_id = $1 AND user_id = $2 AND source_store_id = $3 \
                   AND NOT (group_id = ANY($4))",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(store_id)
            .bind(&target_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        // Insert missing store-managed memberships without overwriting manual rows.
        for gid in &target_ids {
            sqlx::query(
                "INSERT INTO user_groups (tenant_id, user_id, group_id, source_store_id) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, user_id, group_id) DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(*gid)
            .bind(store_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(target_groups)
    }

    async fn sync_idp_groups(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        idp_id: Uuid,
        group_names: &[String],
    ) -> Result<Vec<Group>, DomainError> {
        let mut deduped: Vec<String> = Vec::with_capacity(group_names.len());
        for name in group_names {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !deduped.iter().any(|existing| existing == trimmed) {
                deduped.push(trimmed.to_owned());
            }
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        let user_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        if !user_exists {
            return Err(DomainError::NotFound(format!("user {user_id} not found")));
        }

        let now = Utc::now();
        let mut target_groups: Vec<Group> = Vec::with_capacity(deduped.len());
        for name in &deduped {
            let candidate_id = Uuid::now_v7();
            let row: GroupRow = sqlx::query_as(
                "INSERT INTO groups (id, tenant_id, name, description, created_at) \
                 VALUES ($1, $2, $3, NULL, $4) \
                 ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name \
                 RETURNING id, tenant_id, name, description, created_at",
            )
            .bind(candidate_id)
            .bind(tenant_id.as_uuid())
            .bind(name)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
            target_groups.push(Group::from(row));
        }

        // Remove stale memberships managed ONLY by this identity provider.
        // Manual and user-store memberships (source_idp_id IS NULL) are preserved.
        let target_ids: Vec<Uuid> = target_groups.iter().map(|g| g.id.as_uuid()).collect();
        if target_ids.is_empty() {
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE tenant_id = $1 AND user_id = $2 AND source_idp_id = $3",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(idp_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        } else {
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE tenant_id = $1 AND user_id = $2 AND source_idp_id = $3 \
                   AND NOT (group_id = ANY($4))",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(idp_id)
            .bind(&target_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        // Insert missing IdP-managed memberships without overwriting manual or user-store rows.
        for gid in &target_ids {
            sqlx::query(
                "INSERT INTO user_groups (tenant_id, user_id, group_id, source_idp_id) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, user_id, group_id) DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(*gid)
            .bind(idp_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(target_groups)
    }
}
