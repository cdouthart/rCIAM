use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::user_store::{
    ExternalPostgresUserStoreConfig, LdapUserStoreConfig, UserStore, UserStoreKind,
};
use rciam_domain::ports::repositories::UserStoreRepository;
use rciam_domain::values::ids::TenantId;

use crate::secret_cipher::SecretCipher;

const SECRETS_AAD: &[u8] = b"user_stores.secrets_encrypted";

#[derive(Debug, Default, Serialize, Deserialize)]
struct UserStoreSecretsPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ldap_bind_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ldap_lldap_admin_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_postgres_connection_url: Option<String>,
}

#[derive(Debug, FromRow)]
struct UserStoreRow {
    id: Uuid,
    tenant_id: Uuid,
    slug: String,
    display_name: String,
    kind: String,
    priority: i32,
    enabled: bool,
    allow_email_linking: bool,
    config_json: serde_json::Value,
    secrets_encrypted: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn parse_kind(raw: &str) -> Result<UserStoreKind, DomainError> {
    match raw {
        "local_postgres" => Ok(UserStoreKind::LocalPostgres),
        "ldap" => Ok(UserStoreKind::Ldap),
        "external_postgres" => Ok(UserStoreKind::ExternalPostgres),
        other => Err(DomainError::Internal(format!(
            "unknown user store kind '{other}'"
        ))),
    }
}

#[derive(Clone)]
pub struct PostgresUserStoreRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresUserStoreRepository {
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

    fn row_to_domain(&self, row: UserStoreRow) -> Result<UserStore, DomainError> {
        let kind = parse_kind(&row.kind)?;
        let secrets: UserStoreSecretsPayload = match row.secrets_encrypted.as_deref() {
            Some(enc) if !enc.is_empty() => {
                let decrypted = self.cipher.decrypt(SECRETS_AAD, enc)?;
                serde_json::from_str(&decrypted).map_err(|e| {
                    DomainError::Internal(format!("deserialize user store secrets: {e}"))
                })?
            }
            _ => UserStoreSecretsPayload::default(),
        };

        let mut ldap: Option<LdapUserStoreConfig> = None;
        let mut external_postgres: Option<ExternalPostgresUserStoreConfig> = None;

        match kind {
            UserStoreKind::LocalPostgres => {}
            UserStoreKind::Ldap => {
                let mut cfg: LdapUserStoreConfig = serde_json::from_value(row.config_json)
                    .map_err(|e| DomainError::Internal(format!("deserialize ldap config: {e}")))?;
                cfg.bind_password = secrets.ldap_bind_password.map(SecretString::from);
                cfg.lldap_admin_password =
                    secrets.ldap_lldap_admin_password.map(SecretString::from);
                ldap = Some(cfg);
            }
            UserStoreKind::ExternalPostgres => {
                let mut cfg: ExternalPostgresUserStoreConfig =
                    serde_json::from_value(row.config_json).map_err(|e| {
                        DomainError::Internal(format!("deserialize external_postgres config: {e}"))
                    })?;
                cfg.connection_url = secrets
                    .external_postgres_connection_url
                    .map(SecretString::from);
                external_postgres = Some(cfg);
            }
        }

        Ok(UserStore {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            slug: row.slug,
            display_name: row.display_name,
            kind,
            priority: row.priority,
            enabled: row.enabled,
            allow_email_linking: row.allow_email_linking,
            ldap,
            external_postgres,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    fn encode_config_and_secrets(
        &self,
        store: &UserStore,
    ) -> Result<(serde_json::Value, Option<String>), DomainError> {
        let mut secrets = UserStoreSecretsPayload::default();
        let config_json = match store.kind {
            UserStoreKind::LocalPostgres => serde_json::Value::Object(serde_json::Map::new()),
            UserStoreKind::Ldap => {
                let cfg = store.ldap.as_ref().ok_or_else(|| {
                    DomainError::Validation("ldap config is required for kind 'ldap'".into())
                })?;
                secrets.ldap_bind_password = cfg
                    .bind_password
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned());
                secrets.ldap_lldap_admin_password = cfg
                    .lldap_admin_password
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned());
                serde_json::to_value(cfg)
                    .map_err(|e| DomainError::Internal(format!("serialize ldap config: {e}")))?
            }
            UserStoreKind::ExternalPostgres => {
                let cfg = store.external_postgres.as_ref().ok_or_else(|| {
                    DomainError::Validation(
                        "external_postgres config is required for kind 'external_postgres'".into(),
                    )
                })?;
                secrets.external_postgres_connection_url = cfg
                    .connection_url
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned());
                serde_json::to_value(cfg).map_err(|e| {
                    DomainError::Internal(format!("serialize external_postgres config: {e}"))
                })?
            }
        };

        let has_secrets = secrets.ldap_bind_password.is_some()
            || secrets.ldap_lldap_admin_password.is_some()
            || secrets.external_postgres_connection_url.is_some();

        let secrets_encrypted = if has_secrets {
            let json = serde_json::to_string(&secrets)
                .map_err(|e| DomainError::Internal(format!("serialize user store secrets: {e}")))?;
            Some(self.cipher.encrypt(SECRETS_AAD, &json)?)
        } else {
            None
        };

        Ok((config_json, secrets_encrypted))
    }
}

#[async_trait]
impl UserStoreRepository for PostgresUserStoreRepository {
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<UserStore>, DomainError> {
        let row: Option<UserStoreRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, kind, priority, enabled, \
             allow_email_linking, config_json, secrets_encrypted, created_at, updated_at \
             FROM user_stores WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(|r| self.row_to_domain(r)).transpose()
    }

    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<UserStore>, DomainError> {
        let row: Option<UserStoreRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, kind, priority, enabled, \
             allow_email_linking, config_json, secrets_encrypted, created_at, updated_at \
             FROM user_stores WHERE tenant_id = $1 AND slug = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(|r| self.row_to_domain(r)).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<UserStore>, DomainError> {
        let rows: Vec<UserStoreRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, kind, priority, enabled, \
             allow_email_linking, config_json, secrets_encrypted, created_at, updated_at \
             FROM user_stores WHERE tenant_id = $1 ORDER BY priority ASC, slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(|r| self.row_to_domain(r)).collect()
    }

    async fn upsert(&self, store: &UserStore) -> Result<(), DomainError> {
        let (config_json, secrets_encrypted) = self.encode_config_and_secrets(store)?;
        sqlx::query(
            "INSERT INTO user_stores (id, tenant_id, slug, display_name, kind, priority, \
             enabled, allow_email_linking, config_json, secrets_encrypted, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (tenant_id, slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               kind = EXCLUDED.kind, \
               priority = EXCLUDED.priority, \
               enabled = EXCLUDED.enabled, \
               allow_email_linking = EXCLUDED.allow_email_linking, \
               config_json = EXCLUDED.config_json, \
               secrets_encrypted = EXCLUDED.secrets_encrypted, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(store.id)
        .bind(store.tenant_id.as_uuid())
        .bind(&store.slug)
        .bind(&store.display_name)
        .bind(store.kind.as_str())
        .bind(store.priority)
        .bind(store.enabled)
        .bind(store.allow_email_linking)
        .bind(config_json)
        .bind(secrets_encrypted)
        .bind(store.created_at)
        .bind(store.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn delete(&self, tenant_id: TenantId, slug: &str) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM user_stores WHERE tenant_id = $1 AND slug = $2")
            .bind(tenant_id.as_uuid())
            .bind(slug)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }
}
