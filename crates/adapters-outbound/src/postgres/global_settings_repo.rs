use async_trait::async_trait;
use sqlx::{PgPool, Row};

use rciam_domain::error::DomainError;
use rciam_domain::ports::repositories::GlobalSettingsRepository;

/// PostgreSQL-backed store for instance-wide platform settings (`global_settings`).
#[derive(Clone)]
pub struct PostgresGlobalSettingsRepository {
    pool: PgPool,
}

impl PostgresGlobalSettingsRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GlobalSettingsRepository for PostgresGlobalSettingsRepository {
    async fn get(&self, key: &str) -> Result<Option<serde_json::Value>, DomainError> {
        let row = sqlx::query("SELECT value FROM global_settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("db error loading global setting: {e}")))?;
        Ok(row.map(|r| r.get("value")))
    }

    async fn set(&self, key: &str, value: &serde_json::Value) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO global_settings (key, value, updated_at) \
             VALUES ($1, $2, now()) \
             ON CONFLICT (key) DO UPDATE \
             SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("db error saving global setting: {e}")))?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<bool, DomainError> {
        let result = sqlx::query("DELETE FROM global_settings WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("db error deleting global setting: {e}")))?;
        Ok(result.rows_affected() > 0)
    }
}

