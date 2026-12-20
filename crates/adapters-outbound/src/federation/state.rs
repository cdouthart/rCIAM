use async_trait::async_trait;
use chrono::{Duration, Utc};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use rciam_domain::error::DomainError;
use rciam_domain::models::federation::FederationAuthState;
use rciam_domain::ports::repositories::FederationStateRepository;
use rciam_domain::values::ids::TenantId;

/// Valkey-backed federation state protected by a durable PostgreSQL consume fence.
#[derive(Clone)]
pub struct ValkeyFederationStateRepository {
    conn: StateConnection,
    pool: PgPool,
}

#[derive(Clone)]
enum StateConnection {
    Standalone(ConnectionManager),
    Cluster(redis::cluster_async::ClusterConnection),
}

impl ValkeyFederationStateRepository {
    pub async fn connect(url: &str, cluster: bool, pool: PgPool) -> Result<Self, DomainError> {
        let conn = if cluster {
            let client = redis::cluster::ClusterClient::new(vec![url])
                .map_err(|e| DomainError::Internal(format!("invalid state store URL: {e}")))?;
            let conn = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.get_async_connection(),
            )
            .await
            .map_err(|_| DomainError::Internal("state store connection timed out".into()))?
            .map_err(|e| DomainError::Internal(format!("state store connection failed: {e}")))?;
            StateConnection::Cluster(conn)
        } else {
            let client = redis::Client::open(url)
                .map_err(|e| DomainError::Internal(format!("invalid state store URL: {e}")))?;
            let config = ConnectionManagerConfig::new()
                .set_response_timeout(Some(std::time::Duration::from_secs(5)));
            let conn = ConnectionManager::new_with_config(client, config)
                .await
                .map_err(|e| {
                    DomainError::Internal(format!("state store connection failed: {e}"))
                })?;
            StateConnection::Standalone(conn)
        };
        Ok(Self { conn, pool })
    }

    async fn execute<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T, DomainError> {
        let started = std::time::Instant::now();
        let request = async {
            match self.conn.clone() {
                StateConnection::Standalone(mut conn) => cmd.query_async(&mut conn).await,
                StateConnection::Cluster(mut conn) => cmd.query_async(&mut conn).await,
            }
        };
        let result = match tokio::time::timeout(std::time::Duration::from_secs(5), request).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e)) => Err(DomainError::Internal(format!(
                "federation state command failed: {e}"
            ))),
            Err(_) => Err(DomainError::Internal(
                "federation state command timed out".into(),
            )),
        };
        tracing::debug!(
            success = result.is_ok(),
            elapsed_seconds = started.elapsed().as_secs_f64(),
            "federation state command"
        );
        result
    }

    fn state_hash(state: &str) -> String {
        let digest = Sha256::digest(state.as_bytes());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn key(tenant_id: TenantId, hash: &str) -> String {
        format!("rciam:federation:state:{}:{hash}", tenant_id.as_uuid())
    }
}

#[async_trait]
impl FederationStateRepository for ValkeyFederationStateRepository {
    async fn save(&self, state: &FederationAuthState) -> Result<(), DomainError> {
        let ttl_ms = (state.expires_at - Utc::now()).num_milliseconds();
        if ttl_ms <= 0 {
            return Err(DomainError::Validation(
                "federation state is expired".into(),
            ));
        }

        let payload = serde_json::to_string(state)
            .map_err(|e| DomainError::Internal(format!("serialize federation state: {e}")))?;
        let hash = Self::state_hash(&state.state);
        let mut cmd = redis::cmd("SET");
        cmd.arg(Self::key(state.tenant_id, &hash))
            .arg(payload)
            .arg("PX")
            .arg(ttl_ms)
            .arg("NX");
        let result: Option<String> = self.execute(&cmd).await?;
        if result.as_deref() != Some("OK") {
            return Err(DomainError::Internal(
                "federation state already exists".into(),
            ));
        }
        Ok(())
    }

    async fn consume(
        &self,
        tenant_id: TenantId,
        state: &str,
    ) -> Result<Option<FederationAuthState>, DomainError> {
        let hash = Self::state_hash(state);
        let mut cmd = redis::cmd("GETDEL");
        cmd.arg(Self::key(tenant_id, &hash));
        let payload: Option<String> = self.execute(&cmd).await?;
        let Some(payload) = payload else {
            return Ok(None);
        };
        let record: FederationAuthState = serde_json::from_str(&payload)
            .map_err(|e| DomainError::Internal(format!("invalid federation state: {e}")))?;
        if record.tenant_id != tenant_id || record.state != state || record.expires_at <= Utc::now()
        {
            return Ok(None);
        }

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                DomainError::Internal(format!("state fence transaction failed: {e}"))
            })?;
        sqlx::query("SET LOCAL synchronous_commit = 'on'")
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("state fence setup failed: {e}")))?;
        sqlx::query("SET LOCAL statement_timeout = '0'")
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("state fence setup failed: {e}")))?;
        let synchronous_standbys: String =
            sqlx::query_scalar("SELECT current_setting('synchronous_standby_names')")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| DomainError::Internal(format!("state fence check failed: {e}")))?;
        if synchronous_standbys.trim().is_empty() {
            return Err(DomainError::Internal(
                "federation state requires synchronous PostgreSQL replication".into(),
            ));
        }
        let result = sqlx::query(
            "INSERT INTO federation_state_fences (tenant_id, state_hash, expires_at) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id.as_uuid())
        .bind(hash)
        .bind(record.expires_at + Duration::hours(1))
        .execute(&mut *tx)
        .await
        .map_err(|e| DomainError::Internal(format!("state fence insert failed: {e}")))?;
        if result.rows_affected() != 1 {
            return Ok(None);
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), tx.commit())
            .await
            .map_err(|_| DomainError::Internal("state fence commit timed out".into()))?
            .map_err(|e| DomainError::Internal(format!("state fence commit failed: {e}")))?;
        Ok((record.expires_at > Utc::now()).then_some(record))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use uuid::Uuid;

    async fn fixture() -> (ValkeyFederationStateRepository, FederationAuthState) {
        let database_url = std::env::var("RCIAM_TEST_DATABASE_URL").unwrap();
        let valkey_url = std::env::var("RCIAM_TEST_VALKEY_URL").unwrap();
        let cluster = std::env::var("RCIAM_TEST_VALKEY_CLUSTER").as_deref() == Ok("true");
        let pool = PgPool::connect(&database_url).await.unwrap();
        sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO tenants (id, slug, display_name, issuer, settings, created_at, updated_at) \
             VALUES ($1, $2, 'test', $3, '{}', NOW(), NOW())",
        )
        .bind(id)
        .bind(format!("test-{id}"))
        .bind(format!("https://test.invalid/{id}"))
        .execute(&pool)
        .await
        .unwrap();
        let now = Utc::now();
        let record = FederationAuthState {
            state: format!("v1_{}", Uuid::new_v4().simple()),
            tenant_id: TenantId::from_uuid(id),
            idp_slug: "idp".into(),
            nonce: Some("nonce".into()),
            code_verifier: None,
            return_to: None,
            flow_session_id: None,
            dry_run_id: None,
            expires_at: now + Duration::minutes(10),
            created_at: now,
        };
        (
            ValkeyFederationStateRepository::connect(&valkey_url, cluster, pool)
                .await
                .unwrap(),
            record,
        )
    }

    #[tokio::test]
    #[ignore = "requires dedicated PostgreSQL without synchronous replicas and Valkey"]
    async fn consume_fails_closed_without_synchronous_replication() {
        let (repo, record) = fixture().await;
        repo.save(&record).await.unwrap();
        assert!(
            repo.consume(TenantId::new(), &record.state)
                .await
                .unwrap()
                .is_none()
        );
        assert!(repo.consume(record.tenant_id, &record.state).await.is_err());
        assert!(
            repo.consume(record.tenant_id, &record.state)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires dedicated synchronously replicated PostgreSQL and Valkey"]
    async fn fence_rejects_restored_or_concurrently_consumed_state() {
        let (repo, record) = fixture().await;
        repo.save(&record).await.unwrap();
        let (a, b) = tokio::join!(
            repo.consume(record.tenant_id, &record.state),
            repo.consume(record.tenant_id, &record.state)
        );
        assert_eq!(
            usize::from(a.unwrap().is_some()) + usize::from(b.unwrap().is_some()),
            1
        );
        repo.save(&record).await.unwrap();
        assert!(
            repo.consume(record.tenant_id, &record.state)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires dedicated synchronously replicated PostgreSQL, Valkey Cluster, and an external failover trigger"]
    async fn fence_rejects_restored_state_after_valkey_promotion() {
        let ready_file = std::env::var("RCIAM_TEST_VALKEY_FAILOVER_READY_FILE").unwrap();
        let done_file = std::env::var("RCIAM_TEST_VALKEY_FAILOVER_DONE_FILE").unwrap();
        let (repo, record) = fixture().await;
        repo.save(&record).await.unwrap();
        assert!(
            repo.consume(record.tenant_id, &record.state)
                .await
                .unwrap()
                .is_some()
        );
        repo.save(&record).await.unwrap();
        let key = ValkeyFederationStateRepository::key(
            record.tenant_id,
            &ValkeyFederationStateRepository::state_hash(&record.state),
        );
        tokio::fs::write(ready_file, &key).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            while !tokio::fs::try_exists(&done_file).await.unwrap() {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        let mut get = redis::cmd("GET");
        get.arg(key);
        assert!(
            repo.execute::<Option<String>>(&get)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.consume(record.tenant_id, &record.state)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires dedicated primary, promotable synchronous standby, Valkey and an external failover trigger"]
    async fn acknowledged_fence_survives_postgres_promotion() {
        let standby_url = std::env::var("RCIAM_TEST_STANDBY_DATABASE_URL").unwrap();
        let ready_file = std::env::var("RCIAM_TEST_FAILOVER_READY_FILE").unwrap();
        let valkey_url = std::env::var("RCIAM_TEST_VALKEY_URL").unwrap();
        let (repo, record) = fixture().await;
        repo.save(&record).await.unwrap();
        assert!(
            repo.consume(record.tenant_id, &record.state)
                .await
                .unwrap()
                .is_some()
        );
        repo.save(&record).await.unwrap();
        tokio::fs::write(ready_file, b"ready").await.unwrap();

        let standby = PgPool::connect(&standby_url).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            loop {
                if matches!(
                    sqlx::query_scalar::<_, bool>("SELECT pg_is_in_recovery()")
                        .fetch_one(&standby)
                        .await,
                    Ok(false)
                ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        let hash = ValkeyFederationStateRepository::state_hash(&record.state);
        let retained: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM federation_state_fences WHERE tenant_id = $1 AND state_hash = $2)",
        )
        .bind(record.tenant_id.as_uuid())
        .bind(&hash)
        .fetch_one(&standby)
        .await
        .unwrap();
        assert!(retained);
        let duplicate = sqlx::query(
            "INSERT INTO federation_state_fences (tenant_id, state_hash, expires_at) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(record.tenant_id.as_uuid())
        .bind(hash)
        .bind(record.expires_at + Duration::hours(1))
        .execute(&standby)
        .await
        .unwrap();
        assert_eq!(duplicate.rows_affected(), 0);
        let promoted = ValkeyFederationStateRepository::connect(&valkey_url, false, standby)
            .await
            .unwrap();
        let result = promoted.consume(record.tenant_id, &record.state).await;
        assert!(
            matches!(&result, Ok(None))
                || matches!(&result, Err(DomainError::Internal(message)) if message.contains("requires synchronous PostgreSQL replication"))
        );
    }
}
