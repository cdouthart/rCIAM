use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{
    AuditChainVerification, AuditEvent, AuditQueryFilter, StoredAuditEvent,
};
use rciam_domain::ports::audit::{AuditEventRepository, AuditTransportPublisher};
use rciam_domain::values::ids::TenantId;

/// Genesis `prev_hash` for the first audit event in a tenant's chain.
pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the deterministic SHA-256 hash linking an audit record to its predecessor.
#[must_use]
pub fn compute_audit_event_hash(
    prev_hash: &str,
    id: Uuid,
    occurred_at: DateTime<Utc>,
    event_type: &str,
    outcome: &str,
    details: &serde_json::Value,
) -> String {
    let canonical_details = serde_json::to_string(details).unwrap_or_else(|_| "{}".into());
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(occurred_at.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(event_type.as_bytes());
    hasher.update(b"|");
    hasher.update(outcome.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_details.as_bytes());
    hex_encode(&hasher.finalize())
}

#[derive(Debug, FromRow)]
struct AuditEventRow {
    seq: i64,
    id: Uuid,
    tenant_id: Option<Uuid>,
    occurred_at: DateTime<Utc>,
    category: String,
    event_type: String,
    outcome: String,
    actor_type: Option<String>,
    actor_id: Option<String>,
    target_user_id: Option<Uuid>,
    method: Option<String>,
    authenticator_id: Option<Uuid>,
    reason: Option<String>,
    ip_hash: Option<String>,
    user_agent: Option<String>,
    correlation_id: Option<String>,
    details: serde_json::Value,
    prev_hash: String,
    event_hash: String,
}

impl From<AuditEventRow> for StoredAuditEvent {
    fn from(r: AuditEventRow) -> Self {
        Self {
            seq: r.seq,
            id: r.id,
            tenant_id: r.tenant_id.map(TenantId::from_uuid),
            occurred_at: r.occurred_at,
            category: r.category,
            event_type: r.event_type,
            outcome: r.outcome,
            actor_type: r.actor_type,
            actor_id: r.actor_id,
            target_user_id: r
                .target_user_id
                .map(rciam_domain::values::ids::UserId::from_uuid),
            method: r.method,
            authenticator_id: r.authenticator_id,
            reason: r.reason,
            ip_hash: r.ip_hash,
            user_agent: r.user_agent,
            correlation_id: r.correlation_id,
            details: r.details,
            prev_hash: r.prev_hash,
            event_hash: r.event_hash,
        }
    }
}

fn extract_str(details: &serde_json::Value, key: &str) -> Option<String> {
    details.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

fn extract_uuid(details: &serde_json::Value, key: &str) -> Option<Uuid> {
    details
        .get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Append-only, per-tenant SHA-256 hash-chained PostgreSQL audit event repository.
#[derive(Clone)]
pub struct PostgresAuditEventRepository {
    pool: PgPool,
}

impl PostgresAuditEventRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuditEventRepository for PostgresAuditEventRepository {
    async fn append_chained(&self, event: &AuditEvent) -> Result<StoredAuditEvent, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let lock_key = event
            .tenant
            .tenant_id
            .map_or_else(|| "global".to_owned(), |id| id.to_string());
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("audit_chain:{lock_key}"))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        let prev_hash: String = if let Some(tid) = event.tenant.tenant_id {
            sqlx::query_scalar(
                "SELECT event_hash FROM audit_events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
            )
            .bind(tid.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_owned())
        } else {
            sqlx::query_scalar(
                "SELECT event_hash FROM audit_events WHERE tenant_id IS NULL ORDER BY seq DESC LIMIT 1",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_owned())
        };

        let details = serde_json::to_value(&event.details)
            .map_err(|e| DomainError::Internal(format!("serialize audit details: {e}")))?;
        let event_type = event.event_type.as_str();
        let outcome = event.outcome.as_str();
        let event_hash = compute_audit_event_hash(
            &prev_hash,
            event.event_id,
            event.timestamp,
            event_type,
            outcome,
            &details,
        );

        let target_user_id = extract_uuid(&details, "user_id");
        let authenticator_id = extract_uuid(&details, "authenticator_id");
        let method = extract_str(&details, "method").or_else(|| extract_str(&details, "factor"));
        let reason =
            extract_str(&details, "reason").or_else(|| extract_str(&details, "reason_code"));
        let ip_hash = extract_str(&details, "client_ip_hash")
            .or_else(|| extract_str(&details, "principal_hash"));
        let correlation_id = event
            .correlation
            .request_id
            .clone()
            .or_else(|| event.correlation.trace_id.clone());

        let row: AuditEventRow = sqlx::query_as(
            "INSERT INTO audit_events ( \
               id, tenant_id, occurred_at, category, event_type, outcome, \
               actor_type, actor_id, target_user_id, method, authenticator_id, \
               reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash \
             ) VALUES ( \
               $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18 \
             ) \
             RETURNING seq, id, tenant_id, occurred_at, category, event_type, outcome, \
                       actor_type, actor_id, target_user_id, method, authenticator_id, \
                       reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash",
        )
        .bind(event.event_id)
        .bind(event.tenant.tenant_id.map(|id| id.as_uuid()))
        .bind(event.timestamp)
        .bind(event.category.as_str())
        .bind(event_type)
        .bind(outcome)
        .bind(event.actor.as_ref().map(|a| a.actor_type.as_str()))
        .bind(event.actor.as_ref().map(|a| a.actor_id.as_str()))
        .bind(target_user_id)
        .bind(method)
        .bind(authenticator_id)
        .bind(reason)
        .bind(ip_hash)
        .bind(Option::<String>::None)
        .bind(correlation_id)
        .bind(details)
        .bind(prev_hash)
        .bind(event_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(StoredAuditEvent::from(row))
    }

    async fn query(
        &self,
        tenant_id: TenantId,
        filter: &AuditQueryFilter,
    ) -> Result<Vec<StoredAuditEvent>, DomainError> {
        let limit = i64::from(filter.limit.clamp(1, 500));
        let rows: Vec<AuditEventRow> = sqlx::query_as(
            "SELECT seq, id, tenant_id, occurred_at, category, event_type, outcome, \
                    actor_type, actor_id, target_user_id, method, authenticator_id, \
                    reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash \
             FROM audit_events \
             WHERE tenant_id = $1 \
               AND ($2::uuid IS NULL OR target_user_id = $2) \
               AND ($3::text IS NULL OR category = $3) \
               AND ($4::text IS NULL OR event_type = $4) \
               AND ($5::timestamptz IS NULL OR occurred_at >= $5) \
               AND ($6::timestamptz IS NULL OR occurred_at <= $6) \
               AND ($7::bigint IS NULL OR seq < $7) \
             ORDER BY seq DESC \
             LIMIT $8",
        )
        .bind(tenant_id.as_uuid())
        .bind(filter.target_user_id.map(|u| u.as_uuid()))
        .bind(filter.category.as_deref())
        .bind(filter.event_type.as_deref())
        .bind(filter.since)
        .bind(filter.until)
        .bind(filter.before_seq)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(rows.into_iter().map(StoredAuditEvent::from).collect())
    }

    async fn verify_chain(
        &self,
        tenant_id: TenantId,
    ) -> Result<AuditChainVerification, DomainError> {
        let rows: Vec<AuditEventRow> = sqlx::query_as(
            "SELECT seq, id, tenant_id, occurred_at, category, event_type, outcome, \
                    actor_type, actor_id, target_user_id, method, authenticator_id, \
                    reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash \
             FROM audit_events \
             WHERE tenant_id = $1 \
             ORDER BY seq ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut expected_prev = GENESIS_AUDIT_HASH.to_owned();
        let mut checked: u64 = 0;

        for row in rows {
            checked += 1;
            if row.prev_hash != expected_prev {
                return Ok(AuditChainVerification {
                    valid: false,
                    checked_count: checked,
                    first_invalid_seq: Some(row.seq),
                    first_invalid_id: Some(row.id),
                    detail: Some("prev_hash mismatch".into()),
                });
            }
            let recomputed = compute_audit_event_hash(
                &row.prev_hash,
                row.id,
                row.occurred_at,
                &row.event_type,
                &row.outcome,
                &row.details,
            );
            if recomputed != row.event_hash {
                return Ok(AuditChainVerification {
                    valid: false,
                    checked_count: checked,
                    first_invalid_seq: Some(row.seq),
                    first_invalid_id: Some(row.id),
                    detail: Some("event_hash mismatch".into()),
                });
            }
            expected_prev = row.event_hash;
        }

        Ok(AuditChainVerification {
            valid: true,
            checked_count: checked,
            first_invalid_seq: None,
            first_invalid_id: None,
            detail: None,
        })
    }
}

/// Decorator wrapping a primary `AuditTransportPublisher` (e.g. Valkey Streams)
/// that also appends each stamped event to PostgreSQL's SHA-256 hash chain.
pub struct PgChainedAuditTee {
    primary: std::sync::Arc<dyn AuditTransportPublisher>,
    pg_repo: std::sync::Arc<PostgresAuditEventRepository>,
}

impl PgChainedAuditTee {
    #[must_use]
    pub fn new(
        primary: std::sync::Arc<dyn AuditTransportPublisher>,
        pg_repo: std::sync::Arc<PostgresAuditEventRepository>,
    ) -> Self {
        Self { primary, pg_repo }
    }
}

#[async_trait]
impl AuditTransportPublisher for PgChainedAuditTee {
    async fn publish_batch(&self, events: &[AuditEvent]) -> Result<(), DomainError> {
        self.primary.publish_batch(events).await?;
        for event in events {
            if let Err(err) = self.pg_repo.append_chained(event).await {
                tracing::warn!(
                    error = %err,
                    event_id = %event.event_id,
                    "failed to persist hash-chained audit event to PostgreSQL"
                );
            }
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        self.primary.health_check().await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn audit_hash_chain_is_deterministic_and_detects_tampering() {
        let id1 = Uuid::nil();
        let ts = DateTime::parse_from_rfc3339("2026-12-30T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let details = serde_json::json!({ "user_id": "u1", "reason": "lost_device" });

        let h1 = compute_audit_event_hash(
            GENESIS_AUDIT_HASH,
            id1,
            ts,
            "Authenticator.Revoked",
            "success",
            &details,
        );
        let h1_repeat = compute_audit_event_hash(
            GENESIS_AUDIT_HASH,
            id1,
            ts,
            "Authenticator.Revoked",
            "success",
            &details,
        );
        assert_eq!(h1, h1_repeat);
        assert_eq!(h1.len(), 64);

        let tampered_details = serde_json::json!({ "user_id": "u1", "reason": "tampered" });
        let h1_tampered = compute_audit_event_hash(
            GENESIS_AUDIT_HASH,
            id1,
            ts,
            "Authenticator.Revoked",
            "success",
            &tampered_details,
        );
        assert_ne!(h1, h1_tampered);

        let h2 = compute_audit_event_hash(
            &h1,
            Uuid::from_u128(2),
            ts,
            "Authenticator.Renamed",
            "success",
            &details,
        );
        assert_ne!(h1, h2);
    }
}
