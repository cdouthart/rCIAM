use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, SubsecRound, Utc};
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

/// Inputs included in an audit event's SHA-256 chain hash.
#[derive(Debug, Clone, Copy)]
pub struct AuditHashInput<'a> {
    pub prev_hash: &'a str,
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub occurred_at: DateTime<Utc>,
    pub category: &'a str,
    pub event_type: &'a str,
    pub outcome: &'a str,
    pub actor_type: Option<&'a str>,
    pub actor_id: Option<&'a str>,
    pub target_user_id: Option<Uuid>,
    pub method: Option<&'a str>,
    pub authenticator_id: Option<Uuid>,
    pub reason: Option<&'a str>,
    pub ip_hash: Option<&'a str>,
    pub correlation_id: Option<&'a str>,
    pub details: &'a serde_json::Value,
}

fn update_opt(hasher: &mut Sha256, value: Option<&str>) {
    hasher.update(b"|");
    if let Some(v) = value {
        hasher.update(b"1:");
        hasher.update((v.len() as u64).to_be_bytes());
        hasher.update(b":");
        hasher.update(v.as_bytes());
    } else {
        hasher.update(b"0");
    }
}

/// Computes the deterministic SHA-256 hash linking an audit record to its predecessor.
///
/// Timestamps are truncated to microsecond precision to match PostgreSQL `TIMESTAMPTZ`.
#[must_use]
pub fn compute_audit_event_hash(input: &AuditHashInput<'_>) -> String {
    let canonical_details = serde_json::to_string(input.details).unwrap_or_else(|_| "{}".into());
    let ts = input
        .occurred_at
        .trunc_subsecs(6)
        .to_rfc3339_opts(SecondsFormat::Micros, true);
    let tenant_str = input.tenant_id.map(|u| u.to_string());
    let target_user_str = input.target_user_id.map(|u| u.to_string());
    let authenticator_str = input.authenticator_id.map(|u| u.to_string());

    let mut hasher = Sha256::new();
    hasher.update(input.prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(input.id.to_string().as_bytes());
    update_opt(&mut hasher, tenant_str.as_deref());
    hasher.update(b"|");
    hasher.update(ts.as_bytes());
    hasher.update(b"|");
    hasher.update(input.category.as_bytes());
    hasher.update(b"|");
    hasher.update(input.event_type.as_bytes());
    hasher.update(b"|");
    hasher.update(input.outcome.as_bytes());
    update_opt(&mut hasher, input.actor_type);
    update_opt(&mut hasher, input.actor_id);
    update_opt(&mut hasher, target_user_str.as_deref());
    update_opt(&mut hasher, input.method);
    update_opt(&mut hasher, authenticator_str.as_deref());
    update_opt(&mut hasher, input.reason);
    update_opt(&mut hasher, input.ip_hash);
    update_opt(&mut hasher, input.correlation_id);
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
    details
        .get(key)
        .or_else(|| details.get("data").and_then(|d| d.get(key)))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

fn extract_uuid(details: &serde_json::Value, key: &str) -> Option<Uuid> {
    details
        .get(key)
        .or_else(|| details.get("data").and_then(|d| d.get(key)))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Append-only, per-tenant SHA-256 hash-chained PostgreSQL audit event repository.
#[derive(Clone)]
pub struct PostgresAuditEventRepository {
    pool: PgPool,
    slug_cache: std::sync::Arc<std::sync::Mutex<SlugCache>>,
}

const SLUG_CACHE_MAX: usize = 1024;
const SLUG_CACHE_HIT_TTL: std::time::Duration = std::time::Duration::from_secs(300);
const SLUG_CACHE_MISS_TTL: std::time::Duration = std::time::Duration::from_secs(60);

type SlugCache = std::collections::HashMap<String, (Option<Uuid>, std::time::Instant)>;

impl PostgresAuditEventRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            slug_cache: std::sync::Arc::new(std::sync::Mutex::new(SlugCache::new())),
        }
    }

    /// Resolves a tenant slug taken from an unauthenticated URL path to a tenant id.
    ///
    /// Syntactically invalid slugs are rejected without touching the database, and both hits
    /// and misses are cached in a bounded map so attacker-chosen slugs cannot amplify DB load.
    async fn resolve_slug(&self, slug: &str) -> Result<Option<TenantId>, DomainError> {
        if rciam_domain::values::web::TenantSlug::parse(slug).is_err() {
            return Ok(None);
        }
        let now = std::time::Instant::now();
        if let Ok(cache) = self.slug_cache.lock()
            && let Some((id, at)) = cache.get(slug)
        {
            let ttl = if id.is_some() {
                SLUG_CACHE_HIT_TTL
            } else {
                SLUG_CACHE_MISS_TTL
            };
            if now.saturating_duration_since(*at) < ttl {
                return Ok(id.map(TenantId::from_uuid));
            }
        }
        let row: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM tenants WHERE slug = $1 LIMIT 1")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        if let Ok(mut cache) = self.slug_cache.lock() {
            if cache.len() >= SLUG_CACHE_MAX {
                cache.retain(|_, (id, at)| {
                    let ttl = if id.is_some() {
                        SLUG_CACHE_HIT_TTL
                    } else {
                        SLUG_CACHE_MISS_TTL
                    };
                    now.saturating_duration_since(*at) < ttl
                });
                if cache.len() >= SLUG_CACHE_MAX {
                    cache.clear();
                }
            }
            cache.insert(slug.to_owned(), (row, now));
        }
        Ok(row.map(TenantId::from_uuid))
    }
}

#[async_trait]
impl AuditEventRepository for PostgresAuditEventRepository {
    async fn append_chained(&self, event: &AuditEvent) -> Result<StoredAuditEvent, DomainError> {
        // Resolve tenant_slug -> tenant_id for pre-extractor events (e.g. HTTP rate limiting)
        // so they land in the tenant's hash chain and appear in /admin/audit/events queries.
        let resolved_tenant_id: Option<TenantId> =
            match (event.tenant.tenant_id, event.tenant.tenant_slug.as_deref()) {
                (Some(tid), _) => Some(tid),
                (None, Some(slug)) => self.resolve_slug(slug).await?,
                (None, None) => None,
            };
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let lock_key = resolved_tenant_id.map_or_else(|| "global".to_owned(), |id| id.to_string());
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("audit_chain:{lock_key}"))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        // Idempotency: return existing row if this event_id was already chained (e.g. on retry).
        let existing: Option<AuditEventRow> = sqlx::query_as(
            "SELECT seq, id, tenant_id, occurred_at, category, event_type, outcome, \
                    actor_type, actor_id, target_user_id, method, authenticator_id, \
                    reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash \
             FROM audit_events WHERE id = $1",
        )
        .bind(event.event_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = existing {
            tx.commit().await.map_err(db_err)?;
            return Ok(StoredAuditEvent::from(row));
        }

        let prev_hash: String = if let Some(tid) = resolved_tenant_id {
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
        let tenant_uuid = resolved_tenant_id.map(|id| id.as_uuid());
        let occurred_at = event.timestamp.trunc_subsecs(6);
        let category = event.category.as_str();
        let event_type = event.event_type.as_str();
        let outcome = event.outcome.as_str();
        let actor_type = event.actor.as_ref().map(|a| a.actor_type.as_str());
        let actor_id = event.actor.as_ref().map(|a| a.actor_id.as_str());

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

        let event_hash = compute_audit_event_hash(&AuditHashInput {
            prev_hash: &prev_hash,
            id: event.event_id,
            tenant_id: tenant_uuid,
            occurred_at,
            category,
            event_type,
            outcome,
            actor_type,
            actor_id,
            target_user_id,
            method: method.as_deref(),
            authenticator_id,
            reason: reason.as_deref(),
            ip_hash: ip_hash.as_deref(),
            correlation_id: correlation_id.as_deref(),
            details: &details,
        });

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
        .bind(tenant_uuid)
        .bind(occurred_at)
        .bind(category)
        .bind(event_type)
        .bind(outcome)
        .bind(actor_type)
        .bind(actor_id)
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
        const PAGE_SIZE: i64 = 1000;
        let mut expected_prev = GENESIS_AUDIT_HASH.to_owned();
        let mut checked: u64 = 0;
        let mut last_seq: i64 = 0;

        loop {
            let rows: Vec<AuditEventRow> = sqlx::query_as(
                "SELECT seq, id, tenant_id, occurred_at, category, event_type, outcome, \
                        actor_type, actor_id, target_user_id, method, authenticator_id, \
                        reason, ip_hash, user_agent, correlation_id, details, prev_hash, event_hash \
                 FROM audit_events \
                 WHERE tenant_id = $1 AND seq > $2 \
                 ORDER BY seq ASC \
                 LIMIT $3",
            )
            .bind(tenant_id.as_uuid())
            .bind(last_seq)
            .bind(PAGE_SIZE)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;

            if rows.is_empty() {
                break;
            }
            let page_len = rows.len() as i64;
            for row in rows {
                last_seq = row.seq;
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
                let recomputed = compute_audit_event_hash(&AuditHashInput {
                    prev_hash: &row.prev_hash,
                    id: row.id,
                    tenant_id: row.tenant_id,
                    occurred_at: row.occurred_at,
                    category: &row.category,
                    event_type: &row.event_type,
                    outcome: &row.outcome,
                    actor_type: row.actor_type.as_deref(),
                    actor_id: row.actor_id.as_deref(),
                    target_user_id: row.target_user_id,
                    method: row.method.as_deref(),
                    authenticator_id: row.authenticator_id,
                    reason: row.reason.as_deref(),
                    ip_hash: row.ip_hash.as_deref(),
                    correlation_id: row.correlation_id.as_deref(),
                    details: &row.details,
                });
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
            if page_len < PAGE_SIZE {
                break;
            }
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
            self.pg_repo.append_chained(event).await?;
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
        let tenant_id = Some(Uuid::from_u128(10));
        // Include nanosecond precision to verify truncation to PostgreSQL TIMESTAMPTZ micros.
        let ts_nanos = DateTime::parse_from_rfc3339("2026-12-30T10:00:00.123456789Z")
            .unwrap()
            .with_timezone(&Utc);
        let ts_micros = ts_nanos.trunc_subsecs(6);
        let details = serde_json::json!({ "user_id": "u1", "reason": "lost_device" });

        let h1 = compute_audit_event_hash(&AuditHashInput {
            prev_hash: GENESIS_AUDIT_HASH,
            id: id1,
            tenant_id,
            occurred_at: ts_nanos,
            category: "mfa",
            event_type: "Authenticator.Revoked",
            outcome: "success",
            actor_type: Some("admin"),
            actor_id: Some("admin-1"),
            target_user_id: Some(Uuid::from_u128(99)),
            method: Some("totp"),
            authenticator_id: Some(Uuid::from_u128(42)),
            reason: Some("lost_device"),
            ip_hash: Some("iphash"),
            correlation_id: Some("req-1"),
            details: &details,
        });
        let h1_roundtrip = compute_audit_event_hash(&AuditHashInput {
            prev_hash: GENESIS_AUDIT_HASH,
            id: id1,
            tenant_id,
            occurred_at: ts_micros,
            category: "mfa",
            event_type: "Authenticator.Revoked",
            outcome: "success",
            actor_type: Some("admin"),
            actor_id: Some("admin-1"),
            target_user_id: Some(Uuid::from_u128(99)),
            method: Some("totp"),
            authenticator_id: Some(Uuid::from_u128(42)),
            reason: Some("lost_device"),
            ip_hash: Some("iphash"),
            correlation_id: Some("req-1"),
            details: &details,
        });
        assert_eq!(h1, h1_roundtrip);
        assert_eq!(h1.len(), 64);

        let h1_tampered_actor = compute_audit_event_hash(&AuditHashInput {
            prev_hash: GENESIS_AUDIT_HASH,
            id: id1,
            tenant_id,
            occurred_at: ts_micros,
            category: "mfa",
            event_type: "Authenticator.Revoked",
            outcome: "success",
            actor_type: Some("admin"),
            actor_id: Some("attacker"),
            target_user_id: Some(Uuid::from_u128(99)),
            method: Some("totp"),
            authenticator_id: Some(Uuid::from_u128(42)),
            reason: Some("lost_device"),
            ip_hash: Some("iphash"),
            correlation_id: Some("req-1"),
            details: &details,
        });
        assert_ne!(h1, h1_tampered_actor);

        let h1_tampered_tenant = compute_audit_event_hash(&AuditHashInput {
            prev_hash: GENESIS_AUDIT_HASH,
            id: id1,
            tenant_id: None,
            occurred_at: ts_micros,
            category: "mfa",
            event_type: "Authenticator.Revoked",
            outcome: "success",
            actor_type: Some("admin"),
            actor_id: Some("admin-1"),
            target_user_id: Some(Uuid::from_u128(99)),
            method: Some("totp"),
            authenticator_id: Some(Uuid::from_u128(42)),
            reason: Some("lost_device"),
            ip_hash: Some("iphash"),
            correlation_id: Some("req-1"),
            details: &details,
        });
        assert_ne!(h1, h1_tampered_tenant);
    }

    #[test]
    fn extract_helpers_read_adjacently_tagged_audit_details_data() {
        let uid = Uuid::from_u128(0x1234);
        let tagged = serde_json::json!({
            "type": "account_locked",
            "data": {
                "user_id": uid.to_string(),
                "reason_code": "account_locked",
                "principal_hash": "hmac-sha256:abc"
            }
        });
        assert_eq!(extract_uuid(&tagged, "user_id"), Some(uid));
        assert_eq!(
            extract_str(&tagged, "reason_code").as_deref(),
            Some("account_locked")
        );
        assert_eq!(
            extract_str(&tagged, "principal_hash").as_deref(),
            Some("hmac-sha256:abc")
        );

        let flat = serde_json::json!({
            "user_id": uid.to_string(),
            "method": "totp"
        });
        assert_eq!(extract_uuid(&flat, "user_id"), Some(uid));
        assert_eq!(extract_str(&flat, "method").as_deref(), Some("totp"));
    }
}
