#![allow(clippy::unwrap_used)]

use chrono::{Duration, Utc};
use rciam_adapters_outbound::{PostgresSessionRepository, cleanup_expired_records};
use rciam_domain::models::tenant::SessionPolicy;
use rciam_domain::ports::repositories::SessionRepository;
use rciam_domain::values::ids::{SessionId, TenantId};
use sqlx::PgPool;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database"]
async fn touch_checks_inactivity_and_revocation_atomically() {
    let pool = PgPool::connect(&std::env::var("RCIAM_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
    let tenant = TenantId::new();
    let user = Uuid::new_v4();
    let session = SessionId::new();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, issuer, settings, created_at, updated_at) \
         VALUES ($1, $2, 'test', $3, '{}', $4, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(format!("test-{}", tenant.as_uuid()))
    .bind(format!("https://test.invalid/{}", tenant.as_uuid()))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)",
    )
    .bind(user)
    .bind(tenant.as_uuid())
    .bind(format!("{user}@example.invalid"))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (id, tenant_id, user_id, expires_at, last_activity_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $5)",
    )
    .bind(session.as_uuid())
    .bind(tenant.as_uuid())
    .bind(user)
    .bind(now + Duration::minutes(10))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    let repo = PostgresSessionRepository::new(pool.clone());
    let policy = SessionPolicy {
        max_ttl_secs: 600,
        inactivity_timeout_secs: Some(60),
    };
    assert!(
        repo.touch_if_active(tenant, session, now + Duration::seconds(59), &policy)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.touch_if_active(tenant, session, now + Duration::seconds(119), &policy)
            .await
            .unwrap()
            .is_none()
    );
    let invalid_policy = SessionPolicy {
        max_ttl_secs: 600,
        inactivity_timeout_secs: Some(u64::MAX),
    };
    assert!(
        repo.touch_if_active(tenant, session, now, &invalid_policy)
            .await
            .is_err()
    );
    repo.revoke(tenant, session).await.unwrap();
    assert!(
        repo.touch_if_active(tenant, session, now + Duration::seconds(59), &policy)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database"]
async fn cleanup_is_coordinated_and_removes_expired_replay_entries() {
    let pool = PgPool::connect(&std::env::var("RCIAM_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
    let tenant = TenantId::new();
    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, issuer, settings, created_at, updated_at) \
         VALUES ($1, $2, 'test', $3, '{}', NOW(), NOW())",
    )
    .bind(tenant.as_uuid())
    .bind(format!("test-{}", tenant.as_uuid()))
    .bind(format!("https://test.invalid/{}", tenant.as_uuid()))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO dpop_jti_replay (tenant_id, jti, expires_at) VALUES ($1, 'expired', NOW() - INTERVAL '1 hour')",
    )
    .bind(tenant.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let flow_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO auth_flow_sessions (id, tenant_id, flow_id, flow_slug, expires_at, created_at) \
         VALUES ($1, $2, $3, 'test', NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 hour')",
    )
    .bind(flow_id)
    .bind(tenant.as_uuid())
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO federation_auth_states (state, tenant_id, idp_slug, flow_session_id, expires_at, created_at) \
         VALUES ('state', $1, 'idp', $2, NOW() + INTERVAL '1 minute', NOW())",
    )
    .bind(tenant.as_uuid())
    .bind(flow_id)
    .execute(&pool)
    .await
    .unwrap();
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(0x5243_4941_4d47_4301_i64)
        .execute(&mut *lock)
        .await
        .unwrap();
    cleanup_expired_records(&pool).await.unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dpop_jti_replay WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
    lock.commit().await.unwrap();
    cleanup_expired_records(&pool).await.unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dpop_jti_replay WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    let flow_still_bound: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM federation_auth_states WHERE tenant_id = $1 AND flow_session_id = $2)",
    )
    .bind(tenant.as_uuid())
    .bind(flow_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(flow_still_bound);
}
