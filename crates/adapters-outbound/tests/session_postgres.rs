#![allow(clippy::unwrap_used)]

use chrono::{Duration, Utc};
use rciam_adapters_outbound::{PostgresSessionRepository, cleanup_expired_records};
use rciam_domain::models::session::{Session, SessionClientParticipant, TransientFederatedUser};
use rciam_domain::models::tenant::SessionPolicy;
use rciam_domain::ports::repositories::SessionRepository;
use rciam_domain::values::ids::{ClientId, SessionId, TenantId, UserId};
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

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database"]
async fn participants_preserve_local_and_federated_subjects_and_isolate_sessions() {
    let pool = PgPool::connect(&std::env::var("RCIAM_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
    let repo = PostgresSessionRepository::new(pool.clone());
    let now = Utc::now();
    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let local_user = UserId::new();
    let federated_user = UserId::new();
    let client = ClientId::parse("shared-client").unwrap();

    for tenant in [tenant_a, tenant_b] {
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
    }
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)",
    )
    .bind(local_user.as_uuid())
    .bind(tenant_a.as_uuid())
    .bind(format!("{}@example.invalid", local_user.as_uuid()))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    let local_session = Session {
        id: SessionId::new(),
        tenant_id: tenant_a,
        user_id: Some(local_user),
        federated_identity: None,
        amr: vec!["pwd".into()],
        acr: None,
        factor_auth_times: Default::default(),
        upstream_idp_slug: None,
        upstream_subject: None,
        upstream_sid: None,
        upstream_id_token: None,
        expires_at: now + Duration::minutes(10),
        last_activity_at: now,
        revoked_at: None,
        created_at: now,
    };
    let mut federated_session = local_session.clone();
    federated_session.id = SessionId::new();
    federated_session.user_id = None;
    federated_session.federated_identity = Some(Box::new(TransientFederatedUser {
        idp_id: Uuid::new_v4(),
        idp_slug: "idp".into(),
        subject: "upstream-subject".into(),
        principal_id: federated_user,
        email: None,
        email_verified: false,
        display_name: None,
        attributes: Default::default(),
        tags: Default::default(),
        upstream_claims: Default::default(),
        groups: Vec::new(),
        mapped_roles: Vec::new(),
    }));
    let mut other_tenant_session = federated_session.clone();
    other_tenant_session.id = SessionId::new();
    other_tenant_session.tenant_id = tenant_b;

    for session in [&local_session, &federated_session, &other_tenant_session] {
        repo.create(session).await.unwrap();
        let stored = repo
            .find_by_id(session.tenant_id, session.id)
            .await
            .unwrap()
            .unwrap();
        let participant = SessionClientParticipant {
            tenant_id: stored.tenant_id,
            session_id: stored.id,
            client_id: client.clone(),
            subject: stored.principal_id().unwrap().as_uuid().to_string(),
            created_at: now,
            logged_out_at: None,
        };
        repo.record_client_participation(&participant)
            .await
            .unwrap();
    }

    for (session, expected_subject) in [
        (&local_session, local_user),
        (&federated_session, federated_user),
        (&other_tenant_session, federated_user),
    ] {
        let participants = repo
            .list_client_participants(session.tenant_id, session.id)
            .await
            .unwrap();
        assert_eq!(participants.len(), 1);
        assert_eq!(
            participants[0].subject,
            expected_subject.as_uuid().to_string()
        );
        assert_eq!(participants[0].client_id, client);
        assert!(participants[0].logged_out_at.is_none());
    }
    assert!(
        repo.list_client_participants(tenant_b, local_session.id)
            .await
            .unwrap()
            .is_empty()
    );
    repo.mark_client_logged_out(tenant_b, local_session.id, &client)
        .await
        .unwrap();
    assert!(
        repo.list_client_participants(tenant_a, local_session.id)
            .await
            .unwrap()[0]
            .logged_out_at
            .is_none()
    );
    repo.mark_client_logged_out(tenant_a, local_session.id, &client)
        .await
        .unwrap();
    assert!(
        repo.list_client_participants(tenant_a, local_session.id)
            .await
            .unwrap()[0]
            .logged_out_at
            .is_some()
    );
    assert!(
        repo.list_client_participants(tenant_a, federated_session.id)
            .await
            .unwrap()[0]
            .logged_out_at
            .is_none()
    );
    assert!(
        repo.list_client_participants(tenant_b, other_tenant_session.id)
            .await
            .unwrap()[0]
            .logged_out_at
            .is_none()
    );

    for tenant in [tenant_a, tenant_b] {
        sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(tenant.as_uuid())
            .execute(&pool)
            .await
            .unwrap();
    }
}
