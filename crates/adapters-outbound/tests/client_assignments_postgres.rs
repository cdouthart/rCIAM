#![allow(clippy::unwrap_used)]

use chrono::Utc;
use rciam_adapters_outbound::PostgresClientRepository;
use rciam_domain::models::client::ClientAssignments;
use rciam_domain::ports::repositories::ClientRepository;
use rciam_domain::values::ids::{ClientId, GroupId, TenantId, UserId};
use sqlx::PgPool;

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database"]
async fn client_assignments_persist_replace_clear_cascade_and_isolate_tenants() {
    let pool = PgPool::connect(&std::env::var("RCIAM_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();

    let now = Utc::now();
    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let client_id = ClientId::parse("shared-app").unwrap();
    let user_1 = UserId::new();
    let user_2 = UserId::new();
    let group_1 = GroupId::new();
    let group_2 = GroupId::new();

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

        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, kind, auth_method, allowed_grants, created_at, updated_at) \
             VALUES ($1, $2, 'Shared App', 'confidential', 'client_secret_basic', '[\"authorization_code\"]'::jsonb, $3, $3)",
        )
        .bind(client_id.as_str())
        .bind(tenant.as_uuid())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }

    for user in [user_1, user_2] {
        sqlx::query(
            "INSERT INTO users (id, tenant_id, email, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4)",
        )
        .bind(user.as_uuid())
        .bind(tenant_a.as_uuid())
        .bind(format!("{}@example.invalid", user.as_uuid()))
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }

    for group in [group_1, group_2] {
        sqlx::query("INSERT INTO groups (id, tenant_id, name, created_at) VALUES ($1, $2, $3, $4)")
            .bind(group.as_uuid())
            .bind(tenant_a.as_uuid())
            .bind(format!("group-{}", group.as_uuid()))
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
    }

    let repo = PostgresClientRepository::new(pool.clone());

    // 1. Default is unrestricted (empty).
    let initial = repo.get_assignments(tenant_a, &client_id).await.unwrap();
    assert!(!initial.is_restricted());

    // 2. Set user + group assignments on tenant A.
    let first = ClientAssignments {
        user_ids: vec![user_1],
        group_ids: vec![group_1],
    };
    repo.set_assignments(tenant_a, &client_id, &first)
        .await
        .unwrap();

    let fetched = repo.get_assignments(tenant_a, &client_id).await.unwrap();
    assert_eq!(fetched.user_ids, vec![user_1]);
    assert_eq!(fetched.group_ids, vec![group_1]);

    // 3. Tenant B with the same client_id remains unrestricted.
    let tenant_b_assignments = repo.get_assignments(tenant_b, &client_id).await.unwrap();
    assert!(!tenant_b_assignments.is_restricted());

    // 4. Replace assignments atomically.
    let replaced = ClientAssignments {
        user_ids: vec![user_2],
        group_ids: vec![group_2],
    };
    repo.set_assignments(tenant_a, &client_id, &replaced)
        .await
        .unwrap();
    let fetched = repo.get_assignments(tenant_a, &client_id).await.unwrap();
    assert_eq!(fetched.user_ids, vec![user_2]);
    assert_eq!(fetched.group_ids, vec![group_2]);

    // 5. Deleting a user/group cascades out of assignment tables.
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_2.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM groups WHERE id = $1")
        .bind(group_2.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let after_delete = repo.get_assignments(tenant_a, &client_id).await.unwrap();
    assert!(!after_delete.is_restricted());

    // 6. Setting empty assignments clears restrictions.
    repo.set_assignments(
        tenant_a,
        &client_id,
        &ClientAssignments {
            user_ids: vec![user_1],
            group_ids: vec![group_1],
        },
    )
    .await
    .unwrap();
    repo.set_assignments(tenant_a, &client_id, &ClientAssignments::default())
        .await
        .unwrap();
    let cleared = repo.get_assignments(tenant_a, &client_id).await.unwrap();
    assert!(!cleared.is_restricted());

    // Clean up test tenants (cascades to all created rows).
    for tenant in [tenant_a, tenant_b] {
        sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(tenant.as_uuid())
            .execute(&pool)
            .await
            .unwrap();
    }
}
