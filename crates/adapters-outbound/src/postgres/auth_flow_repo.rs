use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_flow::{AuthFlow, AuthFlowSession, FlowNode};
use rciam_domain::ports::repositories::{AuthFlowRepository, AuthFlowSessionRepository};
use rciam_domain::values::ids::{ClientId, OrganizationId, TenantId, UserId};

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

fn json_object(
    value: serde_json::Value,
    field: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, DomainError> {
    match value {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(DomainError::Internal(format!(
            "corrupt {field}: expected JSON object"
        ))),
    }
}

#[derive(Debug, FromRow)]
struct AuthFlowRow {
    id: Uuid,
    tenant_id: Uuid,
    slug: String,
    display_name: String,
    description: Option<String>,
    acr_value: Option<String>,
    root: serde_json::Value,
    is_builtin: bool,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<AuthFlowRow> for AuthFlow {
    type Error = DomainError;

    fn try_from(row: AuthFlowRow) -> Result<Self, Self::Error> {
        let root: FlowNode = serde_json::from_value(row.root)
            .map_err(|e| DomainError::Internal(format!("corrupt auth_flow root: {e}")))?;

        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            slug: row.slug,
            display_name: row.display_name,
            description: row.description,
            acr_value: row.acr_value,
            root,
            is_builtin: row.is_builtin,
            enabled: row.enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresAuthFlowRepository {
    pool: PgPool,
}

impl PostgresAuthFlowRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuthFlowRepository for PostgresAuthFlowRepository {
    async fn create(&self, flow: &AuthFlow) -> Result<(), DomainError> {
        let root = serde_json::to_value(&flow.root)
            .map_err(|e| DomainError::Internal(format!("serialize auth_flow root: {e}")))?;

        sqlx::query(
            "INSERT INTO auth_flows \
             (id, tenant_id, slug, display_name, description, acr_value, root, is_builtin, enabled, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(flow.id)
        .bind(flow.tenant_id.as_uuid())
        .bind(&flow.slug)
        .bind(&flow.display_name)
        .bind(&flow.description)
        .bind(&flow.acr_value)
        .bind(root)
        .bind(flow.is_builtin)
        .bind(flow.enabled)
        .bind(flow.created_at)
        .bind(flow.updated_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<AuthFlow>, DomainError> {
        let row: Option<AuthFlowRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, description, acr_value, root, is_builtin, enabled, created_at, updated_at \
             FROM auth_flows WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(AuthFlow::try_from).transpose()
    }

    async fn find_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<AuthFlow>, DomainError> {
        let row: Option<AuthFlowRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, description, acr_value, root, is_builtin, enabled, created_at, updated_at \
             FROM auth_flows WHERE tenant_id = $1 AND slug = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(AuthFlow::try_from).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<AuthFlow>, DomainError> {
        let rows: Vec<AuthFlowRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, description, acr_value, root, is_builtin, enabled, created_at, updated_at \
             FROM auth_flows WHERE tenant_id = $1 ORDER BY slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.into_iter().map(AuthFlow::try_from).collect()
    }

    async fn update(&self, flow: &AuthFlow) -> Result<(), DomainError> {
        let root = serde_json::to_value(&flow.root)
            .map_err(|e| DomainError::Internal(format!("serialize auth_flow root: {e}")))?;

        sqlx::query(
            "UPDATE auth_flows \
             SET slug = $3, display_name = $4, description = $5, acr_value = $6, root = $7, \
                 is_builtin = $8, enabled = $9, updated_at = $10 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(flow.tenant_id.as_uuid())
        .bind(flow.id)
        .bind(&flow.slug)
        .bind(&flow.display_name)
        .bind(&flow.description)
        .bind(&flow.acr_value)
        .bind(root)
        .bind(flow.is_builtin)
        .bind(flow.enabled)
        .bind(flow.updated_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM auth_flows WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;

        Ok(res.rows_affected() > 0)
    }
}

#[derive(Debug, FromRow)]
struct AuthFlowSessionRow {
    id: Uuid,
    tenant_id: Uuid,
    flow_id: Uuid,
    flow_slug: String,
    user_id: Option<Uuid>,
    federated_identity: Option<serde_json::Value>,
    current_node_id: Option<String>,
    completed_nodes: Vec<String>,
    amr: Vec<String>,
    acr: Option<String>,
    required_tags: serde_json::Value,
    client_id: Option<String>,
    organization_id: Option<Uuid>,
    return_to: Option<String>,
    federation_idp_slug: Option<String>,
    federation_session_index: Option<String>,
    federation_raw_id_token: Option<String>,
    custom_data: serde_json::Value,
    access_token_claims: serde_json::Value,
    id_token_claims: serde_json::Value,
    failed_attempts: i32,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl TryFrom<AuthFlowSessionRow> for AuthFlowSession {
    type Error = DomainError;

    fn try_from(row: AuthFlowSessionRow) -> Result<Self, Self::Error> {
        let required_tags: BTreeMap<String, String> = serde_json::from_value(row.required_tags)
            .map_err(|e| DomainError::Internal(format!("corrupt required_tags: {e}")))?;
        let client_id = row.client_id.map(ClientId::parse).transpose()?;
        let custom_data = json_object(row.custom_data, "custom_data")?;
        let access_token_claims = json_object(row.access_token_claims, "access_token_claims")?;
        let id_token_claims = json_object(row.id_token_claims, "id_token_claims")?;
        let federated_identity = row
            .federated_identity
            .map(serde_json::from_value::<rciam_domain::models::session::TransientFederatedUser>)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt federated_identity: {e}")))?;

        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            flow_id: row.flow_id,
            flow_slug: row.flow_slug,
            user_id: row.user_id.map(UserId::from_uuid),
            federated_identity,
            current_node_id: row.current_node_id,
            completed_nodes: row.completed_nodes,
            amr: row.amr,
            acr: row.acr,
            required_tags,
            client_id,
            organization_id: row.organization_id.map(OrganizationId::from_uuid),
            return_to: row.return_to,
            federation_idp_slug: row.federation_idp_slug,
            federation_session_index: row.federation_session_index,
            federation_raw_id_token: row.federation_raw_id_token,
            user_store_slug: custom_data
                .get("user_store")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            custom_data,
            access_token_claims,
            id_token_claims,
            failed_attempts: u32::try_from(row.failed_attempts.max(0)).unwrap_or(u32::MAX),
            expires_at: row.expires_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresAuthFlowSessionRepository {
    pool: PgPool,
}

impl PostgresAuthFlowSessionRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuthFlowSessionRepository for PostgresAuthFlowSessionRepository {
    async fn create(&self, session: &AuthFlowSession) -> Result<(), DomainError> {
        let required_tags = serde_json::to_value(&session.required_tags)
            .map_err(|e| DomainError::Internal(format!("serialize required_tags: {e}")))?;
        let custom_data = serde_json::Value::Object(session.custom_data.clone());
        let access_token_claims = serde_json::Value::Object(session.access_token_claims.clone());
        let id_token_claims = serde_json::Value::Object(session.id_token_claims.clone());
        let federated_identity = session
            .federated_identity
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize federated_identity: {e}")))?;

        sqlx::query(
            "INSERT INTO auth_flow_sessions \
             (id, tenant_id, flow_id, flow_slug, user_id, federated_identity, current_node_id, completed_nodes, amr, acr, \
              required_tags, client_id, organization_id, return_to, federation_idp_slug, federation_session_index, \
              federation_raw_id_token, custom_data, access_token_claims, id_token_claims, failed_attempts, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)",
        )
        .bind(session.id)
        .bind(session.tenant_id.as_uuid())
        .bind(session.flow_id)
        .bind(&session.flow_slug)
        .bind(session.user_id.map(|u| u.as_uuid()))
        .bind(federated_identity)
        .bind(&session.current_node_id)
        .bind(&session.completed_nodes)
        .bind(&session.amr)
        .bind(&session.acr)
        .bind(required_tags)
        .bind(session.client_id.as_ref().map(ClientId::as_str))
        .bind(session.organization_id.map(|o| o.as_uuid()))
        .bind(&session.return_to)
        .bind(&session.federation_idp_slug)
        .bind(&session.federation_session_index)
        .bind(&session.federation_raw_id_token)
        .bind(custom_data)
        .bind(access_token_claims)
        .bind(id_token_claims)
        .bind(i32::try_from(session.failed_attempts).unwrap_or(i32::MAX))
        .bind(session.expires_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<AuthFlowSession>, DomainError> {
        let row: Option<AuthFlowSessionRow> = sqlx::query_as(
            "SELECT id, tenant_id, flow_id, flow_slug, user_id, federated_identity, current_node_id, completed_nodes, amr, acr, \
                    required_tags, client_id, organization_id, return_to, federation_idp_slug, federation_session_index, \
                    federation_raw_id_token, custom_data, access_token_claims, id_token_claims, failed_attempts, expires_at, created_at \
             FROM auth_flow_sessions WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(AuthFlowSession::try_from).transpose()
    }

    async fn update(&self, session: &AuthFlowSession) -> Result<(), DomainError> {
        let required_tags = serde_json::to_value(&session.required_tags)
            .map_err(|e| DomainError::Internal(format!("serialize required_tags: {e}")))?;
        let custom_data = serde_json::Value::Object(session.custom_data.clone());
        let access_token_claims = serde_json::Value::Object(session.access_token_claims.clone());
        let id_token_claims = serde_json::Value::Object(session.id_token_claims.clone());
        let federated_identity = session
            .federated_identity
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize federated_identity: {e}")))?;

        sqlx::query(
            "UPDATE auth_flow_sessions \
             SET flow_id = $3, flow_slug = $4, user_id = $5, federated_identity = $6, current_node_id = $7, completed_nodes = $8, \
                 amr = $9, acr = $10, required_tags = $11, client_id = $12, organization_id = $13, return_to = $14, \
                 federation_idp_slug = $15, federation_session_index = $16, federation_raw_id_token = $17, \
                 custom_data = $18, access_token_claims = $19, id_token_claims = $20, failed_attempts = $21, expires_at = $22 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(session.tenant_id.as_uuid())
        .bind(session.id)
        .bind(session.flow_id)
        .bind(&session.flow_slug)
        .bind(session.user_id.map(|u| u.as_uuid()))
        .bind(federated_identity)
        .bind(&session.current_node_id)
        .bind(&session.completed_nodes)
        .bind(&session.amr)
        .bind(&session.acr)
        .bind(required_tags)
        .bind(session.client_id.as_ref().map(ClientId::as_str))
        .bind(session.organization_id.map(|o| o.as_uuid()))
        .bind(&session.return_to)
        .bind(&session.federation_idp_slug)
        .bind(&session.federation_session_index)
        .bind(&session.federation_raw_id_token)
        .bind(custom_data)
        .bind(access_token_claims)
        .bind(id_token_claims)
        .bind(i32::try_from(session.failed_attempts).unwrap_or(i32::MAX))
        .bind(session.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn increment_failed_attempts(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<u32>, DomainError> {
        let row: Option<(i32,)> = sqlx::query_as(
            "UPDATE auth_flow_sessions \
             SET failed_attempts = failed_attempts + 1 \
             WHERE tenant_id = $1 AND id = $2 \
             RETURNING failed_attempts",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(|(count,)| u32::try_from(count.max(0)).unwrap_or(u32::MAX)))
    }

    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM auth_flow_sessions WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;

        Ok(res.rows_affected() > 0)
    }

    async fn cleanup_expired(&self, before: DateTime<Utc>) -> Result<u64, DomainError> {
        let res = sqlx::query("DELETE FROM auth_flow_sessions WHERE expires_at <= $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;

        Ok(res.rows_affected())
    }
}
