use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
use rciam_domain::ports::repositories::ClientRepository;
use rciam_domain::values::ids::{ClientId, TenantId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};
use rciam_domain::values::web::RedirectUri;

#[derive(Debug, FromRow)]
struct ClientRow {
    id: String,
    tenant_id: Uuid,
    name: String,
    kind: String,
    auth_method: String,
    secret_hash: Option<String>,
    jwks: Option<serde_json::Value>,
    jwks_uri: Option<String>,
    redirect_uris: Vec<String>,
    allowed_grants: serde_json::Value,
    allowed_scopes: String,
    allowed_resources: Vec<String>,
    consent_required: bool,
    dpop_bound_access_tokens: bool,
    enabled: bool,
    obo_policy: serde_json::Value,
    software_id: Option<String>,
    client_secret_expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<ClientRow> for Client {
    type Error = DomainError;

    fn try_from(row: ClientRow) -> Result<Self, Self::Error> {
        let kind: ClientKind = serde_json::from_value(serde_json::Value::String(row.kind))
            .map_err(|e| DomainError::Internal(format!("corrupt client kind: {e}")))?;
        let auth_method: ClientAuthMethod =
            serde_json::from_value(serde_json::Value::String(row.auth_method))
                .map_err(|e| DomainError::Internal(format!("corrupt client auth_method: {e}")))?;
        let allowed_grants: BTreeSet<GrantType> = serde_json::from_value(row.allowed_grants)
            .map_err(|e| DomainError::Internal(format!("corrupt allowed_grants: {e}")))?;
        let redirect_uris = row
            .redirect_uris
            .into_iter()
            .map(RedirectUri::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let obo_policy: ClientOboPolicy = serde_json::from_value(row.obo_policy)
            .map_err(|e| DomainError::Internal(format!("corrupt obo_policy: {e}")))?;

        Ok(Self {
            id: ClientId::parse(row.id)?,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            name: row.name,
            kind,
            auth_method,
            secret_hash: row.secret_hash.map(SecretString::from),
            jwks: row.jwks,
            jwks_uri: row.jwks_uri,
            redirect_uris,
            allowed_grants,
            allowed_scopes: ScopeSet::parse_space_delimited(&row.allowed_scopes)?,
            allowed_resources: row.allowed_resources,
            consent_required: row.consent_required,
            dpop_bound_access_tokens: row.dpop_bound_access_tokens,
            enabled: row.enabled,
            obo_policy,
            software_id: row.software_id,
            client_secret_expires_at: row.client_secret_expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresClientRepository {
    pool: PgPool,
}

impl PostgresClientRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ClientRepository for PostgresClientRepository {
    async fn find(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<Option<Client>, DomainError> {
        let row: Option<ClientRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, kind, auth_method, secret_hash, jwks, jwks_uri, \
             redirect_uris, allowed_grants, allowed_scopes, allowed_resources, consent_required, dpop_bound_access_tokens, enabled, obo_policy, software_id, client_secret_expires_at, created_at, updated_at \
             FROM clients WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(client_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(Client::try_from).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
        let rows: Vec<ClientRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, kind, auth_method, secret_hash, jwks, jwks_uri, \
             redirect_uris, allowed_grants, allowed_scopes, allowed_resources, consent_required, dpop_bound_access_tokens, enabled, obo_policy, software_id, client_secret_expires_at, created_at, updated_at \
             FROM clients WHERE tenant_id = $1 ORDER BY id ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter().map(Client::try_from).collect()
    }

    async fn upsert(&self, client: &Client) -> Result<(), DomainError> {
        let kind = match client.kind {
            ClientKind::Public => "public",
            ClientKind::Confidential => "confidential",
        };
        let auth_method = match client.auth_method {
            ClientAuthMethod::None => "none",
            ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
            ClientAuthMethod::ClientSecretPost => "client_secret_post",
            ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
        };
        let allowed_grants = serde_json::to_value(&client.allowed_grants)
            .map_err(|e| DomainError::Internal(format!("serialize allowed_grants: {e}")))?;
        let redirect_uris: Vec<&str> = client.redirect_uris.iter().map(RedirectUri::as_str).collect();
        let obo_policy = serde_json::to_value(&client.obo_policy)
            .map_err(|e| DomainError::Internal(format!("serialize obo_policy: {e}")))?;

        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, kind, auth_method, secret_hash, jwks, jwks_uri, \
             redirect_uris, allowed_grants, allowed_scopes, allowed_resources, consent_required, dpop_bound_access_tokens, enabled, obo_policy, software_id, client_secret_expires_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET \
               name = EXCLUDED.name, \
               kind = EXCLUDED.kind, \
               auth_method = EXCLUDED.auth_method, \
               secret_hash = EXCLUDED.secret_hash, \
               jwks = EXCLUDED.jwks, \
               jwks_uri = EXCLUDED.jwks_uri, \
               redirect_uris = EXCLUDED.redirect_uris, \
               allowed_grants = EXCLUDED.allowed_grants, \
               allowed_scopes = EXCLUDED.allowed_scopes, \
               allowed_resources = EXCLUDED.allowed_resources, \
               consent_required = EXCLUDED.consent_required, \
               dpop_bound_access_tokens = EXCLUDED.dpop_bound_access_tokens, \
               enabled = EXCLUDED.enabled, \
               obo_policy = EXCLUDED.obo_policy, \
               software_id = EXCLUDED.software_id, \
               client_secret_expires_at = EXCLUDED.client_secret_expires_at, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(client.id.as_str())
        .bind(client.tenant_id.as_uuid())
        .bind(&client.name)
        .bind(kind)
        .bind(auth_method)
        .bind(client.secret_hash.as_ref().map(|s| s.expose_secret().to_owned()))
        .bind(&client.jwks)
        .bind(&client.jwks_uri)
        .bind(&redirect_uris)
        .bind(allowed_grants)
        .bind(client.allowed_scopes.to_space_delimited())
        .bind(&client.allowed_resources)
        .bind(client.consent_required)
        .bind(client.dpop_bound_access_tokens)
        .bind(client.enabled)
        .bind(obo_policy)
        .bind(&client.software_id)
        .bind(client.client_secret_expires_at)
        .bind(client.created_at)
        .bind(client.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }
}

