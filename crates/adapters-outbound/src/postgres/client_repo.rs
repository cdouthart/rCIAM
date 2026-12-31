use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::client::{
    Client, ClientAssignments, ClientAuthMethod, ClientKind, ClientOboPolicy,
    ClientOrganizationMode, ClientSecretRotationPolicy,
};
use rciam_domain::models::resource::ClientResourcePolicy;
use rciam_domain::models::token_contract::ContractRef;
use rciam_domain::ports::repositories::ClientRepository;
use rciam_domain::values::ids::{ClientId, GroupId, TenantId, UserId};
use rciam_domain::values::oauth::{GrantType, ScopeSet};
use rciam_domain::values::web::RedirectUri;

use crate::secret_cipher::SecretCipher;

const AAD_WEBHOOK_SECRET: &[u8] = b"clients.secret_rotation_webhook_secret";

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
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: bool,
    allowed_grants: serde_json::Value,
    allowed_scopes: String,
    resource_policy: serde_json::Value,
    consent_required: bool,
    dpop_bound_access_tokens: bool,
    enabled: bool,
    obo_policy: serde_json::Value,
    token_contract: Option<String>,
    auth_flow_slug: Option<String>,
    organization_mode: String,
    software_id: Option<String>,
    admin_email: Option<String>,
    secret_rotation_policy: Option<String>,
    secret_rotation_webhook_url: Option<String>,
    secret_rotation_webhook_secret: Option<String>,
    previous_secret_hash: Option<String>,
    previous_secret_expires_at: Option<DateTime<Utc>>,
    client_secret_rotated_at: Option<DateTime<Utc>>,
    client_secret_expires_at: Option<DateTime<Utc>>,
    client_secret_rotation_notified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn decode_client_row(row: ClientRow, cipher: &SecretCipher) -> Result<Client, DomainError> {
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
    let post_logout_redirect_uris = row
        .post_logout_redirect_uris
        .into_iter()
        .map(RedirectUri::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let obo_policy: ClientOboPolicy = serde_json::from_value(row.obo_policy)
        .map_err(|e| DomainError::Internal(format!("corrupt obo_policy: {e}")))?;
    let resource_policy: ClientResourcePolicy = serde_json::from_value(row.resource_policy)
        .map_err(|e| DomainError::Internal(format!("corrupt resource_policy: {e}")))?;
    let token_contract = row
        .token_contract
        .as_deref()
        .map(ContractRef::parse)
        .transpose()
        .map_err(|e| DomainError::Internal(format!("corrupt token_contract: {e}")))?;

    let secret_rotation_policy = row
        .secret_rotation_policy
        .map(|raw| {
            serde_json::from_value::<ClientSecretRotationPolicy>(serde_json::Value::String(raw))
                .map_err(|e| DomainError::Internal(format!("corrupt secret_rotation_policy: {e}")))
        })
        .transpose()?;

    let secret_rotation_webhook_secret = row
        .secret_rotation_webhook_secret
        .map(|stored| cipher.decrypt(AAD_WEBHOOK_SECRET, &stored))
        .transpose()?
        .map(SecretString::from);

    Ok(Client {
        id: ClientId::parse(row.id)?,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        name: row.name,
        kind,
        auth_method,
        secret_hash: row.secret_hash.map(SecretString::from),
        jwks: row.jwks,
        jwks_uri: row.jwks_uri,
        redirect_uris,
        post_logout_redirect_uris,
        backchannel_logout_uri: row.backchannel_logout_uri,
        backchannel_logout_session_required: row.backchannel_logout_session_required,
        frontchannel_logout_uri: row.frontchannel_logout_uri,
        frontchannel_logout_session_required: row.frontchannel_logout_session_required,
        allowed_grants,
        allowed_scopes: ScopeSet::parse_space_delimited(&row.allowed_scopes)?,
        resource_policy,
        consent_required: row.consent_required,
        dpop_bound_access_tokens: row.dpop_bound_access_tokens,
        enabled: row.enabled,
        obo_policy,
        token_contract,
        auth_flow_slug: row.auth_flow_slug,
        organization_mode: ClientOrganizationMode::parse_str(&row.organization_mode)
            .map_err(|e| DomainError::Internal(format!("corrupt organization_mode: {e}")))?,
        software_id: row.software_id,
        admin_email: row.admin_email,
        secret_rotation_policy,
        secret_rotation_webhook_url: row.secret_rotation_webhook_url,
        secret_rotation_webhook_secret,
        previous_secret_hash: row.previous_secret_hash.map(SecretString::from),
        previous_secret_expires_at: row.previous_secret_expires_at,
        client_secret_rotated_at: row.client_secret_rotated_at,
        client_secret_expires_at: row.client_secret_expires_at,
        client_secret_rotation_notified_at: row.client_secret_rotation_notified_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

#[derive(Clone)]
pub struct PostgresClientRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresClientRepository {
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
             redirect_uris, post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required, frontchannel_logout_uri, frontchannel_logout_session_required, allowed_grants, allowed_scopes, resource_policy, consent_required, dpop_bound_access_tokens, enabled, obo_policy, token_contract, auth_flow_slug, organization_mode, software_id, admin_email, secret_rotation_policy, secret_rotation_webhook_url, secret_rotation_webhook_secret, previous_secret_hash, previous_secret_expires_at, client_secret_rotated_at, client_secret_expires_at, client_secret_rotation_notified_at, created_at, updated_at \
             FROM clients WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(client_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(|r| decode_client_row(r, &self.cipher)).transpose()
    }

    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<Client>, DomainError> {
        let rows: Vec<ClientRow> = sqlx::query_as(
            "SELECT id, tenant_id, name, kind, auth_method, secret_hash, jwks, jwks_uri, \
             redirect_uris, post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required, frontchannel_logout_uri, frontchannel_logout_session_required, allowed_grants, allowed_scopes, resource_policy, consent_required, dpop_bound_access_tokens, enabled, obo_policy, token_contract, auth_flow_slug, organization_mode, software_id, admin_email, secret_rotation_policy, secret_rotation_webhook_url, secret_rotation_webhook_secret, previous_secret_hash, previous_secret_expires_at, client_secret_rotated_at, client_secret_expires_at, client_secret_rotation_notified_at, created_at, updated_at \
             FROM clients WHERE tenant_id = $1 ORDER BY id ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        rows.into_iter()
            .map(|r| decode_client_row(r, &self.cipher))
            .collect()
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
        let redirect_uris: Vec<&str> = client
            .redirect_uris
            .iter()
            .map(RedirectUri::as_str)
            .collect();
        let obo_policy = serde_json::to_value(&client.obo_policy)
            .map_err(|e| DomainError::Internal(format!("serialize obo_policy: {e}")))?;
        let resource_policy = serde_json::to_value(&client.resource_policy)
            .map_err(|e| DomainError::Internal(format!("serialize resource_policy: {e}")))?;

        let token_contract = client.token_contract.as_ref().map(ToString::to_string);
        let secret_rotation_policy = client
            .secret_rotation_policy
            .map(ClientSecretRotationPolicy::as_str);
        let secret_rotation_webhook_secret = client
            .secret_rotation_webhook_secret
            .as_ref()
            .map(|s| self.cipher.encrypt(AAD_WEBHOOK_SECRET, s.expose_secret()))
            .transpose()?;

        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, kind, auth_method, secret_hash, jwks, jwks_uri, \
             redirect_uris, allowed_grants, allowed_scopes, resource_policy, consent_required, dpop_bound_access_tokens, enabled, obo_policy, token_contract, auth_flow_slug, software_id, admin_email, secret_rotation_policy, secret_rotation_webhook_url, secret_rotation_webhook_secret, previous_secret_hash, previous_secret_expires_at, client_secret_rotated_at, client_secret_expires_at, client_secret_rotation_notified_at, created_at, updated_at, post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required, frontchannel_logout_uri, frontchannel_logout_session_required, organization_mode) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET \
               post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris, \
               backchannel_logout_uri = EXCLUDED.backchannel_logout_uri, \
               backchannel_logout_session_required = EXCLUDED.backchannel_logout_session_required, \
               frontchannel_logout_uri = EXCLUDED.frontchannel_logout_uri, \
               frontchannel_logout_session_required = EXCLUDED.frontchannel_logout_session_required, \
               organization_mode = EXCLUDED.organization_mode, \
               name = EXCLUDED.name, \
               kind = EXCLUDED.kind, \
               auth_method = EXCLUDED.auth_method, \
               secret_hash = EXCLUDED.secret_hash, \
               jwks = EXCLUDED.jwks, \
               jwks_uri = EXCLUDED.jwks_uri, \
               redirect_uris = EXCLUDED.redirect_uris, \
               allowed_grants = EXCLUDED.allowed_grants, \
               allowed_scopes = EXCLUDED.allowed_scopes, \
               resource_policy = EXCLUDED.resource_policy, \
               consent_required = EXCLUDED.consent_required, \
               dpop_bound_access_tokens = EXCLUDED.dpop_bound_access_tokens, \
               enabled = EXCLUDED.enabled, \
               obo_policy = EXCLUDED.obo_policy, \
               token_contract = EXCLUDED.token_contract, \
               auth_flow_slug = EXCLUDED.auth_flow_slug, \
               software_id = EXCLUDED.software_id, \
               admin_email = EXCLUDED.admin_email, \
               secret_rotation_policy = EXCLUDED.secret_rotation_policy, \
               secret_rotation_webhook_url = EXCLUDED.secret_rotation_webhook_url, \
               secret_rotation_webhook_secret = EXCLUDED.secret_rotation_webhook_secret, \
               previous_secret_hash = EXCLUDED.previous_secret_hash, \
               previous_secret_expires_at = EXCLUDED.previous_secret_expires_at, \
               client_secret_rotated_at = EXCLUDED.client_secret_rotated_at, \
               client_secret_expires_at = EXCLUDED.client_secret_expires_at, \
               client_secret_rotation_notified_at = EXCLUDED.client_secret_rotation_notified_at, \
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
        .bind(resource_policy)
        .bind(client.consent_required)
        .bind(client.dpop_bound_access_tokens)
        .bind(client.enabled)
        .bind(obo_policy)
        .bind(token_contract)
        .bind(&client.auth_flow_slug)
        .bind(&client.software_id)
        .bind(&client.admin_email)
        .bind(secret_rotation_policy)
        .bind(&client.secret_rotation_webhook_url)
        .bind(secret_rotation_webhook_secret)
        .bind(
            client
                .previous_secret_hash
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
        )
        .bind(client.previous_secret_expires_at)
        .bind(client.client_secret_rotated_at)
        .bind(client.client_secret_expires_at)
        .bind(client.client_secret_rotation_notified_at)
        .bind(client.created_at)
        .bind(client.updated_at)
        .bind(
            client
                .post_logout_redirect_uris
                .iter()
                .map(RedirectUri::as_str)
                .collect::<Vec<_>>(),
        )
        .bind(&client.backchannel_logout_uri)
        .bind(client.backchannel_logout_session_required)
        .bind(&client.frontchannel_logout_uri)
        .bind(client.frontchannel_logout_session_required)
        .bind(client.organization_mode.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn get_assignments(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
    ) -> Result<ClientAssignments, DomainError> {
        let user_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM client_users \
             WHERE tenant_id = $1 AND client_id = $2 ORDER BY user_id ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(client_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        let group_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM client_groups \
             WHERE tenant_id = $1 AND client_id = $2 ORDER BY group_id ASC",
        )
        .bind(tenant_id.as_uuid())
        .bind(client_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(ClientAssignments {
            user_ids: user_ids.into_iter().map(UserId::from_uuid).collect(),
            group_ids: group_ids.into_iter().map(GroupId::from_uuid).collect(),
        })
    }

    async fn set_assignments(
        &self,
        tenant_id: TenantId,
        client_id: &ClientId,
        assignments: &ClientAssignments,
    ) -> Result<(), DomainError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        sqlx::query("DELETE FROM client_users WHERE tenant_id = $1 AND client_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(client_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        sqlx::query("DELETE FROM client_groups WHERE tenant_id = $1 AND client_id = $2")
            .bind(tenant_id.as_uuid())
            .bind(client_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        for uid in &assignments.user_ids {
            sqlx::query(
                "INSERT INTO client_users (tenant_id, client_id, user_id) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(client_id.as_str())
            .bind(uid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        for gid in &assignments.group_ids {
            sqlx::query(
                "INSERT INTO client_groups (tenant_id, client_id, group_id) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id.as_uuid())
            .bind(client_id.as_str())
            .bind(gid.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;
        Ok(())
    }
}
