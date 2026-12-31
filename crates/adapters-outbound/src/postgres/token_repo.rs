use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::token::{
    AuthorizationCode, DeviceCodeRecord, DeviceCodeStatus, PushedAuthorizationRequest,
    RefreshTokenRecord,
};
use rciam_domain::ports::repositories::TokenRepository;
use rciam_domain::values::ids::{ClientId, OrganizationId, SessionId, TenantId, UserId};
use rciam_domain::values::oauth::{PkceChallenge, ScopeSet};
use rciam_domain::values::web::RedirectUri;

#[derive(Debug, FromRow)]
struct AuthCodeRow {
    code_hash: String,
    tenant_id: Uuid,
    client_id: String,
    user_id: Option<Uuid>,
    session_id: Option<Uuid>,
    organization_id: Option<Uuid>,
    redirect_uri: String,
    scope: String,
    code_challenge: Option<String>,
    nonce: Option<String>,
    dpop_jkt: Option<String>,
    resources: Vec<String>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<AuthCodeRow> for AuthorizationCode {
    type Error = DomainError;

    fn try_from(row: AuthCodeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            code_hash: row.code_hash,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            client_id: ClientId::parse(row.client_id)?,
            user_id: row.user_id.map(UserId::from_uuid),
            session_id: row.session_id.map(SessionId::from_uuid),
            organization_id: row.organization_id.map(OrganizationId::from_uuid),
            redirect_uri: RedirectUri::parse(row.redirect_uri)?,
            scope: ScopeSet::parse_space_delimited(&row.scope)?,
            code_challenge: row.code_challenge.map(PkceChallenge::parse).transpose()?,
            nonce: row.nonce,
            dpop_jkt: row.dpop_jkt,
            resources: row.resources,
            expires_at: row.expires_at,
            consumed_at: row.consumed_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct RefreshTokenRow {
    id: Uuid,
    family_id: Uuid,
    parent_id: Option<Uuid>,
    token_hash: String,
    tenant_id: Uuid,
    client_id: String,
    user_id: Option<Uuid>,
    session_id: Option<Uuid>,
    organization_id: Option<Uuid>,
    scope: String,
    dpop_jkt: Option<String>,
    resources: Vec<String>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<RefreshTokenRow> for RefreshTokenRecord {
    type Error = DomainError;

    fn try_from(row: RefreshTokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            family_id: row.family_id,
            parent_id: row.parent_id,
            token_hash: row.token_hash,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            client_id: ClientId::parse(row.client_id)?,
            user_id: row.user_id.map(UserId::from_uuid),
            session_id: row.session_id.map(SessionId::from_uuid),
            organization_id: row.organization_id.map(OrganizationId::from_uuid),
            scope: ScopeSet::parse_space_delimited(&row.scope)?,
            dpop_jkt: row.dpop_jkt,
            resources: row.resources,
            expires_at: row.expires_at,
            used_at: row.used_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresTokenRepository {
    pool: PgPool,
}

impl PostgresTokenRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TokenRepository for PostgresTokenRepository {
    async fn save_auth_code(&self, code: &AuthorizationCode) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO authorization_codes \
             (code_hash, tenant_id, client_id, user_id, session_id, organization_id, redirect_uri, scope, code_challenge, nonce, dpop_jkt, resources, expires_at, consumed_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(&code.code_hash)
        .bind(code.tenant_id.as_uuid())
        .bind(code.client_id.as_str())
        .bind(code.user_id.map(|u| u.as_uuid()))
        .bind(code.session_id.map(|s| s.as_uuid()))
        .bind(code.organization_id.map(|o| o.as_uuid()))
        .bind(code.redirect_uri.as_str())
        .bind(code.scope.to_space_delimited())
        .bind(code.code_challenge.as_ref().map(PkceChallenge::as_str))
        .bind(&code.nonce)
        .bind(&code.dpop_jkt)
        .bind(&code.resources)
        .bind(code.expires_at)
        .bind(code.consumed_at)
        .bind(code.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn consume_auth_code(
        &self,
        tenant_id: TenantId,
        code_hash: &str,
    ) -> Result<Option<AuthorizationCode>, DomainError> {
        let row: Option<AuthCodeRow> = sqlx::query_as(
            "UPDATE authorization_codes SET consumed_at = NOW() \
             WHERE tenant_id = $1 AND code_hash = $2 AND consumed_at IS NULL AND expires_at > NOW() \
             RETURNING code_hash, tenant_id, client_id, user_id, session_id, organization_id, redirect_uri, scope, code_challenge, nonce, dpop_jkt, resources, expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(AuthorizationCode::try_from).transpose()
    }

    async fn find_consumed_auth_code_session(
        &self,
        tenant_id: TenantId,
        code_hash: &str,
    ) -> Result<Option<SessionId>, DomainError> {
        let row: Option<(Option<Uuid>,)> = sqlx::query_as(
            "SELECT session_id FROM authorization_codes \
             WHERE tenant_id = $1 AND code_hash = $2 AND consumed_at IS NOT NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(row.and_then(|(sid,)| sid).map(SessionId::from_uuid))
    }

    async fn save_refresh_token(&self, token: &RefreshTokenRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO refresh_tokens \
             (id, family_id, parent_id, token_hash, tenant_id, client_id, user_id, session_id, organization_id, scope, dpop_jkt, resources, expires_at, used_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(token.id)
        .bind(token.family_id)
        .bind(token.parent_id)
        .bind(&token.token_hash)
        .bind(token.tenant_id.as_uuid())
        .bind(token.client_id.as_str())
        .bind(token.user_id.map(|u| u.as_uuid()))
        .bind(token.session_id.map(|s| s.as_uuid()))
        .bind(token.organization_id.map(|o| o.as_uuid()))
        .bind(token.scope.to_space_delimited())
        .bind(&token.dpop_jkt)
        .bind(&token.resources)
        .bind(token.expires_at)
        .bind(token.used_at)
        .bind(token.revoked_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn find_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, DomainError> {
        let row: Option<RefreshTokenRow> = sqlx::query_as(
            "SELECT id, family_id, parent_id, token_hash, tenant_id, client_id, user_id, session_id, organization_id, scope, \
             dpop_jkt, resources, expires_at, used_at, revoked_at, created_at \
             FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(RefreshTokenRecord::try_from).transpose()
    }

    async fn consume_refresh_token(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        used_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE refresh_tokens SET used_at = $3 \
             WHERE tenant_id = $1 AND id = $2 AND used_at IS NULL AND revoked_at IS NULL \
             AND expires_at > $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(used_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }

    async fn revoke_refresh_token_family(
        &self,
        tenant_id: TenantId,
        family_id: Uuid,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW()) \
             WHERE tenant_id = $1 AND family_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(family_id)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn revoke_refresh_token_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW()) \
             WHERE tenant_id = $1 AND token_hash = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(token_hash)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn revoke_refresh_token_families_by_session(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW()) \
             WHERE tenant_id = $1 AND revoked_at IS NULL AND family_id IN ( \
                 SELECT DISTINCT family_id FROM refresh_tokens WHERE tenant_id = $1 AND session_id = $2 \
             )",
        )
        .bind(tenant_id.as_uuid())
        .bind(session_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn revoke_refresh_token_families_by_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW()) \
             WHERE tenant_id = $1 AND revoked_at IS NULL AND family_id IN ( \
                 SELECT DISTINCT family_id FROM refresh_tokens WHERE tenant_id = $1 AND user_id = $2 \
             )",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn save_device_code(&self, record: &DeviceCodeRecord) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO device_codes \
             (id, device_code_hash, user_code, tenant_id, client_id, scope, resources, status, user_id, session_id, expires_at, last_polled_at, consumed_at, interval_secs, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(record.id)
        .bind(&record.device_code_hash)
        .bind(&record.user_code)
        .bind(record.tenant_id.as_uuid())
        .bind(record.client_id.as_str())
        .bind(record.scope.to_space_delimited())
        .bind(&record.resources)
        .bind(record.status.as_str())
        .bind(record.user_id.map(|u| u.as_uuid()))
        .bind(record.session_id.map(|s| s.as_uuid()))
        .bind(record.expires_at)
        .bind(record.last_polled_at)
        .bind(record.consumed_at)
        .bind(i64::try_from(record.interval_secs).unwrap_or(5))
        .bind(record.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn find_device_code_by_hash(
        &self,
        tenant_id: TenantId,
        device_code_hash: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let row: Option<DeviceCodeRow> = sqlx::query_as(
            "SELECT id, device_code_hash, user_code, tenant_id, client_id, scope, resources, status, user_id, session_id, \
             expires_at, last_polled_at, consumed_at, interval_secs, created_at \
             FROM device_codes WHERE tenant_id = $1 AND device_code_hash = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(device_code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(DeviceCodeRecord::try_from).transpose()
    }

    async fn find_device_code_by_user_code(
        &self,
        tenant_id: TenantId,
        user_code: &str,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let row: Option<DeviceCodeRow> = sqlx::query_as(
            "SELECT id, device_code_hash, user_code, tenant_id, client_id, scope, resources, status, user_id, session_id, \
             expires_at, last_polled_at, consumed_at, interval_secs, created_at \
             FROM device_codes WHERE tenant_id = $1 AND user_code = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(DeviceCodeRecord::try_from).transpose()
    }

    async fn consume_approved_device_code(
        &self,
        tenant_id: TenantId,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceCodeRecord>, DomainError> {
        let row: Option<DeviceCodeRow> = sqlx::query_as(
            "UPDATE device_codes SET consumed_at = $3 \
             WHERE tenant_id = $1 AND device_code_hash = $2 AND status = 'approved' \
             AND consumed_at IS NULL AND expires_at > $3 \
             RETURNING id, device_code_hash, user_code, tenant_id, client_id, scope, resources, status, user_id, session_id, \
             expires_at, last_polled_at, consumed_at, interval_secs, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(device_code_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(DeviceCodeRecord::try_from).transpose()
    }

    async fn update_device_code_poll(
        &self,
        id: Uuid,
        polled_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query("UPDATE device_codes SET last_polled_at = $2 WHERE id = $1")
            .bind(id)
            .bind(polled_at)
            .execute(&self.pool)
            .await
            .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn authorize_device_code(
        &self,
        tenant_id: TenantId,
        user_code: &str,
        user_id: Option<UserId>,
        session_id: Option<SessionId>,
        approved: bool,
    ) -> Result<bool, DomainError> {
        let status = if approved {
            DeviceCodeStatus::Approved.as_str()
        } else {
            DeviceCodeStatus::Denied.as_str()
        };
        let res = sqlx::query(
            "UPDATE device_codes SET status = $3, user_id = $4, session_id = $5 \
             WHERE tenant_id = $1 AND user_code = $2 AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_code)
        .bind(status)
        .bind(user_id.map(|u| u.as_uuid()))
        .bind(session_id.map(|s| s.as_uuid()))
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }

    async fn consume_dpop_jti(
        &self,
        tenant_id: TenantId,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "INSERT INTO dpop_jti_replay (tenant_id, jti, expires_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, jti) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE dpop_jti_replay.expires_at <= NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }

    async fn consume_assertion_jti(
        &self,
        tenant_id: TenantId,
        scope_key: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "INSERT INTO assertion_jti_replay (tenant_id, scope_key, jti, expires_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (tenant_id, scope_key, jti) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE assertion_jti_replay.expires_at <= NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(scope_key)
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(res.rows_affected() > 0)
    }

    async fn save_par(&self, par: &PushedAuthorizationRequest) -> Result<(), DomainError> {
        let extra_params = serde_json::to_value(&par.extra_params)
            .map_err(|e| DomainError::Internal(format!("serialize par extra_params: {e}")))?;

        sqlx::query(
            "INSERT INTO pushed_authorization_requests \
             (request_uri_hash, tenant_id, client_id, organization_id, redirect_uri, scope, state, nonce, code_challenge, dpop_jkt, resources, prompt, extra_params, expires_at, consumed_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&par.request_uri_hash)
        .bind(par.tenant_id.as_uuid())
        .bind(par.client_id.as_str())
        .bind(par.organization_id.map(|o| o.as_uuid()))
        .bind(par.redirect_uri.as_str())
        .bind(par.scope.to_space_delimited())
        .bind(&par.state)
        .bind(&par.nonce)
        .bind(par.code_challenge.as_ref().map(PkceChallenge::as_str))
        .bind(&par.dpop_jkt)
        .bind(&par.resources)
        .bind(&par.prompt)
        .bind(extra_params)
        .bind(par.expires_at)
        .bind(par.consumed_at)
        .bind(par.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        Ok(())
    }

    async fn find_active_par(
        &self,
        tenant_id: TenantId,
        request_uri_hash: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
        let row: Option<ParRow> = sqlx::query_as(
            "SELECT request_uri_hash, tenant_id, client_id, organization_id, redirect_uri, scope, state, nonce, code_challenge, dpop_jkt, resources, prompt, extra_params, expires_at, consumed_at, created_at \
             FROM pushed_authorization_requests \
             WHERE tenant_id = $1 AND request_uri_hash = $2 AND consumed_at IS NULL AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(request_uri_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(PushedAuthorizationRequest::try_from).transpose()
    }

    async fn consume_par(
        &self,
        tenant_id: TenantId,
        request_uri_hash: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
        let row: Option<ParRow> = sqlx::query_as(
            "UPDATE pushed_authorization_requests SET consumed_at = NOW() \
             WHERE tenant_id = $1 AND request_uri_hash = $2 AND consumed_at IS NULL AND expires_at > NOW() \
             RETURNING request_uri_hash, tenant_id, client_id, organization_id, redirect_uri, scope, state, nonce, code_challenge, dpop_jkt, resources, prompt, extra_params, expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(request_uri_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| DomainError::Internal(format!("database error: {e}")))?;

        row.map(PushedAuthorizationRequest::try_from).transpose()
    }
}

#[derive(Debug, FromRow)]
struct ParRow {
    request_uri_hash: String,
    tenant_id: Uuid,
    client_id: String,
    organization_id: Option<Uuid>,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    dpop_jkt: Option<String>,
    resources: Vec<String>,
    prompt: Option<String>,
    extra_params: serde_json::Value,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<ParRow> for PushedAuthorizationRequest {
    type Error = DomainError;

    fn try_from(row: ParRow) -> Result<Self, Self::Error> {
        Ok(Self {
            request_uri_hash: row.request_uri_hash,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            client_id: ClientId::parse(row.client_id)?,
            organization_id: row.organization_id.map(OrganizationId::from_uuid),
            redirect_uri: RedirectUri::parse(row.redirect_uri)?,
            scope: ScopeSet::parse_space_delimited(&row.scope)?,
            state: row.state,
            nonce: row.nonce,
            code_challenge: row.code_challenge.map(PkceChallenge::parse).transpose()?,
            dpop_jkt: row.dpop_jkt,
            resources: row.resources,
            prompt: row.prompt,
            extra_params: serde_json::from_value(row.extra_params).unwrap_or_default(),
            expires_at: row.expires_at,
            consumed_at: row.consumed_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct DeviceCodeRow {
    id: Uuid,
    device_code_hash: String,
    user_code: String,
    tenant_id: Uuid,
    client_id: String,
    scope: String,
    resources: Vec<String>,
    status: String,
    user_id: Option<Uuid>,
    session_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
    last_polled_at: Option<DateTime<Utc>>,
    consumed_at: Option<DateTime<Utc>>,
    interval_secs: i64,
    created_at: DateTime<Utc>,
}

impl TryFrom<DeviceCodeRow> for DeviceCodeRecord {
    type Error = DomainError;

    fn try_from(row: DeviceCodeRow) -> Result<Self, Self::Error> {
        let status: DeviceCodeStatus =
            serde_json::from_value(serde_json::Value::String(row.status))
                .map_err(|e| DomainError::Internal(format!("corrupt device_code status: {e}")))?;
        Ok(Self {
            id: row.id,
            device_code_hash: row.device_code_hash,
            user_code: row.user_code,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            client_id: ClientId::parse(row.client_id)?,
            scope: ScopeSet::parse_space_delimited(&row.scope)?,
            resources: row.resources,
            status,
            user_id: row.user_id.map(UserId::from_uuid),
            session_id: row.session_id.map(SessionId::from_uuid),
            expires_at: row.expires_at,
            last_polled_at: row.last_polled_at,
            consumed_at: row.consumed_at,
            interval_secs: u64::try_from(row.interval_secs).unwrap_or(5),
            created_at: row.created_at,
        })
    }
}
