use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::admin::{UpsertClientInput, UpsertIdpInput};
use rciam_application::{
    AdminService, AdminSessionInfo, BootstrapManifest, FederationService, compute_next_rotation_at,
    effective_rotation_policy, supports_secret_rotation,
};
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::ActorRef;
use rciam_domain::models::auth_context::{AuthContext, TenantHookScripts};
use rciam_domain::models::auth_flow::{AuthFlow, FlowNode};
use rciam_domain::models::client::{
    Client, ClientAssignments, ClientAuthMethod, ClientKind, ClientOboPolicy,
    ClientSecretRotationPolicy,
};
use rciam_domain::models::federation::{
    AttributeMappingRule, FederationDryRunResult, FederationDryRunSession, FederationDryRunStatus,
    FederationProtocol, OidcClientAuthMethod, OidcDiscoveryMetadata, OidcIdpConfig, SamlIdpConfig,
};
use rciam_domain::models::key::{EncryptionAlgorithm, SigningAlgorithm};
use rciam_domain::models::resource::{ClientResourcePolicy, Resource};
use rciam_domain::models::tenant::TenantSettings;
use rciam_domain::models::token_contract::{ContractClaimRule, ContractRef, TokenContract};
use rciam_domain::models::user::{Group, User};
use rciam_domain::values::ids::{ClientId, GroupId, KeyId, SessionId, UserId};
use rciam_domain::values::oauth::{GrantType, ResourceIndicator, ScopeSet};
use rciam_domain::values::web::{EmailAddress, IssuerUrl, TenantSlug};

use crate::error::AppError;
use crate::security::{Authorized, GlobalAdmin, TenantAdmin};

/// Extracts path parameters without triggering `utoipa-gen`'s `Path<HashMap<_, _>>` panic
/// on handlers shared between root `/admin/...` and `/t/{tenant_slug}/admin/...` routes.
pub struct PathParams(pub HashMap<String, String>);

impl<S> FromRequestParts<S> for PathParams
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path(map) = Path::<HashMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|e| DomainError::Validation(format!("invalid path parameters: {e}")))?;
        Ok(Self(map))
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ClientSummaryDto {
    pub id: String,
    pub name: String,
    #[schema(value_type = String)]
    pub kind: ClientKind,
    #[schema(value_type = String)]
    pub auth_method: ClientAuthMethod,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_session_required: bool,
    #[schema(value_type = Vec<String>)]
    pub allowed_grants: BTreeSet<GrantType>,
    pub allowed_scopes: String,
    #[schema(value_type = Object)]
    pub resource_policy: ClientResourcePolicy,
    pub consent_required: bool,
    pub dpop_bound_access_tokens: bool,
    pub enabled: bool,
    #[schema(value_type = Object)]
    pub obo_policy: ClientOboPolicy,
    #[serde(default)]
    pub token_contract: Option<String>,
    #[serde(default)]
    pub auth_flow_slug: Option<String>,
    #[serde(default)]
    #[schema(value_type = String)]
    pub organization_mode: rciam_domain::models::client::ClientOrganizationMode,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub admin_email: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub secret_rotation_policy: Option<ClientSecretRotationPolicy>,
    #[serde(default)]
    #[schema(value_type = String)]
    pub effective_secret_rotation_policy: ClientSecretRotationPolicy,
    #[serde(default)]
    pub secret_rotation_webhook_url: Option<String>,
    #[serde(default)]
    pub secret_rotation_webhook_has_secret: bool,
    #[serde(default)]
    pub client_secret_rotated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub client_secret_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub client_secret_rotation_notified_at: Option<DateTime<Utc>>,
}

/// Deserializes a tri-state JSON field: omitted -> `None`, explicit `null` -> `Some(None)`, value -> `Some(Some(v))`.
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertClientRequest {
    pub id: String,
    pub name: String,
    #[schema(value_type = String)]
    pub kind: ClientKind,
    #[schema(value_type = String)]
    pub auth_method: ClientAuthMethod,
    pub secret: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: bool,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_session_required: bool,
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub allowed_grants: BTreeSet<GrantType>,
    #[serde(default)]
    pub allowed_scopes: String,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub resource_policy: ClientResourcePolicy,
    #[serde(default = "default_true")]
    pub consent_required: bool,
    #[serde(default)]
    pub dpop_bound_access_tokens: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub obo_policy: ClientOboPolicy,
    #[serde(default)]
    pub token_contract: Option<String>,
    #[serde(default)]
    pub auth_flow_slug: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub organization_mode: Option<rciam_domain::models::client::ClientOrganizationMode>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<Object>)]
    pub jwks: Option<Option<serde_json::Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub jwks_uri: Option<Option<String>>,
    #[serde(default)]
    pub admin_email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub secret_rotation_policy: Option<Option<ClientSecretRotationPolicy>>,
    #[serde(default)]
    pub secret_rotation_webhook_url: Option<String>,
    #[serde(default)]
    pub secret_rotation_webhook_secret: Option<String>,
}

/// Lists all OAuth/OIDC clients registered for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/clients",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Registered clients", body = [ClientSummaryDto]),
        (status = 403, description = "Missing or insufficient bearer token", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_clients(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<ClientSummaryDto>>, AppError> {
    let clients = admin.list_clients(&auth.context()).await?;
    Ok(Json(
        clients
            .into_iter()
            .map(|c| {
                let effective_secret_rotation_policy = effective_rotation_policy(&auth.tenant, &c);
                let client_secret_expires_at = compute_next_rotation_at(&auth.tenant, &c);
                let secret_rotation_webhook_has_secret =
                    c.secret_rotation_webhook_secret.as_ref().is_some();
                ClientSummaryDto {
                    id: c.id.as_str().to_owned(),
                    name: c.name,
                    kind: c.kind,
                    auth_method: c.auth_method,
                    redirect_uris: c.redirect_uris.into_iter().map(String::from).collect(),
                    post_logout_redirect_uris: c
                        .post_logout_redirect_uris
                        .into_iter()
                        .map(String::from)
                        .collect(),
                    backchannel_logout_uri: c.backchannel_logout_uri,
                    backchannel_logout_session_required: c.backchannel_logout_session_required,
                    frontchannel_logout_uri: c.frontchannel_logout_uri,
                    frontchannel_logout_session_required: c.frontchannel_logout_session_required,
                    allowed_grants: c.allowed_grants,
                    allowed_scopes: c.allowed_scopes.to_space_delimited(),
                    resource_policy: c.resource_policy,
                    consent_required: c.consent_required,
                    dpop_bound_access_tokens: c.dpop_bound_access_tokens,
                    enabled: c.enabled,
                    obo_policy: c.obo_policy,
                    token_contract: c.token_contract.map(|r| r.to_string()),
                    auth_flow_slug: c.auth_flow_slug,
                    organization_mode: c.organization_mode,
                    jwks: c.jwks,
                    jwks_uri: c.jwks_uri,
                    admin_email: c.admin_email,
                    secret_rotation_policy: c.secret_rotation_policy,
                    effective_secret_rotation_policy,
                    secret_rotation_webhook_url: c.secret_rotation_webhook_url,
                    secret_rotation_webhook_has_secret,
                    client_secret_rotated_at: c.client_secret_rotated_at,
                    client_secret_expires_at,
                    client_secret_rotation_notified_at: c.client_secret_rotation_notified_at,
                }
            })
            .collect(),
    ))
}

/// Registers or updates an OAuth/OIDC client for the tenant.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/clients",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertClientRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Client created or updated"),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_client(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertClientRequest>,
) -> Result<StatusCode, AppError> {
    let input = UpsertClientInput {
        id: body.id,
        name: body.name,
        kind: body.kind,
        auth_method: body.auth_method,
        secret: body.secret,
        redirect_uris: body.redirect_uris,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        backchannel_logout_uri: body.backchannel_logout_uri,
        backchannel_logout_session_required: body.backchannel_logout_session_required,
        frontchannel_logout_uri: body.frontchannel_logout_uri,
        frontchannel_logout_session_required: body.frontchannel_logout_session_required,
        allowed_grants: body.allowed_grants,
        allowed_scopes: body.allowed_scopes,
        resource_policy: body.resource_policy,
        consent_required: body.consent_required,
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
        enabled: body.enabled,
        obo_policy: body.obo_policy,
        token_contract: body.token_contract,
        auth_flow_slug: body.auth_flow_slug,
        organization_mode: body.organization_mode,
        jwks: body.jwks,
        jwks_uri: body.jwks_uri,
        admin_email: body.admin_email,
        secret_rotation_policy: body.secret_rotation_policy,
        secret_rotation_webhook_url: body.secret_rotation_webhook_url,
        secret_rotation_webhook_secret: body.secret_rotation_webhook_secret,
    };
    admin
        .upsert_client_from_input(&auth.context(), input)
        .await?;
    Ok(StatusCode::CREATED)
}

#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ClientAssignmentsDto {
    #[serde(default)]
    pub user_ids: Vec<Uuid>,
    #[serde(default)]
    pub group_ids: Vec<Uuid>,
}

/// Gets optional local user and group assignments restricting login to a client.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/assignments",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Client user and group assignments", body = ClientAssignmentsDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_client_assignments(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
) -> Result<Json<ClientAssignmentsDto>, AppError> {
    let raw_cid = params.get("client_id").map_or("", String::as_str);
    let client_id = ClientId::parse(raw_cid.to_owned())?;
    let assignments = admin
        .get_client_assignments(auth.tenant.id, &client_id)
        .await?;
    Ok(Json(ClientAssignmentsDto {
        user_ids: assignments.user_ids.iter().map(UserId::as_uuid).collect(),
        group_ids: assignments.group_ids.iter().map(GroupId::as_uuid).collect(),
    }))
}

/// Replaces optional local user and group assignments restricting login to a client.
/// Passing empty arrays clears all restrictions so all eligible tenant users may log in.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/assignments",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    request_body = ClientAssignmentsDto,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated client user and group assignments", body = ClientAssignmentsDto),
        (status = 400, description = "Client does not support user-based grants or invalid user/group", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn set_client_assignments(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    Json(body): Json<ClientAssignmentsDto>,
) -> Result<Json<ClientAssignmentsDto>, AppError> {
    let raw_cid = params.get("client_id").map_or("", String::as_str);
    let client_id = ClientId::parse(raw_cid.to_owned())?;
    let assignments = ClientAssignments {
        user_ids: body.user_ids.into_iter().map(UserId::from_uuid).collect(),
        group_ids: body.group_ids.into_iter().map(GroupId::from_uuid).collect(),
    };
    let saved = admin
        .set_client_assignments(&auth.context(), &client_id, &assignments)
        .await?;
    Ok(Json(ClientAssignmentsDto {
        user_ids: saved.user_ids.iter().map(UserId::as_uuid).collect(),
        group_ids: saved.group_ids.iter().map(GroupId::as_uuid).collect(),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ClientSecretRotationStatusDto {
    pub client_id: String,
    pub supports_rotation: bool,
    #[schema(value_type = Option<String>)]
    pub policy: Option<ClientSecretRotationPolicy>,
    #[schema(value_type = String)]
    pub effective_policy: ClientSecretRotationPolicy,
    pub admin_email: Option<String>,
    pub effective_admin_email: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_has_secret: bool,
    pub client_secret_rotated_at: Option<DateTime<Utc>>,
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    pub next_rotation_at: Option<DateTime<Utc>>,
    pub rotation_notified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateClientSecretRotationRequest {
    /// Per-client rotation policy (`null` resets to inheriting the tenant policy; omit to keep current).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub policy: Option<Option<ClientSecretRotationPolicy>>,
    /// Client admin email notified 7 days prior and upon rotation (`null` clears; omit to keep current).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub admin_email: Option<Option<String>>,
    /// Webhook URL invoked on secret rotation (`https://` only by default; `null` clears URL and secret; omit to keep current).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub webhook_url: Option<Option<String>>,
    /// Optional HMAC-SHA256 signing secret for webhook requests (`null` clears; omit to keep current).
    #[serde(default, deserialize_with = "deserialize_double_option")]
    #[schema(value_type = Option<String>)]
    pub webhook_secret: Option<Option<String>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RotateClientSecretResponse {
    pub client_id: String,
    pub client_secret: String,
    #[schema(value_type = String)]
    pub policy: ClientSecretRotationPolicy,
    pub trigger: String,
    pub rotated_at: DateTime<Utc>,
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    pub next_rotation_at: Option<DateTime<Utc>>,
    pub email_notified: bool,
    pub webhook_dispatched: bool,
}

fn build_rotation_status(
    tenant: &rciam_domain::models::tenant::Tenant,
    client: &Client,
) -> ClientSecretRotationStatusDto {
    let effective_policy = effective_rotation_policy(tenant, client);
    let effective_admin_email = client
        .admin_email
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            tenant
                .settings
                .client_secret_rotation
                .default_admin_email
                .clone()
                .filter(|s| !s.trim().is_empty())
        });
    let next_rotation_at = compute_next_rotation_at(tenant, client);
    ClientSecretRotationStatusDto {
        client_id: client.id.as_str().to_owned(),
        supports_rotation: supports_secret_rotation(client),
        policy: client.secret_rotation_policy,
        effective_policy,
        admin_email: client.admin_email.clone(),
        effective_admin_email,
        webhook_url: client.secret_rotation_webhook_url.clone(),
        webhook_has_secret: client.secret_rotation_webhook_secret.is_some(),
        client_secret_rotated_at: client.client_secret_rotated_at,
        previous_secret_expires_at: client.previous_secret_expires_at,
        next_rotation_at,
        rotation_notified_at: client.client_secret_rotation_notified_at,
    }
}

/// Returns the `client_secret` rotation policy, schedule, and webhook configuration for a client.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/secret-rotation",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Secret rotation configuration", body = ClientSecretRotationStatusDto),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_client_secret_rotation(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
) -> Result<Json<ClientSecretRotationStatusDto>, AppError> {
    let raw_id = params
        .get("client_id")
        .ok_or_else(|| DomainError::Validation("missing client_id path parameter".into()))?;
    let client_id = ClientId::parse(raw_id.clone())?;
    let client = admin
        .find_client(auth.tenant.id, &client_id)
        .await?
        .ok_or(DomainError::ClientNotFound)?;
    Ok(Json(build_rotation_status(&auth.tenant, &client)))
}

/// Updates a client's `client_secret` rotation policy, admin email, and/or webhook registration.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/secret-rotation",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    request_body = UpdateClientSecretRotationRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated secret rotation configuration", body = ClientSecretRotationStatusDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_client_secret_rotation(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    Json(body): Json<UpdateClientSecretRotationRequest>,
) -> Result<Json<ClientSecretRotationStatusDto>, AppError> {
    let raw_id = params
        .get("client_id")
        .ok_or_else(|| DomainError::Validation("missing client_id path parameter".into()))?;
    let client_id = ClientId::parse(raw_id.clone())?;
    let client = admin
        .secret_rotation_service()
        .update_client_rotation_config(
            &auth.tenant,
            &client_id,
            body.policy,
            body.admin_email,
            body.webhook_url,
            body.webhook_secret,
        )
        .await?;
    Ok(Json(build_rotation_status(&auth.tenant, &client)))
}

/// Immediately rotates a client's `client_secret`, notifies the admin by email, and invokes the registered webhook.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/rotate-secret",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Rotated client secret", body = RotateClientSecretResponse),
        (status = 400, description = "Client cannot rotate secrets", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn rotate_client_secret(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
) -> Result<Json<RotateClientSecretResponse>, AppError> {
    let raw_id = params
        .get("client_id")
        .ok_or_else(|| DomainError::Validation("missing client_id path parameter".into()))?;
    let client_id = ClientId::parse(raw_id.clone())?;
    let res = admin
        .secret_rotation_service()
        .rotate_client_secret(
            &auth.tenant,
            &client_id,
            "manual",
            ActorRef::admin(&auth.context().principal.subject),
            Utc::now(),
        )
        .await?;
    Ok(Json(RotateClientSecretResponse {
        client_id: res.client_id,
        client_secret: res.client_secret,
        policy: res.policy,
        trigger: res.trigger,
        rotated_at: res.rotated_at,
        previous_secret_expires_at: res.previous_secret_expires_at,
        next_rotation_at: res.next_rotation_at,
        email_notified: res.email_notified,
        webhook_dispatched: res.webhook_dispatched,
    }))
}

/// Unregisters a client's `client_secret` rotation webhook.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/clients/{client_id}/secret-rotation/webhook",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("client_id" = String, Path, description = "Client identifier")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Webhook unregistered"),
        (status = 404, description = "Client not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_client_secret_webhook(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
) -> Result<StatusCode, AppError> {
    let raw_id = params
        .get("client_id")
        .ok_or_else(|| DomainError::Validation("missing client_id path parameter".into()))?;
    let client_id = ClientId::parse(raw_id.clone())?;
    admin
        .secret_rotation_service()
        .clear_client_webhook(auth.tenant.id, &client_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserSummaryDto {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub username: Option<String>,
    pub user_store_id: Option<Uuid>,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub locked: bool,
    pub failed_login_attempts: u32,
    pub last_failed_login_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub groups: Vec<String>,
    pub group_ids: Vec<Uuid>,
    #[schema(value_type = Object)]
    pub tags: rciam_domain::models::TagMap,
    #[schema(value_type = Object)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

impl UserSummaryDto {
    fn from_user(user: User, groups: &[Group]) -> Self {
        let now = Utc::now();
        let locked = user.is_locked_at(now);
        Self {
            id: user.id.as_uuid(),
            email: user.email.as_str().to_owned(),
            email_verified: user.email_verified,
            username: user.username,
            user_store_id: user.user_store_id,
            external_id: user.external_id,
            display_name: user.display_name,
            enabled: user.enabled,
            locked,
            failed_login_attempts: user.failed_login_attempts,
            last_failed_login_at: user.last_failed_login_at,
            locked_until: user.locked_until,
            groups: groups.iter().map(|g| g.name.clone()).collect(),
            group_ids: groups.iter().map(|g| g.id.as_uuid()).collect(),
            tags: user.tags,
            attributes: user.attributes,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub email: String,
    pub display_name: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub tags: rciam_domain::models::TagMap,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub tags: Option<rciam_domain::models::TagMap>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListUsersQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    #[serde(default)]
    pub search: Option<String>,
}

/// Lists users for the tenant (paginated).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("limit" = Option<usize>, Query, description = "Page size (max 200)"),
        ("offset" = Option<usize>, Query, description = "Offset"),
        ("search" = Option<String>, Query, description = "Case-insensitive filter on email or display name")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant users", body = [UserSummaryDto], headers(("x-total-count" = u64, description = "Total matching users in tenant"))),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_users(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    Query(query): Query<ListUsersQuery>,
) -> Result<(HeaderMap, Json<Vec<UserSummaryDto>>), AppError> {
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(200).clamp(1, 200);
    let (page, total) = admin
        .list_users_paginated(auth.tenant.id, limit, offset, query.search.as_deref())
        .await?;
    let user_ids: Vec<UserId> = page.iter().map(|u| u.id).collect();
    let groups_map = admin
        .list_groups_for_users(auth.tenant.id, &user_ids)
        .await?;
    let out = page
        .into_iter()
        .map(|u| {
            let user_groups = groups_map.get(&u.id).map(Vec::as_slice).unwrap_or(&[]);
            UserSummaryDto::from_user(u, user_groups)
        })
        .collect();
    let mut headers = HeaderMap::new();
    if let Ok(val) = axum::http::HeaderValue::from_str(&total.to_string()) {
        headers.insert("x-total-count", val);
    }
    Ok((headers, Json(out)))
}

/// Creates a local user in the tenant.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = CreateUserRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "User created", body = UserSummaryDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn create_user(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserSummaryDto>), AppError> {
    let email = EmailAddress::parse(body.email)?;
    let user = admin
        .create_user(
            &auth.context(),
            email,
            body.display_name,
            body.password.map(SecretString::from),
            body.tags,
            body.attributes,
            body.email_verified,
            body.enabled,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(UserSummaryDto::from_user(user, &[])),
    ))
}

/// Gets a single user by UUID in the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users/{user_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "User details", body = UserSummaryDto),
        (status = 404, description = "User not found", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_user(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
) -> Result<Json<UserSummaryDto>, AppError> {
    let user_id_raw = params
        .get("user_id")
        .ok_or_else(|| DomainError::Validation("missing user_id".into()))?;
    let user_uuid = Uuid::parse_str(user_id_raw)
        .map_err(|_| DomainError::Validation("invalid user_id UUID".into()))?;
    let user_id = UserId::from_uuid(user_uuid);
    let user = admin.get_user(auth.tenant.id, user_id).await?;
    let groups = admin.list_groups_for_user(auth.tenant.id, user_id).await?;
    Ok(Json(UserSummaryDto::from_user(user, &groups)))
}

/// Updates a user's profile, credentials, status, tags, and attributes.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/users/{user_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    request_body = UpdateUserRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "User updated", body = UserSummaryDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_user(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<UserSummaryDto>, AppError> {
    let user_id_raw = params
        .get("user_id")
        .ok_or_else(|| DomainError::Validation("missing user_id".into()))?;
    let user_uuid = Uuid::parse_str(user_id_raw)
        .map_err(|_| DomainError::Validation("invalid user_id UUID".into()))?;
    let user_id = UserId::from_uuid(user_uuid);
    let email = body.email.map(EmailAddress::parse).transpose()?;
    let display_name = body
        .display_name
        .map(|s| if s.trim().is_empty() { None } else { Some(s) });
    let password = body
        .password
        .filter(|s| !s.is_empty())
        .map(SecretString::from);
    let ctx = auth.context();
    let user = admin
        .update_user(
            &ctx,
            user_id,
            email,
            display_name,
            password,
            body.email_verified,
            body.enabled,
            body.tags,
            body.attributes,
        )
        .await?;
    let groups = admin.list_groups_for_user(ctx.tenant.id, user_id).await?;
    Ok(Json(UserSummaryDto::from_user(user, &groups)))
}

/// Unlocks a locked user account and resets persisted failed login counters.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/unlock",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "User unlocked", body = UserSummaryDto),
        (status = 404, description = "User not found", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn unlock_user(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
) -> Result<Json<UserSummaryDto>, AppError> {
    let user_id_raw = params
        .get("user_id")
        .ok_or_else(|| DomainError::Validation("missing user_id".into()))?;
    let user_uuid = Uuid::parse_str(user_id_raw)
        .map_err(|_| DomainError::Validation("invalid user_id UUID".into()))?;
    let user_id = UserId::from_uuid(user_uuid);
    let ctx = auth.context();
    let user = admin.unlock_user(&ctx, user_id).await?;
    let groups = admin.list_groups_for_user(ctx.tenant.id, user_id).await?;
    Ok(Json(UserSummaryDto::from_user(user, &groups)))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetUserTagsRequest {
    #[schema(value_type = Object)]
    pub tags: rciam_domain::models::TagMap,
}

/// Replaces runtime selection tags on a user.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/users/{user_id}/tags",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    request_body = SetUserTagsRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "User tags updated"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn set_user_tags(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<SetUserTagsRequest>,
) -> Result<StatusCode, AppError> {
    let user_id_raw = params
        .get("user_id")
        .ok_or_else(|| DomainError::Validation("missing user_id".into()))?;
    let user_uuid = Uuid::parse_str(user_id_raw)
        .map_err(|_| DomainError::Validation("invalid user_id UUID".into()))?;
    admin
        .set_user_tags(&auth.context(), UserId::from_uuid(user_uuid), body.tags)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GroupSummaryDto {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub member_count: usize,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertGroupRequest {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetUserGroupsRequest {
    pub group_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetGroupMembersRequest {
    pub user_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchGroupMembersRequest {
    #[serde(default)]
    pub add_user_ids: Vec<Uuid>,
    #[serde(default)]
    pub remove_user_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GroupMembersResponseDto {
    pub group_id: Uuid,
    pub user_ids: Vec<Uuid>,
    pub users: Vec<UserSummaryDto>,
}

/// Lists groups defined for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/groups",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant groups", body = [GroupSummaryDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_groups(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<GroupSummaryDto>>, AppError> {
    let groups = admin.list_groups(auth.tenant.id).await?;
    let counts = admin.count_group_members(auth.tenant.id).await?;
    Ok(Json(
        groups
            .into_iter()
            .map(|g| GroupSummaryDto {
                id: g.id.as_uuid(),
                name: g.name,
                description: g.description,
                member_count: counts.get(&g.id).copied().unwrap_or(0),
            })
            .collect(),
    ))
}

/// Creates or updates a tenant group.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/groups",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertGroupRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Group created or updated", body = GroupSummaryDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_group(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<UpsertGroupRequest>,
) -> Result<(StatusCode, Json<GroupSummaryDto>), AppError> {
    let ctx = auth.context();
    let g = admin
        .upsert_group(&ctx, body.name, body.description)
        .await?;
    let counts = admin.count_group_members(ctx.tenant.id).await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupSummaryDto {
            id: g.id.as_uuid(),
            name: g.name,
            description: g.description,
            member_count: counts.get(&g.id).copied().unwrap_or(0),
        }),
    ))
}

/// Updates an existing tenant group's name and description.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/groups/{group_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group UUID")
    ),
    request_body = UpsertGroupRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Group updated", body = GroupSummaryDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Group not found", body = crate::error::ErrorResponseBody),
        (status = 409, description = "Group name already exists", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_group(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<UpsertGroupRequest>,
) -> Result<Json<GroupSummaryDto>, AppError> {
    let raw_gid = params.get("group_id").map_or("", String::as_str);
    let gid = Uuid::parse_str(raw_gid)
        .map(GroupId::from_uuid)
        .map_err(|_| DomainError::Validation("invalid group_id UUID".into()))?;
    let ctx = auth.context();
    let g = admin
        .update_group(&ctx, gid, body.name, body.description)
        .await?;
    let counts = admin.count_group_members(ctx.tenant.id).await?;
    Ok(Json(GroupSummaryDto {
        id: g.id.as_uuid(),
        name: g.name,
        description: g.description,
        member_count: counts.get(&g.id).copied().unwrap_or(0),
    }))
}

/// Lists member users currently assigned to a group.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/groups/{group_id}/members",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group UUID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Group members", body = GroupMembersResponseDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Group not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_group_members(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
) -> Result<Json<GroupMembersResponseDto>, AppError> {
    let raw_gid = params.get("group_id").map_or("", String::as_str);
    let gid = Uuid::parse_str(raw_gid)
        .map(GroupId::from_uuid)
        .map_err(|_| DomainError::Validation("invalid group_id UUID".into()))?;
    let ctx = auth.context();
    let members = admin.list_group_members(&ctx, gid).await?;
    let member_ids: Vec<UserId> = members.iter().map(|u| u.id).collect();
    let groups_map = admin
        .list_groups_for_users(ctx.tenant.id, &member_ids)
        .await?;
    let user_ids = member_ids.iter().map(UserId::as_uuid).collect();
    let users = members
        .into_iter()
        .map(|u| {
            let user_groups = groups_map.get(&u.id).map(Vec::as_slice).unwrap_or(&[]);
            UserSummaryDto::from_user(u, user_groups)
        })
        .collect();
    Ok(Json(GroupMembersResponseDto {
        group_id: gid.as_uuid(),
        user_ids,
        users,
    }))
}

/// Incrementally adds and/or removes members for a group without replacing existing members.
#[utoipa::path(
    patch,
    path = "/t/{tenant_slug}/admin/groups/{group_id}/members",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group UUID")
    ),
    request_body = PatchGroupMembersRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Group members patched"),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Group not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn patch_group_members(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<PatchGroupMembersRequest>,
) -> Result<StatusCode, AppError> {
    let raw_gid = params.get("group_id").map_or("", String::as_str);
    let gid = Uuid::parse_str(raw_gid)
        .map(GroupId::from_uuid)
        .map_err(|_| DomainError::Validation("invalid group_id UUID".into()))?;
    let add_ids: Vec<UserId> = body
        .add_user_ids
        .into_iter()
        .map(UserId::from_uuid)
        .collect();
    let remove_ids: Vec<UserId> = body
        .remove_user_ids
        .into_iter()
        .map(UserId::from_uuid)
        .collect();
    admin
        .patch_group_members(&auth.context(), gid, &add_ids, &remove_ids)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces member users for a group.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/groups/{group_id}/members",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("group_id" = Uuid, Path, description = "Group UUID")
    ),
    request_body = SetGroupMembersRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Group members updated"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn set_group_members(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<SetGroupMembersRequest>,
) -> Result<StatusCode, AppError> {
    let raw_gid = params.get("group_id").map_or("", String::as_str);
    let gid = Uuid::parse_str(raw_gid)
        .map(GroupId::from_uuid)
        .map_err(|_| DomainError::Validation("invalid group_id UUID".into()))?;
    let user_ids: Vec<UserId> = body.user_ids.into_iter().map(UserId::from_uuid).collect();
    admin
        .set_group_members(&auth.context(), gid, &user_ids)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sets group memberships for a user.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/users/{user_id}/groups",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("user_id" = Uuid, Path, description = "User UUID")
    ),
    request_body = SetUserGroupsRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "User groups updated"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn set_user_groups(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<SetUserGroupsRequest>,
) -> Result<StatusCode, AppError> {
    let raw_uid = params.get("user_id").map_or("", String::as_str);
    let uid = Uuid::parse_str(raw_uid)
        .map(UserId::from_uuid)
        .map_err(|_| DomainError::Validation("invalid user_id UUID".into()))?;
    let group_ids: Vec<GroupId> = body.group_ids.into_iter().map(GroupId::from_uuid).collect();
    admin
        .set_user_groups(&auth.context(), uid, &group_ids)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct KeyOperationRequestDto {
    /// Signing (`EdDSA`, `RS256`, `ES256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) or
    /// encryption (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) algorithm.
    #[serde(default)]
    pub algorithm: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeySummaryDto {
    pub id: String,
    pub algorithm: String,
    pub key_use: String,
    pub status: String,
    pub created_at: String,
    pub retires_at: Option<String>,
}

/// Lists active and retiring signing and encryption keys for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/keys",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant signing and encryption keys", body = [KeySummaryDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_keys(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<KeySummaryDto>>, AppError> {
    let sig_keys = admin.list_keys(auth.tenant.id).await?;
    let enc_keys = admin.list_encryption_keys(auth.tenant.id).await?;
    let mut out: Vec<KeySummaryDto> = sig_keys
        .into_iter()
        .map(|k| KeySummaryDto {
            id: k.id.as_str().to_owned(),
            algorithm: k.algorithm.as_str().to_owned(),
            key_use: "sig".to_owned(),
            status: k.status.as_str().to_owned(),
            created_at: k.created_at.to_rfc3339(),
            retires_at: k.retires_at.map(|t| t.to_rfc3339()),
        })
        .collect();
    out.extend(enc_keys.into_iter().map(|k| KeySummaryDto {
        id: k.id.as_str().to_owned(),
        algorithm: k.algorithm.as_str().to_owned(),
        key_use: "enc".to_owned(),
        status: k.status.as_str().to_owned(),
        created_at: k.created_at.to_rfc3339(),
        retires_at: k.retires_at.map(|t| t.to_rfc3339()),
    }));
    Ok(Json(out))
}

/// Generates a new active signing or encryption key and adds it to the tenant's active key set.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/keys/generate",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body(content = Option<KeyOperationRequestDto>, description = "Optional algorithm selection"),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "New active key generated", body = KeySummaryDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn generate_key(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    body: Option<Json<KeyOperationRequestDto>>,
) -> Result<(StatusCode, Json<KeySummaryDto>), AppError> {
    let ctx = auth.context();
    let req_alg = body.and_then(|Json(b)| b.algorithm);
    if let Some(ref alg_str) = req_alg {
        if let Some(enc_alg) = EncryptionAlgorithm::from_alg_str(alg_str) {
            let k = admin.generate_encryption_key(&ctx, enc_alg).await?;
            return Ok((
                StatusCode::CREATED,
                Json(KeySummaryDto {
                    id: k.id.as_str().to_owned(),
                    algorithm: k.algorithm.as_str().to_owned(),
                    key_use: "enc".to_owned(),
                    status: k.status.as_str().to_owned(),
                    created_at: k.created_at.to_rfc3339(),
                    retires_at: k.retires_at.map(|t| t.to_rfc3339()),
                }),
            ));
        }
        let sig_alg = SigningAlgorithm::from_alg_str(alg_str).ok_or_else(|| {
            DomainError::Validation(format!("unsupported key algorithm '{alg_str}'"))
        })?;
        let k = admin.generate_key_with_algorithm(&ctx, sig_alg).await?;
        return Ok((
            StatusCode::CREATED,
            Json(KeySummaryDto {
                id: k.id.as_str().to_owned(),
                algorithm: k.algorithm.as_str().to_owned(),
                key_use: "sig".to_owned(),
                status: k.status.as_str().to_owned(),
                created_at: k.created_at.to_rfc3339(),
                retires_at: k.retires_at.map(|t| t.to_rfc3339()),
            }),
        ));
    }

    let k = admin
        .generate_key_with_algorithm(&ctx, ctx.tenant.settings.default_signing_algorithm)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(KeySummaryDto {
            id: k.id.as_str().to_owned(),
            algorithm: k.algorithm.as_str().to_owned(),
            key_use: "sig".to_owned(),
            status: k.status.as_str().to_owned(),
            created_at: k.created_at.to_rfc3339(),
            retires_at: k.retires_at.map(|t| t.to_rfc3339()),
        }),
    ))
}

/// Deactivates a signing key (retained in JWKS for the tenant's grace period).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/keys/{key_id}/deactivate",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("key_id" = String, Path, description = "Key ID (kid)")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Key deactivated"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn deactivate_key(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<TenantAdmin>,
) -> Result<StatusCode, AppError> {
    let raw_kid = params.get("key_id").map_or("", String::as_str);
    let key_id = KeyId::parse(raw_kid)?;
    admin.deactivate_key(&auth.context(), &key_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotates all active signing (or encryption) keys for the tenant with grace period retention.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/keys/rotate",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body(content = Option<KeyOperationRequestDto>, description = "Optional algorithm selection"),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "New active key", body = KeySummaryDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn rotate_key(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    body: Option<Json<KeyOperationRequestDto>>,
) -> Result<Json<KeySummaryDto>, AppError> {
    let ctx = auth.context();
    if let Some(alg_str) = body.and_then(|Json(b)| b.algorithm) {
        if let Some(enc_alg) = EncryptionAlgorithm::from_alg_str(&alg_str) {
            let k = admin.rotate_encryption_key(&ctx, enc_alg).await?;
            return Ok(Json(KeySummaryDto {
                id: k.id.as_str().to_owned(),
                algorithm: k.algorithm.as_str().to_owned(),
                key_use: "enc".to_owned(),
                status: k.status.as_str().to_owned(),
                created_at: k.created_at.to_rfc3339(),
                retires_at: k.retires_at.map(|t| t.to_rfc3339()),
            }));
        }
        let sig_alg = SigningAlgorithm::from_alg_str(&alg_str).ok_or_else(|| {
            DomainError::Validation(format!("unsupported key algorithm '{alg_str}'"))
        })?;
        let k = admin.rotate_key_with_algorithm(&ctx, sig_alg).await?;
        return Ok(Json(KeySummaryDto {
            id: k.id.as_str().to_owned(),
            algorithm: k.algorithm.as_str().to_owned(),
            key_use: "sig".to_owned(),
            status: k.status.as_str().to_owned(),
            created_at: k.created_at.to_rfc3339(),
            retires_at: k.retires_at.map(|t| t.to_rfc3339()),
        }));
    }

    let k = admin.rotate_key(&ctx).await?;
    Ok(Json(KeySummaryDto {
        id: k.id.as_str().to_owned(),
        algorithm: k.algorithm.as_str().to_owned(),
        key_use: "sig".to_owned(),
        status: k.status.as_str().to_owned(),
        created_at: k.created_at.to_rfc3339(),
        retires_at: k.retires_at.map(|t| t.to_rfc3339()),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OidcIdpSummaryDto {
    pub issuer_url: String,
    pub client_id: String,
    #[schema(value_type = String)]
    pub auth_method: OidcClientAuthMethod,
    pub private_key_kid: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: Option<String>,
    pub frontchannel_logout_supported: bool,
    pub backchannel_logout_supported: bool,
    pub scopes: String,
    pub has_client_secret: bool,
    pub has_private_key: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdpSummaryDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    #[schema(value_type = String)]
    pub protocol: FederationProtocol,
    pub oidc: Option<OidcIdpSummaryDto>,
    #[schema(value_type = Option<Object>)]
    pub saml: Option<SamlIdpConfig>,
    #[schema(value_type = Vec<Object>)]
    pub attribute_mapping: Vec<AttributeMappingRule>,
    #[schema(value_type = Object)]
    pub rbac_mapping: rciam_domain::models::federation::IdpRbacMapping,
    #[schema(value_type = String)]
    pub provisioning_mode: rciam_domain::models::federation::FederationProvisioningMode,
    #[schema(value_type = String)]
    pub email_linking_policy: rciam_domain::models::federation::EmailLinkingPolicy,
    #[schema(value_type = Object)]
    pub tags: rciam_domain::models::TagMap,
    pub enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertIdpRequest {
    pub slug: String,
    pub display_name: String,
    #[schema(value_type = String)]
    pub protocol: FederationProtocol,
    #[schema(value_type = Option<Object>)]
    pub oidc: Option<OidcIdpConfig>,
    #[schema(value_type = Option<Object>)]
    pub saml: Option<SamlIdpConfig>,
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub attribute_mapping: Vec<AttributeMappingRule>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rbac_mapping: Option<rciam_domain::models::federation::IdpRbacMapping>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub provisioning_mode: Option<rciam_domain::models::federation::FederationProvisioningMode>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub email_linking_policy: Option<rciam_domain::models::federation::EmailLinkingPolicy>,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub tags: rciam_domain::models::TagMap,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Lists external identity providers configured for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/idps",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "External identity providers", body = [IdpSummaryDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_idps(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<IdpSummaryDto>>, AppError> {
    let idps = admin.list_idps(auth.tenant.id).await?;
    Ok(Json(
        idps.into_iter()
            .map(|i| IdpSummaryDto {
                id: i.id,
                slug: i.slug,
                display_name: i.display_name,
                protocol: i.protocol,
                oidc: i.oidc.map(|o| OidcIdpSummaryDto {
                    issuer_url: o.issuer_url,
                    client_id: o.client_id,
                    auth_method: o.auth_method,
                    private_key_kid: o.private_key_kid,
                    authorization_endpoint: o.authorization_endpoint,
                    token_endpoint: o.token_endpoint,
                    jwks_uri: o.jwks_uri,
                    end_session_endpoint: o.end_session_endpoint,
                    frontchannel_logout_supported: o.frontchannel_logout_supported,
                    backchannel_logout_supported: o.backchannel_logout_supported,
                    scopes: o.scopes,
                    has_client_secret: o.client_secret.is_some(),
                    has_private_key: o.private_key_pem.is_some(),
                }),
                saml: i.saml,
                attribute_mapping: i.attribute_mapping,
                rbac_mapping: i.rbac_mapping,
                provisioning_mode: i.provisioning_mode,
                email_linking_policy: i.email_linking_policy,
                tags: i.tags,
                enabled: i.enabled,
            })
            .collect(),
    ))
}

/// Creates or updates an external OIDC or SAML 2.0 identity provider.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/idps",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertIdpRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Identity provider saved"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_idp(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    Json(body): Json<UpsertIdpRequest>,
) -> Result<StatusCode, AppError> {
    let input = UpsertIdpInput {
        slug: body.slug,
        display_name: body.display_name,
        protocol: body.protocol,
        oidc: body.oidc,
        saml: body.saml,
        attribute_mapping: body.attribute_mapping,
        rbac_mapping: body.rbac_mapping,
        provisioning_mode: body.provisioning_mode,
        email_linking_policy: body.email_linking_policy,
        tags: body.tags,
        enabled: body.enabled,
    };
    admin.upsert_idp_from_input(&auth.context(), input).await?;
    Ok(StatusCode::CREATED)
}

/// Gets JS and REST lifecycle hook configurations for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/hooks",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Hook configuration", body = Object),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_hooks(auth: Authorized<TenantAdmin>) -> Result<Json<TenantHookScripts>, AppError> {
    Ok(Json(auth.tenant.settings.hooks))
}

/// Updates JS and REST lifecycle hook configurations for the tenant.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/hooks",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = Object,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated hook configuration", body = Object),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_hooks(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    Json(hooks): Json<TenantHookScripts>,
) -> Result<Json<TenantHookScripts>, AppError> {
    let updated = admin.update_hooks(&auth.context(), hooks).await?;
    Ok(Json(updated))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantSummaryDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    pub enabled: bool,
    #[schema(value_type = Object)]
    pub settings: TenantSettings,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertTenantRequest {
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[schema(value_type = Option<Object>)]
    pub settings: Option<TenantSettings>,
    #[schema(value_type = Option<Object>)]
    pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
}

const fn default_true() -> bool {
    true
}

/// Lists all tenants.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/tenants",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Tenants list", body = [TenantSummaryDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_tenants(
    State(admin): State<AdminService>,
    _auth: Authorized<GlobalAdmin>,
) -> Result<Json<Vec<TenantSummaryDto>>, AppError> {
    let tenants = admin.list_tenants().await?;
    Ok(Json(
        tenants
            .into_iter()
            .map(|t| TenantSummaryDto {
                id: t.id.as_uuid(),
                slug: t.slug.as_str().to_owned(),
                display_name: t.display_name,
                issuer: t.issuer.as_str().to_owned(),
                enabled: t.enabled,
                settings: t.settings.redacted_for_api(),
            })
            .collect(),
    ))
}

/// Creates or updates a tenant (preserving existing settings when `settings` is omitted).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/tenants",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertTenantRequest,
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 201, description = "Tenant saved", body = TenantSummaryDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_tenant(
    State(admin): State<AdminService>,
    auth: Authorized<GlobalAdmin>,
    Json(body): Json<UpsertTenantRequest>,
) -> Result<(StatusCode, Json<TenantSummaryDto>), AppError> {
    let slug = TenantSlug::parse(body.slug)?;
    let issuer = IssuerUrl::parse(body.issuer)?;
    let t = admin
        .upsert_tenant(
            &auth.context(),
            slug,
            body.display_name,
            issuer,
            body.enabled,
            body.settings,
            body.attributes,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(TenantSummaryDto {
            id: t.id.as_uuid(),
            slug: t.slug.as_str().to_owned(),
            display_name: t.display_name,
            issuer: t.issuer.as_str().to_owned(),
            enabled: t.enabled,
            settings: t.settings.redacted_for_api(),
        }),
    ))
}

/// Gets the active tenant's metadata and settings.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/tenant/settings",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant settings", body = TenantSummaryDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_tenant_settings(
    auth: Authorized<TenantAdmin>,
) -> Result<Json<TenantSummaryDto>, AppError> {
    let tenant = auth.tenant;
    Ok(Json(TenantSummaryDto {
        id: tenant.id.as_uuid(),
        slug: tenant.slug.as_str().to_owned(),
        display_name: tenant.display_name,
        issuer: tenant.issuer.as_str().to_owned(),
        enabled: tenant.enabled,
        settings: tenant.settings.redacted_for_api(),
    }))
}

/// Updates the active tenant's policy, scopes, CIMD, attributes, and external API settings.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/tenant/settings",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = Object,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Updated tenant settings", body = Object),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_tenant_settings(
    State(admin): State<AdminService>,
    auth: Authorized<TenantAdmin>,
    Json(settings): Json<TenantSettings>,
) -> Result<Json<TenantSettings>, AppError> {
    if !(1..=1_000).contains(&settings.rbac.max_roles_per_token) {
        return Err(DomainError::Validation(
            "rbac.max_roles_per_token must be between 1 and 1000".into(),
        )
        .into());
    }
    if !(1..=2_000).contains(&settings.rbac.max_permissions_per_token) {
        return Err(DomainError::Validation(
            "rbac.max_permissions_per_token must be between 1 and 2000".into(),
        )
        .into());
    }
    let updated = admin
        .update_tenant_settings(&auth.context(), settings)
        .await?;
    Ok(Json(updated.redacted_for_api()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertGlobalScopeRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EffectiveScopesDto {
    #[schema(value_type = Vec<Object>)]
    pub global: Vec<rciam_domain::models::tenant::ScopeDefinition>,
    #[schema(value_type = Vec<Object>)]
    pub tenant: Vec<rciam_domain::models::tenant::ScopeDefinition>,
    #[schema(value_type = Vec<Object>)]
    pub effective: Vec<rciam_domain::models::tenant::ScopeDefinition>,
}

/// Lists global, tenant-specific, and merged effective scopes for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/scopes",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Effective scopes", body = EffectiveScopesDto),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_effective_scopes(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<EffectiveScopesDto>, AppError> {
    let global = admin.list_global_scopes().await?;
    let tenant = auth.tenant;
    let effective = tenant.settings.effective_scopes(&global);
    Ok(Json(EffectiveScopesDto {
        global,
        tenant: tenant.settings.supported_scopes,
        effective,
    }))
}

/// Lists all global scopes (standard OpenID + global custom scopes).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/scopes/global",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Global scopes", body = Vec<Object>),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_global_scopes(
    State(admin): State<AdminService>,
    _auth: Authorized<GlobalAdmin>,
) -> Result<Json<Vec<rciam_domain::models::tenant::ScopeDefinition>>, AppError> {
    let scopes = admin.list_global_scopes().await?;
    Ok(Json(scopes))
}

/// Creates or updates a global custom scope available to all tenants.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/scopes/global",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertGlobalScopeRequest,
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 201, description = "Global scope saved", body = Object),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_global_scope(
    State(admin): State<AdminService>,
    auth: Authorized<GlobalAdmin>,
    Json(body): Json<UpsertGlobalScopeRequest>,
) -> Result<
    (
        StatusCode,
        Json<rciam_domain::models::tenant::ScopeDefinition>,
    ),
    AppError,
> {
    let scope = admin
        .upsert_global_scope(&auth.context(), body.name, body.description)
        .await?;
    Ok((StatusCode::CREATED, Json(scope)))
}

/// Deletes a non-standard global custom scope.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/scopes/global/{name}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("name" = String, Path, description = "Global scope name")
    ),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 204, description = "Global custom scope deleted"),
        (status = 400, description = "Cannot delete standard OpenID scope or not found", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_global_scope(
    State(admin): State<AdminService>,
    PathParams(params): PathParams,
    auth: Authorized<GlobalAdmin>,
) -> Result<StatusCode, AppError> {
    let name = params
        .get("name")
        .ok_or_else(|| DomainError::Validation("missing scope name".into()))?;
    let deleted = admin.delete_global_scope(&auth.context(), name).await?;
    if !deleted {
        return Err(
            DomainError::NotFound(format!("global custom scope '{name}' not found")).into(),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct ConfigImportQuery {
    pub overwrite: Option<bool>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConfigExportQuery {
    pub format: Option<String>,
    pub tenant: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BootstrapImportSummaryDto {
    pub global_scopes: usize,
    pub global_token_contracts: usize,
    pub tenants: usize,
    pub token_contracts: usize,
    pub groups: usize,
    pub clients: usize,
    pub users: usize,
    pub identity_providers: usize,
}

/// Global platform settings returned by `GET` and `PUT /t/{tenant_slug}/admin/settings`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GlobalSettingsDto {
    /// Persisted database value (may be overridden by `config_server_base_url`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_base_url: Option<String>,
    /// Static override provided via config file or `RCIAM_SERVER__BASE_URL`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_server_base_url: Option<String>,
    /// Active server base URL applied to tenant issuers, discovery metadata, and callbacks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_server_base_url: Option<String>,
    /// Source of the active value: `config`, `database`, or `unset`.
    pub source: String,
}

/// Request body for `PUT /t/{tenant_slug}/admin/settings`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateGlobalSettingsRequest {
    /// Externally reachable server base URL (`scheme://host[:port]`, no path).
    /// Pass `null` or `""` to clear the persisted database override.
    pub server_base_url: Option<String>,
}

/// Returns instance-wide platform settings (including the effective server base URL).
///
/// Requires `rciam:admin:global`.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/settings",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Global platform settings", body = GlobalSettingsDto),
        (status = 403, description = "Forbidden (requires rciam:admin:global)", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_global_settings(
    State(admin): State<AdminService>,
    _auth: Authorized<GlobalAdmin>,
) -> Result<Json<GlobalSettingsDto>, AppError> {
    let view = admin.get_global_settings().await?;
    Ok(Json(GlobalSettingsDto {
        server_base_url: view.server_base_url,
        config_server_base_url: view.config_server_base_url,
        effective_server_base_url: view.effective_server_base_url,
        source: view.source,
    }))
}

/// Updates or clears the persisted global `server_base_url` setting.
///
/// If `RCIAM_SERVER__BASE_URL` is configured statically on the server, the static
/// override continues to take precedence until removed.
///
/// Requires `rciam:admin:global`.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/settings",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpdateGlobalSettingsRequest,
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Updated global platform settings", body = GlobalSettingsDto),
        (status = 400, description = "Invalid server_base_url", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden (requires rciam:admin:global)", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_global_settings(
    State(admin): State<AdminService>,
    auth: Authorized<GlobalAdmin>,
    Json(body): Json<UpdateGlobalSettingsRequest>,
) -> Result<Json<GlobalSettingsDto>, AppError> {
    let view = admin
        .update_global_settings(&auth.principal.subject, body.server_base_url)
        .await?;
    Ok(Json(GlobalSettingsDto {
        server_base_url: view.server_base_url,
        config_server_base_url: view.config_server_base_url,
        effective_server_base_url: view.effective_server_base_url,
        source: view.source,
    }))
}

/// Bulk-imports platform configuration (global scopes, tenants, settings, groups, clients,
/// users, and identity providers) from a JSON or YAML manifest.
///
/// Requires `rciam:admin:global`.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/config/import",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("overwrite" = Option<bool>, Query, description = "Override manifest.overwrite flag"),
        ("format" = Option<String>, Query, description = "Payload format: json or yaml")
    ),
    request_body(content = String, description = "JSON or YAML bootstrap manifest"),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Bulk import summary", body = BootstrapImportSummaryDto),
        (status = 400, description = "Invalid manifest payload", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden (requires rciam:admin:global)", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn import_config(
    State(admin): State<AdminService>,
    auth: Authorized<GlobalAdmin>,
    Query(query): Query<ConfigImportQuery>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<BootstrapImportSummaryDto>, AppError> {
    let format = detect_import_format(
        query.format.as_deref(),
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        &body,
    )?;

    let manifest: BootstrapManifest = match format {
        ConfigFormat::Json => serde_json::from_str(&body)
            .map_err(|e| DomainError::Validation(format!("invalid JSON manifest: {e}")))?,
        ConfigFormat::Yaml => serde_yaml::from_str(&body)
            .map_err(|e| DomainError::Validation(format!("invalid YAML manifest: {e}")))?,
    };

    let summary = admin
        .import_manifest_as(&auth.context(), manifest, query.overwrite)
        .await?;
    Ok(Json(BootstrapImportSummaryDto {
        global_scopes: summary.global_scopes,
        global_token_contracts: summary.global_token_contracts,
        tenants: summary.tenants,
        token_contracts: summary.token_contracts,
        groups: summary.groups,
        clients: summary.clients,
        users: summary.users,
        identity_providers: summary.identity_providers,
    }))
}

/// Bulk-exports platform configuration (or a single tenant via `?tenant=<slug>`)
/// as a JSON or YAML manifest. Secrets and password hashes are omitted.
///
/// Requires `rciam:admin:global`.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/config/export",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("format" = Option<String>, Query, description = "Output format: json (default) or yaml"),
        ("tenant" = Option<String>, Query, description = "Optional tenant slug filter")
    ),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Exported JSON or YAML manifest", body = String),
        (status = 403, description = "Forbidden (requires rciam:admin:global)", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Tenant not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn export_config(
    State(admin): State<AdminService>,
    _auth: Authorized<GlobalAdmin>,
    Query(query): Query<ConfigExportQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let tenant_filter = query
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| TenantSlug::parse(s.to_owned()))
        .transpose()?;

    let manifest = admin.export_manifest(tenant_filter.as_ref()).await?;
    let format = detect_export_format(
        query.format.as_deref(),
        headers.get(ACCEPT).and_then(|v| v.to_str().ok()),
    )?;

    match format {
        ConfigFormat::Json => {
            let payload = serde_json::to_string_pretty(&manifest)
                .map_err(|e| DomainError::Internal(format!("serialize JSON manifest: {e}")))?;
            Ok((
                StatusCode::OK,
                [(CONTENT_TYPE, "application/json")],
                payload,
            )
                .into_response())
        }
        ConfigFormat::Yaml => {
            let payload = serde_yaml::to_string(&manifest)
                .map_err(|e| DomainError::Internal(format!("serialize YAML manifest: {e}")))?;
            Ok((
                StatusCode::OK,
                [(CONTENT_TYPE, "application/yaml")],
                payload,
            )
                .into_response())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFormat {
    Json,
    Yaml,
}

fn parse_format_name(raw: &str) -> Result<ConfigFormat, DomainError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(ConfigFormat::Json),
        "yaml" | "yml" => Ok(ConfigFormat::Yaml),
        other => Err(DomainError::Validation(format!(
            "unsupported format '{other}': expected 'json' or 'yaml'"
        ))),
    }
}

fn detect_import_format(
    query_format: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> Result<ConfigFormat, DomainError> {
    if let Some(f) = query_format {
        return parse_format_name(f);
    }
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("yaml") || lower.contains("yml") {
            return Ok(ConfigFormat::Yaml);
        }
        if lower.contains("json") {
            return Ok(ConfigFormat::Json);
        }
    }
    if body.trim_start().starts_with('{') {
        Ok(ConfigFormat::Json)
    } else {
        Ok(ConfigFormat::Yaml)
    }
}

fn detect_export_format(
    query_format: Option<&str>,
    accept: Option<&str>,
) -> Result<ConfigFormat, DomainError> {
    if let Some(f) = query_format {
        return parse_format_name(f);
    }
    if let Some(acc) = accept {
        let lower = acc.to_ascii_lowercase();
        if lower.contains("application/yaml")
            || lower.contains("text/yaml")
            || lower.contains("application/x-yaml")
        {
            return Ok(ConfigFormat::Yaml);
        }
    }
    Ok(ConfigFormat::Json)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TokenContractDto {
    pub id: String,
    pub scope: String,
    pub slug: String,
    pub display_name: String,
    pub extends: Option<String>,
    #[schema(value_type = Vec<Object>)]
    pub claims: Vec<ContractClaimRule>,
    pub version: i64,
}

impl From<TokenContract> for TokenContractDto {
    fn from(c: TokenContract) -> Self {
        Self {
            id: c.id.to_string(),
            scope: if c.tenant_id.is_some() {
                "tenant".into()
            } else {
                "global".into()
            },
            slug: c.slug,
            display_name: c.display_name,
            extends: c.extends.map(|r| r.to_string()),
            claims: c.claims,
            version: c.version,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertTokenContractRequest {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub claims: Vec<ContractClaimRule>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TestTokenContractRequest {
    #[serde(default)]
    pub global: bool,
    #[schema(value_type = Object)]
    pub context: AuthContext,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestTokenContractResponse {
    pub access_token_claims: serde_json::Map<String, serde_json::Value>,
    pub id_token_claims: serde_json::Map<String, serde_json::Value>,
}

/// Lists tenant-scoped token contracts.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/contracts",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant token contracts", body = [TokenContractDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_contracts(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<TokenContractDto>>, AppError> {
    let items = admin.list_contracts(Some(auth.tenant.id)).await?;
    Ok(Json(
        items.into_iter().map(TokenContractDto::from).collect(),
    ))
}

/// Lists global token contracts.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/global-contracts",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Global token contracts", body = [TokenContractDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_global_contracts(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<TokenContractDto>>, AppError> {
    let _ = auth;
    let items = admin.list_contracts(None).await?;
    Ok(Json(
        items.into_iter().map(TokenContractDto::from).collect(),
    ))
}

/// Creates or updates a tenant-scoped token contract (validating and type-checking CEL rules).
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/contracts/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Contract slug")
    ),
    request_body = UpsertTokenContractRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Saved token contract", body = TokenContractDto),
        (status = 400, description = "Validation or CEL type error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_contract(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertTokenContractRequest>,
) -> Result<Json<TokenContractDto>, AppError> {
    let ctx = auth.context();
    let slug = params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing contract slug".into()))?;
    let extends = body
        .extends
        .as_deref()
        .map(ContractRef::parse)
        .transpose()
        .map_err(DomainError::Validation)?;
    let now = Utc::now();
    let contract = TokenContract {
        id: Uuid::new_v4(),
        tenant_id: Some(ctx.tenant.id),
        slug,
        display_name: body.display_name,
        extends,
        claims: body.claims,
        version: 1,
        created_at: now,
        updated_at: now,
    };
    let saved = admin.upsert_contract(&ctx, contract).await?;
    Ok(Json(TokenContractDto::from(saved)))
}

/// Creates or updates a global token contract (requires `rciam:admin:global`).
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/global-contracts/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Global contract slug")
    ),
    request_body = UpsertTokenContractRequest,
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 200, description = "Saved global token contract", body = TokenContractDto),
        (status = 400, description = "Validation or CEL type error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_global_contract(
    auth: Authorized<GlobalAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertTokenContractRequest>,
) -> Result<Json<TokenContractDto>, AppError> {
    let slug = params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing contract slug".into()))?;
    let extends = body
        .extends
        .as_deref()
        .map(ContractRef::parse)
        .transpose()
        .map_err(DomainError::Validation)?;
    let now = Utc::now();
    let contract = TokenContract {
        id: Uuid::new_v4(),
        tenant_id: None,
        slug,
        display_name: body.display_name,
        extends,
        claims: body.claims,
        version: 1,
        created_at: now,
        updated_at: now,
    };
    let saved = admin.upsert_contract(&auth.context(), contract).await?;
    Ok(Json(TokenContractDto::from(saved)))
}

/// Deletes a global token contract (requires `rciam:admin:global`).
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/global-contracts/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Global contract slug")
    ),
    security(("bearer_auth" = ["rciam:admin:global"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_global_contract(
    auth: Authorized<GlobalAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<StatusCode, AppError> {
    let slug = params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing contract slug".into()))?;
    admin.delete_global_contract(&auth.context(), &slug).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a tenant-scoped token contract.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/contracts/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Contract slug")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_contract(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<StatusCode, AppError> {
    let ctx = auth.context();
    let slug = params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing contract slug".into()))?;
    admin
        .delete_contract(&ctx, Some(ctx.tenant.id), &slug)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Dry-run evaluates a global or tenant token contract against a sample `AuthContext`.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/contracts/{slug}/test",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Contract slug")
    ),
    request_body = TestTokenContractRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Evaluated claims", body = TestTokenContractResponse),
        (status = 400, description = "Evaluation error", body = crate::error::ErrorResponseBody),
        (status = 404, description = "Contract not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn test_contract(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
    Json(body): Json<TestTokenContractRequest>,
) -> Result<Json<TestTokenContractResponse>, AppError> {
    let slug = params
        .get("slug")
        .cloned()
        .ok_or_else(|| DomainError::Validation("missing contract slug".into()))?;
    let scope_tenant = if body.global {
        None
    } else {
        Some(auth.tenant.id)
    };
    let evaluated = admin
        .test_contract(scope_tenant, &slug, &body.context)
        .await?;
    Ok(Json(TestTokenContractResponse {
        access_token_claims: evaluated.access_token_claims,
        id_token_claims: evaluated.id_token_claims,
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ResourceDto {
    pub id: Uuid,
    pub identifier: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub allowed_scopes: String,
    pub token_ttl_secs: Option<u64>,
    pub token_contract: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<Resource> for ResourceDto {
    fn from(r: Resource) -> Self {
        Self {
            id: r.id,
            identifier: r.identifier.as_str().to_owned(),
            name: r.name,
            description: r.description,
            enabled: r.enabled,
            allowed_scopes: r.allowed_scopes.to_space_delimited(),
            token_ttl_secs: r.token_ttl_secs,
            token_contract: r.token_contract.map(|c| c.to_string()),
            created_at: r.created_at.to_rfc3339(),
            updated_at: r.updated_at.to_rfc3339(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertResourceRequest {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub identifier: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_scopes: String,
    #[serde(default)]
    pub token_ttl_secs: Option<u64>,
    #[serde(default)]
    pub token_contract: Option<String>,
}

/// Lists all tenant-level RFC 8707 Resource definitions.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/resources",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Tenant resources", body = [ResourceDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_resources(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<ResourceDto>>, AppError> {
    let items = admin.list_resources(&auth.context()).await?;
    Ok(Json(items.into_iter().map(ResourceDto::from).collect()))
}

/// Creates or updates a tenant-level RFC 8707 Resource definition.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/resources",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertResourceRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Resource saved", body = ResourceDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn upsert_resource(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertResourceRequest>,
) -> Result<(StatusCode, Json<ResourceDto>), AppError> {
    let identifier = ResourceIndicator::parse(body.identifier)?;
    let name = if body.name.trim().is_empty() {
        identifier.as_str().to_owned()
    } else {
        body.name.trim().to_owned()
    };
    let token_contract = match body.token_contract {
        Some(raw) if !raw.trim().is_empty() => {
            Some(ContractRef::parse(&raw).map_err(DomainError::Validation)?)
        }
        _ => None,
    };
    let now = Utc::now();
    let resource = Resource {
        id: body.id.unwrap_or_else(Uuid::new_v4),
        tenant_id: auth.tenant.id,
        identifier,
        name,
        description: body.description,
        enabled: body.enabled,
        allowed_scopes: ScopeSet::parse_space_delimited(&body.allowed_scopes)?,
        token_ttl_secs: body.token_ttl_secs,
        token_contract,
        created_at: now,
        updated_at: now,
    };
    let saved = admin.upsert_resource(&auth.context(), &resource).await?;
    Ok((StatusCode::CREATED, Json(ResourceDto::from(saved))))
}

/// Deletes a tenant-level RFC 8707 Resource definition by ID.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/resources/{id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("id" = Uuid, Path, description = "Resource ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_resource(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<StatusCode, AppError> {
    let raw_id = params
        .get("id")
        .ok_or_else(|| DomainError::Validation("missing resource id".into()))?;
    let id = Uuid::parse_str(raw_id)
        .map_err(|_| DomainError::Validation("invalid resource id".into()))?;
    admin.delete_resource(&auth.context(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionSummaryDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
    pub amr: Vec<String>,
    pub acr: Option<String>,
    pub upstream_idp_slug: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub idle_expires_at: Option<DateTime<Utc>>,
}

impl From<AdminSessionInfo> for SessionSummaryDto {
    fn from(info: AdminSessionInfo) -> Self {
        Self {
            id: info.session.id.as_uuid(),
            user_id: info
                .session
                .principal_id()
                .map_or_else(Uuid::nil, |u| u.as_uuid()),
            user_email: info.user_email,
            user_display_name: info.user_display_name,
            amr: info.session.amr,
            acr: info.session.acr,
            upstream_idp_slug: info.session.upstream_idp_slug,
            created_at: info.session.created_at,
            last_activity_at: info.session.last_activity_at,
            expires_at: info.session.expires_at,
            idle_expires_at: info.idle_expires_at,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ExtendSessionRequest {
    pub extend_by_secs: u64,
}

/// Lists active sessions for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/sessions",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Active sessions", body = [SessionSummaryDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_sessions(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<SessionSummaryDto>>, AppError> {
    let sessions = admin.list_active_sessions(&auth.tenant).await?;
    Ok(Json(sessions.into_iter().map(Into::into).collect()))
}

/// Revokes an active user session and its refresh token families.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/sessions/{session_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("session_id" = Uuid, Path, description = "Session ID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Session revoked"),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn revoke_session(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<StatusCode, AppError> {
    let raw_id = params
        .get("session_id")
        .ok_or_else(|| DomainError::Validation("missing session_id".into()))?;
    let uuid = Uuid::parse_str(raw_id)
        .map_err(|_| DomainError::Validation("invalid session_id".into()))?;
    admin
        .revoke_session(&auth.context(), SessionId::from_uuid(uuid))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Extends an active user session's expiration timestamp.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/sessions/{session_id}/extend",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("session_id" = Uuid, Path, description = "Session ID")
    ),
    request_body = ExtendSessionRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Session extended", body = SessionSummaryDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn extend_session(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
    Json(body): Json<ExtendSessionRequest>,
) -> Result<Json<SessionSummaryDto>, AppError> {
    let raw_id = params
        .get("session_id")
        .ok_or_else(|| DomainError::Validation("missing session_id".into()))?;
    let uuid = Uuid::parse_str(raw_id)
        .map_err(|_| DomainError::Validation("invalid session_id".into()))?;
    let updated = admin
        .extend_session(
            &auth.context(),
            SessionId::from_uuid(uuid),
            body.extend_by_secs,
        )
        .await?;
    Ok(Json(updated.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct OidcDiscoverRequest {
    pub issuer_url: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OidcDiscoveryMetadataDto {
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub frontchannel_logout_supported: bool,
    pub backchannel_logout_supported: bool,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    #[schema(value_type = Option<String>)]
    pub recommended_auth_method: Option<OidcClientAuthMethod>,
}

impl From<OidcDiscoveryMetadata> for OidcDiscoveryMetadataDto {
    fn from(meta: OidcDiscoveryMetadata) -> Self {
        Self {
            issuer: meta.issuer,
            authorization_endpoint: meta.authorization_endpoint,
            token_endpoint: meta.token_endpoint,
            jwks_uri: meta.jwks_uri,
            end_session_endpoint: meta.end_session_endpoint,
            frontchannel_logout_supported: meta.frontchannel_logout_supported,
            backchannel_logout_supported: meta.backchannel_logout_supported,
            scopes_supported: meta.scopes_supported,
            token_endpoint_auth_methods_supported: meta.token_endpoint_auth_methods_supported,
            recommended_auth_method: meta.recommended_auth_method,
        }
    }
}

/// Discovers upstream OIDC Identity Provider metadata from its issuer URL.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/idps/oidc/discover",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = OidcDiscoverRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Discovered OIDC metadata", body = OidcDiscoveryMetadataDto),
        (status = 400, description = "Discovery failed", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn discover_oidc_idp(
    _auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    Json(body): Json<OidcDiscoverRequest>,
) -> Result<Json<OidcDiscoveryMetadataDto>, AppError> {
    let meta = admin.discover_oidc_idp(&body.issuer_url).await?;
    Ok(Json(meta.into()))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdpDryRunSessionDto {
    pub dry_run_id: Uuid,
    pub idp_slug: String,
    #[schema(value_type = String)]
    pub protocol: FederationProtocol,
    #[schema(value_type = String)]
    pub status: FederationDryRunStatus,
    pub authorization_url: String,
    pub callback_or_acs_url: String,
    pub request_details: serde_json::Value,
    #[schema(value_type = Option<Object>)]
    pub result: Option<FederationDryRunResult>,
    pub expires_at: String,
    pub completed_at: Option<String>,
    pub created_at: String,
}

impl From<FederationDryRunSession> for IdpDryRunSessionDto {
    fn from(session: FederationDryRunSession) -> Self {
        Self {
            dry_run_id: session.id,
            idp_slug: session.idp_slug,
            protocol: session.protocol,
            status: session.status,
            authorization_url: session.authorization_url,
            callback_or_acs_url: session.callback_or_acs_url,
            request_details: session.request_details,
            result: session.result,
            expires_at: session.expires_at.to_rfc3339(),
            completed_at: session.completed_at.map(|t| t.to_rfc3339()),
            created_at: session.created_at.to_rfc3339(),
        }
    }
}

/// Initiates an interactive dry-run diagnostic session for an OIDC or SAML 2.0 Identity Provider.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/idps/{idp_slug}/dry-run",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("idp_slug" = String, Path, description = "Identity provider slug")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Dry-run session initiated", body = IdpDryRunSessionDto),
        (status = 400, description = "Identity provider not found or invalid configuration", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn start_idp_dry_run(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(fed): State<FederationService>,
) -> Result<Json<IdpDryRunSessionDto>, AppError> {
    let idp_slug = params
        .get("idp_slug")
        .ok_or_else(|| DomainError::Validation("missing idp_slug".into()))?;
    let session = fed.start_idp_dry_run(&auth.tenant, idp_slug).await?;
    Ok(Json(session.into()))
}

/// Retrieves the status and captured diagnostic report for an Identity Provider dry-run session.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/idps/{idp_slug}/dry-run/{dry_run_id}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("idp_slug" = String, Path, description = "Identity provider slug"),
        ("dry_run_id" = Uuid, Path, description = "Dry-run session UUID")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Dry-run session and diagnostic report", body = IdpDryRunSessionDto),
        (status = 400, description = "Dry-run session not found", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_idp_dry_run(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(fed): State<FederationService>,
) -> Result<Json<IdpDryRunSessionDto>, AppError> {
    let idp_slug = params
        .get("idp_slug")
        .ok_or_else(|| DomainError::Validation("missing idp_slug".into()))?;
    let raw_dry_run_id = params
        .get("dry_run_id")
        .ok_or_else(|| DomainError::Validation("missing dry_run_id".into()))?;
    let dry_run_id = Uuid::parse_str(raw_dry_run_id)
        .map_err(|_| DomainError::Validation("invalid dry_run_id UUID".into()))?;
    let session = fed
        .get_idp_dry_run(&auth.tenant, idp_slug, dry_run_id)
        .await?;
    Ok(Json(session.into()))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthFlowDto {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
    pub acr_value: Option<String>,
    #[schema(value_type = Object)]
    pub root: FlowNode,
    pub is_builtin: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<AuthFlow> for AuthFlowDto {
    fn from(flow: AuthFlow) -> Self {
        Self {
            id: flow.id,
            slug: flow.slug,
            display_name: flow.display_name,
            description: flow.description,
            acr_value: flow.acr_value,
            root: flow.root,
            is_builtin: flow.is_builtin,
            enabled: flow.enabled,
            created_at: flow.created_at,
            updated_at: flow.updated_at,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertAuthFlowRequest {
    #[serde(default)]
    pub slug: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub acr_value: Option<String>,
    #[schema(value_type = Object)]
    pub root: FlowNode,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Lists all authentication flows configured for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/auth-flows",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Configured authentication flows", body = [AuthFlowDto]),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_auth_flows(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<AuthFlowDto>>, AppError> {
    let custom = admin.list_auth_flows(auth.tenant.id).await?;
    let mut flows = rciam_application::list_builtin_flows(auth.tenant.id);
    for c in custom {
        if let Some(pos) = flows.iter().position(|f| f.slug == c.slug) {
            flows[pos] = c;
        } else {
            flows.push(c);
        }
    }
    Ok(Json(flows.into_iter().map(Into::into).collect()))
}

/// Creates a new custom authentication flow for the tenant.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/auth-flows",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = UpsertAuthFlowRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 201, description = "Authentication flow created", body = AuthFlowDto),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn create_auth_flow(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertAuthFlowRequest>,
) -> Result<(StatusCode, Json<AuthFlowDto>), AppError> {
    let slug = body
        .slug
        .ok_or_else(|| DomainError::Validation("auth flow slug is required".into()))?;
    let now = Utc::now();
    let flow = AuthFlow {
        id: Uuid::new_v4(),
        tenant_id: auth.tenant.id,
        slug,
        display_name: body.display_name,
        description: body.description,
        acr_value: body.acr_value,
        root: body.root,
        is_builtin: false,
        enabled: body.enabled,
        created_at: now,
        updated_at: now,
    };
    admin.create_auth_flow(&auth.context(), &flow).await?;
    Ok((StatusCode::CREATED, Json(flow.into())))
}

/// Fetches a single authentication flow by slug.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/auth-flows/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Authentication flow slug")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Authentication flow", body = AuthFlowDto),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_auth_flow(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<Json<AuthFlowDto>, AppError> {
    let slug = params
        .get("slug")
        .ok_or_else(|| DomainError::Validation("missing auth flow slug".into()))?;
    let flow = match admin.get_auth_flow_by_slug(auth.tenant.id, slug).await? {
        Some(f) => f,
        None => rciam_application::builtin_flow(auth.tenant.id, slug)
            .ok_or_else(|| DomainError::NotFound(format!("auth flow '{slug}' not found")))?,
    };
    Ok(Json(flow.into()))
}

/// Updates an existing authentication flow by slug.
#[utoipa::path(
    put,
    path = "/t/{tenant_slug}/admin/auth-flows/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Authentication flow slug")
    ),
    request_body = UpsertAuthFlowRequest,
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Authentication flow updated", body = AuthFlowDto),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn update_auth_flow(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
    Json(body): Json<UpsertAuthFlowRequest>,
) -> Result<Json<AuthFlowDto>, AppError> {
    let slug = params
        .get("slug")
        .ok_or_else(|| DomainError::Validation("missing auth flow slug".into()))?;
    let existing = admin
        .get_auth_flow_by_slug(auth.tenant.id, slug)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("auth flow '{slug}' not found")))?;
    let flow = AuthFlow {
        id: existing.id,
        tenant_id: auth.tenant.id,
        slug: body.slug.unwrap_or(existing.slug),
        display_name: body.display_name,
        description: body.description,
        acr_value: body.acr_value,
        root: body.root,
        is_builtin: existing.is_builtin,
        enabled: body.enabled,
        created_at: existing.created_at,
        updated_at: Utc::now(),
    };
    admin.update_auth_flow(&auth.context(), &flow).await?;
    Ok(Json(flow.into()))
}

/// Deletes a custom authentication flow by slug.
#[utoipa::path(
    delete,
    path = "/t/{tenant_slug}/admin/auth-flows/{slug}",
    tag = "admin",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("slug" = String, Path, description = "Authentication flow slug")
    ),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "Not found", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn delete_auth_flow(
    auth: Authorized<TenantAdmin>,
    PathParams(params): PathParams,
    State(admin): State<AdminService>,
) -> Result<StatusCode, AppError> {
    let slug = params
        .get("slug")
        .ok_or_else(|| DomainError::Validation("missing auth flow slug".into()))?;
    let existing = match admin.get_auth_flow_by_slug(auth.tenant.id, slug).await? {
        Some(f) => f,
        None => {
            if rciam_application::builtin_flow(auth.tenant.id, slug).is_some() {
                return Err(DomainError::Validation(
                    "cannot delete built-in authentication flow".into(),
                )
                .into());
            }
            return Err(DomainError::NotFound(format!("auth flow '{slug}' not found")).into());
        }
    };
    admin.delete_auth_flow(&auth.context(), existing.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Query parameters for `GET /admin/audit/events` and `GET /admin/audit/events/export`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AuditEventsQuery {
    pub target_user_id: Option<uuid::Uuid>,
    pub category: Option<String>,
    pub event_type: Option<String>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    pub before_seq: Option<i64>,
    pub limit: Option<u32>,
    /// Export format (`jsonl` or `csv`) for `/admin/audit/events/export`.
    pub format: Option<String>,
}

/// Persisted tamper-evident audit event record returned by the admin audit API.
#[derive(Debug, Serialize, ToSchema)]
pub struct StoredAuditEventDto {
    pub seq: i64,
    pub id: uuid::Uuid,
    pub tenant_id: Option<uuid::Uuid>,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub category: String,
    pub event_type: String,
    pub outcome: String,
    pub actor_type: Option<String>,
    pub actor_id: Option<String>,
    pub target_user_id: Option<uuid::Uuid>,
    pub method: Option<String>,
    pub authenticator_id: Option<uuid::Uuid>,
    pub reason: Option<String>,
    pub ip_hash: Option<String>,
    pub user_agent: Option<String>,
    pub correlation_id: Option<String>,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub event_hash: String,
}

impl From<rciam_domain::models::audit::StoredAuditEvent> for StoredAuditEventDto {
    fn from(e: rciam_domain::models::audit::StoredAuditEvent) -> Self {
        Self {
            seq: e.seq,
            id: e.id,
            tenant_id: e.tenant_id.map(|t| t.as_uuid()),
            occurred_at: e.occurred_at,
            category: e.category,
            event_type: e.event_type,
            outcome: e.outcome,
            actor_type: e.actor_type,
            actor_id: e.actor_id,
            target_user_id: e.target_user_id.map(|u| u.as_uuid()),
            method: e.method,
            authenticator_id: e.authenticator_id,
            reason: e.reason,
            ip_hash: e.ip_hash,
            user_agent: e.user_agent,
            correlation_id: e.correlation_id,
            details: e.details,
            prev_hash: e.prev_hash,
            event_hash: e.event_hash,
        }
    }
}

/// Result of verifying the tenant's SHA-256 hash chain in `audit_events`.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditChainVerificationDto {
    pub valid: bool,
    pub checked_count: u64,
    pub first_invalid_seq: Option<i64>,
    pub first_invalid_id: Option<uuid::Uuid>,
    pub detail: Option<String>,
}

fn to_audit_filter(q: &AuditEventsQuery) -> rciam_domain::models::audit::AuditQueryFilter {
    rciam_domain::models::audit::AuditQueryFilter {
        target_user_id: q.target_user_id.map(UserId::from_uuid),
        category: q.category.clone(),
        event_type: q.event_type.clone(),
        since: q.since,
        until: q.until,
        before_seq: q.before_seq,
        limit: q.limit.unwrap_or(100),
    }
}

/// Queries tamper-evident audit events scoped strictly to the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/audit/events",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        AuditEventsQuery
    ),
    responses(
        (status = 200, description = "Paginated tenant audit events", body = Vec<StoredAuditEventDto>),
        (status = 401, description = "Unauthorized", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_audit_events(
    auth: Authorized<TenantAdmin>,
    Query(query): Query<AuditEventsQuery>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<StoredAuditEventDto>>, AppError> {
    let filter = to_audit_filter(&query);
    let events = admin.query_audit_events(&auth.context(), &filter).await?;
    Ok(Json(
        events.into_iter().map(StoredAuditEventDto::from).collect(),
    ))
}

/// Exports tamper-evident audit events as JSONL (default) or CSV.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/audit/events/export",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        AuditEventsQuery
    ),
    responses(
        (status = 200, description = "Exported audit events (JSONL or CSV)", content_type = "application/x-ndjson"),
        (status = 401, description = "Unauthorized", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn export_audit_events(
    auth: Authorized<TenantAdmin>,
    Query(query): Query<AuditEventsQuery>,
    State(admin): State<AdminService>,
) -> Result<axum::response::Response, AppError> {
    use axum::http::header;
    use axum::response::IntoResponse;

    let filter = to_audit_filter(&query);
    let events: Vec<StoredAuditEventDto> = admin
        .query_audit_events(&auth.context(), &filter)
        .await?
        .into_iter()
        .map(StoredAuditEventDto::from)
        .collect();

    let format = query.format.as_deref().unwrap_or("jsonl");
    match format {
        "csv" => {
            let mut out = String::from(
                "seq,id,occurred_at,category,event_type,outcome,actor_type,actor_id,target_user_id,method,authenticator_id,reason,prev_hash,event_hash\n",
            );
            for e in events {
                let row = [
                    e.seq.to_string(),
                    e.id.to_string(),
                    e.occurred_at.to_rfc3339(),
                    e.category,
                    e.event_type,
                    e.outcome,
                    e.actor_type.unwrap_or_default(),
                    e.actor_id.unwrap_or_default(),
                    e.target_user_id.map(|u| u.to_string()).unwrap_or_default(),
                    e.method.unwrap_or_default(),
                    e.authenticator_id
                        .map(|u| u.to_string())
                        .unwrap_or_default(),
                    e.reason.unwrap_or_default(),
                    e.prev_hash,
                    e.event_hash,
                ];
                let escaped: Vec<String> = row
                    .into_iter()
                    .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
                    .collect();
                out.push_str(&escaped.join(","));
                out.push('\n');
            }
            Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], out).into_response())
        }
        "jsonl" => {
            let mut out = String::new();
            for e in events {
                let line = serde_json::to_string(&e).map_err(|err| {
                    DomainError::Internal(format!("serialize audit event: {err}"))
                })?;
                out.push_str(&line);
                out.push('\n');
            }
            Ok((
                [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
                out,
            )
                .into_response())
        }
        other => Err(DomainError::Validation(format!(
            "unsupported audit export format '{other}'; expected 'jsonl' or 'csv'"
        ))
        .into()),
    }
}

/// Verifies the SHA-256 hash chain integrity of persisted audit events for the tenant.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/audit/verify-chain",
    tag = "admin",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "Audit hash chain verification result", body = AuditChainVerificationDto),
        (status = 401, description = "Unauthorized", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Forbidden", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn verify_audit_chain(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<AuditChainVerificationDto>, AppError> {
    let result = admin.verify_audit_chain(&auth.context()).await?;
    Ok(Json(AuditChainVerificationDto {
        valid: result.valid,
        checked_count: result.checked_count,
        first_invalid_seq: result.first_invalid_seq,
        first_invalid_id: result.first_invalid_id,
        detail: result.detail,
    }))
}

#[cfg(test)]
mod tests {
    use super::SetUserTagsRequest;

    #[test]
    fn user_tags_request_needs_only_tags() -> Result<(), serde_json::Error> {
        let request: SetUserTagsRequest =
            serde_json::from_str(r#"{"tags":{"department":["engineering"]}}"#)?;
        assert_eq!(
            request.tags.get("department"),
            Some(&vec!["engineering".to_owned()])
        );
        Ok(())
    }
}
