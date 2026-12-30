use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{
    AdminAuthenticatorService, AdminAuthenticatorSummary, BulkActionKind, BulkExecuteOutcome,
    BulkPreviewOutcome,
};
use rciam_domain::values::ids::UserId;
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::security::{Authorized, TenantAdmin};

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminAuthenticatorDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kind: String,
    pub name: String,
    pub status: String,
    pub synced: Option<bool>,
    pub device_bound: Option<bool>,
    pub sign_count: Option<i64>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub activated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub suspended_at: Option<chrono::DateTime<chrono::Utc>>,
    pub suspended_by: Option<String>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_by: Option<String>,
    pub status_reason: Option<String>,
}

impl From<AdminAuthenticatorSummary> for AdminAuthenticatorDto {
    fn from(s: AdminAuthenticatorSummary) -> Self {
        Self {
            id: s.id,
            user_id: s.user_id.as_uuid(),
            kind: s.kind.as_str().to_owned(),
            name: s.name,
            status: s.status.as_str().to_owned(),
            synced: s.synced,
            device_bound: s.device_bound,
            sign_count: s.sign_count,
            created_at: s.created_at,
            activated_at: s.activated_at,
            last_used_at: s.last_used_at,
            suspended_at: s.suspended_at,
            suspended_by: s.suspended_by,
            revoked_at: s.revoked_at,
            revoked_by: s.revoked_by,
            status_reason: s.status_reason,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminRenameRequest {
    pub name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminReasonRequest {
    pub reason: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminRevokeRequest {
    pub reason: String,
    pub confirm: bool,
    #[serde(default)]
    pub revoke_sessions: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminRevokeResponse {
    pub revoked_count: u32,
    pub sessions_revoked: bool,
    pub entered_recovery_state: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminEmailChangeRequest {
    pub new_email: String,
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrollmentInvitationResponse {
    pub invitation_id: Uuid,
    pub channel: String,
    pub expires_in_minutes: u32,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkPreviewRequest {
    pub user_ids: Vec<Uuid>,
    pub action: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkPreviewResponse {
    pub action: String,
    pub requested_count: usize,
    pub eligible_user_ids: Vec<Uuid>,
    pub skipped_not_found: Vec<Uuid>,
    pub skipped_privilege: Vec<Uuid>,
}

impl From<BulkPreviewOutcome> for BulkPreviewResponse {
    fn from(o: BulkPreviewOutcome) -> Self {
        Self {
            action: match o.action {
                BulkActionKind::RevokeAll => "revoke_all".into(),
                BulkActionKind::RequireReenrollment => "require_reenrollment".into(),
            },
            requested_count: o.requested_count,
            eligible_user_ids: o
                .eligible_user_ids
                .into_iter()
                .map(|u| u.as_uuid())
                .collect(),
            skipped_not_found: o
                .skipped_not_found
                .into_iter()
                .map(|u| u.as_uuid())
                .collect(),
            skipped_privilege: o
                .skipped_privilege
                .into_iter()
                .map(|u| u.as_uuid())
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkExecuteRequest {
    pub user_ids: Vec<Uuid>,
    pub action: String,
    pub reason: String,
    pub confirm: bool,
    #[serde(default)]
    pub revoke_sessions: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkExecuteItemDto {
    pub user_id: Uuid,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BulkExecuteResponse {
    pub action: String,
    pub succeeded: usize,
    pub failed: usize,
    pub results: Vec<BulkExecuteItemDto>,
}

impl From<BulkExecuteOutcome> for BulkExecuteResponse {
    fn from(o: BulkExecuteOutcome) -> Self {
        Self {
            action: match o.action {
                BulkActionKind::RevokeAll => "revoke_all".into(),
                BulkActionKind::RequireReenrollment => "require_reenrollment".into(),
            },
            succeeded: o.succeeded,
            failed: o.failed,
            results: o
                .results
                .into_iter()
                .map(|r| BulkExecuteItemDto {
                    user_id: r.user_id.as_uuid(),
                    ok: r.ok,
                    error: r.error,
                })
                .collect(),
        }
    }
}

fn parse_bulk_action(raw: &str) -> Result<BulkActionKind, AppError> {
    match raw.trim() {
        "revoke_all" => Ok(BulkActionKind::RevokeAll),
        "require_reenrollment" => Ok(BulkActionKind::RequireReenrollment),
        other => Err(AppError(rciam_domain::error::DomainError::Validation(
            format!(
                "unsupported bulk action '{other}'; expected revoke_all or require_reenrollment"
            ),
        ))),
    }
}

#[derive(Deserialize)]
pub struct UserIdPath {
    user_id: Uuid,
}

#[derive(Deserialize)]
pub struct UserAuthIdPath {
    user_id: Uuid,
    id: Uuid,
}

/// Lists metadata-only authenticators for a user (never secrets, seeds, or raw key material).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    responses(
        (status = 200, description = "User authenticators (metadata only)", body = Vec<AdminAuthenticatorDto>),
        (status = 404, description = "User not found in tenant", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn list_user_authenticators(
    auth: Authorized<TenantAdmin>,
    Path(UserIdPath { user_id }): Path<UserIdPath>,
    State(svc): State<AdminAuthenticatorService>,
) -> Result<Json<Vec<AdminAuthenticatorDto>>, AppError> {
    let list = svc
        .list_user_authenticators(&auth.context(), UserId::from_uuid(user_id))
        .await?;
    Ok(Json(
        list.into_iter().map(AdminAuthenticatorDto::from).collect(),
    ))
}

/// Renames a user's authenticator (requires phishing-resistant step-up, audited).
#[utoipa::path(
    patch,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminRenameRequest,
    responses(
        (status = 200, description = "Authenticator renamed", body = AdminAuthenticatorDto)
    )
)]
pub async fn rename_user_authenticator(
    auth: Authorized<TenantAdmin>,
    Path(UserAuthIdPath { user_id, id }): Path<UserAuthIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminRenameRequest>,
) -> Result<Json<AdminAuthenticatorDto>, AppError> {
    let updated = svc
        .rename_authenticator(&auth.context(), UserId::from_uuid(user_id), id, &body.name)
        .await?;
    Ok(Json(AdminAuthenticatorDto::from(updated)))
}

/// Suspends an active authenticator (reason required, mandatory user notice).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/suspend",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminReasonRequest,
    responses((status = 204, description = "Authenticator suspended"))
)]
pub async fn suspend_user_authenticator(
    auth: Authorized<TenantAdmin>,
    Path(UserAuthIdPath { user_id, id }): Path<UserAuthIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminReasonRequest>,
) -> Result<StatusCode, AppError> {
    svc.suspend_authenticator(
        &auth.context(),
        UserId::from_uuid(user_id),
        id,
        &body.reason,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reactivates a suspended authenticator (revoked devices cannot be reactivated).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/reactivate",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminReasonRequest,
    responses((status = 204, description = "Authenticator reactivated"))
)]
pub async fn reactivate_user_authenticator(
    auth: Authorized<TenantAdmin>,
    Path(UserAuthIdPath { user_id, id }): Path<UserAuthIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminReasonRequest>,
) -> Result<StatusCode, AppError> {
    svc.reactivate_authenticator(
        &auth.context(),
        UserId::from_uuid(user_id),
        id,
        &body.reason,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes a single authenticator (reason + confirm required; last factor enters recovery state).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/{id}/revoke",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminRevokeRequest,
    responses((status = 200, description = "Authenticator revoked", body = AdminRevokeResponse))
)]
pub async fn revoke_user_authenticator(
    auth: Authorized<TenantAdmin>,
    Path(UserAuthIdPath { user_id, id }): Path<UserAuthIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminRevokeRequest>,
) -> Result<Json<AdminRevokeResponse>, AppError> {
    let out = svc
        .revoke_authenticator(
            &auth.context(),
            UserId::from_uuid(user_id),
            id,
            &body.reason,
            body.confirm,
            body.revoke_sessions,
        )
        .await?;
    Ok(Json(AdminRevokeResponse {
        revoked_count: out.revoked_count,
        sessions_revoked: out.sessions_revoked,
        entered_recovery_state: out.entered_recovery_state,
    }))
}

/// Revokes all authenticators for a user and places the account into recovery state.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/revoke-all",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminRevokeRequest,
    responses((status = 200, description = "All authenticators revoked", body = AdminRevokeResponse))
)]
pub async fn revoke_all_user_authenticators(
    auth: Authorized<TenantAdmin>,
    Path(UserIdPath { user_id }): Path<UserIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminRevokeRequest>,
) -> Result<Json<AdminRevokeResponse>, AppError> {
    let out = svc
        .revoke_all_authenticators(
            &auth.context(),
            UserId::from_uuid(user_id),
            &body.reason,
            body.confirm,
            body.revoke_sessions,
        )
        .await?;
    Ok(Json(AdminRevokeResponse {
        revoked_count: out.revoked_count,
        sessions_revoked: out.sessions_revoked,
        entered_recovery_state: out.entered_recovery_state,
    }))
}

/// Requires a user to re-enroll a strong authenticator before their next full session.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/authenticators/require-reenrollment",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminReasonRequest,
    responses((status = 204, description = "Re-enrollment required"))
)]
pub async fn require_user_reenrollment(
    auth: Authorized<TenantAdmin>,
    Path(UserIdPath { user_id }): Path<UserIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminReasonRequest>,
) -> Result<StatusCode, AppError> {
    svc.require_reenrollment(&auth.context(), UserId::from_uuid(user_id), &body.reason)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Initiates a verified Email OTP address change for a user (verifies new address, notifies old).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/email-otp/change",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminEmailChangeRequest,
    responses((status = 202, description = "Verification code sent to new address"))
)]
pub async fn admin_change_email_otp(
    auth: Authorized<TenantAdmin>,
    Path(UserIdPath { user_id }): Path<UserIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminEmailChangeRequest>,
) -> Result<StatusCode, AppError> {
    let new_email = EmailAddress::parse(body.new_email)?;
    svc.initiate_email_otp_change(
        &auth.context(),
        UserId::from_uuid(user_id),
        &new_email,
        &body.reason,
    )
    .await?;
    Ok(StatusCode::ACCEPTED)
}

/// Issues a single-use, short-lived enrollment invitation sent to a verified channel.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/users/{user_id}/enrollment-invitations",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = AdminReasonRequest,
    responses((status = 201, description = "Enrollment invitation issued", body = EnrollmentInvitationResponse))
)]
pub async fn issue_enrollment_invitation(
    auth: Authorized<TenantAdmin>,
    Path(UserIdPath { user_id }): Path<UserIdPath>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<AdminReasonRequest>,
) -> Result<(StatusCode, Json<EnrollmentInvitationResponse>), AppError> {
    let inv_id = svc
        .issue_enrollment_invitation(&auth.context(), UserId::from_uuid(user_id), &body.reason)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentInvitationResponse {
            invitation_id: inv_id,
            channel: "email".into(),
            expires_in_minutes: 15,
        }),
    ))
}

/// Previews a size-limited (max 100) bulk admin authenticator action.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/authenticators/bulk/preview",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = BulkPreviewRequest,
    responses((status = 200, description = "Bulk action preview", body = BulkPreviewResponse))
)]
pub async fn bulk_preview(
    auth: Authorized<TenantAdmin>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<BulkPreviewRequest>,
) -> Result<Json<BulkPreviewResponse>, AppError> {
    let action = parse_bulk_action(&body.action)?;
    let ids: Vec<UserId> = body.user_ids.into_iter().map(UserId::from_uuid).collect();
    let preview = svc.bulk_preview(&auth.context(), &ids, action).await?;
    Ok(Json(BulkPreviewResponse::from(preview)))
}

/// Executes a size-limited (max 100) bulk admin authenticator action with per-user audit & notice.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/admin/authenticators/bulk/execute",
    tag = "admin",
    security(("bearer_auth" = ["rciam:admin"])),
    request_body = BulkExecuteRequest,
    responses((status = 200, description = "Bulk action execution report", body = BulkExecuteResponse))
)]
pub async fn bulk_execute(
    auth: Authorized<TenantAdmin>,
    State(svc): State<AdminAuthenticatorService>,
    Json(body): Json<BulkExecuteRequest>,
) -> Result<Json<BulkExecuteResponse>, AppError> {
    let action = parse_bulk_action(&body.action)?;
    let ids: Vec<UserId> = body.user_ids.into_iter().map(UserId::from_uuid).collect();
    let outcome = svc
        .bulk_execute(
            &auth.context(),
            &ids,
            action,
            &body.reason,
            body.confirm,
            body.revoke_sessions,
        )
        .await?;
    Ok(Json(BulkExecuteResponse::from(outcome)))
}
