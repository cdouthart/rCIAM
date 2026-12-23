use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::audit::enrich_correlation;
use rciam_application::{
    AuthFlowEngine, FlowPrompt, FlowStepOutcome, MfaEnrollmentSubmission, StartFlowInput,
    StepSubmission,
};
use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::values::ids::ClientId;
use rciam_domain::values::web::EmailAddress;

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::{build_session_cookie, is_https_issuer};

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct StartFlowRequest {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub acr_values: Option<String>,
    #[serde(default)]
    pub required_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MfaEnrollmentActionDto {
    StartTotp,
    ConfirmTotp,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepSubmissionDto {
    Identifier {
        email: String,
    },
    Password {
        email: String,
        password: String,
    },
    Passkey {
        ceremony_id: Uuid,
        rp_id: String,
        rp_origin: String,
        response: serde_json::Value,
    },
    IdentityProvider {
        idp_slug: String,
        #[serde(default)]
        return_to: Option<String>,
    },
    Totp {
        code: String,
    },
    EmailOtp {
        #[serde(default)]
        code: Option<String>,
    },
    MfaEnrollment {
        action: MfaEnrollmentActionDto,
        #[serde(default)]
        code: Option<String>,
    },
    CustomScript {
        #[serde(default)]
        #[schema(value_type = Object)]
        inputs: serde_json::Map<String, serde_json::Value>,
    },
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct FlowStepRequest {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(flatten)]
    pub submission: StepSubmissionDto,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FlowOutcomeResponse {
    Prompt {
        #[schema(value_type = Object)]
        prompt: FlowPrompt,
    },
    Redirect {
        redirect_url: String,
    },
    Completed {
        session_id: Uuid,
        user_id: Uuid,
        amr: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        acr: Option<String>,
    },
}

fn outcome_to_response(
    tenant: &Tenant,
    jar: CookieJar,
    outcome: FlowStepOutcome,
) -> (CookieJar, (StatusCode, Json<FlowOutcomeResponse>)) {
    match outcome {
        FlowStepOutcome::Prompt(prompt) => (
            jar,
            (StatusCode::OK, Json(FlowOutcomeResponse::Prompt { prompt })),
        ),
        FlowStepOutcome::Redirect(redirect_url) => (
            jar,
            (
                StatusCode::OK,
                Json(FlowOutcomeResponse::Redirect { redirect_url }),
            ),
        ),
        FlowStepOutcome::Completed(session) => {
            let jar = jar.add(build_session_cookie(session.id, is_https_issuer(tenant)));
            (
                jar,
                (
                    StatusCode::OK,
                    Json(FlowOutcomeResponse::Completed {
                        session_id: session.id.as_uuid(),
                        user_id: session
                            .principal_id()
                            .map_or_else(Uuid::nil, |u| u.as_uuid()),
                        amr: session.amr,
                        acr: session.acr,
                    }),
                ),
            )
        }
    }
}

/// Starts a new stateful authentication flow session and returns the initial prompt.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/flow/start",
    tag = "auth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body = StartFlowRequest,
    responses(
        (status = 200, description = "Flow prompt, redirect, or completed session", body = FlowOutcomeResponse),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn start_flow(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    jar: CookieJar,
    body: Option<Json<StartFlowRequest>>,
) -> Result<impl IntoResponse, AppError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let client_id = req.client_id.map(ClientId::parse).transpose()?;
    if let Some(ref cid) = client_id {
        let cid = cid.clone();
        enrich_correlation(|c| c.client_id = Some(cid));
    }

    let outcome = engine
        .start_flow(
            &tenant,
            StartFlowInput {
                client_id,
                acr_values: req.acr_values,
                required_tags: req.required_tags,
                return_to: req.return_to,
            },
        )
        .await?;

    Ok(outcome_to_response(&tenant, jar, outcome))
}

/// Returns the current prompt for an active authentication flow session.
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/auth/flow/{flow_session_id}",
    tag = "auth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("flow_session_id" = Uuid, Path, description = "Flow session ID")
    ),
    responses(
        (status = 200, description = "Flow prompt, redirect, or completed session", body = FlowOutcomeResponse),
        (status = 401, description = "Invalid or expired flow session", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn get_flow_prompt(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    jar: CookieJar,
    Path((_tenant_slug, flow_session_id)): Path<(String, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    enrich_correlation(|c| c.flow_id = Some(flow_session_id));
    let outcome = engine.get_prompt(&tenant, flow_session_id).await?;
    Ok(outcome_to_response(&tenant, jar, outcome))
}

/// Submits user input for the current step of an authentication flow session.
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/auth/flow/{flow_session_id}/step",
    tag = "auth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("flow_session_id" = Uuid, Path, description = "Flow session ID")
    ),
    request_body = FlowStepRequest,
    responses(
        (status = 200, description = "Next flow prompt, redirect, or completed session", body = FlowOutcomeResponse),
        (status = 400, description = "Validation error", body = crate::error::ErrorResponseBody),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn submit_flow_step(
    TenantContext(tenant): TenantContext,
    State(engine): State<AuthFlowEngine>,
    jar: CookieJar,
    Path((_tenant_slug, flow_session_id)): Path<(String, Uuid)>,
    Json(body): Json<FlowStepRequest>,
) -> Result<impl IntoResponse, AppError> {
    enrich_correlation(|c| c.flow_id = Some(flow_session_id));
    let submission = match body.submission {
        StepSubmissionDto::Identifier { email } => StepSubmission::Identifier {
            email: EmailAddress::parse(email)?,
        },
        StepSubmissionDto::Password { email, password } => StepSubmission::Password {
            email: EmailAddress::parse(email)?,
            password: SecretString::from(password),
        },
        StepSubmissionDto::Passkey {
            ceremony_id,
            rp_id,
            rp_origin,
            response,
        } => StepSubmission::Passkey {
            ceremony_id,
            rp_id,
            rp_origin,
            response,
        },
        StepSubmissionDto::IdentityProvider {
            idp_slug,
            return_to,
        } => StepSubmission::IdentityProvider {
            idp_slug,
            return_to,
        },
        StepSubmissionDto::Totp { code } => StepSubmission::Totp { code },
        StepSubmissionDto::EmailOtp { code } => StepSubmission::EmailOtp { code },
        StepSubmissionDto::MfaEnrollment { action, code } => {
            let sub = match action {
                MfaEnrollmentActionDto::StartTotp => MfaEnrollmentSubmission::StartTotp,
                MfaEnrollmentActionDto::ConfirmTotp => {
                    let code = code.ok_or_else(|| {
                        DomainError::Validation("code is required for confirm_totp".into())
                    })?;
                    MfaEnrollmentSubmission::ConfirmTotp { code }
                }
            };
            StepSubmission::MfaEnrollment(sub)
        }
        StepSubmissionDto::CustomScript { inputs } => StepSubmission::CustomScript { inputs },
    };

    let outcome = engine
        .submit_step(
            &tenant,
            flow_session_id,
            body.node_id.as_deref(),
            submission,
        )
        .await?;

    Ok(outcome_to_response(&tenant, jar, outcome))
}
