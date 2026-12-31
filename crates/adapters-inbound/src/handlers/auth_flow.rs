use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::State;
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

use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::admin::PathParams;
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
    #[serde(default)]
    pub organization: Option<String>,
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
        #[serde(alias = "email")]
        identifier: String,
    },
    Password {
        #[serde(alias = "email")]
        identifier: String,
        password: String,
    },
    RecoveryCode {
        code: String,
    },
    Passkey {
        ceremony_id: Uuid,
        #[serde(default)]
        rp_id: String,
        #[serde(default)]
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
                organization: req.organization,
            },
        )
        .await?;

    Ok(outcome_to_response(&tenant, jar, outcome))
}

fn extract_flow_session_id(params: &HashMap<String, String>) -> Result<Uuid, DomainError> {
    let raw = params
        .get("flow_session_id")
        .ok_or_else(|| DomainError::Validation("missing flow_session_id path parameter".into()))?;
    Uuid::parse_str(raw).map_err(|_| DomainError::Validation("invalid flow_session_id UUID".into()))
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
    PathParams(params): PathParams,
) -> Result<impl IntoResponse, AppError> {
    let flow_session_id = extract_flow_session_id(&params)?;
    enrich_correlation(|c| c.flow_id = Some(flow_session_id));
    let outcome = engine.get_prompt(&tenant, flow_session_id).await?;
    Ok(outcome_to_response(&tenant, jar, outcome))
}

fn rp_params(
    issuer: &rciam_domain::values::web::IssuerUrl,
) -> Result<(String, String), DomainError> {
    let parsed = url::Url::parse(issuer.as_str())
        .map_err(|e| DomainError::Internal(format!("invalid issuer URL: {e}")))?;
    let rp_id = parsed
        .host_str()
        .ok_or_else(|| DomainError::Internal("issuer missing host".into()))?
        .to_owned();
    let origin = parsed.origin().ascii_serialization();
    Ok((rp_id, origin))
}

fn to_step_submission(
    tenant: &Tenant,
    dto: StepSubmissionDto,
) -> Result<StepSubmission, DomainError> {
    match dto {
        StepSubmissionDto::Identifier { identifier } => {
            Ok(StepSubmission::IdentifierLogin { identifier })
        }
        StepSubmissionDto::Password {
            identifier,
            password,
        } => Ok(StepSubmission::PasswordLogin {
            identifier,
            password: SecretString::from(password),
        }),
        StepSubmissionDto::RecoveryCode { code } => Ok(StepSubmission::RecoveryCode { code }),
        StepSubmissionDto::Passkey {
            ceremony_id,
            rp_id: _,
            rp_origin: _,
            response,
        } => {
            let (rp_id, rp_origin) = rp_params(&tenant.issuer)?;
            Ok(StepSubmission::Passkey {
                ceremony_id,
                rp_id,
                rp_origin,
                response,
            })
        }
        StepSubmissionDto::IdentityProvider {
            idp_slug,
            return_to,
        } => Ok(StepSubmission::IdentityProvider {
            idp_slug,
            return_to,
        }),
        StepSubmissionDto::Totp { code } => Ok(StepSubmission::Totp { code }),
        StepSubmissionDto::EmailOtp { code } => Ok(StepSubmission::EmailOtp { code }),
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
            Ok(StepSubmission::MfaEnrollment(sub))
        }
        StepSubmissionDto::CustomScript { inputs } => Ok(StepSubmission::CustomScript { inputs }),
    }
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
    PathParams(params): PathParams,
    Json(body): Json<FlowStepRequest>,
) -> Result<impl IntoResponse, AppError> {
    let flow_session_id = extract_flow_session_id(&params)?;
    enrich_correlation(|c| c.flow_id = Some(flow_session_id));
    let submission = to_step_submission(&tenant, body.submission)?;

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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::values::ids::TenantId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    fn test_tenant(issuer: &str) -> Tenant {
        let now = Utc::now();
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("acme").unwrap(),
            display_name: "Acme".into(),
            issuer: IssuerUrl::parse(issuer).unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn passkey_step_derives_rp_params_from_tenant_issuer_and_ignores_spoofed_client_values() {
        let tenant = test_tenant("https://auth.acme.example:8443/t/acme");
        let cid = Uuid::new_v4();
        let req: FlowStepRequest = serde_json::from_value(serde_json::json!({
            "kind": "passkey",
            "ceremony_id": cid,
            "rp_id": "evil.attacker.test",
            "rp_origin": "https://evil.attacker.test",
            "response": {"id": "cred-1"}
        }))
        .unwrap();

        let submission = to_step_submission(&tenant, req.submission).unwrap();
        assert!(matches!(
            &submission,
            StepSubmission::Passkey {
                ceremony_id,
                rp_id,
                rp_origin,
                ..
            } if *ceremony_id == cid
                && rp_id == "auth.acme.example"
                && rp_origin == "https://auth.acme.example:8443"
        ));
    }

    #[test]
    fn passkey_step_accepts_omitted_rp_fields_and_derives_from_tenant_issuer() {
        let tenant = test_tenant("http://localhost:8080/t/acme");
        let cid = Uuid::new_v4();
        let req: FlowStepRequest = serde_json::from_value(serde_json::json!({
            "kind": "passkey",
            "ceremony_id": cid,
            "response": {"id": "cred-2"}
        }))
        .unwrap();

        let submission = to_step_submission(&tenant, req.submission).unwrap();
        assert!(matches!(
            &submission,
            StepSubmission::Passkey {
                ceremony_id,
                rp_id,
                rp_origin,
                ..
            } if *ceremony_id == cid
                && rp_id == "localhost"
                && rp_origin == "http://localhost:8080"
        ));
    }
}
