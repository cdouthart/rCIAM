use std::collections::BTreeMap;

use axum::extract::{OriginalUri, Query, State};
use axum::http::header::{ACCEPT, AUTHORIZATION};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use minijinja::context;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::{
    AdminService, AuthService, AuthorizeInput, AuthorizeOutcome, DcrInput, DcrResult,
    DeviceAuthorizationService, DynamicClientRegistrationService, TokenRequestInput, TokenService,
};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::values::ids::{ClientId, SessionId};
use rciam_domain::values::oauth::{CodeVerifier, GrantType, PkceChallenge, ScopeSet};
use rciam_domain::values::web::RedirectUri;

use crate::dto::{DeviceAuthorizationResponseDto, TokenResponseDto};
use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::SESSION_COOKIE_NAME;
use crate::templates::TemplateEngine;

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub dpop_jkt: Option<String>,
    pub prompt: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

/// OAuth 2.0 / OIDC Authorization Endpoint (`GET /oauth/authorize`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/oauth/authorize",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 302, description = "Redirect to client redirect_uri with authorization code"),
        (status = 400, description = "Invalid request", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Unauthenticated or denied", body = crate::error::ErrorResponseBody)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn authorize(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    State(admin): State<AdminService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    headers: HeaderMap,
    OriginalUri(orig_uri): OriginalUri,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    if q.response_type != "code" {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "only response_type=code is supported".into(),
        }));
    }

    if let Some(method) = q.code_challenge_method.as_deref()
        && method != "S256"
    {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "only code_challenge_method=S256 is supported".into(),
        }));
    }

    let wants_html = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));

    if let Some(raw_prompt) = q.prompt.as_deref() {
        let prompts: Vec<&str> = raw_prompt.split_whitespace().collect();
        if prompts.contains(&"none") && prompts.len() > 1 {
            return Err(AppError(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "prompt=none cannot be combined with other prompt values".into(),
            }));
        }
        if prompts.contains(&"create") {
            if !tenant.settings.self_registration.enabled {
                return Err(AppError(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "self-registration is disabled for this tenant".into(),
                }));
            }
            let remaining_prompts: Vec<&str> =
                prompts.into_iter().filter(|p| *p != "create").collect();
            let mut qs = url::form_urlencoded::Serializer::new(String::new());
            if let Some(raw_qs) = orig_uri.query() {
                for (k, v) in url::form_urlencoded::parse(raw_qs.as_bytes()) {
                    if k == "prompt" {
                        if !remaining_prompts.is_empty() {
                            qs.append_pair("prompt", &remaining_prompts.join(" "));
                        }
                    } else {
                        qs.append_pair(&k, &v);
                    }
                }
            }
            let return_to = format!("{}?{}", orig_uri.path(), qs.finish());
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("return_to", &return_to)
                .finish();
            return Ok(
                Redirect::to(&format!("/t/{}/auth/register?{encoded}", tenant.slug))
                    .into_response(),
            );
        }
    }

    let login_redirect = || -> Redirect {
        let return_to = orig_uri
            .path_and_query()
            .map_or_else(|| orig_uri.path().to_owned(), |pq| pq.as_str().to_owned());
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", &return_to)
            .finish();
        Redirect::to(&format!("/t/{}/auth/login?{encoded}", tenant.slug))
    };

    let Some(sid_raw) = jar.get(SESSION_COOKIE_NAME).map(|c| c.value().to_owned()) else {
        if wants_html {
            return Ok(login_redirect().into_response());
        }
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "login session cookie missing".into(),
        }));
    };

    let Ok(sid_uuid) = Uuid::parse_str(&sid_raw) else {
        if wants_html {
            return Ok(login_redirect().into_response());
        }
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "invalid session cookie".into(),
        }));
    };

    let resources: Vec<String> = orig_uri
        .query()
        .map(|qs| {
            url::form_urlencoded::parse(qs.as_bytes())
                .filter(|(k, v)| k == "resource" && !v.trim().is_empty())
                .map(|(_, v)| v.into_owned())
                .collect()
        })
        .unwrap_or_default();
    let input = AuthorizeInput {
        client_id: ClientId::parse(q.client_id)?,
        redirect_uri: RedirectUri::parse(q.redirect_uri)?,
        scope: ScopeSet::parse_space_delimited(q.scope.as_deref().unwrap_or("openid"))?,
        state: q.state,
        nonce: q.nonce,
        code_challenge: q.code_challenge.map(PkceChallenge::parse).transpose()?,
        dpop_jkt: q.dpop_jkt,
        resources,
    };

    match auth
        .authorize(&tenant, SessionId::from_uuid(sid_uuid), input)
        .await
    {
        Ok(AuthorizeOutcome::Redirect(redirect_to)) => {
            Ok(Redirect::to(&redirect_to).into_response())
        }
        Ok(AuthorizeOutcome::ConsentRequired(prompt)) => {
            let global_scopes = admin.list_global_scopes().await?;
            let scope_items: Vec<serde_json::Value> = prompt
                .requested_scopes
                .iter()
                .map(|s| {
                    let desc = tenant
                        .settings
                        .supported_scopes
                        .iter()
                        .chain(global_scopes.iter())
                        .find(|def| def.name == s.as_str())
                        .map(|def| def.description.clone())
                        .unwrap_or_default();
                    serde_json::json!({
                        "name": s.as_str(),
                        "description": desc,
                    })
                })
                .collect();
            let html = templates.render(
                tenant.slug.as_str(),
                "consent.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    client_id => prompt.client_id.as_str(),
                    client_name => &prompt.client_name,
                    redirect_uri => prompt.redirect_uri.as_str(),
                    scope => prompt.requested_scopes.to_space_delimited(),
                    scopes => scope_items,
                    state => prompt.state,
                    nonce => prompt.nonce,
                    code_challenge => prompt.code_challenge.map(|c| c.as_str().to_owned()),
                    dpop_jkt => prompt.dpop_jkt,
                    resources_joined => prompt.resources.join(" "),
                },
            )?;
            Ok(Html(html).into_response())
        }
        Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            ref description,
        }) if wants_html && description == "authentication required" => {
            Ok(login_redirect().into_response())
        }
        Err(e) => Err(AppError(e)),
    }
}

#[derive(Debug, Deserialize)]
pub struct ConsentSubmitForm {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub dpop_jkt: Option<String>,
    pub resources: Option<String>,
    pub decision: String,
}

/// Interactive OAuth consent decision handler (`POST /oauth/consent`).
pub async fn consent_submit(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    jar: CookieJar,
    Form(form): Form<ConsentSubmitForm>,
) -> Result<Redirect, AppError> {
    let sid_raw = jar
        .get(SESSION_COOKIE_NAME)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "login session cookie missing".into(),
        })?;
    let sid_uuid = Uuid::parse_str(&sid_raw).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: "invalid session cookie".into(),
    })?;

    let approved = form.decision == "approve";
    let scope = ScopeSet::parse_space_delimited(form.scope.as_deref().unwrap_or("openid"))?;
    let scope_str = scope.to_space_delimited();
    let client_id = ClientId::parse(form.client_id)?;
    let resources: Vec<String> = form
        .resources
        .as_deref()
        .map(|r| r.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let input = AuthorizeInput {
        client_id: client_id.clone(),
        redirect_uri: RedirectUri::parse(form.redirect_uri)?,
        scope,
        state: form.state,
        nonce: form.nonce,
        code_challenge: form.code_challenge.map(PkceChallenge::parse).transpose()?,
        dpop_jkt: form.dpop_jkt,
        resources,
    };

    let (user_id, redirect_to) = auth
        .submit_consent(&tenant, SessionId::from_uuid(sid_uuid), input, approved)
        .await?;

    tracing::info!(
        tenant_slug = %tenant.slug.as_str(),
        user_id = %user_id,
        client_id = %client_id.as_str(),
        scopes = %scope_str,
        decision = if approved { "approved" } else { "denied" },
        "oauth authorization consent decision"
    );

    Ok(Redirect::to(&redirect_to))
}

/// RFC 6749 `/oauth/token` form parameters.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TokenFormRequest {
    pub grant_type: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub scope: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub assertion: Option<String>,
}

/// OAuth 2.0 Token Endpoint (`POST /oauth/token`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/token",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = TokenFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Token issued", body = TokenResponseDto),
        (status = 400, description = "OAuth error", body = crate::error::ErrorResponseBody),
        (status = 401, description = "Invalid client", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn token(
    TenantContext(tenant): TenantContext,
    State(tokens): State<TokenService>,
    headers: HeaderMap,
    Form(form): Form<TokenFormRequest>,
) -> Result<Response, AppError> {
    let grant_type: GrantType = serde_json::from_value(serde_json::Value::String(form.grant_type))
        .map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::UnsupportedGrantType,
            description: "unsupported grant_type".into(),
        })?;

    let (basic_id, basic_secret) = parse_basic_auth(&headers)?;

    let raw_client_id = basic_id.or(form.client_id);
    let client_id = raw_client_id.map(ClientId::parse).transpose()?;
    let client_secret = basic_secret.or(form.client_secret).map(SecretString::from);
    let scope = form
        .scope
        .as_deref()
        .map(ScopeSet::parse_space_delimited)
        .transpose()?;
    let dpop_proof = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let input = TokenRequestInput {
        grant_type,
        client_id,
        client_secret,
        client_assertion_type: form.client_assertion_type,
        client_assertion: form.client_assertion,
        scope,
        code: form.code,
        redirect_uri: form.redirect_uri.map(RedirectUri::parse).transpose()?,
        code_verifier: form.code_verifier.map(CodeVerifier::parse).transpose()?,
        refresh_token: form.refresh_token,
        device_code: form.device_code,
        subject_token: form.subject_token,
        subject_token_type: form.subject_token_type,
        actor_token: form.actor_token,
        actor_token_type: form.actor_token_type,
        audience: form.audience,
        resources: form
            .resource
            .map(|r| r.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default(),
        assertion: form.assertion,
        dpop_proof,
        http_method: Some("POST".into()),
        http_uri: Some(tenant.issuer.endpoint("/oauth/token")),
    };

    match tokens.exchange_token(tenant.clone(), input).await {
        Ok(response) => Ok(Json(TokenResponseDto::from(response)).into_response()),
        Err(DomainError::OAuth {
            code: OAuthErrorCode::UseDpopNonce,
            description,
        }) => {
            let nonce = tokens.dpop_nonce_for_tenant(&tenant);
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(crate::error::ErrorResponseBody {
                    error: OAuthErrorCode::UseDpopNonce.as_str().to_owned(),
                    error_description: Some(description),
                }),
            )
                .into_response();
            if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
                resp.headers_mut().insert("DPoP-Nonce", val);
            }
            Ok(resp)
        }
        Err(e) => Err(AppError(e)),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct DeviceAuthFormRequest {
    pub client_id: String,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

/// RFC 8628 Device Authorization Endpoint (`POST /oauth/device_authorization`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/device_authorization",
    tag = "oauth",
    params(("tenant_slug" = String, Path, description = "Tenant slug")),
    request_body(content = DeviceAuthFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Device authorization initiated", body = DeviceAuthorizationResponseDto),
        (status = 400, description = "OAuth error", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn device_authorization(
    TenantContext(tenant): TenantContext,
    State(device): State<DeviceAuthorizationService>,
    Form(form): Form<DeviceAuthFormRequest>,
) -> Result<Json<DeviceAuthorizationResponseDto>, AppError> {
    let client_id = ClientId::parse(form.client_id)?;
    let scope = form
        .scope
        .as_deref()
        .map(ScopeSet::parse_space_delimited)
        .transpose()?;
    let resources = form
        .resource
        .map(|r| r.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let res = device.start(&tenant, &client_id, scope, resources).await?;
    Ok(Json(res.into()))
}

#[derive(Debug, Deserialize)]
pub struct DevicePageQuery {
    pub user_code: Option<String>,
}

/// Device user-code verification screen (`GET /oauth/device`).
pub async fn device_page(
    TenantContext(tenant): TenantContext,
    State(device): State<DeviceAuthorizationService>,
    State(templates): State<TemplateEngine>,
    Query(q): Query<DevicePageQuery>,
) -> Result<Html<String>, AppError> {
    let user_code = q.user_code.unwrap_or_default();
    let scopes: Vec<String> = if user_code.trim().is_empty() {
        Vec::new()
    } else {
        device
            .lookup_pending_device_code(tenant.id, &user_code)
            .await?
            .map(|rec| rec.scope.iter().map(|s| s.as_str().to_owned()).collect())
            .unwrap_or_default()
    };
    let html = templates.render(
        tenant.slug.as_str(),
        "device.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            user_code => user_code,
            scopes => scopes,
        },
    )?;
    Ok(Html(html))
}

#[derive(Debug, Deserialize)]
pub struct DeviceVerifyForm {
    pub user_code: String,
    pub decision: Option<String>,
}

/// Device user-code approval handler (`POST /oauth/device`).
pub async fn device_verify(
    TenantContext(tenant): TenantContext,
    State(device): State<DeviceAuthorizationService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(form): Form<DeviceVerifyForm>,
) -> Result<Html<String>, AppError> {
    let sid_raw = jar
        .get(SESSION_COOKIE_NAME)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "active session required".into(),
        })?;
    let sid_uuid = Uuid::parse_str(&sid_raw).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::AccessDenied,
        description: "invalid session cookie".into(),
    })?;

    let approved = form.decision.as_deref() != Some("deny");
    let res = device
        .authorize_user_code(
            &tenant,
            SessionId::from_uuid(sid_uuid),
            &form.user_code,
            approved,
        )
        .await;

    let (message, error) = match res {
        Ok(outcome) => {
            tracing::info!(
                tenant_slug = %tenant.slug.as_str(),
                user_id = %outcome.user_id,
                client_id = %outcome.client_id.as_str(),
                scopes = %outcome.scope.to_space_delimited(),
                decision = if outcome.approved { "approved" } else { "denied" },
                "oauth device consent decision"
            );
            if outcome.approved {
                (
                    Some("Device authorized. You may close this window.".to_owned()),
                    None,
                )
            } else {
                (Some("Device authorization denied.".to_owned()), None)
            }
        }
        Err(e) => (None, Some(e.to_string())),
    };

    let html = templates.render(
        tenant.slug.as_str(),
        "device.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            message => message,
            error => error,
        },
    )?;
    Ok(Html(html))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RevokeFormRequest {
    pub token: String,
}

/// RFC 7009 Token Revocation Endpoint (`POST /oauth/revoke`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/revoke",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = RevokeFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Token revoked")
    )
)]
pub async fn revoke(
    TenantContext(tenant): TenantContext,
    State(tokens): State<TokenService>,
    Form(form): Form<RevokeFormRequest>,
) -> Result<StatusCode, AppError> {
    tokens.revoke_token(&tenant, &form.token).await?;
    Ok(StatusCode::OK)
}

/// OIDC UserInfo Endpoint (`GET /oauth/userinfo`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/oauth/userinfo",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    responses(
        (status = 200, description = "UserInfo claims"),
        (status = 403, description = "Invalid bearer token", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn userinfo(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, AppError> {
    let auth_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "missing Authorization header".into(),
        })?;
    let (scheme, token) = if let Some(t) = auth_header.strip_prefix("Bearer ") {
        ("Bearer", t.trim())
    } else if let Some(t) = auth_header.strip_prefix("DPoP ") {
        ("DPoP", t.trim())
    } else {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "missing Bearer or DPoP token".into(),
        }));
    };
    let dpop_proof = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let htu = tenant.issuer.endpoint("/oauth/userinfo");
    let claims = auth
        .userinfo_with_dpop(&tenant, scheme, token, dpop_proof, "GET", &htu)
        .await?;
    Ok(Json(claims))
}

fn parse_basic_auth(headers: &HeaderMap) -> Result<(Option<String>, Option<String>), DomainError> {
    let Some(header) = headers.get(AUTHORIZATION) else {
        return Ok((None, None));
    };
    let Ok(raw) = header.to_str() else {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "invalid Authorization header".into(),
        });
    };
    let Some(encoded) = raw.strip_prefix("Basic ") else {
        return Ok((None, None));
    };
    let decoded = STANDARD
        .decode(encoded.trim())
        .map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "invalid Basic auth base64".into(),
        })?;
    let creds = String::from_utf8(decoded).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::InvalidClient,
        description: "invalid Basic auth UTF-8".into(),
    })?;
    let Some((id, secret)) = creds.split_once(':') else {
        return Err(DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "malformed Basic auth credentials".into(),
        });
    };
    Ok((Some(id.to_owned()), Some(secret.to_owned())))
}

/// RFC 7591 Dynamic Client Registration request metadata.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DynamicClientRegistrationRequest {
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    pub scope: Option<String>,
    pub jwks: Option<serde_json::Value>,
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: Option<bool>,
    pub software_id: Option<String>,
    pub software_statement: Option<String>,
    #[serde(default)]
    pub resource: Vec<String>,
}

/// RFC 7591 Dynamic Client Registration response (`201 Created`).
#[derive(Debug, Serialize, ToSchema)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
}

impl From<DcrResult> for DynamicClientRegistrationResponse {
    fn from(res: DcrResult) -> Self {
        Self {
            client_id: res.client_id,
            client_secret: res.client_secret,
            client_id_issued_at: res.client_id_issued_at,
            client_secret_expires_at: res.client_secret_expires_at,
            client_name: res.client_name,
            redirect_uris: res.redirect_uris,
            token_endpoint_auth_method: res.token_endpoint_auth_method,
            grant_types: res.grant_types,
            response_types: res.response_types,
            scope: res.scope,
            jwks: res.jwks,
            jwks_uri: res.jwks_uri,
            dpop_bound_access_tokens: res.dpop_bound_access_tokens,
            software_id: res.software_id,
        }
    }
}

/// OAuth 2.0 Dynamic Client Registration Endpoint (`POST /oauth/register`, RFC 7591).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/register",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body = DynamicClientRegistrationRequest,
    responses(
        (status = 201, description = "Client registered", body = DynamicClientRegistrationResponse),
        (status = 400, description = "Invalid client metadata", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Registration disabled or unauthorized", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn register_client(
    TenantContext(tenant): TenantContext,
    State(dcr): State<DynamicClientRegistrationService>,
    headers: HeaderMap,
    Json(body): Json<DynamicClientRegistrationRequest>,
) -> Result<(StatusCode, Json<DynamicClientRegistrationResponse>), AppError> {
    let initial_access_token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(|t| t.trim().to_owned());

    let res = dcr
        .register(DcrInput {
            tenant_slug: tenant.slug,
            initial_access_token,
            client_name: body.client_name,
            redirect_uris: body.redirect_uris,
            token_endpoint_auth_method: body.token_endpoint_auth_method,
            grant_types: body.grant_types,
            response_types: body.response_types,
            scope: body.scope,
            jwks: body.jwks,
            jwks_uri: body.jwks_uri,
            dpop_bound_access_tokens: body.dpop_bound_access_tokens,
            software_id: body.software_id,
            software_statement: body.software_statement,
            resource: body.resource,
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(DynamicClientRegistrationResponse::from(res)),
    ))
}
