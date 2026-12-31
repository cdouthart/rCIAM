use std::collections::BTreeMap;
use std::fmt;

use axum::body::Bytes;
use axum::extract::{OriginalUri, Query, State};
use axum::http::header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL, PRAGMA};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::CookieJar;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use minijinja::context;
use minijinja::value::Serde;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use rciam_application::audit::enrich_correlation;
use rciam_application::{
    AdminService, AuthService, AuthorizeInput, AuthorizeOutcome, DcrInput, DcrResult,
    DeviceAuthorizationService, DynamicClientRegistrationService, PushAuthRequestInput,
    TokenRequestInput, TokenService,
};
use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::values::ids::{ClientId, SessionId};
use rciam_domain::values::oauth::{CodeVerifier, GrantType, PkceChallenge, ScopeSet};
use rciam_domain::values::web::RedirectUri;

use crate::dto::{DeviceAuthorizationResponseDto, ParResponseDto, TokenResponseDto};
use crate::error::AppError;
use crate::extractors::TenantContext;
use crate::handlers::auth_ui::SESSION_COOKIE_NAME;
use crate::templates::TemplateEngine;

/// RFC 9126 Pushed Authorization Request (`POST /oauth/par`) form parameters.
#[derive(Deserialize, ToSchema)]
#[allow(dead_code)]
pub struct ParFormRequest {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub response_type: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub dpop_jkt: Option<String>,
    pub prompt: Option<String>,
    pub request_uri: Option<String>,
    pub resource: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

impl fmt::Debug for ParFormRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParFormRequest")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_assertion_type", &self.client_assertion_type)
            .field(
                "client_assertion",
                &self.client_assertion.as_ref().map(|_| "[REDACTED]"),
            )
            .field("response_type", &self.response_type)
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// RFC 9126 Pushed Authorization Request Endpoint (`POST /oauth/par`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/par",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = ParFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 201, description = "Pushed authorization request accepted", body = ParResponseDto),
        (status = 400, description = "OAuth error", body = crate::error::ErrorResponseBody),
        (status = 401, description = "Invalid client", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn par(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let mut client_id = None;
    let mut client_secret = None;
    let mut client_assertion_type = None;
    let mut client_assertion = None;
    let mut response_type = None;
    let mut redirect_uri = None;
    let mut scope = None;
    let mut state = None;
    let mut nonce = None;
    let mut code_challenge = None;
    let mut code_challenge_method = None;
    let mut dpop_jkt = None;
    let mut prompt = None;
    let mut organization = None;
    let mut request_uri_present = false;
    let mut resources = Vec::new();
    let mut extra_params = BTreeMap::new();

    for (k, v) in url::form_urlencoded::parse(&body) {
        match k.as_ref() {
            "client_id" => client_id = Some(v.into_owned()),
            "client_secret" => client_secret = Some(v.into_owned()),
            "client_assertion_type" => client_assertion_type = Some(v.into_owned()),
            "client_assertion" => client_assertion = Some(v.into_owned()),
            "response_type" => response_type = Some(v.into_owned()),
            "redirect_uri" => redirect_uri = Some(v.into_owned()),
            "scope" => scope = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "nonce" => nonce = Some(v.into_owned()),
            "code_challenge" => code_challenge = Some(v.into_owned()),
            "code_challenge_method" => code_challenge_method = Some(v.into_owned()),
            "dpop_jkt" => dpop_jkt = Some(v.into_owned()),
            "prompt" => prompt = Some(v.into_owned()),
            "organization" => organization = Some(v.into_owned()),
            "request_uri" => request_uri_present = true,
            "resource" => {
                if !v.trim().is_empty() {
                    resources.push(v.into_owned());
                }
            }
            other => {
                extra_params.insert(other.to_owned(), v.into_owned());
            }
        }
    }

    if let Some(method) = code_challenge_method.as_deref()
        && method != "S256"
    {
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "only code_challenge_method=S256 is supported".into(),
        }));
    }

    let (basic_id, basic_secret) = parse_basic_auth(&headers)?;
    let raw_client_id = basic_id.or(client_id);
    let parsed_client_id = raw_client_id.map(ClientId::parse).transpose()?;
    if let Some(ref cid) = parsed_client_id {
        let cid = cid.clone();
        enrich_correlation(|c| c.client_id = Some(cid));
    }
    let parsed_client_secret = basic_secret.or(client_secret).map(SecretString::from);

    let input = PushAuthRequestInput {
        client_id: parsed_client_id,
        client_secret: parsed_client_secret,
        client_assertion_type,
        client_assertion,
        response_type,
        redirect_uri: redirect_uri.map(RedirectUri::parse).transpose()?,
        scope: ScopeSet::parse_space_delimited(scope.as_deref().unwrap_or("openid"))?,
        state,
        nonce,
        code_challenge: code_challenge.map(PkceChallenge::parse).transpose()?,
        dpop_jkt,
        resources,
        prompt,
        organization,
        request_uri_present,
        extra_params,
    };

    let out = auth.push_authorization_request(&tenant, input).await?;
    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(ParResponseDto {
            request_uri: out.request_uri,
            expires_in: out.expires_in,
        }),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub request_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub dpop_jkt: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub organization: Option<String>,
    pub request: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, String>,
}

fn render_authorize_error_or_err(wants_html: bool, err: DomainError) -> Result<Response, AppError> {
    if wants_html
        && let DomainError::OAuth {
            ref code,
            ref description,
        } = err
    {
        let escaped_desc = description
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        let body = format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><title>Authorization Error</title></head>\
             <body><h1>Authorization Error</h1><p id=\"oauth_error\">{}</p><p>{escaped_desc}</p></body></html>",
            code.as_str(),
        );
        return Ok((StatusCode::BAD_REQUEST, Html(body)).into_response());
    }
    Err(AppError(err))
}

fn build_oauth_error_redirect(
    redirect_uri: &RedirectUri,
    error: &str,
    state: Option<&str>,
) -> Result<Redirect, AppError> {
    let mut url = url::Url::parse(redirect_uri.as_str())
        .map_err(|e| AppError(DomainError::Internal(format!("invalid redirect_uri: {e}"))))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("error", error);
        if let Some(st) = state {
            pairs.append_pair("state", st);
        }
    }
    Ok(Redirect::to(url.as_str()))
}

fn build_login_redirect(
    tenant_slug: &str,
    raw_path: &str,
    raw_query: Option<&str>,
    strip_login_prompt: bool,
    org_slug: Option<&str>,
) -> Redirect {
    let return_to = match raw_query {
        Some(qs) if !qs.is_empty() => {
            if strip_login_prompt {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
                    if k == "prompt" {
                        let remaining: Vec<&str> =
                            v.split_whitespace().filter(|p| *p != "login").collect();
                        if !remaining.is_empty() {
                            ser.append_pair("prompt", &remaining.join(" "));
                        }
                    } else {
                        ser.append_pair(&k, &v);
                    }
                }
                let filtered = ser.finish();
                if filtered.is_empty() {
                    raw_path.to_owned()
                } else {
                    format!("{raw_path}?{filtered}")
                }
            } else {
                format!("{raw_path}?{qs}")
            }
        }
        _ => raw_path.to_owned(),
    };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("return_to", &return_to);
    if let Some(slug) = org_slug
        && !slug.trim().is_empty()
    {
        ser.append_pair("organization", slug.trim());
    }
    let encoded = ser.finish();
    Redirect::to(&format!("/t/{tenant_slug}/auth/login?{encoded}"))
}

/// OAuth 2.0 / OIDC Authorization Endpoint (`GET /oauth/authorize`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/oauth/authorize",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("response_type" = Option<String>, Query, description = "OAuth 2.0 response type (code)"),
        ("client_id" = Option<String>, Query, description = "OAuth 2.0 client identifier"),
        ("redirect_uri" = Option<String>, Query, description = "Client callback redirect URI"),
        ("scope" = Option<String>, Query, description = "Space-delimited requested scopes"),
        ("state" = Option<String>, Query, description = "Opaque client CSRF state"),
        ("nonce" = Option<String>, Query, description = "OIDC ID Token replay protection nonce"),
        ("code_challenge" = Option<String>, Query, description = "RFC 7636 PKCE S256 code challenge"),
        ("code_challenge_method" = Option<String>, Query, description = "RFC 7636 PKCE challenge method (S256)"),
        ("request_uri" = Option<String>, Query, description = "RFC 9126 Pushed Authorization Request URI"),
        ("resource" = Option<Vec<String>>, Query, description = "RFC 8707 target resource indicator(s)"),
        ("prompt" = Option<String>, Query, description = "OIDC prompt parameter (none, login, consent, create)"),
        ("acr_values" = Option<String>, Query, description = "Space-delimited requested ACR values")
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
    State(engine): State<rciam_application::AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    headers: HeaderMap,
    OriginalUri(orig_uri): OriginalUri,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    let raw_path = orig_uri.path().to_owned();
    let raw_query = orig_uri.query().map(str::to_owned);
    authorize_inner(
        tenant, auth, admin, engine, templates, jar, headers, raw_path, raw_query, q,
    )
    .await
}

fn parse_authorize_form(body: &[u8]) -> AuthorizeQuery {
    let mut q = AuthorizeQuery {
        client_id: None,
        response_type: None,
        redirect_uri: None,
        request_uri: None,
        scope: None,
        state: None,
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        dpop_jkt: None,
        prompt: None,
        max_age: None,
        organization: None,
        request: None,
        extra: BTreeMap::new(),
    };
    for (k, v) in url::form_urlencoded::parse(body) {
        let val = v.into_owned();
        match k.as_ref() {
            "client_id" => q.client_id = Some(val),
            "response_type" => q.response_type = Some(val),
            "redirect_uri" => q.redirect_uri = Some(val),
            "request_uri" => q.request_uri = Some(val),
            "scope" => q.scope = Some(val),
            "state" => q.state = Some(val),
            "nonce" => q.nonce = Some(val),
            "code_challenge" => q.code_challenge = Some(val),
            "code_challenge_method" => q.code_challenge_method = Some(val),
            "dpop_jkt" => q.dpop_jkt = Some(val),
            "prompt" => q.prompt = Some(val),
            "max_age" => q.max_age = Some(val),
            "organization" => q.organization = Some(val),
            "request" => q.request = Some(val),
            other => {
                q.extra.insert(other.to_owned(), val);
            }
        }
    }
    q
}

/// OAuth 2.0 / OIDC Authorization Endpoint (`POST /oauth/authorize`, OIDC Core 3.1.2.1) form parameters.
#[derive(Debug, Deserialize, ToSchema)]
#[allow(dead_code)]
pub struct AuthorizeFormRequest {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub request_uri: Option<String>,
    pub resource: Option<String>,
    pub prompt: Option<String>,
    pub acr_values: Option<String>,
    pub max_age: Option<String>,
    pub dpop_jkt: Option<String>,
    pub organization: Option<String>,
}

/// OAuth 2.0 / OIDC Authorization Endpoint (`POST /oauth/authorize`, OIDC Core 3.1.2.1).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/authorize",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = AuthorizeFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 302, description = "Redirect to client redirect_uri with authorization code"),
        (status = 400, description = "Invalid request", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Unauthenticated or denied", body = crate::error::ErrorResponseBody)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn authorize_post(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    State(admin): State<AdminService>,
    State(engine): State<rciam_application::AuthFlowEngine>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    headers: HeaderMap,
    OriginalUri(orig_uri): OriginalUri,
    body: Bytes,
) -> Result<Response, AppError> {
    let raw_path = orig_uri.path().to_owned();
    let raw_query = String::from_utf8(body.to_vec()).map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::InvalidRequest,
        description: "authorization request body must be valid UTF-8".into(),
    })?;
    let q = parse_authorize_form(&body);
    authorize_inner(
        tenant,
        auth,
        admin,
        engine,
        templates,
        jar,
        headers,
        raw_path,
        Some(raw_query),
        q,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn authorize_inner(
    tenant: rciam_domain::models::tenant::Tenant,
    auth: AuthService,
    admin: AdminService,
    engine: rciam_application::AuthFlowEngine,
    templates: TemplateEngine,
    jar: CookieJar,
    headers: HeaderMap,
    raw_path: String,
    raw_query: Option<String>,
    q: AuthorizeQuery,
) -> Result<Response, AppError> {
    let wants_html = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_none_or(|a| !a.contains("application/json"));

    let Some(raw_client_id) = q.client_id else {
        return render_authorize_error_or_err(
            wants_html,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "client_id is required".into(),
            },
        );
    };
    let client_id = match ClientId::parse(raw_client_id) {
        Ok(cid) => cid,
        Err(e) => return render_authorize_error_or_err(wants_html, e),
    };
    let cid_for_corr = client_id.clone();
    enrich_correlation(|c| c.client_id = Some(cid_for_corr));
    let (
        effective_redirect_uri,
        effective_scope,
        effective_state,
        effective_nonce,
        effective_code_challenge,
        effective_dpop_jkt,
        effective_resources,
        effective_prompt,
        effective_organization_id,
    ) = if let Some(ref req_uri) = q.request_uri {
        let par = auth
            .resolve_par_for_authorize(&tenant, &client_id, req_uri)
            .await?;
        (
            par.redirect_uri,
            par.scope,
            par.state,
            par.nonce,
            par.code_challenge,
            par.dpop_jkt,
            par.resources,
            par.prompt,
            par.organization_id,
        )
    } else {
        let Some(raw_redirect_uri) = q.redirect_uri else {
            return render_authorize_error_or_err(
                wants_html,
                DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "redirect_uri is required".into(),
                },
            );
        };
        let parsed_redirect_uri = match RedirectUri::parse(raw_redirect_uri) {
            Ok(u) => u,
            Err(e) => return render_authorize_error_or_err(wants_html, e),
        };
        if let Err(e) = auth
            .validate_client_redirect_uri(&tenant, &client_id, &parsed_redirect_uri)
            .await
        {
            return render_authorize_error_or_err(wants_html, e);
        }

        if q.request.is_some() {
            return Ok(build_oauth_error_redirect(
                &parsed_redirect_uri,
                "request_not_supported",
                q.state.as_deref(),
            )?
            .into_response());
        }

        match q.response_type.as_deref() {
            Some("code") => {}
            None => {
                return Ok(build_oauth_error_redirect(
                    &parsed_redirect_uri,
                    "invalid_request",
                    q.state.as_deref(),
                )?
                .into_response());
            }
            Some(_) => {
                return Ok(build_oauth_error_redirect(
                    &parsed_redirect_uri,
                    "unsupported_response_type",
                    q.state.as_deref(),
                )?
                .into_response());
            }
        }

        if let Some(method) = q.code_challenge_method.as_deref()
            && method != "S256"
        {
            return Err(AppError(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "only code_challenge_method=S256 is supported".into(),
            }));
        }

        let resources: Vec<String> = raw_query
            .as_deref()
            .map(|qs| {
                url::form_urlencoded::parse(qs.as_bytes())
                    .filter(|(k, v)| k == "resource" && !v.trim().is_empty())
                    .map(|(_, v)| v.into_owned())
                    .collect()
            })
            .unwrap_or_default();

        (
            parsed_redirect_uri,
            ScopeSet::parse_space_delimited(q.scope.as_deref().unwrap_or("openid"))?,
            q.state,
            q.nonce,
            q.code_challenge.map(PkceChallenge::parse).transpose()?,
            q.dpop_jkt,
            resources,
            q.prompt,
            None,
        )
    };

    let max_age_secs = q
        .max_age
        .as_deref()
        .map(|raw| {
            raw.parse::<i64>()
                .ok()
                .filter(|v| *v >= 0)
                .ok_or_else(|| DomainError::OAuth {
                    code: OAuthErrorCode::InvalidRequest,
                    description: "max_age must be a non-negative integer".into(),
                })
        })
        .transpose()?;

    if q.request.is_some() {
        auth.validate_client_redirect_uri(&tenant, &client_id, &effective_redirect_uri)
            .await?;
        return Ok(build_oauth_error_redirect(
            &effective_redirect_uri,
            "request_not_supported",
            effective_state.as_deref(),
        )?
        .into_response());
    }

    let mut prompt_none = false;
    let mut prompt_login = false;
    if let Some(raw_prompt) = effective_prompt.as_deref() {
        let prompts: Vec<&str> = raw_prompt.split_whitespace().collect();
        if prompts.contains(&"none") && prompts.len() > 1 {
            return Err(AppError(DomainError::OAuth {
                code: OAuthErrorCode::InvalidRequest,
                description: "prompt=none cannot be combined with other prompt values".into(),
            }));
        }
        prompt_none = prompts.contains(&"none");
        prompt_login = prompts.contains(&"login");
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
            if let Some(raw_qs) = raw_query.as_deref() {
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
            let return_to = format!("{raw_path}?{}", qs.finish());
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("return_to", &return_to)
                .finish();
            return Ok(
                Redirect::to(&format!("/t/{}/auth/register?{encoded}", tenant.slug))
                    .into_response(),
            );
        }
    }

    let flow_has_identifier = engine
        .flow_has_identifier_step(
            &tenant,
            Some(&client_id),
            q.extra.get("acr_values").map(String::as_str),
        )
        .await
        .unwrap_or(false);
    let pre_org = auth
        .validate_pre_login_organization(
            &tenant,
            &client_id,
            q.organization.as_deref(),
            effective_organization_id,
            flow_has_identifier,
            prompt_none,
        )
        .await?;

    let login_redirect = |strip_login_prompt: bool| -> Redirect {
        build_login_redirect(
            tenant.slug.as_str(),
            &raw_path,
            raw_query.as_deref(),
            strip_login_prompt,
            pre_org.as_ref().map(|o| o.slug.as_str()),
        )
    };

    if prompt_login {
        return Ok(login_redirect(true).into_response());
    }

    let Some(sid_raw) = jar.get(SESSION_COOKIE_NAME).map(|c| c.value().to_owned()) else {
        if prompt_none {
            auth.validate_client_redirect_uri(&tenant, &client_id, &effective_redirect_uri)
                .await?;
            return Ok(build_oauth_error_redirect(
                &effective_redirect_uri,
                "login_required",
                effective_state.as_deref(),
            )?
            .into_response());
        }
        if wants_html {
            return Ok(login_redirect(false).into_response());
        }
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "login session cookie missing".into(),
        }));
    };

    let Ok(sid_uuid) = Uuid::parse_str(&sid_raw) else {
        if prompt_none {
            auth.validate_client_redirect_uri(&tenant, &client_id, &effective_redirect_uri)
                .await?;
            return Ok(build_oauth_error_redirect(
                &effective_redirect_uri,
                "login_required",
                effective_state.as_deref(),
            )?
            .into_response());
        }
        if wants_html {
            return Ok(login_redirect(false).into_response());
        }
        return Err(AppError(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            description: "invalid session cookie".into(),
        }));
    };

    let input = AuthorizeInput {
        client_id: client_id.clone(),
        redirect_uri: effective_redirect_uri.clone(),
        scope: effective_scope,
        state: effective_state.clone(),
        nonce: effective_nonce,
        code_challenge: effective_code_challenge,
        dpop_jkt: effective_dpop_jkt,
        resources: effective_resources,
        request_uri: q.request_uri,
        max_age: max_age_secs,
        organization: q.organization,
        organization_id: effective_organization_id,
    };

    let sid = SessionId::from_uuid(sid_uuid);
    enrich_correlation(|c| c.session_id = Some(sid));

    match auth.authorize(&tenant, sid, input).await {
        Ok(AuthorizeOutcome::Redirect(redirect_to)) => {
            Ok(Redirect::to(&redirect_to).into_response())
        }
        Ok(AuthorizeOutcome::ConsentRequired(prompt)) => {
            if prompt_none {
                return Ok(build_oauth_error_redirect(
                    &effective_redirect_uri,
                    "consent_required",
                    effective_state.as_deref(),
                )?
                .into_response());
            }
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
            let effective_branding = match prompt.branding_override.as_ref() {
                Some(ov) => tenant.settings.branding.apply_override(ov),
                None => tenant.settings.branding.clone(),
            };
            let html = templates.render_with_branding(
                tenant.slug.as_str(),
                &effective_branding,
                "consent.html",
                context! {
                    tenant_slug => tenant.slug.as_str(),
                    tenant_name => &tenant.display_name,
                    client_id => prompt.client_id.as_str(),
                    client_name => &prompt.client_name,
                    redirect_uri => prompt.redirect_uri.as_str(),
                    scope => prompt.requested_scopes.to_space_delimited(),
                    scopes => Serde(scope_items),
                    state => prompt.state,
                    nonce => prompt.nonce,
                    code_challenge => prompt.code_challenge.map(|c| c.as_str().to_owned()),
                    dpop_jkt => prompt.dpop_jkt,
                    resources_joined => prompt.resources.join(" "),
                    request_uri => prompt.request_uri,
                    organization => prompt.organization,
                    organization_name => prompt.organization_name,
                },
            )?;
            Ok(Html(html).into_response())
        }
        Err(DomainError::OAuth {
            code: OAuthErrorCode::AccessDenied,
            ref description,
        }) if description == "authentication required" => {
            if prompt_none {
                auth.validate_client_redirect_uri(&tenant, &client_id, &effective_redirect_uri)
                    .await?;
                return Ok(build_oauth_error_redirect(
                    &effective_redirect_uri,
                    "login_required",
                    effective_state.as_deref(),
                )
                .into_response());
            }
            if wants_html {
                Ok(login_redirect(false).into_response())
            } else {
                Err(AppError(DomainError::OAuth {
                    code: OAuthErrorCode::AccessDenied,
                    description: "authentication required".into(),
                }))
            }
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
    pub request_uri: Option<String>,
    pub organization: Option<String>,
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
    let cid_for_corr = client_id.clone();
    enrich_correlation(|c| c.client_id = Some(cid_for_corr));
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
        request_uri: form.request_uri,
        max_age: None,
        organization: form.organization,
        organization_id: None,
    };

    let sid = SessionId::from_uuid(sid_uuid);
    let cid_for_corr = client_id.clone();
    enrich_correlation(|c| {
        c.session_id = Some(sid);
        c.client_id = Some(cid_for_corr);
    });

    let (user_id, redirect_to) = auth.submit_consent(&tenant, sid, input, approved).await?;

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
#[derive(Deserialize, ToSchema)]
#[allow(dead_code)]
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

impl fmt::Debug for TokenFormRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenFormRequest")
            .field("grant_type", &self.grant_type)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_assertion_type", &self.client_assertion_type)
            .field(
                "client_assertion",
                &self.client_assertion.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "device_code",
                &self.device_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "subject_token",
                &self.subject_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("subject_token_type", &self.subject_token_type)
            .field(
                "actor_token",
                &self.actor_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("actor_token_type", &self.actor_token_type)
            .field("audience", &self.audience)
            .field("resource", &self.resource)
            .field("assertion", &self.assertion.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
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
    body: Bytes,
) -> Result<Response, AppError> {
    let mut raw_grant_type = None;
    let mut raw_client_id = None;
    let mut raw_client_secret = None;
    let mut client_assertion_type = None;
    let mut client_assertion = None;
    let mut raw_scope = None;
    let mut code = None;
    let mut redirect_uri = None;
    let mut code_verifier = None;
    let mut refresh_token = None;
    let mut device_code = None;
    let mut subject_token = None;
    let mut subject_token_type = None;
    let mut actor_token = None;
    let mut actor_token_type = None;
    let mut audience = None;
    let mut resources = Vec::new();
    let mut assertion = None;

    for (k, v) in url::form_urlencoded::parse(&body) {
        match k.as_ref() {
            "grant_type" => raw_grant_type = Some(v.into_owned()),
            "client_id" => raw_client_id = Some(v.into_owned()),
            "client_secret" => raw_client_secret = Some(v.into_owned()),
            "client_assertion_type" => client_assertion_type = Some(v.into_owned()),
            "client_assertion" => client_assertion = Some(v.into_owned()),
            "scope" => raw_scope = Some(v.into_owned()),
            "code" => code = Some(v.into_owned()),
            "redirect_uri" => redirect_uri = Some(v.into_owned()),
            "code_verifier" => code_verifier = Some(v.into_owned()),
            "refresh_token" => refresh_token = Some(v.into_owned()),
            "device_code" => device_code = Some(v.into_owned()),
            "subject_token" => subject_token = Some(v.into_owned()),
            "subject_token_type" => subject_token_type = Some(v.into_owned()),
            "actor_token" => actor_token = Some(v.into_owned()),
            "actor_token_type" => actor_token_type = Some(v.into_owned()),
            "audience" => audience = Some(v.into_owned()),
            "assertion" => assertion = Some(v.into_owned()),
            "resource" if !v.trim().is_empty() => {
                resources.push(v.into_owned());
            }
            _ => {}
        }
    }

    let raw_grant_type = raw_grant_type
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "grant_type is required".into(),
        })?;
    let grant_type: GrantType = serde_json::from_value(serde_json::Value::String(raw_grant_type))
        .map_err(|_| DomainError::OAuth {
        code: OAuthErrorCode::UnsupportedGrantType,
        description: "unsupported grant_type".into(),
    })?;

    let (basic_id, basic_secret) = parse_basic_auth(&headers)?;

    let effective_client_id = basic_id.or(raw_client_id);
    let client_id = effective_client_id.map(ClientId::parse).transpose()?;
    if let Some(ref cid) = client_id {
        let cid = cid.clone();
        enrich_correlation(|c| c.client_id = Some(cid));
    }
    let client_secret = basic_secret.or(raw_client_secret).map(SecretString::from);
    let scope = raw_scope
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
        client_assertion_type,
        client_assertion,
        scope,
        code,
        redirect_uri: redirect_uri.map(RedirectUri::parse).transpose()?,
        code_verifier: code_verifier.map(CodeVerifier::parse).transpose()?,
        refresh_token,
        device_code,
        subject_token,
        subject_token_type,
        actor_token,
        actor_token_type,
        audience,
        resources,
        assertion,
        dpop_proof,
        http_method: Some("POST".into()),
        http_uri: Some(tenant.issuer.endpoint("/oauth/token")),
    };

    match tokens.exchange_token(tenant.clone(), input).await {
        Ok(response) => Ok((
            [(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")],
            Json(TokenResponseDto::from(response)),
        )
            .into_response()),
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
#[allow(dead_code)]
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
    body: Bytes,
) -> Result<Json<DeviceAuthorizationResponseDto>, AppError> {
    let mut raw_client_id = None;
    let mut raw_scope = None;
    let mut resources = Vec::new();

    for (k, v) in url::form_urlencoded::parse(&body) {
        match k.as_ref() {
            "client_id" => raw_client_id = Some(v.into_owned()),
            "scope" => raw_scope = Some(v.into_owned()),
            "resource" if !v.trim().is_empty() => {
                resources.push(v.into_owned());
            }
            _ => {}
        }
    }

    let raw_client_id = raw_client_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidRequest,
            description: "client_id is required".into(),
        })?;
    let client_id = ClientId::parse(raw_client_id)?;
    let cid_for_corr = client_id.clone();
    enrich_correlation(|c| c.client_id = Some(cid_for_corr));
    let scope = raw_scope
        .as_deref()
        .map(ScopeSet::parse_space_delimited)
        .transpose()?;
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
    jar: CookieJar,
    OriginalUri(orig_uri): OriginalUri,
    Query(q): Query<DevicePageQuery>,
) -> Result<Response, AppError> {
    let has_active_session = match jar
        .get(SESSION_COOKIE_NAME)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
    {
        Some(sid_uuid) => {
            let sid = SessionId::from_uuid(sid_uuid);
            device.has_active_session(&tenant, sid).await?
        }
        None => false,
    };
    if !has_active_session {
        return Ok(build_login_redirect(
            tenant.slug.as_str(),
            orig_uri.path(),
            orig_uri.query(),
            false,
            None,
        )
        .into_response());
    }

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
    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
        "device.html",
        context! {
            tenant_slug => tenant.slug.as_str(),
            tenant_name => &tenant.display_name,
            user_code => user_code,
            scopes => scopes,
        },
    )?;
    Ok(Html(html).into_response())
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

    let sid = SessionId::from_uuid(sid_uuid);
    enrich_correlation(|c| c.session_id = Some(sid));

    let approved = form.decision.as_deref() != Some("deny");
    let res = device
        .authorize_user_code(&tenant, sid, &form.user_code, approved)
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

    let html = templates.render_with_branding(
        tenant.slug.as_str(),
        &tenant.settings.branding,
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

#[derive(Deserialize, ToSchema)]
pub struct RevokeFormRequest {
    pub token: String,
}

impl fmt::Debug for RevokeFormRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeFormRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize, ToSchema)]
pub struct IntrospectFormRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
}

impl fmt::Debug for IntrospectFormRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectFormRequest")
            .field("token", &"[REDACTED]")
            .field("token_type_hint", &self.token_type_hint)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_assertion_type", &self.client_assertion_type)
            .field(
                "client_assertion",
                &self.client_assertion.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntrospectionResponseDto {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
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

/// OAuth 2.0 Token Introspection Endpoint (RFC 7662, `POST /oauth/introspect`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/introspect",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = IntrospectFormRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Token introspection result", body = IntrospectionResponseDto),
        (status = 401, description = "Invalid client credentials", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn introspect(
    TenantContext(tenant): TenantContext,
    State(tokens): State<TokenService>,
    headers: HeaderMap,
    Form(form): Form<IntrospectFormRequest>,
) -> Result<Json<IntrospectionResponseDto>, AppError> {
    let (basic_id, basic_secret) = parse_basic_auth(&headers)?;
    let raw_client_id = basic_id
        .or(form.client_id)
        .ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "client_id is required for introspection".into(),
        })?;
    let client_id = ClientId::parse(raw_client_id)?;
    let cid_for_corr = client_id.clone();
    enrich_correlation(|c| c.client_id = Some(cid_for_corr));
    let client_secret = basic_secret.or(form.client_secret).map(SecretString::from);

    let res = tokens
        .introspect_token(
            &tenant,
            &client_id,
            client_secret.as_ref(),
            form.client_assertion_type.as_deref(),
            form.client_assertion.as_deref(),
            &form.token,
            form.token_type_hint.as_deref(),
        )
        .await?;

    Ok(Json(IntrospectionResponseDto {
        active: res.active,
        scope: res.scope,
        client_id: res.client_id,
        sub: res.sub,
        exp: res.exp,
        iat: res.iat,
        iss: res.iss,
        token_type: res.token_type,
        sid: res.sid,
    }))
}

/// RFC 6750 Section 2.2 optional form-encoded `access_token` body for `POST /oauth/userinfo`.
#[derive(Deserialize, ToSchema)]
#[allow(dead_code)]
pub struct UserinfoFormRequest {
    pub access_token: Option<String>,
}

impl fmt::Debug for UserinfoFormRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserinfoFormRequest")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// OIDC UserInfo Endpoint (`GET /oauth/userinfo`, OIDC Core 5.3.1).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/oauth/userinfo",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "UserInfo claims", body = Object),
        (status = 401, description = "Missing or invalid bearer token", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Insufficient scope", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn userinfo(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, AppError> {
    userinfo_inner(tenant, auth, Method::GET, headers, Bytes::new()).await
}

/// OIDC UserInfo Endpoint (`POST /oauth/userinfo`, OIDC Core 5.3.1).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/userinfo",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = Option<UserinfoFormRequest>, content_type = "application/x-www-form-urlencoded"),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "UserInfo claims", body = Object),
        (status = 401, description = "Missing or invalid bearer token", body = crate::error::ErrorResponseBody),
        (status = 403, description = "Insufficient scope", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn userinfo_post(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    userinfo_inner(tenant, auth, Method::POST, headers, body).await
}

fn sanitize_userinfo_www_auth_desc(desc: &str) -> String {
    desc.chars()
        .map(|c| match c {
            '"' | '\\' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

async fn userinfo_inner(
    tenant: rciam_domain::models::tenant::Tenant,
    auth: AuthService,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let owned_token: String;
    let (scheme, token) = if let Some(raw_hdr) = headers.get(AUTHORIZATION) {
        let auth_header = raw_hdr
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::Unauthorized {
                code: "invalid_token".into(),
                description: "invalid Authorization header".into(),
                www_authenticate: r#"Bearer realm="rciam""#.into(),
            })?;
        match auth_header.split_once(char::is_whitespace) {
            Some((s, t)) if s.eq_ignore_ascii_case("Bearer") && !t.trim().is_empty() => {
                ("Bearer", t.trim())
            }
            Some((s, t)) if s.eq_ignore_ascii_case("DPoP") && !t.trim().is_empty() => {
                ("DPoP", t.trim())
            }
            _ => {
                return Err(AppError(DomainError::Unauthorized {
                    code: "invalid_token".into(),
                    description: "missing Bearer or DPoP token".into(),
                    www_authenticate: r#"Bearer realm="rciam""#.into(),
                }));
            }
        }
    } else if method == Method::POST {
        owned_token = url::form_urlencoded::parse(&body)
            .find(|(k, v)| k == "access_token" && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_owned())
            .ok_or_else(|| DomainError::Unauthorized {
                code: "unauthorized".into(),
                description: "missing Authorization header or access_token parameter".into(),
                www_authenticate: r#"Bearer realm="rciam""#.into(),
            })?;
        ("Bearer", owned_token.as_str())
    } else {
        return Err(AppError(DomainError::Unauthorized {
            code: "unauthorized".into(),
            description: "missing Authorization header".into(),
            www_authenticate: r#"Bearer realm="rciam""#.into(),
        }));
    };
    let dpop_proof = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let htu = tenant.issuer.endpoint("/oauth/userinfo");
    let claims = auth
        .userinfo_with_dpop(&tenant, scheme, token, dpop_proof, method.as_str(), &htu)
        .await
        .map_err(|err| match err {
            DomainError::Internal(_)
            | DomainError::TenantNotFound
            | DomainError::TenantDisabled
            | DomainError::Unauthorized { .. } => err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidScope,
                description,
            } => DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description,
            },
            DomainError::OAuth {
                code: code @ (OAuthErrorCode::InvalidDpopProof | OAuthErrorCode::UseDpopNonce),
                description,
            } => {
                let clean = sanitize_userinfo_www_auth_desc(&description);
                let code_str = code.as_str();
                DomainError::Unauthorized {
                    code: code_str.to_owned(),
                    description,
                    www_authenticate: format!(
                        r#"DPoP error="{code_str}", error_description="{clean}""#
                    ),
                }
            }
            DomainError::OAuth { description, .. } => {
                let scheme_label = if scheme.eq_ignore_ascii_case("DPoP") {
                    "DPoP"
                } else {
                    "Bearer"
                };
                let clean = sanitize_userinfo_www_auth_desc(&description);
                DomainError::Unauthorized {
                    code: "invalid_token".into(),
                    description,
                    www_authenticate: format!(
                        r#"{scheme_label} realm="rciam", error="invalid_token", error_description="{clean}""#
                    ),
                }
            }
            other => {
                let desc = other.to_string();
                let clean = sanitize_userinfo_www_auth_desc(&desc);
                DomainError::Unauthorized {
                    code: "invalid_token".into(),
                    description: desc,
                    www_authenticate: format!(
                        r#"Bearer realm="rciam", error="invalid_token", error_description="{clean}""#
                    ),
                }
            }
        })?;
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
#[derive(Deserialize, ToSchema)]
pub struct DynamicClientRegistrationRequest {
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_logout_session_required: Option<bool>,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_session_required: Option<bool>,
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

impl fmt::Debug for DynamicClientRegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicClientRegistrationRequest")
            .field("client_name", &self.client_name)
            .field("redirect_uris", &self.redirect_uris)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("grant_types", &self.grant_types)
            .field("response_types", &self.response_types)
            .field("scope", &self.scope)
            .field("jwks_uri", &self.jwks_uri)
            .field("dpop_bound_access_tokens", &self.dpop_bound_access_tokens)
            .field("software_id", &self.software_id)
            .field(
                "software_statement",
                &self.software_statement.as_ref().map(|_| "[REDACTED]"),
            )
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// RFC 7591 Dynamic Client Registration response (`201 Created`).
#[derive(Serialize, ToSchema)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: bool,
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

impl fmt::Debug for DynamicClientRegistrationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicClientRegistrationResponse")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_id_issued_at", &self.client_id_issued_at)
            .field("client_secret_expires_at", &self.client_secret_expires_at)
            .field("client_name", &self.client_name)
            .field("redirect_uris", &self.redirect_uris)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("grant_types", &self.grant_types)
            .field("response_types", &self.response_types)
            .field("scope", &self.scope)
            .field("dpop_bound_access_tokens", &self.dpop_bound_access_tokens)
            .field("software_id", &self.software_id)
            .finish_non_exhaustive()
    }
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
            post_logout_redirect_uris: res.post_logout_redirect_uris,
            backchannel_logout_uri: res.backchannel_logout_uri,
            backchannel_logout_session_required: res.backchannel_logout_session_required,
            frontchannel_logout_uri: res.frontchannel_logout_uri,
            frontchannel_logout_session_required: res.frontchannel_logout_session_required,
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
    let (auth_scheme, initial_access_token) = match headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.split_once(char::is_whitespace) {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("Bearer") => {
                ("Bearer", Some(token.trim().to_owned()))
            }
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("DPoP") => {
                ("DPoP", Some(token.trim().to_owned()))
            }
            _ => ("Bearer", None),
        },
        None => ("Bearer", None),
    };
    let dpop_proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let htu = tenant.issuer.endpoint("/oauth/register");

    let res = dcr
        .register_with_dpop(
            DcrInput {
                tenant_slug: tenant.slug,
                initial_access_token,
                client_name: body.client_name,
                redirect_uris: body.redirect_uris,
                post_logout_redirect_uris: body.post_logout_redirect_uris,
                backchannel_logout_uri: body.backchannel_logout_uri,
                backchannel_logout_session_required: body.backchannel_logout_session_required,
                frontchannel_logout_uri: body.frontchannel_logout_uri,
                frontchannel_logout_session_required: body.frontchannel_logout_session_required,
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
            },
            auth_scheme,
            dpop_proof,
            "POST",
            &htu,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(DynamicClientRegistrationResponse::from(res)),
    ))
}

/// Parameters for OIDC RP-Initiated Logout 1.0 (`GET` / `POST /oauth/logout`).
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct LogoutParams {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub ui_locales: Option<String>,
}

/// OIDC RP-Initiated Logout 1.0 Endpoint (`GET /oauth/logout`).
#[utoipa::path(
    get,
    path = "/t/{tenant_slug}/oauth/logout",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug"),
        ("id_token_hint" = Option<String>, Query, description = "Previously issued ID token"),
        ("client_id" = Option<String>, Query, description = "OAuth 2.0 client identifier"),
        ("post_logout_redirect_uri" = Option<String>, Query, description = "Registered post-logout redirect URI"),
        ("state" = Option<String>, Query, description = "Opaque value echoed to post_logout_redirect_uri"),
        ("ui_locales" = Option<String>, Query, description = "Preferred UI locales")
    ),
    responses(
        (status = 200, description = "Logged out confirmation or front-channel logout page"),
        (status = 303, description = "Redirect to post_logout_redirect_uri or upstream IdP logout"),
        (status = 400, description = "Invalid logout request", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn end_session_get(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    State(fed): State<rciam_application::FederationService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Query(params): Query<LogoutParams>,
) -> Result<(CookieJar, Response), AppError> {
    end_session_inner(tenant, auth, fed, templates, jar, params).await
}

/// OIDC RP-Initiated Logout 1.0 Endpoint (`POST /oauth/logout`).
#[utoipa::path(
    post,
    path = "/t/{tenant_slug}/oauth/logout",
    tag = "oauth",
    params(
        ("tenant_slug" = String, Path, description = "Tenant slug")
    ),
    request_body(content = LogoutParams, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Logged out confirmation or front-channel logout page"),
        (status = 303, description = "Redirect to post_logout_redirect_uri or upstream IdP logout"),
        (status = 400, description = "Invalid logout request", body = crate::error::ErrorResponseBody)
    )
)]
pub async fn end_session_post(
    TenantContext(tenant): TenantContext,
    State(auth): State<AuthService>,
    State(fed): State<rciam_application::FederationService>,
    State(templates): State<TemplateEngine>,
    jar: CookieJar,
    Form(params): Form<LogoutParams>,
) -> Result<(CookieJar, Response), AppError> {
    end_session_inner(tenant, auth, fed, templates, jar, params).await
}

async fn end_session_inner(
    tenant: rciam_domain::models::tenant::Tenant,
    auth: AuthService,
    fed: rciam_application::FederationService,
    templates: TemplateEngine,
    jar: CookieJar,
    params: LogoutParams,
) -> Result<(CookieJar, Response), AppError> {
    let cookie_session_id = jar
        .get(SESSION_COOKIE_NAME)
        .and_then(|c| Uuid::parse_str(c.value()).ok())
        .map(SessionId::from_uuid);

    let upstream_logout_url = if let Some(sid) = cookie_session_id {
        fed.build_rp_initiated_logout_url(&tenant, sid, params.post_logout_redirect_uri.as_deref())
            .await?
    } else {
        None
    };

    let outcome = auth
        .rp_initiated_logout(
            &tenant,
            rciam_application::RpInitiatedLogoutInput {
                id_token_hint: params.id_token_hint,
                client_id: params.client_id,
                post_logout_redirect_uri: params.post_logout_redirect_uri,
                state: params.state,
                ui_locales: params.ui_locales,
                cookie_session_id,
            },
        )
        .await?;

    let removal = crate::handlers::auth_ui::clear_session_cookie(
        crate::handlers::auth_ui::is_https_issuer(&tenant),
    );
    let updated_jar = jar.remove(removal);

    let redirect_target = outcome
        .post_logout_redirect_uri
        .as_deref()
        .or(upstream_logout_url.as_deref());

    if !outcome.frontchannel_logout_urls.is_empty() {
        let html =
            templates.render_logout(&tenant, &outcome.frontchannel_logout_urls, redirect_target)?;
        return Ok((updated_jar, Html(html).into_response()));
    }

    if let Some(dest) = redirect_target {
        return Ok((updated_jar, Redirect::to(dest).into_response()));
    }

    let html = templates.render_logout(&tenant, &[], None)?;
    Ok((updated_jar, Html(html).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_dtos_redact_secrets_in_debug() {
        let tok = TokenFormRequest {
            grant_type: "token_exchange".into(),
            client_id: Some("c1".into()),
            client_secret: Some("secret_cs".into()),
            client_assertion_type: None,
            client_assertion: Some("secret_ca".into()),
            scope: None,
            code: Some("secret_code".into()),
            redirect_uri: None,
            code_verifier: Some("secret_cv".into()),
            refresh_token: Some("secret_rt".into()),
            device_code: Some("secret_dc".into()),
            subject_token: Some("secret_st".into()),
            subject_token_type: None,
            actor_token: Some("secret_at".into()),
            actor_token_type: None,
            audience: None,
            resource: None,
            assertion: Some("secret_as".into()),
        };
        let dbg = format!("{tok:?}");
        for s in [
            "secret_cs",
            "secret_ca",
            "secret_code",
            "secret_cv",
            "secret_rt",
            "secret_dc",
            "secret_st",
            "secret_at",
            "secret_as",
        ] {
            assert!(!dbg.contains(s), "TokenFormRequest leaked {s}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));
    }
}
