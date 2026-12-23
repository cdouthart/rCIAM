use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rquickjs::{Context, Function, Runtime};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const MAX_CONCURRENT_HTTP_CALLS: usize = 128;
const QUICKJS_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const QUICKJS_STACK_SIZE_BYTES: usize = 1024 * 1024;

thread_local! {
    static QUICKJS_RUNTIME: Result<Runtime, String> = Runtime::new()
        .inspect(|rt| {
            rt.set_memory_limit(QUICKJS_MEMORY_LIMIT_BYTES);
            rt.set_max_stack_size(QUICKJS_STACK_SIZE_BYTES);
        })
        .map_err(|e| format!("QuickJS runtime init failed: {e}"));
}

fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(32)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::{
    AuthContext, ExternalApiAuth, HookStage, ResolvedExternalApi, RestHookEndpoint,
};
use rciam_domain::ports::scripting::{RestHookClient, ScriptEngine};

#[derive(Debug, Deserialize)]
struct OutboundHttpRequest {
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    api: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
struct OutboundHttpResponse {
    status: u16,
    ok: bool,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Debug, Serialize)]
struct JsHttpEnvelope {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<OutboundHttpResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn resolve_target_url(raw_url: &str, base_url: Option<&str>) -> String {
    if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        return raw_url.to_owned();
    }
    let Some(base) = base_url else {
        return raw_url.to_owned();
    };
    let trimmed_base = base.trim_end_matches('/');
    let trimmed_path = raw_url.trim_start_matches('/');
    if trimmed_path.is_empty() {
        trimmed_base.to_owned()
    } else {
        format!("{trimmed_base}/{trimmed_path}")
    }
}

async fn execute_http_request(
    client: &reqwest::Client,
    semaphore: &Semaphore,
    req: OutboundHttpRequest,
    apis: &[ResolvedExternalApi],
) -> Result<OutboundHttpResponse, DomainError> {
    let _permit = semaphore
        .acquire()
        .await
        .map_err(|_| DomainError::Internal("outbound HTTP semaphore closed".into()))?;

    let matched_api = match req.api.as_deref() {
        Some(name) if !name.trim().is_empty() => Some(
            apis.iter()
                .find(|a| a.config.name == name)
                .ok_or_else(|| DomainError::Internal(format!("unknown external API '{name}'")))?,
        ),
        _ => None,
    };

    let target_url = resolve_target_url(&req.url, matched_api.map(|a| a.config.base_url.as_str()));
    let method_str = req.method.as_deref().unwrap_or("GET").to_uppercase();
    let method = reqwest::Method::from_bytes(method_str.as_bytes())
        .map_err(|e| DomainError::Validation(format!("invalid HTTP method '{method_str}': {e}")))?;

    let timeout_ms = req
        .timeout_ms
        .or_else(|| matched_api.and_then(|a| a.config.timeout_ms))
        .unwrap_or(5_000)
        .clamp(100, 30_000);

    let mut builder = client
        .request(method, &target_url)
        .timeout(Duration::from_millis(timeout_ms));

    if let Some(api) = matched_api {
        match &api.config.auth {
            ExternalApiAuth::None => {}
            ExternalApiAuth::Basic {
                username, password, ..
            } => {
                builder = builder.basic_auth(username, Some(password));
            }
            ExternalApiAuth::ApiKey {
                header_name,
                prefix,
                api_key,
                ..
            } => {
                let value = match prefix.as_deref() {
                    Some(p) if !p.trim().is_empty() => format!("{} {api_key}", p.trim()),
                    _ => api_key.clone(),
                };
                builder = builder.header(header_name.as_str(), value);
            }
            ExternalApiAuth::ClientCredentials { .. } => {
                let token = api.minted_bearer_token.as_deref().ok_or_else(|| {
                    DomainError::Internal(format!(
                        "missing minted bearer token for API '{}'",
                        api.config.name
                    ))
                })?;
                builder = builder.bearer_auth(token);
            }
        }
    }

    for (k, v) in req.headers {
        builder = builder.header(k, v);
    }

    if let Some(body) = req.body {
        builder = builder.body(body);
    }

    let resp = builder.send().await.map_err(|e| {
        DomainError::Internal(format!("outbound HTTP call to {target_url} failed: {e}"))
    })?;

    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_owned(), val.to_owned());
        }
    }
    let body = resp
        .text()
        .await
        .map_err(|e| DomainError::Internal(format!("failed reading HTTP response body: {e}")))?;

    Ok(OutboundHttpResponse {
        status,
        ok,
        headers,
        body,
    })
}

/// Declarative external REST webhook client invoked at lifecycle hook stages.
#[derive(Clone)]
pub struct HttpRestHookClient {
    client: reqwest::Client,
    http_semaphore: Arc<Semaphore>,
}

impl HttpRestHookClient {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: build_http_client(),
            http_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CALLS)),
        }
    }
}

impl Default for HttpRestHookClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl RestHookClient for HttpRestHookClient {
    async fn run_rest_hook(
        &self,
        stage: HookStage,
        endpoint: &RestHookEndpoint,
        mut ctx: AuthContext,
        apis: &[ResolvedExternalApi],
    ) -> Result<AuthContext, DomainError> {
        ctx.stage = stage;
        let payload = serde_json::to_string(&ctx)
            .map_err(|e| DomainError::Internal(format!("serialize AuthContext: {e}")))?;

        let mut headers = HashMap::new();
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());

        let req = OutboundHttpRequest {
            url: endpoint.url.clone(),
            method: Some("POST".to_owned()),
            headers,
            body: Some(payload),
            api: endpoint.api_name.clone(),
            timeout_ms: endpoint.timeout_ms,
        };

        let resp = match execute_http_request(&self.client, &self.http_semaphore, req, apis).await {
            Ok(r) => r,
            Err(err) => {
                if endpoint.fail_open {
                    tracing::warn!(?stage, url = %endpoint.url, error = %err, "REST hook failed open");
                    return Ok(ctx);
                }
                return Err(err);
            }
        };

        if !resp.ok {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&resp.body)
                && let Some(reason) = val.get("denied_reason").and_then(|v| v.as_str())
                && !reason.trim().is_empty()
            {
                return Err(DomainError::HookRejected(reason.to_owned()));
            }
            if endpoint.fail_open {
                tracing::warn!(
                    ?stage,
                    url = %endpoint.url,
                    status = resp.status,
                    "REST hook returned non-2xx and failed open"
                );
                return Ok(ctx);
            }
            return Err(DomainError::Internal(format!(
                "REST hook ({stage:?}) returned HTTP {}",
                resp.status
            )));
        }

        if resp.body.trim().is_empty() {
            return Ok(ctx);
        }

        let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|e| {
            DomainError::Internal(format!("REST hook ({stage:?}) returned invalid JSON: {e}"))
        })?;

        if let Some(reason) = val.get("denied_reason").and_then(|v| v.as_str())
            && !reason.trim().is_empty()
        {
            return Err(DomainError::HookRejected(reason.to_owned()));
        }

        if let Some(claims) = val.get("access_token_claims").and_then(|v| v.as_object()) {
            for (k, v) in claims {
                ctx.access_token_claims.insert(k.clone(), v.clone());
            }
        }
        if let Some(claims) = val.get("id_token_claims").and_then(|v| v.as_object()) {
            for (k, v) in claims {
                ctx.id_token_claims.insert(k.clone(), v.clone());
            }
        }
        if let Some(groups) = val.get("groups").and_then(|v| v.as_array()) {
            ctx.groups = groups
                .iter()
                .filter_map(|g| g.as_str().map(str::to_owned))
                .collect();
        }
        if let Some(attrs) = val
            .get("user")
            .and_then(|u| u.get("attributes"))
            .and_then(|a| a.as_object())
            && let Some(user) = ctx.user.as_mut()
        {
            for (k, v) in attrs {
                user.attributes.insert(k.clone(), v.clone());
            }
        }
        ctx.rest_response = Some(val);

        Ok(ctx)
    }
}

const JS_RCIAM_BOOTSTRAP: &str = r#"
function __rciam_enhance_response(r) {
  r.text = function() { return r.body || ""; };
  r.json = function() { return JSON.parse(r.body); };
  r.tryJson = function(fallback) {
    if (!r.body || !r.body.trim()) return fallback === undefined ? null : fallback;
    try { return JSON.parse(r.body); } catch (_) { return fallback === undefined ? null : fallback; }
  };
  r.header = function(name) {
    if (!name || !r.headers) return null;
    const target = String(name).toLowerCase();
    for (const k of Object.keys(r.headers)) {
      if (k.toLowerCase() === target) return r.headers[k];
    }
    return null;
  };
  r.isClientError = function() { return r.status >= 400 && r.status < 500; };
  r.isServerError = function() { return r.status >= 500 && r.status < 600; };
  r.applyClaims = function(ctx, opts) { return rciam.response.applyClaims(r, ctx, opts); };
  r.denyOnError = function(ctx, fallbackReason) { return rciam.response.denyOnError(r, ctx, fallbackReason); };
  return r;
}

const rciam = {
  http: {
    buildUrl(baseUrl, params) {
      if (!params) return baseUrl;
      const parts = [];
      for (const k of Object.keys(params)) {
        const v = params[k];
        if (v !== undefined && v !== null) {
          parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(String(v)));
        }
      }
      if (!parts.length) return baseUrl;
      return baseUrl + (baseUrl.indexOf("?") >= 0 ? "&" : "?") + parts.join("&");
    },
    request(opts) {
      const o = opts || {};
      const headers = Object.assign({}, o.headers || {});
      let body = o.body !== undefined ? o.body : null;
      if (o.json !== undefined) {
        body = JSON.stringify(o.json);
        if (!headers["Content-Type"] && !headers["content-type"]) {
          headers["Content-Type"] = "application/json";
        }
      }
      const url = o.query ? this.buildUrl(o.url || "", o.query) : (o.url || "");
      const raw = __rciam_http_call(JSON.stringify({
        url,
        method: o.method || "GET",
        headers,
        body: body === null ? null : String(body),
        api: o.api || null,
        timeout_ms: o.timeout_ms || null
      }));
      const res = JSON.parse(raw);
      if (!res.ok) {
        throw new Error(res.error || "HTTP request failed");
      }
      return __rciam_enhance_response(res.response);
    },
    get(url, opts) {
      return this.request(Object.assign({}, opts, { url, method: "GET" }));
    },
    post(url, bodyOrJson, opts) {
      const extra = typeof bodyOrJson === "string" ? { body: bodyOrJson } : { json: bodyOrJson };
      return this.request(Object.assign({}, opts, extra, { url, method: "POST" }));
    },
    put(url, bodyOrJson, opts) {
      const extra = typeof bodyOrJson === "string" ? { body: bodyOrJson } : { json: bodyOrJson };
      return this.request(Object.assign({}, opts, extra, { url, method: "PUT" }));
    },
    patch(url, bodyOrJson, opts) {
      const extra = typeof bodyOrJson === "string" ? { body: bodyOrJson } : { json: bodyOrJson };
      return this.request(Object.assign({}, opts, extra, { url, method: "PATCH" }));
    },
    delete(url, opts) {
      return this.request(Object.assign({}, opts, { url, method: "DELETE" }));
    }
  },
  api: {
    call(apiName, pathOrOpts, opts) {
      if (typeof pathOrOpts === "string") {
        return rciam.http.request(Object.assign({}, opts, { api: apiName, url: pathOrOpts }));
      }
      return rciam.http.request(Object.assign({}, pathOrOpts, { api: apiName }));
    },
    get(apiName, path, opts) {
      return this.call(apiName, path, Object.assign({}, opts, { method: "GET" }));
    },
    post(apiName, path, bodyOrJson, opts) {
      const extra = typeof bodyOrJson === "string" ? { body: bodyOrJson } : { json: bodyOrJson };
      return this.call(apiName, path, Object.assign({}, opts, extra, { method: "POST" }));
    },
    put(apiName, path, bodyOrJson, opts) {
      const extra = typeof bodyOrJson === "string" ? { body: bodyOrJson } : { json: bodyOrJson };
      return this.call(apiName, path, Object.assign({}, opts, extra, { method: "PUT" }));
    },
    delete(apiName, path, opts) {
      return this.call(apiName, path, Object.assign({}, opts, { method: "DELETE" }));
    }
  },
  response: {
    pick(obj, path) {
      if (!obj || !path) return undefined;
      const parts = String(path).split(".");
      let cur = obj;
      for (const p of parts) {
        if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
        cur = cur[p];
      }
      return cur;
    },
    denyOnError(resp, ctx, fallbackReason) {
      if (resp && resp.ok) return true;
      const data = resp && resp.tryJson ? resp.tryJson(null) : null;
      const reason = (data && (data.denied_reason || data.error_description || data.error || data.message))
        || fallbackReason
        || ("External API returned HTTP " + (resp ? resp.status : "error"));
      ctx.denied_reason = String(reason);
      return false;
    },
    applyClaims(resp, ctx, opts) {
      if (!resp || !resp.ok) return false;
      const data = resp.tryJson ? resp.tryJson(null) : null;
      if (!data || typeof data !== "object") return false;
      if (data.denied_reason) {
        ctx.denied_reason = String(data.denied_reason);
        return false;
      }
      if (data.access_token_claims && typeof data.access_token_claims === "object") {
        Object.assign(ctx.access_token_claims, data.access_token_claims);
      }
      if (data.id_token_claims && typeof data.id_token_claims === "object") {
        Object.assign(ctx.id_token_claims, data.id_token_claims);
      }
      if (Array.isArray(data.groups)) {
        const list = data.groups.map(String);
        if (opts && opts.appendGroups) {
          for (const g of list) {
            if (!ctx.groups.includes(g)) ctx.groups.push(g);
          }
        } else {
          ctx.groups = list;
        }
      }
      if (opts && opts.map) {
        if (opts.map.access && typeof opts.map.access === "object") {
          for (const claim of Object.keys(opts.map.access)) {
            const val = this.pick(data, opts.map.access[claim]);
            if (val !== undefined) ctx.access_token_claims[claim] = val;
          }
        }
        if (opts.map.id && typeof opts.map.id === "object") {
          for (const claim of Object.keys(opts.map.id)) {
            const val = this.pick(data, opts.map.id[claim]);
            if (val !== undefined) ctx.id_token_claims[claim] = val;
          }
        }
      }
      return true;
    }
  }
};
"#;

/// Embedded QuickJS runtime executing per-tenant customization hooks (`pre_auth`, `post_auth`, `pre_token_issue`).
#[derive(Clone)]
pub struct QuickJsScriptEngine {
    client: reqwest::Client,
    http_semaphore: Arc<Semaphore>,
}

impl QuickJsScriptEngine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: build_http_client(),
            http_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CALLS)),
        }
    }
}

impl Default for QuickJsScriptEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScriptEngine for QuickJsScriptEngine {
    async fn run_hook(
        &self,
        stage: HookStage,
        script: &str,
        mut ctx: AuthContext,
        apis: &[ResolvedExternalApi],
    ) -> Result<AuthContext, DomainError> {
        ctx.stage = stage;
        let input_json = serde_json::to_string(&ctx)
            .map_err(|e| DomainError::Internal(format!("serialize AuthContext: {e}")))?;
        let script_owned = script.to_owned();
        let apis_owned = apis.to_vec();
        let client = self.client.clone();
        let http_semaphore = Arc::clone(&self.http_semaphore);
        let handle = tokio::runtime::Handle::current();

        let output_json = tokio::task::spawn_blocking(move || -> Result<String, DomainError> {
            QUICKJS_RUNTIME.with(|rt_res| -> Result<String, DomainError> {
                let rt = rt_res
                    .as_ref()
                    .map_err(|e| DomainError::Internal(e.clone()))?;

                let exec_result = {
                    let js_ctx = Context::full(rt).map_err(|e| {
                        DomainError::Internal(format!("QuickJS context init failed: {e}"))
                    })?;

                    js_ctx.with(|c| {
                        let http_semaphore = Arc::clone(&http_semaphore);
                        let client = client.clone();
                        let apis_owned = apis_owned.clone();
                        let handle = handle.clone();
                        let http_fn = Function::new(c.clone(), move |req_json: String| -> String {
                            let result = match serde_json::from_str::<OutboundHttpRequest>(&req_json)
                            {
                                Ok(req) => handle
                                    .block_on(execute_http_request(
                                        &client,
                                        &http_semaphore,
                                        req,
                                        &apis_owned,
                                    ))
                                    .map_err(|e| e.to_string()),
                                Err(e) => Err(format!("invalid HTTP request options: {e}")),
                            };
                            let envelope = match result {
                                Ok(response) => JsHttpEnvelope {
                                    ok: true,
                                    response: Some(response),
                                    error: None,
                                },
                                Err(error) => JsHttpEnvelope {
                                    ok: false,
                                    response: None,
                                    error: Some(error),
                                },
                            };
                            serde_json::to_string(&envelope).unwrap_or_else(|e| {
                                format!(r#"{{"ok":false,"error":"serialize response failed: {e}"}}"#)
                            })
                        })
                        .map_err(|e| {
                            DomainError::Internal(format!("QuickJS http fn init failed: {e}"))
                        })?;

                        c.globals()
                            .set("__rciam_http_call", http_fn)
                            .map_err(|e| {
                                DomainError::Internal(format!("QuickJS set http fn failed: {e}"))
                            })?;

                        c.globals().set("__rciam_input", input_json).map_err(|e| {
                            DomainError::Internal(format!("QuickJS set global failed: {e}"))
                        })?;

                        let wrapper = format!(
                            "(function() {{ {JS_RCIAM_BOOTSTRAP} const ctx = JSON.parse(__rciam_input); {script_owned}; return JSON.stringify(ctx); }})()"
                        );

                        let result: String = c.eval(wrapper).map_err(|e| {
                            DomainError::Internal(format!("JS hook execution error ({stage:?}): {e}"))
                        })?;
                        Ok(result)
                    })
                };

                rt.run_gc();
                exec_result
            })
        })
        .await
        .map_err(|e| DomainError::Internal(format!("JS hook task join error: {e}")))??;

        let updated: AuthContext = serde_json::from_str(&output_json).map_err(|e| {
            DomainError::Internal(format!("JS hook returned invalid AuthContext: {e}"))
        })?;

        if let Some(reason) = updated.denied_reason {
            return Err(DomainError::HookRejected(reason));
        }

        Ok(updated)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rciam_domain::models::auth_context::{
        ExternalApiConfig, RequestMetadata, TenantHookContext, UserContext,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn sample_ctx() -> AuthContext {
        let mut tenant_attrs = serde_json::Map::new();
        tenant_attrs.insert("customerId".into(), serde_json::json!("cust-42"));
        AuthContext {
            stage: HookStage::PreTokenIssue,
            tenant_id: "t1".into(),
            tenant_slug: "dev".into(),
            tenant: TenantHookContext {
                id: "t1".into(),
                slug: "dev".into(),
                display_name: "Dev Tenant".into(),
                issuer: "https://auth.example.com/t/dev".into(),
                attributes: tenant_attrs,
            },
            client: None,
            request: RequestMetadata {
                client_id: "dev-spa".into(),
                grant_type: Some("authorization_code".into()),
                scopes: vec!["openid".into()],
                resources: Vec::new(),
            },
            user: Some(UserContext {
                id: "u1".into(),
                email: "alice@example.com".into(),
                email_verified: true,
                display_name: Some("Alice".into()),
                attributes: serde_json::Map::new(),
            }),
            groups: vec!["devs".into()],
            upstream_claims: None,
            access_token_claims: serde_json::Map::new(),
            id_token_claims: serde_json::Map::new(),
            rest_response: None,
            denied_reason: None,
        }
    }

    async fn spawn_mock_http_server(
        response_status: &str,
        response_body: &str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let status = response_status.to_owned();
        let body = response_body.to_owned();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = tx.send(req_str);
                let http_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
            }
        });

        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn js_hook_mutates_token_claims() {
        let engine = QuickJsScriptEngine::new();
        let script = r#"
            ctx.access_token_claims.custom_role = "principal";
            ctx.access_token_claims.customer_id = ctx.tenant.attributes.customerId;
            ctx.id_token_claims.org = "acme";
            ctx.id_token_claims.tenant_name = ctx.tenant.display_name;
            ctx.groups.push("admins");
        "#;
        let out = engine
            .run_hook(HookStage::PreTokenIssue, script, sample_ctx(), &[])
            .await
            .unwrap();
        assert_eq!(out.access_token_claims["custom_role"], "principal");
        assert_eq!(out.access_token_claims["customer_id"], "cust-42");
        assert_eq!(out.id_token_claims["org"], "acme");
        assert_eq!(out.id_token_claims["tenant_name"], "Dev Tenant");
        assert!(out.groups.contains(&"admins".to_owned()));
    }

    #[tokio::test]
    async fn js_hook_can_reject_with_denied_reason() {
        let engine = QuickJsScriptEngine::new();
        let script = r#"ctx.denied_reason = "email domain blocked";"#;
        let err = engine
            .run_hook(HookStage::PreAuth, script, sample_ctx(), &[])
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::HookRejected(msg) if msg == "email domain blocked"));
    }

    #[tokio::test]
    async fn js_hook_calls_external_api_with_basic_and_api_key_auth() {
        let (base_url, rx) =
            spawn_mock_http_server("200 OK", r#"{"department":"engineering","tier":"gold"}"#).await;
        let apis = vec![ResolvedExternalApi {
            config: ExternalApiConfig {
                name: "crm".into(),
                base_url,
                timeout_ms: Some(2000),
                auth: ExternalApiAuth::Basic {
                    username: "svc".into(),
                    password: "secret".into(),
                    password_configured: false,
                },
            },
            minted_bearer_token: None,
        }];

        let engine = QuickJsScriptEngine::new();
        let script = r#"
            const res = rciam.api.post("crm", "/enrich", { email: ctx.user.email });
            if (!res.ok) { ctx.denied_reason = "crm error"; }
            const data = res.json();
            ctx.access_token_claims.department = data.department;
            ctx.id_token_claims.tier = data.tier;
        "#;
        let out = engine
            .run_hook(HookStage::PreTokenIssue, script, sample_ctx(), &apis)
            .await
            .unwrap();
        assert_eq!(out.access_token_claims["department"], "engineering");
        assert_eq!(out.id_token_claims["tier"], "gold");

        let raw_req = rx.await.unwrap();
        assert!(raw_req.contains("POST /enrich HTTP/1.1"));
        assert!(raw_req.to_lowercase().contains("authorization: basic "));
    }

    #[tokio::test]
    async fn rest_hook_client_sends_api_key_and_merges_claims() {
        let (base_url, rx) = spawn_mock_http_server(
            "200 OK",
            r#"{"access_token_claims":{"risk":"low"},"groups":["devs","verified"]}"#,
        )
        .await;
        let apis = vec![ResolvedExternalApi {
            config: ExternalApiConfig {
                name: "risk-engine".into(),
                base_url,
                timeout_ms: Some(2000),
                auth: ExternalApiAuth::ApiKey {
                    header_name: "X-Risk-Key".into(),
                    prefix: Some("ApiKey".into()),
                    api_key: "top-secret-key".into(),
                    api_key_configured: false,
                },
            },
            minted_bearer_token: None,
        }];
        let endpoint = RestHookEndpoint {
            url: "/evaluate".into(),
            api_name: Some("risk-engine".into()),
            timeout_ms: None,
            fail_open: false,
        };

        let client = HttpRestHookClient::new();
        let out = client
            .run_rest_hook(HookStage::PostAuth, &endpoint, sample_ctx(), &apis)
            .await
            .unwrap();
        assert_eq!(out.access_token_claims["risk"], "low");
        assert_eq!(out.groups, vec!["devs", "verified"]);

        let raw_req = rx.await.unwrap();
        assert!(raw_req.contains("POST /evaluate HTTP/1.1"));
        assert!(
            raw_req
                .to_lowercase()
                .contains("x-risk-key: ApiKey top-secret-key")
                || raw_req.contains("x-risk-key: ApiKey top-secret-key")
        );
    }

    #[tokio::test]
    async fn js_response_helpers_apply_claims_and_deny_on_error() {
        let (base_url, _rx) = spawn_mock_http_server(
            "200 OK",
            r#"{"profile":{"tier":"platinum"},"groups":["vip"]}"#,
        )
        .await;
        let apis = vec![ResolvedExternalApi {
            config: ExternalApiConfig {
                name: "billing".into(),
                base_url,
                timeout_ms: Some(2000),
                auth: ExternalApiAuth::None,
            },
            minted_bearer_token: None,
        }];

        let engine = QuickJsScriptEngine::new();
        let script = r#"
            const res = rciam.api.get("billing", "/lookup", { query: { email: ctx.user.email } });
            res.applyClaims(ctx, { appendGroups: true, map: { access: { billing_tier: "profile.tier" } } });
            ctx.access_token_claims.ct = res.header("content-type");
        "#;
        let out = engine
            .run_hook(HookStage::PreTokenIssue, script, sample_ctx(), &apis)
            .await
            .unwrap();
        assert_eq!(out.access_token_claims["billing_tier"], "platinum");
        assert_eq!(out.access_token_claims["ct"], "application/json");
        assert_eq!(out.groups, vec!["devs", "vip"]);

        let (err_url, _rx2) =
            spawn_mock_http_server("403 Forbidden", r#"{"error":"account_suspended"}"#).await;
        let err_apis = vec![ResolvedExternalApi {
            config: ExternalApiConfig {
                name: "billing".into(),
                base_url: err_url,
                timeout_ms: Some(2000),
                auth: ExternalApiAuth::None,
            },
            minted_bearer_token: None,
        }];
        let deny_script = r#"
            const res = rciam.api.get("billing", "/lookup");
            res.denyOnError(ctx);
        "#;
        let err = engine
            .run_hook(HookStage::PreAuth, deny_script, sample_ctx(), &err_apis)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::HookRejected(msg) if msg == "account_suspended"));
    }
}
