use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::{
    AuthContext, ExternalApiAuth, HookStage, RequestMetadata, ResolvedExternalApi,
    TenantHookContext, UserContext,
};
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::scripting::{RestHookClient, ScriptEngine};
use rciam_domain::values::ids::TenantId;
use uuid::Uuid;

use crate::keys::KeyManagerService;

type ClientCredentialsCache = Arc<RwLock<HashMap<(TenantId, String), (String, i64)>>>;

/// Executes tenant-configured REST and JS hooks (`pre_auth`, `post_auth`, `pre_token_issue`)
/// and merges resulting `AuthContext` claim mutations into issued tokens.
#[derive(Clone)]
pub struct HookPipeline {
    engine: Arc<dyn ScriptEngine>,
    rest_client: Option<Arc<dyn RestHookClient>>,
    keys: Option<KeyManagerService>,
    signer: Option<Arc<dyn TokenSigner>>,
    client_credentials_cache: ClientCredentialsCache,
}

impl HookPipeline {
    #[must_use]
    pub fn new(engine: Arc<dyn ScriptEngine>) -> Self {
        Self {
            engine,
            rest_client: None,
            keys: None,
            signer: None,
            client_credentials_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn with_rest_client(mut self, rest_client: Arc<dyn RestHookClient>) -> Self {
        self.rest_client = Some(rest_client);
        self
    }

    #[must_use]
    pub fn with_token_issuer(
        mut self,
        keys: KeyManagerService,
        signer: Arc<dyn TokenSigner>,
    ) -> Self {
        self.keys = Some(keys);
        self.signer = Some(signer);
        self
    }

    #[must_use]
    pub fn build_context(
        tenant: &Tenant,
        stage: HookStage,
        client_id: &str,
        grant_type: Option<&str>,
        scopes: Vec<String>,
        user: Option<&User>,
        groups: Vec<String>,
    ) -> AuthContext {
        AuthContext {
            stage,
            tenant_id: tenant.id.as_uuid().to_string(),
            tenant_slug: tenant.slug.as_str().to_owned(),
            tenant: TenantHookContext {
                id: tenant.id.as_uuid().to_string(),
                slug: tenant.slug.as_str().to_owned(),
                display_name: tenant.display_name.clone(),
                issuer: tenant.issuer.as_str().to_owned(),
                attributes: tenant.settings.attributes.clone(),
            },
            request: RequestMetadata {
                client_id: client_id.to_owned(),
                grant_type: grant_type.map(str::to_owned),
                scopes,
            },
            user: user.map(|u| UserContext {
                id: u.id.as_uuid().to_string(),
                email: u.email.as_str().to_owned(),
                email_verified: u.email_verified,
                display_name: u.display_name.clone(),
                attributes: u.attributes.clone(),
            }),
            groups,
            upstream_claims: None,
            access_token_claims: serde_json::Map::new(),
            id_token_claims: serde_json::Map::new(),
            rest_response: None,
            denied_reason: None,
        }
    }

    pub async fn run_if_configured(
        &self,
        tenant: &Tenant,
        stage: HookStage,
        mut ctx: AuthContext,
    ) -> Result<AuthContext, DomainError> {
        ctx.stage = stage;
        let rest_hook = tenant
            .settings
            .hooks
            .rest_for(stage)
            .filter(|ep| !ep.url.trim().is_empty());
        let js_script = tenant
            .settings
            .hooks
            .script_for(stage)
            .filter(|s| !s.trim().is_empty());

        if rest_hook.is_none() && js_script.is_none() {
            return Ok(ctx);
        }

        let apis = self.resolve_external_apis(tenant).await?;

        if let (Some(endpoint), Some(rest)) = (rest_hook, &self.rest_client) {
            ctx = rest.run_rest_hook(stage, endpoint, ctx, &apis).await?;
        }

        if let Some(script) = js_script {
            ctx = self.engine.run_hook(stage, script, ctx, &apis).await?;
        }

        Ok(ctx)
    }

    async fn resolve_external_apis(
        &self,
        tenant: &Tenant,
    ) -> Result<Vec<ResolvedExternalApi>, DomainError> {
        let mut resolved = Vec::with_capacity(tenant.settings.external_apis.len());
        let mut cached_signing_key = None;

        for api in &tenant.settings.external_apis {
            let minted_bearer_token = match &api.auth {
                ExternalApiAuth::ClientCredentials {
                    client_id,
                    audience,
                    scopes,
                    ttl_secs,
                } => {
                    let (Some(keys), Some(signer)) = (&self.keys, &self.signer) else {
                        return Err(DomainError::Internal(format!(
                            "external API '{}' uses client_credentials auth, but hook token issuer is not configured",
                            api.name
                        )));
                    };

                    let now = Utc::now().timestamp();
                    let cached_token = self
                        .client_credentials_cache
                        .read()
                        .ok()
                        .and_then(|guard| {
                            guard
                                .get(&(tenant.id, api.name.clone()))
                                .filter(|(_, exp)| now < exp.saturating_sub(30))
                                .map(|(token, _)| token.clone())
                        });

                    if let Some(token) = cached_token {
                        Some(token)
                    } else {
                        if cached_signing_key.is_none() {
                            cached_signing_key = Some(keys.ensure_active_key(tenant.id).await?);
                        }
                        let Some(signing_key) = cached_signing_key.as_ref() else {
                            return Err(DomainError::Internal("missing active signing key".into()));
                        };

                        let ttl = (*ttl_secs).max(10);
                        let exp = now.saturating_add(i64::try_from(ttl).unwrap_or(300));
                        let aud = audience
                            .as_deref()
                            .filter(|a| !a.trim().is_empty())
                            .unwrap_or(api.base_url.as_str());
                        let scope_str = scopes.join(" ");
                        let claims = serde_json::json!({
                            "iss": tenant.issuer.as_str(),
                            "sub": client_id,
                            "aud": aud,
                            "iat": now,
                            "exp": exp,
                            "jti": Uuid::new_v4().to_string(),
                            "client_id": client_id,
                            "tenant_id": tenant.id.as_uuid().to_string(),
                            "tenant_slug": tenant.slug.as_str(),
                            "scope": scope_str,
                        });
                        let token = signer.sign_jwt(signing_key, &claims).await?;
                        if let Ok(mut guard) = self.client_credentials_cache.write() {
                            guard.insert((tenant.id, api.name.clone()), (token.clone(), exp));
                        }
                        Some(token)
                    }
                }
                _ => None,
            };

            resolved.push(ResolvedExternalApi {
                config: api.clone(),
                minted_bearer_token,
            });
        }

        Ok(resolved)
    }

    /// Merges custom claims produced by JS hooks into a JWT JSON object,
    /// preserving core security claims (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `tenant_id`, `tenant_slug`).
    pub fn merge_custom_claims(
        target: &mut serde_json::Value,
        custom: &serde_json::Map<String, serde_json::Value>,
    ) {
        const RESERVED: &[&str] = &[
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "jti",
            "tenant_id",
            "tenant_slug",
        ];
        let Some(obj) = target.as_object_mut() else {
            return;
        };
        for (k, v) in custom {
            if !RESERVED.contains(&k.as_str()) {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
}

