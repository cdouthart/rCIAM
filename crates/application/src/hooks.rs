use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use rciam_domain::error::DomainError;
use rciam_domain::models::audit::{AuditDetails, AuditEventDraft, AuditOutcome, TenantRef};
use rciam_domain::models::auth_context::{
    AuthContext, ExternalApiAuth, HookStage, RequestMetadata, ResolvedExternalApi,
    RestHookEndpoint, TenantHookContext, UserContext,
};
use rciam_domain::models::security::is_reserved_jwt_claim;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::TokenSigner;
use rciam_domain::ports::scripting::{RestHookClient, ScriptEngine};
use rciam_domain::values::ids::TenantId;
use uuid::Uuid;

use crate::audit::NoopAuditPublisher;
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
    audit: Arc<dyn AuditPublisher>,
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
            audit: Arc::new(NoopAuditPublisher),
        }
    }

    #[must_use]
    pub fn with_audit_publisher(mut self, audit: Arc<dyn AuditPublisher>) -> Self {
        self.audit = audit;
        self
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

    /// Clears all cached external-API `client_credentials` tokens across all tenants.
    pub fn invalidate_all_client_credentials(&self) {
        if let Ok(mut guard) = self.client_credentials_cache.write() {
            guard.clear();
        }
    }

    /// Clears cached external-API `client_credentials` tokens for a single tenant.
    pub fn invalidate_tenant_client_credentials(&self, tenant_id: TenantId) {
        if let Ok(mut guard) = self.client_credentials_cache.write() {
            guard.retain(|(tid, _), _| *tid != tenant_id);
        }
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
            client: None,
            org: None,
            request: RequestMetadata {
                client_id: client_id.to_owned(),
                grant_type: grant_type.map(str::to_owned),
                scopes,
                resources: Vec::new(),
            },
            user: user.map(|u| UserContext {
                id: u.id.as_uuid().to_string(),
                email: u.email.as_str().to_owned(),
                email_verified: u.email_verified,
                display_name: u.display_name.clone(),
                attributes: u.attributes.clone(),
            }),
            groups,
            roles: Vec::new(),
            client_roles: Vec::new(),
            permissions: Vec::new(),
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
        ctx: AuthContext,
    ) -> Result<AuthContext, DomainError> {
        let rest_hook = tenant.settings.hooks.rest_for(stage);
        let js_script = tenant.settings.hooks.script_for(stage);
        self.execute_hook_step(tenant, stage, rest_hook, js_script, ctx)
            .await
    }

    /// Executes an inline script and/or REST endpoint hook for a flow step,
    /// reusing `resolve_external_apis`, `RestHookClient`, and `ScriptEngine::run_hook`.
    pub async fn run_inline_script(
        &self,
        tenant: &Tenant,
        stage: HookStage,
        script: Option<&str>,
        rest_endpoint: Option<&RestHookEndpoint>,
        ctx: AuthContext,
    ) -> Result<AuthContext, DomainError> {
        self.execute_hook_step(tenant, stage, rest_endpoint, script, ctx)
            .await
    }

    async fn execute_hook_step(
        &self,
        tenant: &Tenant,
        stage: HookStage,
        rest_hook: Option<&RestHookEndpoint>,
        js_script: Option<&str>,
        mut ctx: AuthContext,
    ) -> Result<AuthContext, DomainError> {
        ctx.stage = stage;
        let rest_hook = rest_hook.filter(|ep| !ep.url.trim().is_empty());
        let js_script = js_script.filter(|s| !s.trim().is_empty());

        if rest_hook.is_none() && js_script.is_none() {
            return Ok(ctx);
        }

        let apis = self.resolve_external_apis(tenant).await?;

        if let (Some(endpoint), Some(rest)) = (rest_hook, &self.rest_client) {
            ctx = match rest.run_rest_hook(stage, endpoint, ctx, &apis).await {
                Ok(next) => next,
                Err(err) => {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                        None,
                        AuditDetails::HookRejected {
                            hook_point: format!("{stage:?}"),
                            reason_code: "rest_hook_rejected".into(),
                        },
                    ));
                    return Err(err);
                }
            };
        }

        if let Some(script) = js_script {
            ctx = match self.engine.run_hook(stage, script, ctx, &apis).await {
                Ok(next) => next,
                Err(err) => {
                    self.audit.publish(AuditEventDraft::new(
                        AuditOutcome::Denied,
                        TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                        None,
                        AuditDetails::HookRejected {
                            hook_point: format!("{stage:?}"),
                            reason_code: "js_hook_rejected".into(),
                        },
                    ));
                    return Err(err);
                }
            };
        }

        if ctx.denied_reason.is_some() {
            self.audit.publish(AuditEventDraft::new(
                AuditOutcome::Denied,
                TenantRef::new(Some(tenant.id), Some(tenant.slug.as_str().to_owned())),
                None,
                AuditDetails::HookRejected {
                    hook_point: format!("{stage:?}"),
                    reason_code: "hook_denied".into(),
                },
            ));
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
                    let cached_token =
                        self.client_credentials_cache.read().ok().and_then(|guard| {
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

    /// Merges custom claims produced by JS/REST hooks or token contracts into a JWT JSON object,
    /// preserving all reserved OAuth 2.0 / OIDC / rCIAM security claims (`RESERVED_JWT_CLAIMS`).
    pub fn merge_custom_claims(
        target: &mut serde_json::Value,
        custom: &serde_json::Map<String, serde_json::Value>,
    ) {
        let Some(obj) = target.as_object_mut() else {
            return;
        };
        for (k, v) in custom {
            if !is_reserved_jwt_claim(k.as_str()) {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rciam_domain::models::security::RESERVED_JWT_CLAIMS;

    use super::*;

    #[test]
    fn merge_custom_claims_blocks_all_reserved_jwt_claims() {
        let mut target = serde_json::json!({
            "iss": "https://auth.example.com/t/acme",
            "sub": "user-1",
            "aud": "api",
            "exp": 9999999999_i64,
            "iat": 1700000000_i64,
            "nbf": 1700000000_i64,
            "jti": "orig-jti",
            "azp": "orig-client",
            "cnf": {"jkt": "orig-thumbprint"},
            "act": {"sub": "orig-actor"},
            "scope": "openid profile",
            "scp": ["openid", "profile"],
            "client_id": "orig-client",
            "tenant_id": "orig-tenant-id",
            "tenant_slug": "acme",
            "sid": "orig-sid",
            "nonce": "orig-nonce",
            "amr": ["pwd"],
            "acr": "urn:rciam:loa:1",
            "auth_time": 1700000000_i64
        });
        let original = target.clone();

        let mut custom = serde_json::Map::new();
        for &reserved in RESERVED_JWT_CLAIMS {
            custom.insert(
                reserved.to_owned(),
                serde_json::Value::String("rciam:admin:global".into()),
            );
        }
        custom.insert(
            "custom_org".into(),
            serde_json::Value::String("engineering".into()),
        );

        HookPipeline::merge_custom_claims(&mut target, &custom);

        for &reserved in RESERVED_JWT_CLAIMS {
            assert_eq!(
                target.get(reserved),
                original.get(reserved),
                "reserved claim '{reserved}' must not be overwritten by hooks"
            );
        }
        assert_eq!(
            target.get("custom_org"),
            Some(&serde_json::Value::String("engineering".into()))
        );
    }

    #[test]
    fn invalidate_client_credentials_clears_expected_entries() {
        struct NoopEngine;
        #[async_trait::async_trait]
        impl ScriptEngine for NoopEngine {
            async fn run_hook(
                &self,
                _stage: HookStage,
                _script: &str,
                ctx: AuthContext,
                _apis: &[ResolvedExternalApi],
            ) -> Result<AuthContext, DomainError> {
                Ok(ctx)
            }
        }

        let pipeline = HookPipeline::new(Arc::new(NoopEngine));
        let tenant_a = TenantId::new();
        let tenant_b = TenantId::new();
        let future_exp = Utc::now().timestamp() + 300;
        {
            let mut guard = pipeline.client_credentials_cache.write().unwrap();
            guard.insert(
                (tenant_a, "billing".to_owned()),
                ("tok-a-1".to_owned(), future_exp),
            );
            guard.insert(
                (tenant_a, "crm".to_owned()),
                ("tok-a-2".to_owned(), future_exp),
            );
            guard.insert(
                (tenant_b, "billing".to_owned()),
                ("tok-b-1".to_owned(), future_exp),
            );
        }

        pipeline.invalidate_tenant_client_credentials(tenant_a);
        {
            let guard = pipeline.client_credentials_cache.read().unwrap();
            assert!(!guard.contains_key(&(tenant_a, "billing".to_owned())));
            assert!(!guard.contains_key(&(tenant_a, "crm".to_owned())));
            assert!(guard.contains_key(&(tenant_b, "billing".to_owned())));
        }

        pipeline.invalidate_all_client_credentials();
        assert!(pipeline.client_credentials_cache.read().unwrap().is_empty());
    }
}
