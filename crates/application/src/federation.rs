use std::sync::Arc;

use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::auth_context::HookStage;
use rciam_domain::models::federation::{
    AttributeMappingRule, FederatedIdentity, FederationAuthState, FederationProtocol,
    IdentityProvider,
};
use rciam_domain::models::session::Session;
use rciam_domain::models::tenant::Tenant;
use rciam_domain::models::user::User;
use rciam_domain::ports::federation::{OidcFederationClient, SamlFederationClient};
use rciam_domain::ports::repositories::{FederationRepository, SessionRepository, UserRepository};
use rciam_domain::values::ids::{SessionId, UserId};
use rciam_domain::values::web::EmailAddress;

use crate::hooks::HookPipeline;
use crate::keys::KeyManagerService;

/// Orchestrates upstream OIDC Relying Party and SAML 2.0 Service Provider login flows.
#[derive(Clone)]
pub struct FederationService {
    repo: Arc<dyn FederationRepository>,
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn SessionRepository>,
    oidc_client: Arc<dyn OidcFederationClient>,
    saml_client: Arc<dyn SamlFederationClient>,
    hooks: HookPipeline,
    key_manager: Option<KeyManagerService>,
}

impl FederationService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn FederationRepository>,
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn SessionRepository>,
        oidc_client: Arc<dyn OidcFederationClient>,
        saml_client: Arc<dyn SamlFederationClient>,
        hooks: HookPipeline,
    ) -> Self {
        Self {
            repo,
            users,
            sessions,
            oidc_client,
            saml_client,
            hooks,
            key_manager: None,
        }
    }

    #[must_use]
    pub fn with_key_manager(mut self, key_manager: KeyManagerService) -> Self {
        self.key_manager = Some(key_manager);
        self
    }

    pub async fn list_enabled_idps_for_tags(
        &self,
        tenant_id: rciam_domain::values::ids::TenantId,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<IdentityProvider>, DomainError> {
        let idps = self.repo.list_idps(tenant_id).await?;
        Ok(idps
            .into_iter()
            .filter(|i| {
                i.enabled && rciam_domain::models::tags_match_required(&i.tags, required_tags)
            })
            .collect())
    }

    pub async fn start_oidc_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
    ) -> Result<String, DomainError> {
        self.start_oidc_login_with_tags(
            tenant,
            idp_slug,
            return_to,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    pub async fn start_oidc_login_with_tags(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, required_tags) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "identity provider '{}' does not match required tags",
                    idp.slug
                ),
            });
        }
        let cfg = idp
            .oidc
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;

        let state = Uuid::new_v4().simple().to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let now = Utc::now();
        self.repo
            .save_state(&FederationAuthState {
                state: state.clone(),
                tenant_id: tenant.id,
                idp_slug: idp.slug.clone(),
                nonce: Some(nonce.clone()),
                code_verifier: None,
                return_to,
                expires_at: now + Duration::minutes(10),
                created_at: now,
            })
            .await?;

        let callback = tenant
            .issuer
            .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));
        let mut url = Url::parse(&cfg.authorization_endpoint)
            .map_err(|e| DomainError::Validation(format!("invalid authorization_endpoint: {e}")))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("scope", &cfg.scopes)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce);

        Ok(url.into())
    }

    pub async fn finish_oidc_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        state: &str,
        code: &str,
    ) -> Result<(Session, Option<String>), DomainError> {
        let auth_state = self
            .repo
            .consume_state(tenant.id, state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired federation state".into(),
            })?;

        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Oidc)
            .await?;
        let cfg = idp
            .oidc
            .clone()
            .ok_or_else(|| DomainError::Internal("OIDC IdP missing oidc config".into()))?;
        let callback = tenant
            .issuer
            .endpoint(&format!("/federation/oidc/{}/callback", idp.slug));

        let decrypt_keys = if let Some(km) = &self.key_manager {
            km.list_valid_encryption_keys(tenant.id).await?
        } else {
            Vec::new()
        };

        let ident = self
            .oidc_client
            .exchange_code_with_keys(
                &cfg,
                code,
                &callback,
                auth_state.code_verifier.as_deref(),
                &decrypt_keys,
            )
            .await?;

        let session = self
            .jit_provision_and_login(tenant, &idp, ident, "oidc")
            .await?;
        Ok((session, auth_state.return_to))
    }

    pub async fn start_saml_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
    ) -> Result<String, DomainError> {
        self.start_saml_login_with_tags(
            tenant,
            idp_slug,
            return_to,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    pub async fn start_saml_login_with_tags(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        return_to: Option<String>,
        required_tags: &std::collections::BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        if !rciam_domain::models::tags_match_required(&idp.tags, required_tags) {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: format!(
                    "identity provider '{}' does not match required tags",
                    idp.slug
                ),
            });
        }
        let cfg = idp
            .saml
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let relay_state = Uuid::new_v4().simple().to_string();
        let now = Utc::now();
        self.repo
            .save_state(&FederationAuthState {
                state: relay_state.clone(),
                tenant_id: tenant.id,
                idp_slug: idp.slug.clone(),
                nonce: None,
                code_verifier: None,
                return_to,
                expires_at: now + Duration::minutes(10),
                created_at: now,
            })
            .await?;

        let acs_url = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{}/acs", idp.slug));
        self.saml_client.build_authn_request_url(
            tenant.issuer.as_str(),
            &acs_url,
            &cfg,
            &relay_state,
        )
    }

    pub async fn finish_saml_login(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        relay_state: &str,
        saml_response_b64: &str,
    ) -> Result<(Session, Option<String>), DomainError> {
        let auth_state = self
            .repo
            .consume_state(tenant.id, relay_state)
            .await?
            .filter(|s| s.idp_slug == idp_slug)
            .ok_or_else(|| DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "invalid or expired SAML RelayState".into(),
            })?;

        let idp = self
            .load_enabled_idp(tenant, idp_slug, FederationProtocol::Saml2)
            .await?;
        let cfg = idp
            .saml
            .clone()
            .ok_or_else(|| DomainError::Internal("SAML IdP missing saml config".into()))?;

        let ident = self
            .saml_client
            .parse_saml_response(saml_response_b64, &cfg)
            .await?;

        let session = self
            .jit_provision_and_login(tenant, &idp, ident, "saml")
            .await?;
        Ok((session, auth_state.return_to))
    }

    #[must_use]
    pub fn sp_metadata_xml(&self, tenant: &Tenant, idp_slug: &str) -> String {
        let entity_id = tenant.issuer.as_str();
        let acs = tenant
            .issuer
            .endpoint(&format!("/federation/saml/{idp_slug}/acs"));
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        )
    }

    async fn load_enabled_idp(
        &self,
        tenant: &Tenant,
        idp_slug: &str,
        expected: FederationProtocol,
    ) -> Result<IdentityProvider, DomainError> {
        let idp = self
            .repo
            .find_idp_by_slug(tenant.id, idp_slug)
            .await?
            .ok_or(DomainError::TenantNotFound)?;
        if !idp.enabled || idp.protocol != expected {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::AccessDenied,
                description: "identity provider is disabled or protocol mismatch".into(),
            });
        }
        Ok(idp)
    }

    async fn jit_provision_and_login(
        &self,
        tenant: &Tenant,
        idp: &IdentityProvider,
        ident: FederatedIdentity,
        amr_protocol: &str,
    ) -> Result<Session, DomainError> {
        let email = match ident.email {
            Some(e) => e,
            None => EmailAddress::parse(format!(
                "{}@{}.federated.local",
                ident
                    .subject
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
                idp.slug
            ))?,
        };

        let existing = self.users.find_by_email(tenant.id, &email).await?;
        let now = Utc::now();
        let mut attributes = existing
            .as_ref()
            .map(|u| u.attributes.clone())
            .unwrap_or_default();

        apply_attribute_mapping(&idp.attribute_mapping, &ident.raw_claims, &mut attributes);

        let user = User {
            id: existing.as_ref().map_or_else(UserId::new, |u| u.id),
            tenant_id: tenant.id,
            email,
            email_verified: ident.email_verified,
            display_name: ident
                .display_name
                .or_else(|| existing.as_ref().and_then(|u| u.display_name.clone())),
            password_hash: existing.as_ref().and_then(|u| u.password_hash.clone()),
            attributes,
            tags: existing.map_or_else(|| idp.tags.clone(), |u| u.tags),
            enabled: true,
            created_at: now,
            updated_at: now,
        };

        let mut ctx = HookPipeline::build_context(
            tenant,
            HookStage::PostAuth,
            "",
            None,
            vec![],
            Some(&user),
            vec![],
        );
        ctx.upstream_claims = Some(ident.raw_claims);
        self.hooks
            .run_if_configured(tenant, HookStage::PostAuth, ctx)
            .await?;

        self.users.upsert(&user).await?;

        let session = Session {
            id: SessionId::new(),
            tenant_id: tenant.id,
            user_id: user.id,
            amr: vec!["fed".into(), amr_protocol.into()],
            expires_at: now + Duration::hours(24),
            revoked_at: None,
            created_at: now,
        };
        self.sessions.create(&session).await?;
        Ok(session)
    }
}

fn apply_attribute_mapping(
    rules: &[AttributeMappingRule],
    upstream: &serde_json::Map<String, serde_json::Value>,
    target: &mut serde_json::Map<String, serde_json::Value>,
) {
    for rule in rules {
        if let Some(val) = upstream.get(&rule.source_claim) {
            target.insert(rule.target_attribute.clone(), val.clone());
        }
    }
}
