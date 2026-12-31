use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::sync::RwLock;
use url::{Host, Url};

use crate::http_ssrf::{
    SsrfHttpClient, SsrfHttpRequest, SsrfPolicy, is_ip_allowed, is_non_public_ip,
};

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind, ClientOboPolicy};
use rciam_domain::models::resource::{
    ClientResourceAccessMode, ClientResourcePolicy, ClientResourceRule,
    ExternalResourceDefaultAccess,
};
use rciam_domain::models::tenant::{CimdPolicy, Tenant, default_global_scopes};
use rciam_domain::ports::repositories::CimdResolver;
use rciam_domain::values::ids::ClientId;
use rciam_domain::values::oauth::{GrantType, Scope, ScopeSet};
use rciam_domain::values::web::RedirectUri;

#[derive(Debug, Clone, Deserialize)]
struct CimdDocument {
    client_id: String,
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    scope: Option<String>,
    token_endpoint_auth_method: Option<String>,
    jwks: Option<serde_json::Value>,
    jwks_uri: Option<String>,
    #[serde(default)]
    resources: Vec<String>,
}

#[derive(Clone)]
struct CachedDocument {
    doc: CimdDocument,
    expires_at: DateTime<Utc>,
}

const DEFAULT_CIMD_CACHE_MAX_ENTRIES: usize = 1024;
const MAX_CIMD_BODY_BYTES: usize = 262_144;

/// Resolves and caches OAuth Client ID Metadata Documents (`https://` client_ids).
pub struct HttpCimdResolver {
    http: SsrfHttpClient,
    cache: RwLock<HashMap<String, CachedDocument>>,
    ttl: Duration,
    max_entries: usize,
    allow_localhost: bool,
}

impl HttpCimdResolver {
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self::with_max_entries(ttl, DEFAULT_CIMD_CACHE_MAX_ENTRIES)
    }

    #[must_use]
    pub fn with_max_entries(ttl: Duration, max_entries: usize) -> Self {
        Self {
            http: SsrfHttpClient::new(),
            cache: RwLock::new(HashMap::new()),
            ttl,
            max_entries: max_entries.max(1),
            allow_localhost: false,
        }
    }

    /// Opt-in flag allowing loopback CIMD targets (`localhost` / `127.0.0.1` / `[::1]`) for local tests.
    #[must_use]
    pub fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    async fn insert_cache(&self, cache_key: String, doc: CimdDocument, expires_at: DateTime<Utc>) {
        let mut cache = self.cache.write().await;
        if cache.len() >= self.max_entries && !cache.contains_key(&cache_key) {
            let now = Utc::now();
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= self.max_entries
                && let Some(earliest_key) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&earliest_key);
            }
        }
        cache.insert(cache_key, CachedDocument { doc, expires_at });
    }

    fn host_matches(host: &str, pattern: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            return h == suffix || h.ends_with(&format!(".{suffix}"));
        }
        h == p
    }

    fn is_private_host(host: &str, allow_localhost: bool) -> bool {
        let lower = host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if lower.is_empty() || lower.ends_with(".local") || lower.ends_with(".internal") {
            return true;
        }
        if !allow_localhost && (lower == "localhost" || lower.ends_with(".localhost")) {
            return true;
        }
        if let Ok(ip) = lower.parse::<IpAddr>() {
            return !is_ip_allowed(ip, allow_localhost);
        }
        false
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn validate_policy(policy: &CimdPolicy, client_id: &ClientId) -> Result<(), DomainError> {
        Self::validate_policy_with_options(policy, client_id, false)
    }

    fn validate_policy_with_options(
        policy: &CimdPolicy,
        client_id: &ClientId,
        allow_localhost: bool,
    ) -> Result<(), DomainError> {
        if !policy.enabled {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "CIMD is disabled for this tenant".into(),
            });
        }

        let parsed = Url::parse(client_id.as_str()).map_err(|_| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "client_id is not a valid https:// CIMD URL".into(),
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "CIMD client_id URL must not contain userinfo".into(),
            });
        }
        let host = parsed.host_str().ok_or_else(|| DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description: "CIMD client_id URL is missing a host".into(),
        })?;
        let is_loopback_host = match parsed.host() {
            Some(Host::Ipv4(v4)) => v4.is_loopback(),
            Some(Host::Ipv6(v6)) => v6.is_loopback(),
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        match parsed.scheme() {
            "https" => {}
            "http" if allow_localhost && is_loopback_host => {}
            _ => {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "CIMD client_id must use https://".into(),
                });
            }
        }

        if (policy.block_private_networks || !allow_localhost)
            && Self::is_private_host(host, allow_localhost)
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "CIMD host is blocked by private network SSRF policy".into(),
            });
        }
        if let Some(ip) = match parsed.host() {
            Some(Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
            Some(Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
            _ => None,
        } && is_non_public_ip(ip)
            && !(allow_localhost && ip.is_loopback())
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: "CIMD IP is blocked by private network SSRF policy".into(),
            });
        }

        if !policy.allowed_domains.is_empty()
            && !policy
                .allowed_domains
                .iter()
                .any(|p| Self::host_matches(host, p))
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: format!("CIMD domain '{host}' is not in tenant allowed_domains"),
            });
        }

        if policy
            .blocked_domains
            .iter()
            .any(|p| Self::host_matches(host, p))
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description: format!("CIMD domain '{host}' is blocked by tenant policy"),
            });
        }

        Ok(())
    }

    fn parse_document(
        tenant: &Tenant,
        expected_client_id: &ClientId,
        doc: CimdDocument,
    ) -> Result<Client, DomainError> {
        if doc.client_id != expected_client_id.as_str() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: "CIMD document client_id mismatch".into(),
            });
        }

        let auth_method = match doc.token_endpoint_auth_method.as_deref() {
            None | Some("none") => ClientAuthMethod::None,
            Some("private_key_jwt") => ClientAuthMethod::PrivateKeyJwt,
            Some(other) => {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: format!(
                        "CIMD clients cannot use auth method '{other}' (only 'none' or 'private_key_jwt')"
                    ),
                });
            }
        };

        let kind = if auth_method == ClientAuthMethod::PrivateKeyJwt {
            ClientKind::Confidential
        } else {
            ClientKind::Public
        };

        let redirect_uris = doc
            .redirect_uris
            .into_iter()
            .map(RedirectUri::parse)
            .collect::<Result<Vec<_>, _>>()?;

        let policy = &tenant.settings.cimd;
        let permitted_grants: BTreeSet<GrantType> = if policy.allowed_grants.is_empty() {
            [GrantType::AuthorizationCode, GrantType::RefreshToken]
                .into_iter()
                .filter(|g| tenant.settings.allowed_grants.contains(g))
                .collect()
        } else {
            policy
                .allowed_grants
                .iter()
                .filter(|&g| tenant.settings.allowed_grants.contains(g))
                .cloned()
                .collect()
        };

        let mut allowed_grants = BTreeSet::new();
        if doc.grant_types.is_empty() {
            for g in [GrantType::AuthorizationCode, GrantType::RefreshToken] {
                if permitted_grants.contains(&g) {
                    allowed_grants.insert(g);
                }
            }
        } else {
            for g in doc.grant_types {
                if let Ok(parsed) =
                    serde_json::from_value::<GrantType>(serde_json::Value::String(g))
                    && permitted_grants.contains(&parsed)
                {
                    allowed_grants.insert(parsed);
                }
            }
        }

        if allowed_grants.contains(&GrantType::TokenExchange)
            && policy.require_private_key_jwt_for_obo
            && auth_method != ClientAuthMethod::PrivateKeyJwt
        {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::UnauthorizedClient,
                description:
                    "CIMD clients using token-exchange must authenticate with private_key_jwt"
                        .into(),
            });
        }

        let requested_scopes = match doc.scope.as_deref() {
            Some(s) => ScopeSet::parse_space_delimited(s)?,
            None => ScopeSet::from_scopes([
                Scope::parse("openid")?,
                Scope::parse("profile")?,
                Scope::parse("email")?,
                Scope::parse("offline_access")?,
            ]),
        };

        let permitted_scope_names: BTreeSet<String> = if policy.allowed_scopes.is_empty() {
            tenant
                .settings
                .effective_scopes(&default_global_scopes())
                .into_iter()
                .map(|s| s.name)
                .collect()
        } else {
            policy.allowed_scopes.iter().cloned().collect()
        };

        let blocked_scope_names: BTreeSet<&str> =
            policy.blocked_scopes.iter().map(String::as_str).collect();

        let allowed_scopes = ScopeSet::from_scopes(
            requested_scopes
                .iter()
                .filter(|s| {
                    let name = s.as_str();
                    permitted_scope_names.contains(name) && !blocked_scope_names.contains(name)
                })
                .cloned(),
        );

        let res_pol = &policy.resource_policy;
        let resource_policy = match res_pol.default_access {
            ExternalResourceDefaultAccess::DenyAll => ClientResourcePolicy {
                mode: ClientResourceAccessMode::AllowList,
                rules: Vec::new(),
            },
            ExternalResourceDefaultAccess::AllowPolicyList => {
                let rules = res_pol
                    .allowed_resources
                    .iter()
                    .filter(|r| !res_pol.blocked_resources.iter().any(|b| b == *r))
                    .filter(|r| {
                        !res_pol.honor_document_resources
                            || doc.resources.is_empty()
                            || doc.resources.iter().any(|dr| dr == *r)
                    })
                    .map(|r| ClientResourceRule {
                        resource_identifier: r.clone(),
                        allowed_scopes: None,
                        allowed_grants: None,
                    })
                    .collect();
                ClientResourcePolicy {
                    mode: ClientResourceAccessMode::AllowList,
                    rules,
                }
            }
            ExternalResourceDefaultAccess::AllowAllTenantResources => {
                if res_pol.honor_document_resources && !doc.resources.is_empty() {
                    let rules = doc
                        .resources
                        .into_iter()
                        .filter(|r| !res_pol.blocked_resources.iter().any(|b| b == r))
                        .map(|r| ClientResourceRule {
                            resource_identifier: r,
                            allowed_scopes: None,
                            allowed_grants: None,
                        })
                        .collect();
                    ClientResourcePolicy {
                        mode: ClientResourceAccessMode::AllowList,
                        rules,
                    }
                } else {
                    let rules = res_pol
                        .blocked_resources
                        .iter()
                        .map(|r| ClientResourceRule {
                            resource_identifier: r.clone(),
                            allowed_scopes: None,
                            allowed_grants: None,
                        })
                        .collect();
                    ClientResourcePolicy {
                        mode: ClientResourceAccessMode::DenyList,
                        rules,
                    }
                }
            }
        };

        let now = Utc::now();
        Ok(Client {
            id: expected_client_id.clone(),
            tenant_id: tenant.id,
            name: doc
                .client_name
                .unwrap_or_else(|| expected_client_id.as_str().to_owned()),
            kind,
            auth_method,
            secret_hash: None,
            jwks: doc.jwks,
            jwks_uri: doc.jwks_uri,
            redirect_uris,
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants,
            allowed_scopes,
            resource_policy,
            consent_required: true,
            dpop_bound_access_tokens: false,
            enabled: true,
            obo_policy: ClientOboPolicy::default(),
            token_contract: None,
            auth_flow_slug: None,
            organization_mode: rciam_domain::models::client::ClientOrganizationMode::Disabled,
            software_id: None,
            admin_email: None,
            secret_rotation_policy: None,
            secret_rotation_webhook_url: None,
            secret_rotation_webhook_secret: None,
            previous_secret_hash: None,
            previous_secret_expires_at: None,
            client_secret_rotated_at: None,
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        })
    }
}

#[async_trait]
impl CimdResolver for HttpCimdResolver {
    async fn resolve(&self, tenant: &Tenant, client_id: &ClientId) -> Result<Client, DomainError> {
        Self::validate_policy_with_options(&tenant.settings.cimd, client_id, self.allow_localhost)?;

        let cache_key = format!("{}:{}", tenant.id.as_uuid(), client_id.as_str());
        if let Some(entry) = self.cache.read().await.get(&cache_key)
            && entry.expires_at > Utc::now()
        {
            return Self::parse_document(tenant, client_id, entry.doc.clone());
        }

        let ssrf_policy = SsrfPolicy::strict()
            .with_allow_localhost(self.allow_localhost)
            .with_timeout(Duration::from_secs(5))
            .with_max_body_bytes(MAX_CIMD_BODY_BYTES);

        let resp = self
            .http
            .send(SsrfHttpRequest::get(client_id.as_str()), &ssrf_policy)
            .await
            .map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("failed to fetch CIMD document: {e}"),
            })?;

        if !resp.status.is_success() {
            return Err(DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("CIMD endpoint returned HTTP {}", resp.status),
            });
        }

        let doc: CimdDocument =
            serde_json::from_slice(&resp.body).map_err(|e| DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                description: format!("invalid CIMD JSON: {e}"),
            })?;

        let client = Self::parse_document(tenant, client_id, doc.clone())?;
        let expires_at = Utc::now()
            + chrono::Duration::from_std(self.ttl).unwrap_or(chrono::Duration::minutes(5));
        self.insert_cache(cache_key, doc, expires_at).await;
        Ok(client)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rciam_domain::models::tenant::TenantSettings;
    use rciam_domain::values::ids::TenantId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    fn sample_tenant(cimd: CimdPolicy) -> Tenant {
        let now = Utc::now();
        let settings = TenantSettings {
            cimd,
            ..TenantSettings::default()
        };
        Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev".into(),
            issuer: IssuerUrl::parse("https://auth.example.com/t/dev").unwrap(),
            enabled: true,
            settings,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn cimd_policy_enforces_enabled_domains_and_ssrf() {
        let cid = ClientId::parse("https://app.partner.example.com/oauth/client.json").unwrap();
        let localhost_cid = ClientId::parse("https://127.0.0.1/client.json").unwrap();

        let disabled = CimdPolicy {
            enabled: false,
            ..Default::default()
        };
        assert!(HttpCimdResolver::validate_policy(&disabled, &cid).is_err());

        let allowlist = CimdPolicy {
            allowed_domains: vec!["*.partner.example.com".into()],
            ..Default::default()
        };
        assert!(HttpCimdResolver::validate_policy(&allowlist, &cid).is_ok());

        let blocked = CimdPolicy {
            allowed_domains: vec!["*.partner.example.com".into()],
            blocked_domains: vec!["app.partner.example.com".into()],
            ..Default::default()
        };
        assert!(HttpCimdResolver::validate_policy(&blocked, &cid).is_err());

        assert!(HttpCimdResolver::validate_policy(&CimdPolicy::default(), &localhost_cid).is_err());
    }

    #[test]
    fn cimd_parse_document_intersects_scopes_and_grants() {
        let tenant = sample_tenant(CimdPolicy {
            allowed_scopes: vec!["openid".into(), "profile".into()],
            allowed_grants: vec![GrantType::AuthorizationCode],
            ..Default::default()
        });
        let cid = ClientId::parse("https://app.example.com/client.json").unwrap();
        let doc = CimdDocument {
            client_id: cid.as_str().to_owned(),
            client_name: Some("External App".into()),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            scope: Some("openid profile email admin:all".into()),
            token_endpoint_auth_method: Some("none".into()),
            jwks: None,
            jwks_uri: None,
            resources: Vec::new(),
        };

        let client = HttpCimdResolver::parse_document(&tenant, &cid, doc).unwrap();
        assert_eq!(client.allowed_grants.len(), 1);
        assert!(
            client
                .allowed_grants
                .contains(&GrantType::AuthorizationCode)
        );
        assert!(
            client
                .allowed_scopes
                .contains(&Scope::parse("openid").unwrap())
        );
        assert!(
            client
                .allowed_scopes
                .contains(&Scope::parse("profile").unwrap())
        );
        assert!(
            !client
                .allowed_scopes
                .contains(&Scope::parse("email").unwrap())
        );
        assert!(
            !client
                .allowed_scopes
                .contains(&Scope::parse("admin:all").unwrap())
        );
    }

    #[test]
    fn cimd_parse_document_always_excludes_blocked_scopes() {
        // Default policy has empty allowed_scopes (falls back to all tenant/global scopes)
        // and blocks rciam:admin, rciam:admin:global, and rciam:dcr.
        let tenant = sample_tenant(CimdPolicy::default());
        let cid = ClientId::parse("https://untrusted.example.com/client.json").unwrap();
        let doc = CimdDocument {
            client_id: cid.as_str().to_owned(),
            client_name: Some("Untrusted CIMD".into()),
            redirect_uris: vec!["https://untrusted.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
            scope: Some("openid profile rciam:admin rciam:admin:global rciam:dcr".into()),
            token_endpoint_auth_method: Some("none".into()),
            jwks: None,
            jwks_uri: None,
            resources: Vec::new(),
        };

        let client = HttpCimdResolver::parse_document(&tenant, &cid, doc.clone()).unwrap();
        assert!(
            client
                .allowed_scopes
                .contains(&Scope::parse("openid").unwrap())
        );
        assert!(
            client
                .allowed_scopes
                .contains(&Scope::parse("profile").unwrap())
        );
        assert!(
            !client
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin").unwrap())
        );
        assert!(
            !client
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin:global").unwrap())
        );
        assert!(
            !client
                .allowed_scopes
                .contains(&Scope::parse("rciam:dcr").unwrap())
        );

        // Even if allowed_scopes explicitly lists a blocked scope, blocked_scopes wins.
        let explicit_tenant = sample_tenant(CimdPolicy {
            allowed_scopes: vec!["openid".into(), "rciam:admin:global".into()],
            ..Default::default()
        });
        let explicit_client =
            HttpCimdResolver::parse_document(&explicit_tenant, &cid, doc).unwrap();
        assert!(
            explicit_client
                .allowed_scopes
                .contains(&Scope::parse("openid").unwrap())
        );
        assert!(
            !explicit_client
                .allowed_scopes
                .contains(&Scope::parse("rciam:admin:global").unwrap())
        );
    }

    #[test]
    fn cimd_token_exchange_requires_explicit_grant_and_private_key_jwt() {
        let tenant = sample_tenant(CimdPolicy {
            allowed_grants: vec![GrantType::TokenExchange],
            ..Default::default()
        });
        let cid = ClientId::parse("https://agent.example.com/client.json").unwrap();

        // Public CIMD client without private_key_jwt is rejected for token-exchange.
        let public_doc = CimdDocument {
            client_id: cid.as_str().to_owned(),
            client_name: Some("Agent".into()),
            redirect_uris: vec![],
            grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".into()],
            scope: Some("openid".into()),
            token_endpoint_auth_method: Some("none".into()),
            jwks: None,
            jwks_uri: None,
            resources: Vec::new(),
        };
        assert!(HttpCimdResolver::parse_document(&tenant, &cid, public_doc).is_err());

        // Confidential private_key_jwt CIMD client succeeds when explicitly permitted.
        let jwt_doc = CimdDocument {
            client_id: cid.as_str().to_owned(),
            client_name: Some("Agent".into()),
            redirect_uris: vec![],
            grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".into()],
            scope: Some("openid".into()),
            token_endpoint_auth_method: Some("private_key_jwt".into()),
            jwks: None,
            jwks_uri: Some("https://agent.example.com/jwks.json".into()),
            resources: Vec::new(),
        };
        let resolved = HttpCimdResolver::parse_document(&tenant, &cid, jwt_doc).unwrap();
        assert!(resolved.allowed_grants.contains(&GrantType::TokenExchange));
        assert_eq!(resolved.auth_method, ClientAuthMethod::PrivateKeyJwt);
    }

    #[test]
    fn cimd_resource_policy_enforces_deny_all_and_policy_list() {
        use rciam_domain::models::resource::{
            CimdResourcePolicy, ClientResourceAccessMode, ExternalResourceDefaultAccess,
        };

        let cid = ClientId::parse("https://app.example.com/client.json").unwrap();
        let mut doc = sample_doc(cid.as_str());
        doc.resources = vec!["https://api.example.com".into(), "admin-api".into()];

        // Default DenyAll produces empty allow list
        let deny_tenant = sample_tenant(CimdPolicy::default());
        let deny_client =
            HttpCimdResolver::parse_document(&deny_tenant, &cid, doc.clone()).unwrap();
        assert_eq!(
            deny_client.resource_policy.mode,
            ClientResourceAccessMode::AllowList
        );
        assert!(deny_client.resource_policy.rules.is_empty());

        // AllowPolicyList intersects policy allowed_resources, excludes blocked, and honors doc.resources
        let allow_tenant = sample_tenant(CimdPolicy {
            resource_policy: CimdResourcePolicy {
                default_access: ExternalResourceDefaultAccess::AllowPolicyList,
                allowed_resources: vec![
                    "https://api.example.com".into(),
                    "https://other.example.com".into(),
                    "admin-api".into(),
                ],
                blocked_resources: vec!["admin-api".into()],
                honor_document_resources: true,
            },
            ..Default::default()
        });
        let allow_client = HttpCimdResolver::parse_document(&allow_tenant, &cid, doc).unwrap();
        assert_eq!(
            allow_client.resource_policy.mode,
            ClientResourceAccessMode::AllowList
        );
        assert_eq!(allow_client.resource_policy.rules.len(), 1);
        assert_eq!(
            allow_client.resource_policy.rules[0].resource_identifier,
            "https://api.example.com"
        );
    }

    fn sample_doc(id: &str) -> CimdDocument {
        CimdDocument {
            client_id: id.to_owned(),
            client_name: Some("Test".into()),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
            scope: Some("openid".into()),
            token_endpoint_auth_method: Some("none".into()),
            jwks: None,
            jwks_uri: None,
            resources: Vec::new(),
        }
    }

    #[tokio::test]
    async fn cimd_cache_purges_expired_then_evicts_earliest_expiry() {
        let resolver = HttpCimdResolver::with_max_entries(Duration::from_secs(60), 2);
        let now = Utc::now();

        // Insert one expired and one live entry.
        resolver
            .insert_cache(
                "expired".into(),
                sample_doc("https://a.example.com/c.json"),
                now - chrono::Duration::seconds(10),
            )
            .await;
        resolver
            .insert_cache(
                "live-early".into(),
                sample_doc("https://b.example.com/c.json"),
                now + chrono::Duration::seconds(30),
            )
            .await;

        // Inserting a third entry should purge "expired" and keep "live-early".
        resolver
            .insert_cache(
                "live-late".into(),
                sample_doc("https://c.example.com/c.json"),
                now + chrono::Duration::seconds(120),
            )
            .await;

        {
            let cache = resolver.cache.read().await;
            assert_eq!(cache.len(), 2);
            assert!(!cache.contains_key("expired"));
            assert!(cache.contains_key("live-early"));
            assert!(cache.contains_key("live-late"));
        }

        // Now both entries are live; inserting another must evict "live-early".
        resolver
            .insert_cache(
                "live-newest".into(),
                sample_doc("https://d.example.com/c.json"),
                now + chrono::Duration::seconds(180),
            )
            .await;

        let cache = resolver.cache.read().await;
        assert_eq!(cache.len(), 2);
        assert!(!cache.contains_key("live-early"));
        assert!(cache.contains_key("live-late"));
        assert!(cache.contains_key("live-newest"));
    }

    #[tokio::test]
    async fn cimd_default_cache_is_bounded_to_1024_entries() {
        let resolver = HttpCimdResolver::new(Duration::from_secs(60));
        let now = Utc::now();

        for i in 0..1050 {
            resolver
                .insert_cache(
                    format!("key-{i}"),
                    sample_doc(&format!("https://app{i}.example.com/c.json")),
                    now + chrono::Duration::seconds(60 + i),
                )
                .await;
        }

        let cache = resolver.cache.read().await;
        assert_eq!(cache.len(), 1024);
        assert!(!cache.contains_key("key-0"));
        assert!(cache.contains_key("key-1049"));
    }

    #[tokio::test]
    async fn cimd_resolve_blocks_private_metadata_and_redirects_and_oversized_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let prod_resolver = HttpCimdResolver::new(Duration::from_secs(60));
        let tenant = sample_tenant(CimdPolicy::default());

        for blocked in [
            "https://127.0.0.1/client.json",
            "https://localhost/client.json",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:169.254.169.254]/client.json",
            "https://100.64.0.1/client.json",
            "https://10.0.0.1/client.json",
            "http://93.184.216.34/client.json",
        ] {
            let cid = ClientId::parse(blocked).unwrap();
            assert!(
                prod_resolver.resolve(&tenant, &cid).await.is_err(),
                "expected CIMD SSRF rejection for {blocked}"
            );
        }

        // Redirect test using opt-in localhost mock server.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = target_listener.accept().await {
                let _ = hit_tx.send(()).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n{}").await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirect_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/client.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let test_resolver =
            HttpCimdResolver::new(Duration::from_secs(60)).with_allow_localhost(true);
        let redirect_cid = ClientId::parse(format!("http://{redirect_addr}/client.json")).unwrap();
        assert!(test_resolver.resolve(&tenant, &redirect_cid).await.is_err());
        assert!(hit_rx.try_recv().is_err());

        // Oversized chunked response (> MAX_CIMD_BODY_BYTES) must abort.
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = big_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk = "x".repeat(65_536);
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                for _ in 0..5 {
                    let _ = sock.write_all(frame.as_bytes()).await;
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });
        let big_cid = ClientId::parse(format!("http://{big_addr}/client.json")).unwrap();
        assert!(test_resolver.resolve(&tenant, &big_cid).await.is_err());
    }
}
