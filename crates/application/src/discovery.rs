use serde::{Deserialize, Serialize};

use rciam_domain::models::tenant::{ScopeDefinition, Tenant, default_global_scopes};

/// OIDC Discovery 1.0 & RFC 8414 OAuth Authorization Server Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub device_authorization_endpoint: String,
    pub end_session_endpoint: String,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
    pub frontchannel_logout_supported: bool,
    pub frontchannel_logout_session_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pushed_authorization_request_endpoint: Option<String>,
    pub require_pushed_authorization_requests: bool,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub id_token_encryption_alg_values_supported: Vec<String>,
    pub id_token_encryption_enc_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub client_id_metadata_document_supported: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<String>,
    pub prompt_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acr_values_supported: Vec<String>,
}

/// Builds a tenant-scoped OIDC/OAuth discovery document from the tenant's issuer and settings,
/// merging default global scopes with tenant-specific custom scopes.
#[must_use]
pub fn build_oidc_discovery(tenant: &Tenant) -> DiscoveryDocument {
    build_oidc_discovery_with_global_scopes(tenant, &default_global_scopes())
}

/// Builds a tenant-scoped OIDC/OAuth discovery document merging `global_scopes`
/// with the tenant's custom scopes.
#[must_use]
pub fn build_oidc_discovery_with_global_scopes(
    tenant: &Tenant,
    global_scopes: &[ScopeDefinition],
) -> DiscoveryDocument {
    let iss = &tenant.issuer;
    DiscoveryDocument {
        issuer: iss.as_str().to_owned(),
        authorization_endpoint: iss.endpoint("/oauth/authorize"),
        token_endpoint: iss.endpoint("/oauth/token"),
        userinfo_endpoint: iss.endpoint("/oauth/userinfo"),
        jwks_uri: iss.endpoint("/.well-known/jwks.json"),
        revocation_endpoint: iss.endpoint("/oauth/revoke"),
        introspection_endpoint: iss.endpoint("/oauth/introspect"),
        device_authorization_endpoint: iss.endpoint("/oauth/device_authorization"),
        end_session_endpoint: iss.endpoint("/oauth/logout"),
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
        frontchannel_logout_supported: true,
        frontchannel_logout_session_supported: true,
        registration_endpoint: if tenant.settings.dcr.enabled {
            Some(iss.endpoint("/oauth/register"))
        } else {
            None
        },
        pushed_authorization_request_endpoint: if tenant.settings.par.enabled {
            Some(iss.endpoint("/oauth/par"))
        } else {
            None
        },
        require_pushed_authorization_requests: tenant
            .settings
            .par
            .require_pushed_authorization_requests,
        response_types_supported: vec!["code".into()],
        grant_types_supported: tenant
            .settings
            .allowed_grants
            .iter()
            .map(|g| g.as_str().to_owned())
            .collect(),
        subject_types_supported: vec!["public".into()],
        id_token_signing_alg_values_supported: vec![
            "RS256".into(),
            "ES256".into(),
            "EdDSA".into(),
            "ML-DSA-44".into(),
            "ML-DSA-65".into(),
            "ML-DSA-87".into(),
        ],
        id_token_encryption_alg_values_supported: vec![
            "ML-KEM-512".into(),
            "ML-KEM-768".into(),
            "ML-KEM-1024".into(),
        ],
        id_token_encryption_enc_values_supported: vec!["A256GCM".into()],
        scopes_supported: tenant
            .settings
            .effective_scopes(global_scopes)
            .into_iter()
            .map(|s| s.name)
            .collect(),
        claims_supported: vec![
            "sub".into(),
            "iss".into(),
            "aud".into(),
            "exp".into(),
            "iat".into(),
            "auth_time".into(),
            "nonce".into(),
            "sid".into(),
            "amr".into(),
            "acr".into(),
            "email".into(),
            "email_verified".into(),
            "name".into(),
            "given_name".into(),
            "family_name".into(),
            "middle_name".into(),
            "nickname".into(),
            "preferred_username".into(),
            "profile".into(),
            "picture".into(),
            "website".into(),
            "gender".into(),
            "birthdate".into(),
            "zoneinfo".into(),
            "locale".into(),
            "updated_at".into(),
            "address".into(),
            "phone_number".into(),
            "phone_number_verified".into(),
        ],
        token_endpoint_auth_methods_supported: vec![
            "none".into(),
            "client_secret_basic".into(),
            "client_secret_post".into(),
            "private_key_jwt".into(),
        ],
        code_challenge_methods_supported: vec!["S256".into()],
        client_id_metadata_document_supported: tenant.settings.cimd.enabled,
        dpop_signing_alg_values_supported: if tenant.settings.dpop.enabled {
            tenant.settings.dpop.allowed_algs.clone()
        } else {
            Vec::new()
        },
        prompt_values_supported: if tenant.settings.self_registration.enabled {
            vec!["login".into(), "consent".into(), "create".into()]
        } else {
            vec!["login".into(), "consent".into()]
        },
        acr_values_supported: vec![
            "urn:rciam:loa:1".into(),
            "urn:rciam:loa:2".into(),
            "urn:rciam:loa:fed".into(),
        ],
    }
}

/// Builds a tenant-scoped OIDC/OAuth discovery document with explicit `acr_values_supported`.
#[must_use]
pub fn build_oidc_discovery_with_acr_values(
    tenant: &Tenant,
    global_scopes: &[ScopeDefinition],
    acr_values_supported: Vec<String>,
) -> DiscoveryDocument {
    let mut doc = build_oidc_discovery_with_global_scopes(tenant, global_scopes);
    if !acr_values_supported.is_empty() {
        doc.acr_values_supported = acr_values_supported;
    }
    doc
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;
    use rciam_domain::models::tenant::{Tenant, TenantSettings};
    use rciam_domain::values::ids::TenantId;
    use rciam_domain::values::web::{IssuerUrl, TenantSlug};

    use super::*;

    #[test]
    fn discovery_builds_tenant_scoped_endpoints() {
        let now = Utc::now();
        let tenant = Tenant {
            id: TenantId::new(),
            slug: TenantSlug::parse("dev").unwrap(),
            display_name: "Dev Tenant".into(),
            issuer: IssuerUrl::parse("http://localhost:8080/t/dev").unwrap(),
            enabled: true,
            settings: TenantSettings::default(),
            created_at: now,
            updated_at: now,
        };

        let doc = build_oidc_discovery(&tenant);
        assert_eq!(doc.issuer, "http://localhost:8080/t/dev");
        assert_eq!(
            doc.token_endpoint,
            "http://localhost:8080/t/dev/oauth/token"
        );
        assert_eq!(
            doc.jwks_uri,
            "http://localhost:8080/t/dev/.well-known/jwks.json"
        );
        assert!(doc.client_id_metadata_document_supported);
        assert_eq!(
            doc.pushed_authorization_request_endpoint.as_deref(),
            Some("http://localhost:8080/t/dev/oauth/par")
        );
        assert!(!doc.require_pushed_authorization_requests);
    }
}
