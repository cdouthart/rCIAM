use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::TagMap;
use rciam_domain::models::federation::{
    AttributeMappingRule, EmailLinkingPolicy, FederationAuthState, FederationDryRunResult,
    FederationDryRunSession, FederationDryRunStatus, FederationProtocol,
    FederationProvisioningMode, IdentityProvider, OidcClientAuthMethod, OidcIdpConfig,
    SamlIdpConfig,
};
use rciam_domain::ports::repositories::FederationRepository;
use rciam_domain::values::ids::{TenantId, UserId};
use secrecy::{ExposeSecret, SecretString};

use crate::secret_cipher::SecretCipher;

const AAD_OIDC_CLIENT_SECRET: &[u8] = b"identity_providers.oidc.client_secret";
const AAD_OIDC_PRIVATE_KEY_PEM: &[u8] = b"identity_providers.oidc.private_key_pem";

#[derive(Debug, FromRow)]
struct IdpRow {
    id: Uuid,
    tenant_id: Uuid,
    slug: String,
    display_name: String,
    protocol: String,
    config_json: serde_json::Value,
    attribute_mapping: serde_json::Value,
    rbac_mapping: serde_json::Value,
    provisioning_mode: String,
    email_linking_policy: String,
    tags: serde_json::Value,
    enabled: bool,
    created_at: DateTime<Utc>,
}

fn decrypt_oidc_config(
    value: serde_json::Value,
    cipher: &SecretCipher,
) -> Result<OidcIdpConfig, DomainError> {
    let mut oidc: OidcIdpConfig = serde_json::from_value(value)
        .map_err(|e| DomainError::Internal(format!("corrupt OIDC IdP config: {e}")))?;
    if let Some(secret) = oidc.client_secret.take() {
        let raw = secret.expose_secret();
        let decrypted = if raw.is_empty() {
            String::new()
        } else {
            cipher.decrypt(AAD_OIDC_CLIENT_SECRET, raw)?
        };
        oidc.client_secret = Some(SecretString::from(decrypted));
    }
    if let Some(pem) = oidc.private_key_pem.take() {
        let raw = pem.expose_secret();
        let decrypted = if raw.is_empty() {
            String::new()
        } else {
            cipher.decrypt(AAD_OIDC_PRIVATE_KEY_PEM, raw)?
        };
        oidc.private_key_pem = Some(SecretString::from(decrypted));
    }
    Ok(oidc)
}

fn decode_idp_row(row: IdpRow, cipher: &SecretCipher) -> Result<IdentityProvider, DomainError> {
    let protocol: FederationProtocol =
        serde_json::from_value(serde_json::Value::String(row.protocol))
            .map_err(|e| DomainError::Internal(format!("corrupt federation protocol: {e}")))?;

    let (oidc, saml) = match protocol {
        FederationProtocol::Oidc => (Some(decrypt_oidc_config(row.config_json, cipher)?), None),
        FederationProtocol::Saml2 => (
            None,
            Some(
                serde_json::from_value::<SamlIdpConfig>(row.config_json)
                    .map_err(|e| DomainError::Internal(format!("corrupt SAML IdP config: {e}")))?,
            ),
        ),
    };

    let attribute_mapping: Vec<AttributeMappingRule> =
        serde_json::from_value(row.attribute_mapping)
            .map_err(|e| DomainError::Internal(format!("corrupt attribute_mapping: {e}")))?;
    let tags: TagMap = serde_json::from_value(row.tags).unwrap_or_default();
    let rbac_mapping: rciam_domain::models::federation::IdpRbacMapping =
        serde_json::from_value(row.rbac_mapping).unwrap_or_default();
    let provisioning_mode: FederationProvisioningMode =
        serde_json::from_value(serde_json::Value::String(row.provisioning_mode)).map_err(|e| {
            DomainError::Internal(format!("corrupt federation provisioning_mode: {e}"))
        })?;
    let email_linking_policy: EmailLinkingPolicy = serde_json::from_value(
        serde_json::Value::String(row.email_linking_policy),
    )
    .map_err(|e| DomainError::Internal(format!("corrupt federation email_linking_policy: {e}")))?;

    Ok(IdentityProvider {
        id: row.id,
        tenant_id: TenantId::from_uuid(row.tenant_id),
        slug: row.slug,
        display_name: row.display_name,
        protocol,
        oidc,
        saml,
        attribute_mapping,
        rbac_mapping,
        provisioning_mode,
        email_linking_policy,
        tags,
        enabled: row.enabled,
        created_at: row.created_at,
    })
}

#[derive(Debug, FromRow)]
struct StateRow {
    state: String,
    tenant_id: Uuid,
    idp_slug: String,
    nonce: Option<String>,
    code_verifier: Option<String>,
    return_to: Option<String>,
    flow_session_id: Option<Uuid>,
    dry_run_id: Option<Uuid>,
    link_user_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl From<StateRow> for FederationAuthState {
    fn from(r: StateRow) -> Self {
        Self {
            state: r.state,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            idp_slug: r.idp_slug,
            nonce: r.nonce,
            code_verifier: r.code_verifier,
            return_to: r.return_to,
            flow_session_id: r.flow_session_id,
            dry_run_id: r.dry_run_id,
            link_user_id: r.link_user_id.map(UserId::from_uuid),
            expires_at: r.expires_at,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct DryRunRow {
    id: Uuid,
    tenant_id: Uuid,
    idp_slug: String,
    protocol: String,
    status: String,
    authorization_url: String,
    callback_or_acs_url: String,
    request_details: serde_json::Value,
    result_json: Option<serde_json::Value>,
    expires_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl TryFrom<DryRunRow> for FederationDryRunSession {
    type Error = DomainError;

    fn try_from(row: DryRunRow) -> Result<Self, Self::Error> {
        let protocol: FederationProtocol =
            serde_json::from_value(serde_json::Value::String(row.protocol))
                .map_err(|e| DomainError::Internal(format!("corrupt dry_run protocol: {e}")))?;
        let status: FederationDryRunStatus =
            serde_json::from_value(serde_json::Value::String(row.status))
                .map_err(|e| DomainError::Internal(format!("corrupt dry_run status: {e}")))?;
        let result: Option<FederationDryRunResult> = row
            .result_json
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt dry_run result_json: {e}")))?;

        Ok(Self {
            id: row.id,
            tenant_id: TenantId::from_uuid(row.tenant_id),
            idp_slug: row.idp_slug,
            protocol,
            status,
            authorization_url: row.authorization_url,
            callback_or_acs_url: row.callback_or_acs_url,
            request_details: row.request_details,
            result,
            expires_at: row.expires_at,
            completed_at: row.completed_at,
            created_at: row.created_at,
        })
    }
}

#[derive(Clone)]
pub struct PostgresFederationRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresFederationRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cipher: SecretCipher::noop(),
        }
    }

    #[must_use]
    pub fn with_cipher(mut self, cipher: SecretCipher) -> Self {
        self.cipher = cipher;
        self
    }
}

fn db_err(e: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {e}"))
}

#[derive(Debug, Serialize)]
struct PersistedOidcIdpConfig<'a> {
    issuer_url: &'a str,
    client_id: &'a str,
    auth_method: OidcClientAuthMethod,
    client_secret: Option<String>,
    private_key_pem: Option<String>,
    private_key_kid: Option<&'a str>,
    authorization_endpoint: &'a str,
    token_endpoint: &'a str,
    jwks_uri: &'a str,
    end_session_endpoint: Option<&'a str>,
    frontchannel_logout_supported: bool,
    backchannel_logout_supported: bool,
    scopes: &'a str,
}

fn encrypt_optional_secret(
    secret: Option<&SecretString>,
    cipher: &SecretCipher,
    aad: &[u8],
) -> Result<Option<String>, DomainError> {
    match secret {
        None => Ok(None),
        Some(s) => {
            let raw = s.expose_secret();
            if raw.is_empty() {
                Ok(Some(String::new()))
            } else {
                cipher.encrypt(aad, raw).map(Some)
            }
        }
    }
}

fn serialize_oidc_config(
    o: &OidcIdpConfig,
    cipher: &SecretCipher,
) -> Result<serde_json::Value, DomainError> {
    let client_secret =
        encrypt_optional_secret(o.client_secret.as_ref(), cipher, AAD_OIDC_CLIENT_SECRET)?;
    let private_key_pem =
        encrypt_optional_secret(o.private_key_pem.as_ref(), cipher, AAD_OIDC_PRIVATE_KEY_PEM)?;

    serde_json::to_value(PersistedOidcIdpConfig {
        issuer_url: &o.issuer_url,
        client_id: &o.client_id,
        auth_method: o.auth_method,
        client_secret,
        private_key_pem,
        private_key_kid: o.private_key_kid.as_deref(),
        authorization_endpoint: &o.authorization_endpoint,
        token_endpoint: &o.token_endpoint,
        jwks_uri: &o.jwks_uri,
        end_session_endpoint: o.end_session_endpoint.as_deref(),
        frontchannel_logout_supported: o.frontchannel_logout_supported,
        backchannel_logout_supported: o.backchannel_logout_supported,
        scopes: &o.scopes,
    })
    .map_err(|e| DomainError::Internal(format!("serialize OIDC config: {e}")))
}

#[async_trait]
impl FederationRepository for PostgresFederationRepository {
    async fn find_idp_by_slug(
        &self,
        tenant_id: TenantId,
        slug: &str,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let row: Option<IdpRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, protocol, config_json, attribute_mapping, \
                    rbac_mapping, provisioning_mode, email_linking_policy, tags, enabled, created_at \
             FROM identity_providers WHERE tenant_id = $1 AND slug = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| decode_idp_row(r, &self.cipher)).transpose()
    }

    async fn list_idps(&self, tenant_id: TenantId) -> Result<Vec<IdentityProvider>, DomainError> {
        let rows: Vec<IdpRow> = sqlx::query_as(
            "SELECT id, tenant_id, slug, display_name, protocol, config_json, attribute_mapping, \
                    rbac_mapping, provisioning_mode, email_linking_policy, tags, enabled, created_at \
             FROM identity_providers WHERE tenant_id = $1 ORDER BY slug ASC",
        )
        .bind(tenant_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|r| decode_idp_row(r, &self.cipher))
            .collect()
    }

    async fn upsert_idp(&self, idp: &IdentityProvider) -> Result<(), DomainError> {
        let (protocol, config_json) = match idp.protocol {
            FederationProtocol::Oidc => {
                let Some(o) = &idp.oidc else {
                    return Err(DomainError::Validation("missing oidc config".into()));
                };
                ("oidc", serialize_oidc_config(o, &self.cipher)?)
            }
            FederationProtocol::Saml2 => (
                "saml2",
                serde_json::to_value(&idp.saml)
                    .map_err(|e| DomainError::Internal(format!("serialize SAML config: {e}")))?,
            ),
        };
        let mapping = serde_json::to_value(&idp.attribute_mapping)
            .map_err(|e| DomainError::Internal(format!("serialize attribute_mapping: {e}")))?;
        let tags_json = serde_json::to_value(&idp.tags)
            .map_err(|e| DomainError::Internal(format!("serialize idp tags: {e}")))?;
        let rbac_mapping_json = serde_json::to_value(&idp.rbac_mapping)
            .map_err(|e| DomainError::Internal(format!("serialize rbac_mapping: {e}")))?;

        sqlx::query(
            "INSERT INTO identity_providers \
             (id, tenant_id, slug, display_name, protocol, config_json, attribute_mapping, tags, \
              enabled, created_at, rbac_mapping, provisioning_mode, email_linking_policy) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
             ON CONFLICT (tenant_id, slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               protocol = EXCLUDED.protocol, \
               config_json = EXCLUDED.config_json, \
               attribute_mapping = EXCLUDED.attribute_mapping, \
               rbac_mapping = EXCLUDED.rbac_mapping, \
               provisioning_mode = EXCLUDED.provisioning_mode, \
               email_linking_policy = EXCLUDED.email_linking_policy, \
               tags = EXCLUDED.tags, \
               enabled = EXCLUDED.enabled",
        )
        .bind(idp.id)
        .bind(idp.tenant_id.as_uuid())
        .bind(&idp.slug)
        .bind(&idp.display_name)
        .bind(protocol)
        .bind(config_json)
        .bind(mapping)
        .bind(tags_json)
        .bind(idp.enabled)
        .bind(idp.created_at)
        .bind(rbac_mapping_json)
        .bind(idp.provisioning_mode.as_str())
        .bind(idp.email_linking_policy.as_str())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn save_state(&self, state: &FederationAuthState) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO federation_auth_states \
             (state, tenant_id, idp_slug, nonce, code_verifier, return_to, flow_session_id, dry_run_id, link_user_id, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&state.state)
        .bind(state.tenant_id.as_uuid())
        .bind(&state.idp_slug)
        .bind(&state.nonce)
        .bind(&state.code_verifier)
        .bind(&state.return_to)
        .bind(state.flow_session_id)
        .bind(state.dry_run_id)
        .bind(state.link_user_id.map(|u| u.as_uuid()))
        .bind(state.expires_at)
        .bind(state.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn consume_state(
        &self,
        tenant_id: TenantId,
        state: &str,
    ) -> Result<Option<FederationAuthState>, DomainError> {
        let row: Option<StateRow> = sqlx::query_as(
            "DELETE FROM federation_auth_states \
             WHERE tenant_id = $1 AND state = $2 AND expires_at > NOW() \
             RETURNING state, tenant_id, idp_slug, nonce, code_verifier, return_to, flow_session_id, dry_run_id, link_user_id, expires_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(state)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(row.map(FederationAuthState::from))
    }

    async fn save_dry_run(&self, session: &FederationDryRunSession) -> Result<(), DomainError> {
        let protocol = match session.protocol {
            FederationProtocol::Oidc => "oidc",
            FederationProtocol::Saml2 => "saml2",
        };
        let result_json = session
            .result
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("serialize dry_run result: {e}")))?;

        sqlx::query(
            "INSERT INTO federation_dry_runs \
             (id, tenant_id, idp_slug, protocol, status, authorization_url, callback_or_acs_url, \
              request_details, result_json, expires_at, completed_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(session.id)
        .bind(session.tenant_id.as_uuid())
        .bind(&session.idp_slug)
        .bind(protocol)
        .bind(session.status.as_str())
        .bind(&session.authorization_url)
        .bind(&session.callback_or_acs_url)
        .bind(&session.request_details)
        .bind(result_json)
        .bind(session.expires_at)
        .bind(session.completed_at)
        .bind(session.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }

    async fn find_dry_run(
        &self,
        tenant_id: TenantId,
        dry_run_id: Uuid,
    ) -> Result<Option<FederationDryRunSession>, DomainError> {
        let row: Option<DryRunRow> = sqlx::query_as(
            "SELECT id, tenant_id, idp_slug, protocol, status, authorization_url, callback_or_acs_url, \
                    request_details, result_json, expires_at, completed_at, created_at \
             FROM federation_dry_runs \
             WHERE tenant_id = $1 AND id = $2 AND expires_at > NOW()",
        )
        .bind(tenant_id.as_uuid())
        .bind(dry_run_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(FederationDryRunSession::try_from).transpose()
    }

    async fn complete_dry_run(
        &self,
        tenant_id: TenantId,
        dry_run_id: Uuid,
        status: FederationDryRunStatus,
        result: &FederationDryRunResult,
        completed_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        let result_json = serde_json::to_value(result)
            .map_err(|e| DomainError::Internal(format!("serialize dry_run result: {e}")))?;

        sqlx::query(
            "UPDATE federation_dry_runs \
             SET status = $3, result_json = $4, completed_at = $5 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(dry_run_id)
        .bind(status.as_str())
        .bind(result_json)
        .bind(completed_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use secrecy::SecretString;

    use super::*;

    #[test]
    fn oidc_config_persistence_round_trip_preserves_logout_fields_and_secrets() {
        let cfg = OidcIdpConfig {
            issuer_url: "https://idp.example.com".into(),
            client_id: "rciam-rp".into(),
            auth_method: OidcClientAuthMethod::PrivateKeyJwt,
            client_secret: Some(SecretString::from("super-secret".to_owned())),
            private_key_pem: Some(SecretString::from("pem-data".to_owned())),
            private_key_kid: Some("kid-1".into()),
            authorization_endpoint: "https://idp.example.com/authorize".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            jwks_uri: "https://idp.example.com/jwks".into(),
            end_session_endpoint: Some("https://idp.example.com/logout".into()),
            frontchannel_logout_supported: true,
            backchannel_logout_supported: true,
            scopes: "openid profile email".into(),
        };

        let json = serialize_oidc_config(&cfg, &SecretCipher::noop()).unwrap();
        let restored = decrypt_oidc_config(json, &SecretCipher::noop()).unwrap();
        assert_eq!(
            restored.end_session_endpoint.as_deref(),
            Some("https://idp.example.com/logout")
        );
        assert!(restored.frontchannel_logout_supported);
        assert!(restored.backchannel_logout_supported);
        assert_eq!(
            restored
                .client_secret
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("super-secret")
        );
        assert_eq!(
            restored
                .private_key_pem
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("pem-data")
        );
        assert_eq!(restored.private_key_kid.as_deref(), Some("kid-1"));
    }

    #[test]
    fn oidc_config_encrypts_and_decrypts_secrets_with_cipher() {
        let cipher = SecretCipher::from_master_key("k1", "federation-master-key-012345").unwrap();
        let cfg = OidcIdpConfig {
            issuer_url: "https://idp.example.com".into(),
            client_id: "rciam-rp".into(),
            auth_method: OidcClientAuthMethod::PrivateKeyJwt,
            client_secret: Some(SecretString::from("super-secret".to_owned())),
            private_key_pem: Some(SecretString::from("pem-data".to_owned())),
            private_key_kid: Some("kid-1".into()),
            authorization_endpoint: "https://idp.example.com/authorize".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            jwks_uri: "https://idp.example.com/jwks".into(),
            end_session_endpoint: None,
            frontchannel_logout_supported: false,
            backchannel_logout_supported: false,
            scopes: "openid profile email".into(),
        };

        let json = serialize_oidc_config(&cfg, &cipher).unwrap();
        let raw_secret = json["client_secret"].as_str().unwrap();
        let raw_pem = json["private_key_pem"].as_str().unwrap();
        assert!(raw_secret.starts_with("enc:v1:k1:"));
        assert!(raw_pem.starts_with("enc:v1:k1:"));
        assert!(!raw_secret.contains("super-secret"));
        assert!(!raw_pem.contains("pem-data"));

        let restored = decrypt_oidc_config(json.clone(), &cipher).unwrap();
        assert_eq!(
            restored
                .client_secret
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("super-secret")
        );
        assert_eq!(
            restored
                .private_key_pem
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("pem-data")
        );

        // Wrong AAD (swapping the two ciphertexts) must fail authentication.
        let mut swapped = json;
        let s = swapped["client_secret"].clone();
        let p = swapped["private_key_pem"].clone();
        swapped["client_secret"] = p;
        swapped["private_key_pem"] = s;
        assert!(decrypt_oidc_config(swapped, &cipher).is_err());

        // Empty strings are preserved without encrypting.
        let empty_cfg = OidcIdpConfig {
            client_secret: Some(SecretString::from(String::new())),
            private_key_pem: Some(SecretString::from(String::new())),
            ..cfg
        };
        let empty_json = serialize_oidc_config(&empty_cfg, &cipher).unwrap();
        assert_eq!(empty_json["client_secret"].as_str(), Some(""));
        assert_eq!(empty_json["private_key_pem"].as_str(), Some(""));
    }
}
