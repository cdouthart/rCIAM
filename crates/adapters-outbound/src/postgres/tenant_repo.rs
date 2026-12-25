use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::auth_context::ExternalApiAuth;
use rciam_domain::models::tenant::{ScopeDefinition, Tenant, TenantSettings};
use rciam_domain::ports::repositories::{GlobalScopeRepository, TenantRepository};
use rciam_domain::values::ids::TenantId;
use rciam_domain::values::web::{IssuerUrl, TenantSlug};

use crate::secret_cipher::SecretCipher;

const AAD_DEFAULT_WEBHOOK_SECRET: &[u8] = b"tenants.settings.default_webhook_secret";
const AAD_CAPTCHA_SECRET_KEY: &[u8] = b"tenants.settings.captcha_secret_key";
const AAD_EXTERNAL_API_BASIC_PASSWORD: &[u8] = b"tenants.settings.external_api_basic_password";
const AAD_EXTERNAL_API_KEY: &[u8] = b"tenants.settings.external_api_key";

/// Returns a copy of `settings` with secret fields encrypted using `cipher`.
pub fn encrypt_tenant_settings_secrets(
    cipher: &SecretCipher,
    settings: &TenantSettings,
) -> Result<TenantSettings, DomainError> {
    let mut copy = settings.clone();
    if let Some(secret) = copy.client_secret_rotation.default_webhook_secret.as_mut()
        && !secret.is_empty()
    {
        *secret = cipher.encrypt(AAD_DEFAULT_WEBHOOK_SECRET, secret)?;
    }
    if let Some(secret) = copy.self_registration.captcha.secret_key.as_mut()
        && !secret.is_empty()
    {
        *secret = cipher.encrypt(AAD_CAPTCHA_SECRET_KEY, secret)?;
    }
    for api in &mut copy.external_apis {
        match &mut api.auth {
            ExternalApiAuth::Basic { password, .. } if !password.is_empty() => {
                *password = cipher.encrypt(AAD_EXTERNAL_API_BASIC_PASSWORD, password)?;
            }
            ExternalApiAuth::ApiKey { api_key, .. } if !api_key.is_empty() => {
                *api_key = cipher.encrypt(AAD_EXTERNAL_API_KEY, api_key)?;
            }
            ExternalApiAuth::None
            | ExternalApiAuth::Basic { .. }
            | ExternalApiAuth::ApiKey { .. }
            | ExternalApiAuth::ClientCredentials { .. } => {}
        }
    }
    Ok(copy)
}

/// Decrypts secret fields inside `settings` in place using `cipher`.
pub fn decrypt_tenant_settings_secrets(
    cipher: &SecretCipher,
    settings: &mut TenantSettings,
) -> Result<(), DomainError> {
    if let Some(secret) = settings
        .client_secret_rotation
        .default_webhook_secret
        .as_mut()
        && !secret.is_empty()
    {
        *secret = cipher.decrypt(AAD_DEFAULT_WEBHOOK_SECRET, secret)?;
    }
    if let Some(secret) = settings.self_registration.captcha.secret_key.as_mut()
        && !secret.is_empty()
    {
        *secret = cipher.decrypt(AAD_CAPTCHA_SECRET_KEY, secret)?;
    }
    for api in &mut settings.external_apis {
        match &mut api.auth {
            ExternalApiAuth::Basic { password, .. } if !password.is_empty() => {
                *password = cipher.decrypt(AAD_EXTERNAL_API_BASIC_PASSWORD, password)?;
            }
            ExternalApiAuth::ApiKey { api_key, .. } if !api_key.is_empty() => {
                *api_key = cipher.decrypt(AAD_EXTERNAL_API_KEY, api_key)?;
            }
            ExternalApiAuth::None
            | ExternalApiAuth::Basic { .. }
            | ExternalApiAuth::ApiKey { .. }
            | ExternalApiAuth::ClientCredentials { .. } => {}
        }
    }
    Ok(())
}

#[derive(Debug, FromRow)]
struct TenantRow {
    id: Uuid,
    slug: String,
    display_name: String,
    issuer: String,
    enabled: bool,
    settings: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn decode_tenant_row(row: TenantRow, cipher: &SecretCipher) -> Result<Tenant, DomainError> {
    let slug = TenantSlug::parse(row.slug)?;
    let issuer = IssuerUrl::parse(row.issuer)?;
    let mut settings: TenantSettings = serde_json::from_value(row.settings)
        .map_err(|e| DomainError::Internal(format!("corrupt tenant settings JSON: {e}")))?;
    decrypt_tenant_settings_secrets(cipher, &mut settings)?;

    Ok(Tenant {
        id: TenantId::from_uuid(row.id),
        slug,
        display_name: row.display_name,
        issuer,
        enabled: row.enabled,
        settings,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

/// PostgreSQL implementation of `TenantRepository`.
#[derive(Clone)]
pub struct PostgresTenantRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresTenantRepository {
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

fn map_sqlx_err(err: sqlx::Error) -> DomainError {
    DomainError::Internal(format!("database error: {err}"))
}

#[async_trait]
impl TenantRepository for PostgresTenantRepository {
    async fn find_by_id(&self, id: TenantId) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(|r| decode_tenant_row(r, &self.cipher)).transpose()
    }

    async fn find_by_slug(&self, slug: &TenantSlug) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE slug = $1",
        )
        .bind(slug.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(|r| decode_tenant_row(r, &self.cipher)).transpose()
    }

    async fn find_by_issuer(&self, issuer: &IssuerUrl) -> Result<Option<Tenant>, DomainError> {
        let row: Option<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants WHERE issuer = $1",
        )
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        row.map(|r| decode_tenant_row(r, &self.cipher)).transpose()
    }

    async fn list_all(&self) -> Result<Vec<Tenant>, DomainError> {
        let rows: Vec<TenantRow> = sqlx::query_as(
            "SELECT id, slug, display_name, issuer, enabled, settings, created_at, updated_at \
             FROM tenants ORDER BY slug ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.into_iter()
            .map(|r| decode_tenant_row(r, &self.cipher))
            .collect()
    }

    async fn upsert(&self, tenant: &Tenant) -> Result<(), DomainError> {
        let encrypted_settings = encrypt_tenant_settings_secrets(&self.cipher, &tenant.settings)?;
        let settings_json = serde_json::to_value(&encrypted_settings)
            .map_err(|e| DomainError::Internal(format!("serialize tenant settings: {e}")))?;

        sqlx::query(
            "INSERT INTO tenants (id, slug, display_name, issuer, enabled, settings, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (slug) DO UPDATE SET \
               display_name = EXCLUDED.display_name, \
               issuer = EXCLUDED.issuer, \
               enabled = EXCLUDED.enabled, \
               settings = EXCLUDED.settings, \
               updated_at = EXCLUDED.updated_at",
        )
        .bind(tenant.id.as_uuid())
        .bind(tenant.slug.as_str())
        .bind(&tenant.display_name)
        .bind(tenant.issuer.as_str())
        .bind(tenant.enabled)
        .bind(settings_json)
        .bind(tenant.created_at)
        .bind(tenant.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        Ok(())
    }

    async fn health_check(&self) -> Result<(), DomainError> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

#[derive(Debug, FromRow)]
struct GlobalScopeRow {
    name: String,
    description: String,
    standard: bool,
}

impl From<GlobalScopeRow> for ScopeDefinition {
    fn from(r: GlobalScopeRow) -> Self {
        Self {
            name: r.name,
            description: r.description,
            standard: r.standard,
        }
    }
}

/// PostgreSQL implementation of `GlobalScopeRepository`.
#[derive(Clone)]
pub struct PostgresGlobalScopeRepository {
    pool: PgPool,
}

impl PostgresGlobalScopeRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GlobalScopeRepository for PostgresGlobalScopeRepository {
    async fn list_all(&self) -> Result<Vec<ScopeDefinition>, DomainError> {
        let rows: Vec<GlobalScopeRow> = sqlx::query_as(
            "SELECT name, description, standard FROM global_scopes ORDER BY standard DESC, name ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(ScopeDefinition::from).collect())
    }

    async fn upsert(&self, scope: &ScopeDefinition) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO global_scopes (name, description, standard, created_at, updated_at) \
             VALUES ($1, $2, $3, NOW(), NOW()) \
             ON CONFLICT (name) DO UPDATE SET \
               description = EXCLUDED.description, \
               updated_at = NOW()",
        )
        .bind(&scope.name)
        .bind(&scope.description)
        .bind(scope.standard)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn delete(&self, name: &str) -> Result<bool, DomainError> {
        let res = sqlx::query("DELETE FROM global_scopes WHERE name = $1 AND standard = FALSE")
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() > 0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rciam_domain::models::auth_context::ExternalApiConfig;
    use rciam_domain::models::tenant::{
        CaptchaPolicy, CaptchaProvider, ClientSecretRotationTenantPolicy, SelfRegistrationPolicy,
    };

    use super::*;

    #[test]
    fn tenant_settings_secret_encryption_round_trip_and_aad_isolation() {
        let cipher = SecretCipher::from_master_key("k1", "tenant-master-key-0123456789").unwrap();
        let settings = TenantSettings {
            client_secret_rotation: ClientSecretRotationTenantPolicy {
                default_webhook_url: Some("https://hooks.example.com/rotate".into()),
                default_webhook_secret: Some("whsec-plaintext".into()),
                ..ClientSecretRotationTenantPolicy::default()
            },
            self_registration: SelfRegistrationPolicy {
                captcha: CaptchaPolicy {
                    enabled: true,
                    provider: CaptchaProvider::Turnstile,
                    site_key: Some("site-key".into()),
                    secret_key: Some("captcha-plaintext".into()),
                    secret_key_configured: true,
                },
                ..SelfRegistrationPolicy::default()
            },
            external_apis: vec![
                ExternalApiConfig {
                    name: "basic-api".into(),
                    base_url: "https://basic.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::Basic {
                        username: "svc".into(),
                        password: "basic-plaintext".into(),
                        password_configured: true,
                    },
                },
                ExternalApiConfig {
                    name: "key-api".into(),
                    base_url: "https://key.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::ApiKey {
                        header_name: "X-API-Key".into(),
                        prefix: Some("Bearer".into()),
                        api_key: "apikey-plaintext".into(),
                        api_key_configured: true,
                    },
                },
                ExternalApiConfig {
                    name: "empty-api".into(),
                    base_url: "https://empty.example.com".into(),
                    timeout_ms: None,
                    auth: ExternalApiAuth::Basic {
                        username: "svc2".into(),
                        password: String::new(),
                        password_configured: false,
                    },
                },
            ],
            ..TenantSettings::default()
        };

        let encrypted = encrypt_tenant_settings_secrets(&cipher, &settings).unwrap();
        let persisted_json = serde_json::to_string(&encrypted).unwrap();
        assert!(!persisted_json.contains("whsec-plaintext"));
        assert!(!persisted_json.contains("captcha-plaintext"));
        assert!(!persisted_json.contains("basic-plaintext"));
        assert!(!persisted_json.contains("apikey-plaintext"));

        assert!(
            encrypted
                .client_secret_rotation
                .default_webhook_secret
                .as_deref()
                .unwrap()
                .starts_with("enc:v1:k1:")
        );
        assert!(
            encrypted
                .self_registration
                .captcha
                .secret_key
                .as_deref()
                .unwrap()
                .starts_with("enc:v1:k1:")
        );
        assert!(matches!(
            &encrypted.external_apis[0].auth,
            ExternalApiAuth::Basic { password, .. } if password.starts_with("enc:v1:k1:")
        ));
        assert!(matches!(
            &encrypted.external_apis[1].auth,
            ExternalApiAuth::ApiKey { api_key, .. } if api_key.starts_with("enc:v1:k1:")
        ));
        assert!(matches!(
            &encrypted.external_apis[2].auth,
            ExternalApiAuth::Basic { password, .. } if password.is_empty()
        ));

        // Round-trip back via JSON serialization/deserialization.
        let mut restored: TenantSettings = serde_json::from_str(&persisted_json).unwrap();
        decrypt_tenant_settings_secrets(&cipher, &mut restored).unwrap();
        assert_eq!(restored, settings);

        // Moving a ciphertext into a different secret field must fail AAD check.
        let mut swapped = encrypted;
        let wh = swapped
            .client_secret_rotation
            .default_webhook_secret
            .clone();
        swapped.client_secret_rotation.default_webhook_secret =
            swapped.self_registration.captcha.secret_key.clone();
        swapped.self_registration.captcha.secret_key = wh;
        assert!(decrypt_tenant_settings_secrets(&cipher, &mut swapped).is_err());
    }
}
