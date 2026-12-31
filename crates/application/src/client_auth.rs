use chrono::{DateTime, Duration, Utc};
use secrecy::SecretString;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{ClientJwksFetcher, SecretHasher, TokenSigner};
use rciam_domain::ports::repositories::TokenRepository;

use crate::audit::NoopAuditPublisher;

pub const JWT_BEARER_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Extracts an **unverified** candidate [`rciam_domain::values::ids::ClientId`] from an
/// RFC 7523 `private_key_jwt` assertion so callers can omit the redundant `client_id`
/// form parameter during client lookup.
///
/// Security: The returned ID MUST only be used to look up the client record before
/// full cryptographic signature, `iss == sub == client_id`, `aud`, `exp`/`nbf`, and
/// `jti` replay verification in [`authenticate_client_with_options`].
#[must_use]
pub fn extract_unverified_client_id_from_jwt_assertion(
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
) -> Option<rciam_domain::values::ids::ClientId> {
    use base64::Engine as _;

    if client_assertion_type != Some(JWT_BEARER_ASSERTION_TYPE) {
        return None;
    }
    let jwt = client_assertion?.trim();
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload_b64.is_empty() || payload_b64.len() > 16_384 {
        return None;
    }
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    let sub = payload.get("sub").and_then(serde_json::Value::as_str)?;
    let iss = payload.get("iss").and_then(serde_json::Value::as_str)?;
    if sub.is_empty() || sub != iss {
        return None;
    }
    rciam_domain::values::ids::ClientId::parse(sub).ok()
}

fn auth_method_label(method: &ClientAuthMethod) -> &'static str {
    match method {
        ClientAuthMethod::None => "none",
        ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
        ClientAuthMethod::ClientSecretPost => "client_secret_post",
        ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
    }
}

/// Authenticates an OAuth client according to its configured [`ClientAuthMethod`].
pub async fn authenticate_client(
    client: &Client,
    client_secret: Option<&SecretString>,
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
    valid_audiences: &[String],
    hasher: &dyn SecretHasher,
    signer: &dyn TokenSigner,
) -> Result<(), DomainError> {
    authenticate_client_with_audit(
        client,
        client_secret,
        client_assertion_type,
        client_assertion,
        valid_audiences,
        hasher,
        signer,
        TenantRef::system(),
        &NoopAuditPublisher,
    )
    .await
}

/// Authenticates an OAuth client and emits `ClientAuth.Success` / `ClientAuth.Failure` audit events.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_client_with_audit(
    client: &Client,
    client_secret: Option<&SecretString>,
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
    valid_audiences: &[String],
    hasher: &dyn SecretHasher,
    signer: &dyn TokenSigner,
    tenant: TenantRef,
    audit: &dyn AuditPublisher,
) -> Result<(), DomainError> {
    authenticate_client_with_replay(
        client,
        client_secret,
        client_assertion_type,
        client_assertion,
        valid_audiences,
        hasher,
        signer,
        tenant,
        audit,
        None,
    )
    .await
}

/// Authenticates an OAuth client, emits audit events, and enforces `private_key_jwt` `jti`
/// replay protection via `token_repo` when provided.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_client_with_replay(
    client: &Client,
    client_secret: Option<&SecretString>,
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
    valid_audiences: &[String],
    hasher: &dyn SecretHasher,
    signer: &dyn TokenSigner,
    tenant: TenantRef,
    audit: &dyn AuditPublisher,
    token_repo: Option<&dyn TokenRepository>,
) -> Result<(), DomainError> {
    authenticate_client_with_options(
        client,
        client_secret,
        client_assertion_type,
        client_assertion,
        valid_audiences,
        hasher,
        signer,
        tenant,
        audit,
        token_repo,
        None,
    )
    .await
}

fn is_private_key_jwt_key_not_found(err: &DomainError) -> bool {
    match err {
        DomainError::OAuth {
            code: OAuthErrorCode::InvalidClient,
            description,
        } => {
            let lower = description.to_ascii_lowercase();
            lower.contains("not found") || lower.contains("unknown kid")
        }
        _ => false,
    }
}

/// Authenticates an OAuth client, emits audit events, enforces `private_key_jwt` `jti`
/// replay protection via `token_repo`, and resolves `client.jwks_uri` via `jwks_fetcher`
/// when `client.jwks` is `None`.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_client_with_options(
    client: &Client,
    client_secret: Option<&SecretString>,
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
    valid_audiences: &[String],
    hasher: &dyn SecretHasher,
    signer: &dyn TokenSigner,
    tenant: TenantRef,
    audit: &dyn AuditPublisher,
    token_repo: Option<&dyn TokenRepository>,
    jwks_fetcher: Option<&dyn ClientJwksFetcher>,
) -> Result<(), DomainError> {
    let method_str = auth_method_label(&client.auth_method).to_owned();
    let emit_failure = |reason: &str| {
        audit.publish(AuditEventDraft::new(
            AuditOutcome::Failure,
            tenant.clone(),
            Some(ActorRef::client(&client.id)),
            AuditDetails::ClientAuthFailure {
                client_id: Some(client.id.clone()),
                auth_method: method_str.clone(),
                reason_code: reason.to_owned(),
            },
        ));
    };

    match client.auth_method {
        ClientAuthMethod::None => {
            if client.kind != ClientKind::Public {
                emit_failure("confidential_client_requires_auth");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "confidential client requires authentication".into(),
                });
            }
        }
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
            let Some(provided) = client_secret else {
                emit_failure("missing_client_secret");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client_secret is required".into(),
                });
            };
            let Some(stored_hash) = client.secret_hash.as_ref() else {
                emit_failure("missing_stored_secret");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client has no configured secret".into(),
                });
            };
            if !hasher.verify_secret(provided, stored_hash).await? {
                let prev_valid = match (
                    client.previous_secret_hash.as_ref(),
                    client.previous_secret_expires_at,
                ) {
                    (Some(prev_hash), Some(expires_at)) if Utc::now() < expires_at => {
                        hasher.verify_secret(provided, prev_hash).await?
                    }
                    _ => false,
                };
                if !prev_valid {
                    emit_failure("invalid_client_secret");
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "invalid client credentials".into(),
                    });
                }
            }
        }
        ClientAuthMethod::PrivateKeyJwt => {
            if client_assertion_type != Some(JWT_BEARER_ASSERTION_TYPE) {
                emit_failure("invalid_assertion_type");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "invalid or missing client_assertion_type".into(),
                });
            }
            let Some(assertion) = client_assertion else {
                emit_failure("missing_client_assertion");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client_assertion is required".into(),
                });
            };
            let claims = if let Some(jwks) = client.jwks.as_ref().filter(|v| !v.is_null()) {
                match signer
                    .verify_private_key_jwt_claims(jwks, assertion, &client.id, valid_audiences)
                    .await
                {
                    Ok(claims) => claims,
                    Err(err) => {
                        emit_failure("invalid_private_key_jwt");
                        return Err(err);
                    }
                }
            } else if let (Some(uri), Some(fetcher)) = (
                client
                    .jwks_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                jwks_fetcher,
            ) {
                let fetched_jwks = match fetcher.fetch_jwks(uri, false).await {
                    Ok(doc) => doc,
                    Err(err) => {
                        emit_failure("jwks_uri_fetch_failed");
                        return Err(match err {
                            DomainError::OAuth { .. } => err,
                            other => DomainError::OAuth {
                                code: OAuthErrorCode::InvalidClient,
                                description: format!("failed to fetch client jwks_uri: {other}"),
                            },
                        });
                    }
                };
                match signer
                    .verify_private_key_jwt_claims(
                        &fetched_jwks,
                        assertion,
                        &client.id,
                        valid_audiences,
                    )
                    .await
                {
                    Ok(claims) => claims,
                    Err(err) if is_private_key_jwt_key_not_found(&err) => {
                        let refreshed_jwks = match fetcher.fetch_jwks(uri, true).await {
                            Ok(doc) => doc,
                            Err(fetch_err) => {
                                emit_failure("jwks_uri_fetch_failed");
                                return Err(match fetch_err {
                                    DomainError::OAuth { .. } => fetch_err,
                                    other => DomainError::OAuth {
                                        code: OAuthErrorCode::InvalidClient,
                                        description: format!(
                                            "failed to refresh client jwks_uri: {other}"
                                        ),
                                    },
                                });
                            }
                        };
                        match signer
                            .verify_private_key_jwt_claims(
                                &refreshed_jwks,
                                assertion,
                                &client.id,
                                valid_audiences,
                            )
                            .await
                        {
                            Ok(claims) => claims,
                            Err(retry_err) => {
                                emit_failure("invalid_private_key_jwt");
                                return Err(retry_err);
                            }
                        }
                    }
                    Err(err) => {
                        emit_failure("invalid_private_key_jwt");
                        return Err(err);
                    }
                }
            } else {
                emit_failure("missing_client_jwks");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client has no registered JWKS for private_key_jwt".into(),
                });
            };
            if let Some(repo) = token_repo {
                let jti = claims
                    .get("jti")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        emit_failure("missing_jti");
                        DomainError::OAuth {
                            code: OAuthErrorCode::InvalidClient,
                            description: "client_assertion missing non-empty jti claim".into(),
                        }
                    })?;
                let exp_ts = claims
                    .get("exp")
                    .and_then(serde_json::Value::as_i64)
                    .ok_or_else(|| {
                        emit_failure("missing_exp");
                        DomainError::OAuth {
                            code: OAuthErrorCode::InvalidClient,
                            description: "client_assertion missing integer exp claim".into(),
                        }
                    })?;
                let expires_at = DateTime::from_timestamp(exp_ts.saturating_add(60), 0)
                    .unwrap_or_else(|| Utc::now() + Duration::seconds(360));
                let scope_key = format!("client_auth:{}", client.id.as_str());
                let fresh = repo
                    .consume_assertion_jti(client.tenant_id, &scope_key, jti, expires_at)
                    .await?;
                if !fresh {
                    emit_failure("assertion_jti_replay");
                    return Err(DomainError::OAuth {
                        code: OAuthErrorCode::InvalidClient,
                        description: "client_assertion jti replay detected".into(),
                    });
                }
            }
        }
    }

    audit.publish(AuditEventDraft::new(
        AuditOutcome::Success,
        tenant,
        Some(ActorRef::client(&client.id)),
        AuditDetails::ClientAuthSuccess {
            client_id: client.id.clone(),
            auth_method: method_str,
        },
    ));
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use std::sync::Mutex;

    use async_trait::async_trait;
    use chrono::Duration;
    use rciam_domain::models::token::{
        AuthorizationCode, DeviceCodeRecord, PushedAuthorizationRequest, RefreshTokenRecord,
    };
    use rciam_domain::values::ids::{SessionId, UserId};
    use secrecy::ExposeSecret;

    use rciam_domain::models::client::ClientOboPolicy;
    use rciam_domain::models::key::{
        EncryptionAlgorithm, EncryptionKey, SigningAlgorithm, SigningKey,
    };
    use rciam_domain::models::resource::ClientResourcePolicy;
    use rciam_domain::models::token::DpopProofClaims;
    use rciam_domain::values::ids::{ClientId, KeyId, TenantId};
    use rciam_domain::values::oauth::{CodeVerifier, PkceChallenge, ScopeSet};

    use super::*;

    struct FakeHasher;
    #[async_trait]
    impl SecretHasher for FakeHasher {
        async fn hash_secret(&self, secret: &SecretString) -> Result<SecretString, DomainError> {
            Ok(SecretString::from(format!(
                "hash:{}",
                secret.expose_secret()
            )))
        }
        async fn verify_secret(
            &self,
            secret: &SecretString,
            hash: &SecretString,
        ) -> Result<bool, DomainError> {
            Ok(hash.expose_secret() == format!("hash:{}", secret.expose_secret()))
        }
    }

    struct UnusedSigner;
    #[async_trait]
    impl TokenSigner for UnusedSigner {
        async fn generate_signing_key(
            &self,
            _tenant_id: TenantId,
            _key_id: KeyId,
            _algorithm: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
        }
        async fn generate_encryption_key(
            &self,
            _tenant_id: TenantId,
            _key_id: KeyId,
            _algorithm: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            _key: &SigningKey,
            _claims: &serde_json::Value,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn encrypt_jwe(
            &self,
            _recipient_jwk: &serde_json::Value,
            _plaintext: &[u8],
            _cty: Option<&str>,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn decrypt_jwe(
            &self,
            _keys: &[EncryptionKey],
            _jwe: &str,
        ) -> Result<Vec<u8>, DomainError> {
            unreachable!()
        }
        async fn verify_private_key_jwt(
            &self,
            _jwks: &serde_json::Value,
            _assertion: &str,
            _expected_client_id: &ClientId,
            _expected_audiences: &[String],
        ) -> Result<(), DomainError> {
            unreachable!()
        }
        async fn verify_bearer_jwt(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
            _expected_issuer: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_jwt_assertion(
            &self,
            _jwks: &[serde_json::Value],
            _assertion: &str,
            _expected_audience: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_exchange_subject_token(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
            _expected_issuer: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_software_statement(
            &self,
            _jwks: &[serde_json::Value],
            _token: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_dpop_proof(
            &self,
            _proof_jwt: &str,
            _expected_htm: &str,
            _expected_htu: &str,
            _expected_ath: Option<&str>,
            _allowed_algs: &[String],
            _max_age_secs: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unreachable!()
        }
        fn sha256_hex(&self, _input: &str) -> String {
            unreachable!()
        }
        fn sha256_base64url(&self, _input: &str) -> String {
            unreachable!()
        }
        fn verify_pkce_s256(&self, _verifier: &CodeVerifier, _challenge: &PkceChallenge) -> bool {
            unreachable!()
        }
    }

    fn make_secret_client(prev_expires_at: Option<chrono::DateTime<Utc>>) -> Client {
        let now = Utc::now();
        Client {
            id: ClientId::parse("grace-client").unwrap(),
            tenant_id: TenantId::new(),
            name: "Grace Client".into(),
            kind: ClientKind::Confidential,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            secret_hash: Some(SecretString::from("hash:new-secret")),
            jwks: None,
            jwks_uri: None,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: false,
            allowed_grants: BTreeSet::new(),
            allowed_scopes: ScopeSet::default(),
            resource_policy: ClientResourcePolicy::default(),
            consent_required: false,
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
            previous_secret_hash: Some(SecretString::from("hash:old-secret")),
            previous_secret_expires_at: prev_expires_at,
            client_secret_rotated_at: Some(now),
            client_secret_expires_at: None,
            client_secret_rotation_notified_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn previous_secret_accepted_during_grace_period() {
        let client = make_secret_client(Some(Utc::now() + Duration::hours(1)));
        let old = SecretString::from("old-secret");
        let new = SecretString::from("new-secret");
        assert!(
            authenticate_client(
                &client,
                Some(&old),
                None,
                None,
                &[],
                &FakeHasher,
                &UnusedSigner
            )
            .await
            .is_ok()
        );
        assert!(
            authenticate_client(
                &client,
                Some(&new),
                None,
                None,
                &[],
                &FakeHasher,
                &UnusedSigner
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn previous_secret_rejected_after_grace_period_expires() {
        let client = make_secret_client(Some(Utc::now() - Duration::seconds(1)));
        let old = SecretString::from("old-secret");
        let err = authenticate_client(
            &client,
            Some(&old),
            None,
            None,
            &[],
            &FakeHasher,
            &UnusedSigner,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                ..
            }
        ));
    }

    struct StubJwtSigner;
    #[async_trait]
    impl TokenSigner for StubJwtSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            unreachable!()
        }
        async fn verify_private_key_jwt(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn verify_private_key_jwt_claims(
            &self,
            _: &serde_json::Value,
            assertion: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<serde_json::Value, DomainError> {
            Ok(serde_json::json!({
                "jti": assertion,
                "exp": Utc::now().timestamp() + 60,
            }))
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unreachable!()
        }
        fn sha256_hex(&self, input: &str) -> String {
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct RecordingAssertionTokens {
        seen: Mutex<Vec<(TenantId, String, String)>>,
    }

    #[async_trait]
    impl TokenRepository for RecordingAssertionTokens {
        async fn save_auth_code(&self, _: &AuthorizationCode) -> Result<(), DomainError> {
            Ok(())
        }
        async fn consume_auth_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<AuthorizationCode>, DomainError> {
            Ok(None)
        }
        async fn save_refresh_token(&self, _: &RefreshTokenRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<RefreshTokenRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_refresh_token(
            &self,
            _: TenantId,
            _: uuid::Uuid,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn revoke_refresh_token_family(
            &self,
            _: TenantId,
            _: uuid::Uuid,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_session(
            &self,
            _: TenantId,
            _: SessionId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn revoke_refresh_token_families_by_user(
            &self,
            _: TenantId,
            _: UserId,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn save_device_code(&self, _: &DeviceCodeRecord) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_device_code_by_hash(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn find_device_code_by_user_code(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn consume_approved_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<Option<DeviceCodeRecord>, DomainError> {
            Ok(None)
        }
        async fn update_device_code_poll(
            &self,
            _: uuid::Uuid,
            _: DateTime<Utc>,
        ) -> Result<(), DomainError> {
            Ok(())
        }
        async fn authorize_device_code(
            &self,
            _: TenantId,
            _: &str,
            _: Option<UserId>,
            _: Option<SessionId>,
            _: bool,
        ) -> Result<bool, DomainError> {
            Ok(false)
        }
        async fn consume_dpop_jti(
            &self,
            _: TenantId,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            Ok(true)
        }
        async fn consume_assertion_jti(
            &self,
            tenant_id: TenantId,
            scope_key: &str,
            jti: &str,
            _: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut guard = self.seen.lock().unwrap();
            let entry = (tenant_id, scope_key.to_owned(), jti.to_owned());
            if guard.contains(&entry) {
                return Ok(false);
            }
            guard.push(entry);
            Ok(true)
        }
        async fn save_par(&self, _: &PushedAuthorizationRequest) -> Result<(), DomainError> {
            Ok(())
        }
        async fn find_active_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
        async fn consume_par(
            &self,
            _: TenantId,
            _: &str,
        ) -> Result<Option<PushedAuthorizationRequest>, DomainError> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn private_key_jwt_rejects_replayed_jti() {
        let mut client = make_secret_client(None);
        client.auth_method = ClientAuthMethod::PrivateKeyJwt;
        client.jwks = Some(serde_json::json!({ "keys": [{ "kty": "OKP", "kid": "k1" }] }));
        let tokens = RecordingAssertionTokens {
            seen: Mutex::new(Vec::new()),
        };

        authenticate_client_with_replay(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some("jti-replay-1"),
            &[],
            &FakeHasher,
            &StubJwtSigner,
            TenantRef::system(),
            &NoopAuditPublisher,
            Some(&tokens),
        )
        .await
        .unwrap();

        let err = authenticate_client_with_replay(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some("jti-replay-1"),
            &[],
            &FakeHasher,
            &StubJwtSigner,
            TenantRef::system(),
            &NoopAuditPublisher,
            Some(&tokens),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                ..
            }
        ));
    }

    struct KidCheckingSigner {
        required_kid: String,
    }

    #[async_trait]
    impl TokenSigner for KidCheckingSigner {
        async fn generate_signing_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: SigningAlgorithm,
        ) -> Result<SigningKey, DomainError> {
            unreachable!()
        }
        async fn generate_encryption_key(
            &self,
            _: TenantId,
            _: KeyId,
            _: EncryptionAlgorithm,
        ) -> Result<EncryptionKey, DomainError> {
            unreachable!()
        }
        async fn sign_jwt(
            &self,
            _: &SigningKey,
            _: &serde_json::Value,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn encrypt_jwe(
            &self,
            _: &serde_json::Value,
            _: &[u8],
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            unreachable!()
        }
        async fn decrypt_jwe(&self, _: &[EncryptionKey], _: &str) -> Result<Vec<u8>, DomainError> {
            unreachable!()
        }
        async fn verify_private_key_jwt(
            &self,
            jwks: &serde_json::Value,
            assertion: &str,
            client_id: &ClientId,
            audiences: &[String],
        ) -> Result<(), DomainError> {
            self.verify_private_key_jwt_claims(jwks, assertion, client_id, audiences)
                .await
                .map(|_| ())
        }
        async fn verify_private_key_jwt_claims(
            &self,
            jwks: &serde_json::Value,
            assertion: &str,
            _: &ClientId,
            _: &[String],
        ) -> Result<serde_json::Value, DomainError> {
            let has_key = jwks
                .get("keys")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|k| k.get("kid").and_then(|v| v.as_str()) == Some(&self.required_kid))
                });
            if !has_key {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "matching JWK not found for client_assertion".into(),
                });
            }
            Ok(serde_json::json!({
                "jti": assertion,
                "exp": Utc::now().timestamp() + 60,
            }))
        }
        async fn verify_bearer_jwt(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_jwt_assertion(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_exchange_subject_token(
            &self,
            _: &[serde_json::Value],
            _: &str,
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_software_statement(
            &self,
            _: &[serde_json::Value],
            _: &str,
        ) -> Result<serde_json::Value, DomainError> {
            unreachable!()
        }
        async fn verify_dpop_proof(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &[String],
            _: u64,
        ) -> Result<DpopProofClaims, DomainError> {
            unreachable!()
        }
        fn sha256_hex(&self, input: &str) -> String {
            input.to_owned()
        }
        fn sha256_base64url(&self, _: &str) -> String {
            String::new()
        }
        fn verify_pkce_s256(&self, _: &CodeVerifier, _: &PkceChallenge) -> bool {
            false
        }
    }

    struct StubJwksFetcher {
        calls: Mutex<Vec<bool>>,
        cached_jwks: serde_json::Value,
        refreshed_jwks: serde_json::Value,
    }

    #[async_trait]
    impl ClientJwksFetcher for StubJwksFetcher {
        async fn fetch_jwks(
            &self,
            jwks_uri: &str,
            force_refresh: bool,
        ) -> Result<serde_json::Value, DomainError> {
            if jwks_uri.contains("169.254.169.254") {
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "SSRF blocked".into(),
                });
            }
            self.calls.lock().unwrap().push(force_refresh);
            if force_refresh {
                Ok(self.refreshed_jwks.clone())
            } else {
                Ok(self.cached_jwks.clone())
            }
        }
    }

    #[tokio::test]
    async fn private_key_jwt_resolves_jwks_uri_and_retries_once_with_force_refresh_on_key_rotation()
    {
        let mut client = make_secret_client(None);
        client.auth_method = ClientAuthMethod::PrivateKeyJwt;
        client.jwks = None;
        client.jwks_uri = Some("https://client.example.com/.well-known/jwks.json".into());

        let fetcher = StubJwksFetcher {
            calls: Mutex::new(Vec::new()),
            cached_jwks: serde_json::json!({ "keys": [{ "kty": "OKP", "kid": "old-k1" }] }),
            refreshed_jwks: serde_json::json!({ "keys": [{ "kty": "OKP", "kid": "rotated-k2" }] }),
        };
        let signer = KidCheckingSigner {
            required_kid: "rotated-k2".into(),
        };
        let tokens = RecordingAssertionTokens {
            seen: Mutex::new(Vec::new()),
        };

        authenticate_client_with_options(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some("jti-jwks-uri-1"),
            &[],
            &FakeHasher,
            &signer,
            TenantRef::system(),
            &NoopAuditPublisher,
            Some(&tokens),
            Some(&fetcher),
        )
        .await
        .unwrap();

        assert_eq!(*fetcher.calls.lock().unwrap(), vec![false, true]);

        // SSRF-blocked jwks_uri fails closed with InvalidClient.
        client.jwks_uri = Some("http://169.254.169.254/jwks.json".into());
        let err = authenticate_client_with_options(
            &client,
            None,
            Some(JWT_BEARER_ASSERTION_TYPE),
            Some("jti-jwks-uri-2"),
            &[],
            &FakeHasher,
            &signer,
            TenantRef::system(),
            &NoopAuditPublisher,
            Some(&tokens),
            Some(&fetcher),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::OAuth {
                code: OAuthErrorCode::InvalidClient,
                ..
            }
        ));
    }

    #[test]
    fn extracts_unverified_client_id_from_jwt_assertion_when_iss_matches_sub() {
        use base64::Engine as _;
        let payload = serde_json::json!({ "iss": "dcr_abc123", "sub": "dcr_abc123" });
        let enc =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let jwt = format!("e30.{enc}.c2ln");
        assert_eq!(
            extract_unverified_client_id_from_jwt_assertion(
                Some(JWT_BEARER_ASSERTION_TYPE),
                Some(&jwt),
            )
            .map(|id| id.as_str().to_owned()),
            Some("dcr_abc123".to_owned())
        );

        // Reject wrong assertion type.
        assert!(
            extract_unverified_client_id_from_jwt_assertion(Some("wrong"), Some(&jwt)).is_none()
        );

        // Reject structurally invalid / hostile assertions (no panic, no lookup candidate).
        for bad in [
            "".to_owned(),
            "only.two".to_owned(),
            "a.b.c.d".to_owned(),
            format!("e30.{}.c2ln", "A".repeat(20_000)),
            "e30.!!!notbase64!!!.c2ln".to_owned(),
        ] {
            assert!(
                extract_unverified_client_id_from_jwt_assertion(
                    Some(JWT_BEARER_ASSERTION_TYPE),
                    Some(&bad),
                )
                .is_none(),
                "{bad:.20}"
            );
        }
        // Non-string / empty sub must not yield a client id.
        for payload in [
            serde_json::json!({ "iss": 1, "sub": 1 }),
            serde_json::json!({ "iss": "", "sub": "" }),
            serde_json::json!({ "sub": "dcr_abc123" }),
        ] {
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(payload.to_string().as_bytes());
            let jwt = format!("e30.{enc}.c2ln");
            assert!(
                extract_unverified_client_id_from_jwt_assertion(
                    Some(JWT_BEARER_ASSERTION_TYPE),
                    Some(&jwt),
                )
                .is_none()
            );
        }

        // Reject mismatched iss/sub.
        let mismatch = serde_json::json!({ "iss": "client_a", "sub": "client_b" });
        let mismatch_enc = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(mismatch.to_string().as_bytes());
        let mismatch_jwt = format!("e30.{mismatch_enc}.c2ln");
        assert!(
            extract_unverified_client_id_from_jwt_assertion(
                Some(JWT_BEARER_ASSERTION_TYPE),
                Some(&mismatch_jwt),
            )
            .is_none()
        );
    }
}
