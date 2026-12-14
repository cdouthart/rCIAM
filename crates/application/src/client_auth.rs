use secrecy::SecretString;

use rciam_domain::error::{DomainError, OAuthErrorCode};
use rciam_domain::models::audit::{
    ActorRef, AuditDetails, AuditEventDraft, AuditOutcome, TenantRef,
};
use rciam_domain::models::client::{Client, ClientAuthMethod, ClientKind};
use rciam_domain::ports::audit::AuditPublisher;
use rciam_domain::ports::crypto::{SecretHasher, TokenSigner};

use crate::audit::NoopAuditPublisher;

pub const JWT_BEARER_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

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
                emit_failure("invalid_client_secret");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "invalid client credentials".into(),
                });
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
            let Some(jwks) = client.jwks.as_ref() else {
                emit_failure("missing_client_jwks");
                return Err(DomainError::OAuth {
                    code: OAuthErrorCode::InvalidClient,
                    description: "client has no registered JWKS for private_key_jwt".into(),
                });
            };
            if let Err(err) = signer
                .verify_private_key_jwt(jwks, assertion, &client.id, valid_audiences)
                .await
            {
                emit_failure("invalid_private_key_jwt");
                return Err(err);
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
