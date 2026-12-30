use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use rciam_domain::error::DomainError;
use rciam_domain::models::mfa::{
    EmailOtpChallenge, EmailOtpPurpose, EmailOtpVerifyResult, MfaMethod, MfaPendingSession,
    PasskeyCredential, TotpEnrollment, WebAuthnCeremonyKind, WebAuthnCeremonyState,
    WebAuthnChallenge,
};
use rciam_domain::ports::repositories::{MfaRepository, PasskeyRepository};
use rciam_domain::values::ids::{TenantId, UserId};

use crate::secret_cipher::SecretCipher;

const AAD_TOTP_SECRET: &[u8] = b"user_totp.secret_base32";

#[derive(Debug, FromRow)]
struct TotpRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    secret_base32: String,
    verified: bool,
    last_used_step: Option<i64>,
    created_at: DateTime<Utc>,
}

fn decode_totp_row(r: TotpRow, cipher: &SecretCipher) -> Result<TotpEnrollment, DomainError> {
    let secret_base32 = cipher.decrypt(AAD_TOTP_SECRET, &r.secret_base32)?;
    Ok(TotpEnrollment {
        id: r.id,
        tenant_id: TenantId::from_uuid(r.tenant_id),
        user_id: UserId::from_uuid(r.user_id),
        secret_base32: SecretString::from(secret_base32),
        verified: r.verified,
        last_used_step: r.last_used_step,
        created_at: r.created_at,
    })
}

#[derive(Debug, FromRow)]
struct EmailOtpRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    purpose: String,
    destination_email: Option<String>,
    login_tx_id: Option<Uuid>,
    code_hash: String,
    attempt_count: i32,
    max_attempts: i32,
    invalidated_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<EmailOtpRow> for EmailOtpChallenge {
    fn from(r: EmailOtpRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            purpose: EmailOtpPurpose::parse_str(&r.purpose).unwrap_or(EmailOtpPurpose::LoginOtp),
            destination_email: r.destination_email,
            login_tx_id: r.login_tx_id,
            code_hash: r.code_hash,
            attempt_count: u32::try_from(r.attempt_count.max(0)).unwrap_or(0),
            max_attempts: u32::try_from(r.max_attempts.max(1)).unwrap_or(5),
            invalidated_at: r.invalidated_at,
            expires_at: r.expires_at,
            consumed_at: r.consumed_at,
            created_at: r.created_at,
        }
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, FromRow)]
struct PendingMfaRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    methods: serde_json::Value,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl TryFrom<PendingMfaRow> for MfaPendingSession {
    type Error = DomainError;

    fn try_from(r: PendingMfaRow) -> Result<Self, Self::Error> {
        let methods: Vec<MfaMethod> = serde_json::from_value(r.methods)
            .map_err(|e| DomainError::Internal(format!("corrupt mfa methods: {e}")))?;
        Ok(Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            methods,
            expires_at: r.expires_at,
            created_at: r.created_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct PasskeyRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    credential_id: String,
    label: String,
    passkey_json: serde_json::Value,
    created_at: DateTime<Utc>,
}

impl From<PasskeyRow> for PasskeyCredential {
    fn from(r: PasskeyRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: UserId::from_uuid(r.user_id),
            credential_id: r.credential_id,
            label: r.label,
            passkey_json: r.passkey_json,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct CeremonyRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    kind: String,
    state_json: serde_json::Value,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl From<CeremonyRow> for WebAuthnCeremonyState {
    fn from(r: CeremonyRow) -> Self {
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            user_id: r.user_id.map(UserId::from_uuid),
            kind: r.kind,
            state_json: r.state_json,
            expires_at: r.expires_at,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone)]
pub struct PostgresMfaRepository {
    pool: PgPool,
    cipher: SecretCipher,
}

impl PostgresMfaRepository {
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

#[async_trait]
impl MfaRepository for PostgresMfaRepository {
    async fn save_totp(&self, enrollment: &TotpEnrollment) -> Result<(), DomainError> {
        let secret_base32 = self
            .cipher
            .encrypt(AAD_TOTP_SECRET, enrollment.secret_base32.expose_secret())?;

        let mut tx = self.pool.begin().await.map_err(db_err)?;

        let status = if enrollment.verified {
            "active"
        } else {
            "pending"
        };
        let activated_at = enrollment.verified.then_some(enrollment.created_at);

        sqlx::query(
            "INSERT INTO authenticators ( \
               id, tenant_id, user_id, kind, name, status, created_at, activated_at, metadata \
             ) VALUES ($1, $2, $3, 'totp', 'Authenticator App', $4, $5, $6, '{}'::jsonb) \
             ON CONFLICT (id) DO UPDATE SET \
               status = EXCLUDED.status, \
               activated_at = COALESCE(authenticators.activated_at, EXCLUDED.activated_at)",
        )
        .bind(enrollment.id)
        .bind(enrollment.tenant_id.as_uuid())
        .bind(enrollment.user_id.as_uuid())
        .bind(status)
        .bind(enrollment.created_at)
        .bind(activated_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        // Backward-compatible single-device upsert for legacy callers while multi-TOTP
        // enrollment moves onto AuthenticatorRepository in Phase 5.
        sqlx::query("DELETE FROM user_totp WHERE tenant_id = $1 AND user_id = $2 AND id <> $3")
            .bind(enrollment.tenant_id.as_uuid())
            .bind(enrollment.user_id.as_uuid())
            .bind(enrollment.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        sqlx::query(
            "DELETE FROM authenticators \
             WHERE tenant_id = $1 AND user_id = $2 AND kind = 'totp' AND id <> $3",
        )
        .bind(enrollment.tenant_id.as_uuid())
        .bind(enrollment.user_id.as_uuid())
        .bind(enrollment.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "INSERT INTO user_totp ( \
               id, tenant_id, user_id, authenticator_id, secret_base32, verified, last_used_step, created_at \
             ) VALUES ($1, $2, $3, $1, $4, $5, $6, $7) \
             ON CONFLICT (id) DO UPDATE SET \
               authenticator_id = EXCLUDED.authenticator_id, \
               secret_base32 = EXCLUDED.secret_base32, \
               verified = EXCLUDED.verified, \
               last_used_step = EXCLUDED.last_used_step, \
               created_at = EXCLUDED.created_at",
        )
        .bind(enrollment.id)
        .bind(enrollment.tenant_id.as_uuid())
        .bind(enrollment.user_id.as_uuid())
        .bind(secret_base32)
        .bind(enrollment.verified)
        .bind(enrollment.last_used_step)
        .bind(enrollment.created_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn find_totp_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<TotpEnrollment>, DomainError> {
        let row: Option<TotpRow> = sqlx::query_as(
            "SELECT ut.id, ut.tenant_id, ut.user_id, ut.secret_base32, \
                    (ut.verified AND COALESCE(a.status = 'active', TRUE)) AS verified, \
                    ut.last_used_step, ut.created_at \
             FROM user_totp ut \
             LEFT JOIN authenticators a ON a.id = ut.authenticator_id \
             WHERE ut.tenant_id = $1 AND ut.user_id = $2 \
               AND (a.status IS NULL OR a.status IN ('pending', 'active')) \
             ORDER BY ut.created_at DESC \
             LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|r| decode_totp_row(r, &self.cipher)).transpose()
    }

    async fn mark_totp_verified(&self, tenant_id: TenantId, id: Uuid) -> Result<(), DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE user_totp SET verified = TRUE WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id.as_uuid())
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "UPDATE authenticators \
             SET status = 'active', activated_at = COALESCE(activated_at, NOW()) \
             WHERE tenant_id = $1 \
               AND id = (SELECT authenticator_id FROM user_totp WHERE tenant_id = $1 AND id = $2) \
               AND status <> 'revoked'",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn get_totp_last_used_step(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Option<i64>, DomainError> {
        let row: Option<(Option<i64>,)> = sqlx::query_as(
            "SELECT last_used_step FROM user_totp WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.and_then(|(step,)| step))
    }

    async fn record_totp_step(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        step: i64,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            "UPDATE user_totp SET last_used_step = $3, verified = TRUE \
             WHERE tenant_id = $1 AND user_id = $2 AND (last_used_step IS NULL OR last_used_step < $3)",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(step)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn save_email_otp(&self, challenge: &EmailOtpChallenge) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO email_otp_challenges ( \
               id, tenant_id, user_id, purpose, destination_email, login_tx_id, \
               code_hash, attempt_count, max_attempts, invalidated_at, \
               expires_at, consumed_at, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(challenge.id)
        .bind(challenge.tenant_id.as_uuid())
        .bind(challenge.user_id.as_uuid())
        .bind(challenge.purpose.as_str())
        .bind(&challenge.destination_email)
        .bind(challenge.login_tx_id)
        .bind(&challenge.code_hash)
        .bind(i32::try_from(challenge.attempt_count).unwrap_or(i32::MAX))
        .bind(i32::try_from(challenge.max_attempts).unwrap_or(5))
        .bind(challenge.invalidated_at)
        .bind(challenge.expires_at)
        .bind(challenge.consumed_at)
        .bind(challenge.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_email_otp(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        code_hash: &str,
    ) -> Result<Option<EmailOtpChallenge>, DomainError> {
        let row: Option<EmailOtpRow> = sqlx::query_as(
            "UPDATE email_otp_challenges SET consumed_at = NOW() \
             WHERE tenant_id = $1 AND user_id = $2 AND code_hash = $3 \
               AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at > NOW() \
             RETURNING id, tenant_id, user_id, purpose, destination_email, login_tx_id, \
                       code_hash, attempt_count, max_attempts, invalidated_at, \
                       expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(EmailOtpChallenge::from))
    }

    async fn invalidate_active_email_otps(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        purpose: EmailOtpPurpose,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE email_otp_challenges SET invalidated_at = $4 \
             WHERE tenant_id = $1 AND user_id = $2 AND purpose = $3 \
               AND consumed_at IS NULL AND invalidated_at IS NULL",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(purpose.as_str())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn verify_and_consume_email_otp(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        purpose: EmailOtpPurpose,
        destination_email: Option<&str>,
        login_tx_id: Option<Uuid>,
        expected_hmac: &str,
        now: DateTime<Utc>,
    ) -> Result<EmailOtpVerifyResult, DomainError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row: Option<EmailOtpRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, purpose, destination_email, login_tx_id, \
                    code_hash, attempt_count, max_attempts, invalidated_at, \
                    expires_at, consumed_at, created_at \
             FROM email_otp_challenges \
             WHERE tenant_id = $1 AND user_id = $2 AND purpose = $3 \
               AND ($4::text IS NULL OR destination_email = $4) \
               AND ($5::uuid IS NULL OR login_tx_id = $5) \
               AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at > $6 \
             ORDER BY created_at DESC \
             LIMIT 1 \
             FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(purpose.as_str())
        .bind(destination_email)
        .bind(login_tx_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(row) = row else {
            tx.commit().await.map_err(db_err)?;
            return Ok(EmailOtpVerifyResult::ExhaustedOrExpired);
        };

        let attempt_count = row.attempt_count.max(0);
        let max_attempts = row.max_attempts.max(1);
        if attempt_count >= max_attempts {
            tx.commit().await.map_err(db_err)?;
            return Ok(EmailOtpVerifyResult::ExhaustedOrExpired);
        }

        let next_attempt = attempt_count + 1;
        if ct_eq_str(&row.code_hash, expected_hmac) {
            sqlx::query(
                "UPDATE email_otp_challenges SET attempt_count = $2, consumed_at = $3 WHERE id = $1",
            )
            .bind(row.id)
            .bind(next_attempt)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            let mut challenge = EmailOtpChallenge::from(row);
            challenge.attempt_count = u32::try_from(next_attempt).unwrap_or(1);
            challenge.consumed_at = Some(now);
            return Ok(EmailOtpVerifyResult::Verified(challenge));
        }

        let exhausted = next_attempt >= max_attempts;
        if exhausted {
            sqlx::query(
                "UPDATE email_otp_challenges SET attempt_count = $2, invalidated_at = $3 WHERE id = $1",
            )
            .bind(row.id)
            .bind(next_attempt)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(EmailOtpVerifyResult::ExhaustedOrExpired)
        } else {
            sqlx::query("UPDATE email_otp_challenges SET attempt_count = $2 WHERE id = $1")
                .bind(row.id)
                .bind(next_attempt)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(EmailOtpVerifyResult::InvalidCode {
                remaining_attempts: u32::try_from(max_attempts - next_attempt).unwrap_or(0),
            })
        }
    }

    async fn get_consecutive_otp_failures(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<u32, DomainError> {
        let count: Option<i32> = sqlx::query_scalar(
            "SELECT consecutive_otp_failures FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(u32::try_from(count.unwrap_or(0).max(0)).unwrap_or(0))
    }

    async fn increment_consecutive_otp_failures(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<u32, DomainError> {
        let count: Option<i32> = sqlx::query_scalar(
            "UPDATE users SET consecutive_otp_failures = consecutive_otp_failures + 1 \
             WHERE tenant_id = $1 AND id = $2 \
             RETURNING consecutive_otp_failures",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(u32::try_from(count.unwrap_or(0).max(0)).unwrap_or(0))
    }

    async fn reset_consecutive_otp_failures(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE users SET consecutive_otp_failures = 0 WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn save_pending_mfa(&self, pending: &MfaPendingSession) -> Result<(), DomainError> {
        let methods = serde_json::to_value(&pending.methods)
            .map_err(|e| DomainError::Internal(format!("serialize mfa methods: {e}")))?;
        sqlx::query(
            "INSERT INTO mfa_pending_sessions (id, tenant_id, user_id, methods, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(pending.id)
        .bind(pending.tenant_id.as_uuid())
        .bind(pending.user_id.as_uuid())
        .bind(methods)
        .bind(pending.expires_at)
        .bind(pending.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_pending_mfa(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<MfaPendingSession>, DomainError> {
        let row: Option<PendingMfaRow> = sqlx::query_as(
            "DELETE FROM mfa_pending_sessions \
             WHERE tenant_id = $1 AND id = $2 AND expires_at > NOW() \
             RETURNING id, tenant_id, user_id, methods, expires_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(MfaPendingSession::try_from).transpose()
    }
}

#[async_trait]
impl PasskeyRepository for PostgresMfaRepository {
    async fn save_passkey(&self, cred: &PasskeyCredential) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO user_passkeys (id, tenant_id, user_id, credential_id, label, passkey_json, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(cred.id)
        .bind(cred.tenant_id.as_uuid())
        .bind(cred.user_id.as_uuid())
        .bind(&cred.credential_id)
        .bind(&cred.label)
        .bind(&cred.passkey_json)
        .bind(cred.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn list_passkeys_for_user(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredential>, DomainError> {
        let rows: Vec<PasskeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, credential_id, label, passkey_json, created_at \
             FROM user_passkeys WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at DESC",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(PasskeyCredential::from).collect())
    }

    async fn find_user_by_credential_id(
        &self,
        tenant_id: TenantId,
        credential_id: &str,
    ) -> Result<Option<UserId>, DomainError> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT user_id FROM user_passkeys WHERE tenant_id = $1 AND credential_id = $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(|(u,)| UserId::from_uuid(u)))
    }

    async fn update_passkey_credential(
        &self,
        tenant_id: TenantId,
        user_id: UserId,
        credential_id: &str,
        passkey_json: serde_json::Value,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "UPDATE user_passkeys SET passkey_json = $4 \
             WHERE tenant_id = $1 AND user_id = $2 AND credential_id = $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(credential_id)
        .bind(passkey_json)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn save_ceremony(&self, state: &WebAuthnCeremonyState) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webauthn_ceremonies (id, tenant_id, user_id, kind, state_json, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(state.id)
        .bind(state.tenant_id.as_uuid())
        .bind(state.user_id.map(|u| u.as_uuid()))
        .bind(&state.kind)
        .bind(&state.state_json)
        .bind(state.expires_at)
        .bind(state.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_ceremony(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<WebAuthnCeremonyState>, DomainError> {
        let row: Option<CeremonyRow> = sqlx::query_as(
            "DELETE FROM webauthn_ceremonies \
             WHERE tenant_id = $1 AND id = $2 AND kind = $3 AND expires_at > NOW() \
             RETURNING id, tenant_id, user_id, kind, state_json, expires_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(kind)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(WebAuthnCeremonyState::from))
    }

    async fn save_webauthn_challenge(
        &self,
        challenge: &WebAuthnChallenge,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO webauthn_challenges ( \
               id, tenant_id, user_id, ceremony_kind, rp_id, origin, \
               browser_binding_hash, state_json, expires_at, consumed_at, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(challenge.id)
        .bind(challenge.tenant_id.as_uuid())
        .bind(challenge.user_id.map(|u| u.as_uuid()))
        .bind(challenge.ceremony_kind.as_str())
        .bind(&challenge.rp_id)
        .bind(&challenge.origin)
        .bind(&challenge.browser_binding_hash)
        .bind(&challenge.state_json)
        .bind(challenge.expires_at)
        .bind(challenge.consumed_at)
        .bind(challenge.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_webauthn_challenge(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        kind: WebAuthnCeremonyKind,
        browser_binding_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, DomainError> {
        #[derive(FromRow)]
        struct ChallengeRow {
            id: Uuid,
            tenant_id: Uuid,
            user_id: Option<Uuid>,
            ceremony_kind: String,
            rp_id: String,
            origin: String,
            browser_binding_hash: Option<String>,
            state_json: serde_json::Value,
            expires_at: DateTime<Utc>,
            consumed_at: Option<DateTime<Utc>>,
            created_at: DateTime<Utc>,
        }

        let row: Option<ChallengeRow> = sqlx::query_as(
            "UPDATE webauthn_challenges \
             SET consumed_at = $5 \
             WHERE tenant_id = $1 AND id = $2 AND ceremony_kind = $3 \
               AND consumed_at IS NULL AND expires_at > $5 \
               AND (browser_binding_hash IS NULL OR browser_binding_hash = $4) \
             RETURNING id, tenant_id, user_id, ceremony_kind, rp_id, origin, \
                       browser_binding_hash, state_json, expires_at, consumed_at, created_at",
        )
        .bind(tenant_id.as_uuid())
        .bind(id)
        .bind(kind.as_str())
        .bind(browser_binding_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        row.map(|r| {
            let ceremony_kind = WebAuthnCeremonyKind::parse_str(&r.ceremony_kind)
                .ok_or_else(|| DomainError::Internal("corrupt ceremony_kind".into()))?;
            Ok(WebAuthnChallenge {
                id: r.id,
                tenant_id: TenantId::from_uuid(r.tenant_id),
                user_id: r.user_id.map(UserId::from_uuid),
                ceremony_kind,
                rp_id: r.rp_id,
                origin: r.origin,
                browser_binding_hash: r.browser_binding_hash,
                state_json: r.state_json,
                expires_at: r.expires_at,
                consumed_at: r.consumed_at,
                created_at: r.created_at,
            })
        })
        .transpose()
    }
}
