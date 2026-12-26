//! Application-layer envelope encryption for secrets persisted at rest.
//!
//! Ciphertexts use the self-describing format:
//! `enc:v1:<key_id>:<base64url_no_pad(12_byte_nonce || ciphertext_and_16_byte_tag)>`
//! with AES-256-GCM authenticated against caller-supplied AAD binding each value
//! to its table and column context.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rciam_domain::error::DomainError;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;

const ENVELOPE_PREFIX: &str = "enc:v1:";
const HKDF_SALT: &[u8] = b"rciam-secret-cipher-salt-v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MIN_MASTER_KEY_LEN: usize = 16;

/// Envelope cipher for encrypting and decrypting secret columns at rest.
///
/// Supports zero-downtime key rotation by registering historical decrypt-only
/// keys via [`Self::with_retired_key`] and lazy migration of legacy plaintext
/// rows (values lacking the `enc:v1:` prefix pass through on decrypt).
#[derive(Clone)]
pub struct SecretCipher {
    active_key_id: Option<String>,
    keys: BTreeMap<String, Arc<SecretBox<[u8; 32]>>>,
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCipher")
            .field("enabled", &self.is_enabled())
            .field("active_key_id", &self.active_key_id)
            .finish()
    }
}

impl Default for SecretCipher {
    fn default() -> Self {
        Self::noop()
    }
}

impl SecretCipher {
    /// Creates a disabled passthrough cipher for environments or tests without
    /// a configured master key.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            active_key_id: None,
            keys: BTreeMap::new(),
        }
    }

    /// Creates an enabled cipher whose active 256-bit AES-GCM key is derived
    /// from `raw_key` via HKDF-SHA256.
    pub fn from_master_key(key_id: impl Into<String>, raw_key: &str) -> Result<Self, DomainError> {
        let key_id = key_id.into();
        let derived = derive_kek(&key_id, raw_key)?;
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), derived);
        Ok(Self {
            active_key_id: Some(key_id),
            keys,
        })
    }

    /// Registers an additional decrypt-only historical key for zero-downtime
    /// key rotation.
    pub fn with_retired_key(
        mut self,
        key_id: impl Into<String>,
        raw_key: &str,
    ) -> Result<Self, DomainError> {
        if !self.is_enabled() {
            return Err(DomainError::Validation(
                "cannot register retired key on disabled SecretCipher".into(),
            ));
        }
        let key_id = key_id.into();
        if self.active_key_id.as_deref() == Some(key_id.as_str()) {
            return Err(DomainError::Validation(format!(
                "retired key_id '{key_id}' conflicts with active key_id"
            )));
        }
        let derived = derive_kek(&key_id, raw_key)?;
        self.keys.insert(key_id, derived);
        Ok(self)
    }

    /// Returns `true` when encryption is active (a master key is configured).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.active_key_id.is_some()
    }

    /// Encrypts `plaintext` bound to `aad` under the active key.
    ///
    /// In `noop` mode returns `plaintext` unchanged. If `plaintext` is already
    /// an `enc:v1:` envelope, it is decrypted first under `aad` before being
    /// re-encrypted under the active key to prevent double encryption.
    pub fn encrypt(&self, aad: &[u8], plaintext: &str) -> Result<String, DomainError> {
        let Some(active_key_id) = &self.active_key_id else {
            return Ok(plaintext.to_owned());
        };

        let decrypted_existing;
        let effective_plaintext = if plaintext.starts_with(ENVELOPE_PREFIX) {
            decrypted_existing = self.decrypt(aad, plaintext)?;
            decrypted_existing.as_str()
        } else {
            plaintext
        };

        let key = self.keys.get(active_key_id).ok_or_else(|| {
            DomainError::Internal(format!(
                "active secret encryption key '{active_key_id}' missing from key ring"
            ))
        })?;

        let cipher = Aes256Gcm::new(key.expose_secret().into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| DomainError::Internal(format!("getrandom failed: {e}")))?;
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: effective_plaintext.as_bytes(),
                    aad,
                },
            )
            .map_err(|e| DomainError::Internal(format!("secret encryption failed: {e}")))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(format!(
            "{ENVELOPE_PREFIX}{active_key_id}:{}",
            URL_SAFE_NO_PAD.encode(&combined)
        ))
    }

    /// Decrypts `stored` bound to `aad`.
    ///
    /// Values without the `enc:v1:` prefix are treated as legacy pre-encryption
    /// plaintext rows and returned as-is for zero-downtime lazy migration.
    pub fn decrypt(&self, aad: &[u8], stored: &str) -> Result<String, DomainError> {
        let Some(rest) = stored.strip_prefix(ENVELOPE_PREFIX) else {
            return Ok(stored.to_owned());
        };

        if !self.is_enabled() {
            return Err(DomainError::Internal(
                "cannot decrypt secret envelope: SecretCipher is disabled".into(),
            ));
        }

        let Some((key_id, payload_b64)) = rest.split_once(':') else {
            return Err(DomainError::Internal(
                "malformed secret envelope: missing key_id delimiter".into(),
            ));
        };
        validate_key_id(key_id).map_err(|_| {
            DomainError::Internal("malformed secret envelope: invalid key_id".into())
        })?;

        let key = self.keys.get(key_id).ok_or_else(|| {
            DomainError::Internal(format!("unknown secret encryption key_id '{key_id}'"))
        })?;

        let raw = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| DomainError::Internal(format!("malformed secret envelope base64: {e}")))?;

        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(DomainError::Internal(
                "malformed secret envelope: truncated nonce or tag".into(),
            ));
        }

        let (nonce_slice, ciphertext) = raw.split_at(NONCE_LEN);
        let nonce_arr: [u8; NONCE_LEN] = nonce_slice
            .try_into()
            .map_err(|_| DomainError::Internal("malformed secret envelope nonce".into()))?;
        let nonce = Nonce::from(nonce_arr);

        let cipher = Aes256Gcm::new(key.expose_secret().into());
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                DomainError::Internal(
                    "secret decryption failed: authentication tag or AAD mismatch".into(),
                )
            })?;

        String::from_utf8(plaintext)
            .map_err(|e| DomainError::Internal(format!("decrypted secret is not valid UTF-8: {e}")))
    }
}

fn validate_key_id(key_id: &str) -> Result<(), DomainError> {
    if key_id.is_empty()
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::Validation(format!(
            "invalid secret encryption key_id '{key_id}': must be non-empty ASCII alphanumeric, '-', or '_'"
        )));
    }
    Ok(())
}

fn derive_kek(key_id: &str, raw_key: &str) -> Result<Arc<SecretBox<[u8; 32]>>, DomainError> {
    validate_key_id(key_id)?;
    if raw_key.trim().len() < MIN_MASTER_KEY_LEN {
        return Err(DomainError::Validation(format!(
            "secret encryption master key must be at least {MIN_MASTER_KEY_LEN} non-whitespace characters"
        )));
    }

    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), raw_key.as_bytes());
    let info = format!("rciam-kek:{key_id}");
    let mut derived = Box::new([0u8; 32]);
    hkdf.expand(info.as_bytes(), derived.as_mut_slice())
        .map_err(|e| DomainError::Internal(format!("HKDF-SHA256 key derivation failed: {e}")))?;
    Ok(Arc::new(SecretBox::new(derived)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MASTER_KEY_1: &str = "super-secret-master-key-v1-012345";
    const MASTER_KEY_2: &str = "super-secret-master-key-v2-6789ab";

    #[test]
    fn round_trip_encrypt_decrypt_and_random_nonces() {
        let cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        assert!(cipher.is_enabled());

        let aad = b"user_totp.secret_base32";
        let ct1 = cipher.encrypt(aad, "JBSWY3DPEHPK3PXP").unwrap();
        let ct2 = cipher.encrypt(aad, "JBSWY3DPEHPK3PXP").unwrap();

        assert!(ct1.starts_with("enc:v1:k1:"));
        assert!(ct2.starts_with("enc:v1:k1:"));
        assert_ne!(ct1, ct2, "identical plaintexts must use distinct nonces");
        assert!(!ct1.contains("JBSWY3DPEHPK3PXP"));

        assert_eq!(cipher.decrypt(aad, &ct1).unwrap(), "JBSWY3DPEHPK3PXP");
        assert_eq!(cipher.decrypt(aad, &ct2).unwrap(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn aad_mismatch_and_tampered_ciphertext_are_rejected() {
        let cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        let ct = cipher
            .encrypt(b"signing_keys.private_pkcs8_pem", "pem-material")
            .unwrap();

        assert!(
            cipher
                .decrypt(b"encryption_keys.private_key_pem", &ct)
                .is_err()
        );

        let prefix_end = ct.rfind(':').unwrap() + 1;
        let mut raw = URL_SAFE_NO_PAD.decode(&ct[prefix_end..]).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = format!("{}{}", &ct[..prefix_end], URL_SAFE_NO_PAD.encode(raw));
        assert!(
            cipher
                .decrypt(b"signing_keys.private_pkcs8_pem", &tampered)
                .is_err()
        );

        assert!(
            cipher
                .decrypt(b"signing_keys.private_pkcs8_pem", "enc:v1:k1")
                .is_err()
        );
        assert!(
            cipher
                .decrypt(b"signing_keys.private_pkcs8_pem", "enc:v1:k1:AAAA")
                .is_err()
        );
    }

    #[test]
    fn noop_passthrough_and_rejects_encrypted_envelopes() {
        let noop = SecretCipher::noop();
        assert!(!noop.is_enabled());
        assert_eq!(noop.encrypt(b"aad", "plaintext").unwrap(), "plaintext");
        assert_eq!(noop.decrypt(b"aad", "plaintext").unwrap(), "plaintext");

        let active = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        let ct = active.encrypt(b"aad", "plaintext").unwrap();
        assert!(noop.decrypt(b"aad", &ct).is_err());
    }

    #[test]
    fn legacy_plaintext_lazy_fallback_and_double_encrypt_prevention() {
        let cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        let aad = b"clients.secret_rotation_webhook_secret";

        assert_eq!(
            cipher.decrypt(aad, "legacy-plaintext").unwrap(),
            "legacy-plaintext"
        );

        let ct1 = cipher.encrypt(aad, "my-secret").unwrap();
        let ct2 = cipher.encrypt(aad, &ct1).unwrap();
        assert_ne!(ct1, ct2);
        assert_eq!(cipher.decrypt(aad, &ct2).unwrap(), "my-secret");
    }

    #[test]
    fn key_ring_rotation_decrypts_retired_and_reencrypts_under_active() {
        let old_cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        let aad = b"identity_providers.oidc.client_secret";
        let ct_k1 = old_cipher.encrypt(aad, "upstream-secret").unwrap();
        assert!(ct_k1.starts_with("enc:v1:k1:"));

        let rotated = SecretCipher::from_master_key("k2", MASTER_KEY_2)
            .unwrap()
            .with_retired_key("k1", MASTER_KEY_1)
            .unwrap();

        assert_eq!(rotated.decrypt(aad, &ct_k1).unwrap(), "upstream-secret");

        let ct_k2 = rotated.encrypt(aad, &ct_k1).unwrap();
        assert!(ct_k2.starts_with("enc:v1:k2:"));
        assert_eq!(rotated.decrypt(aad, &ct_k2).unwrap(), "upstream-secret");

        let k2_only = SecretCipher::from_master_key("k2", MASTER_KEY_2).unwrap();
        assert!(k2_only.decrypt(aad, &ct_k1).is_err());
        assert_eq!(k2_only.decrypt(aad, &ct_k2).unwrap(), "upstream-secret");
    }

    #[test]
    fn validation_rejects_short_keys_and_bad_key_ids() {
        assert!(SecretCipher::from_master_key("k1", "short-key").is_err());
        assert!(SecretCipher::from_master_key("k1", "   1234567890   ").is_err());
        assert!(SecretCipher::from_master_key("", MASTER_KEY_1).is_err());
        assert!(SecretCipher::from_master_key("bad:id", MASTER_KEY_1).is_err());
        assert!(SecretCipher::from_master_key("bad id", MASTER_KEY_1).is_err());

        assert!(SecretCipher::from_master_key("k_1-valid", MASTER_KEY_1).is_ok());

        let cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1).unwrap();
        assert!(cipher.with_retired_key("k1", MASTER_KEY_2).is_err());
        assert!(
            SecretCipher::noop()
                .with_retired_key("k0", MASTER_KEY_1)
                .is_err()
        );
    }

    #[test]
    fn debug_output_redacts_key_material() {
        let cipher = SecretCipher::from_master_key("k1", MASTER_KEY_1)
            .unwrap()
            .with_retired_key("k0", MASTER_KEY_2)
            .unwrap();
        let dbg = format!("{cipher:?}");
        assert!(dbg.contains("enabled: true"));
        assert!(dbg.contains("k1"));
        assert!(!dbg.contains(MASTER_KEY_1));
        assert!(!dbg.contains(MASTER_KEY_2));
    }
}
