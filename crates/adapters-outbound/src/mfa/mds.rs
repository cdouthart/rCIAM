use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rciam_domain::error::DomainError;
use rciam_domain::models::tenant::WebAuthnPolicy;
use serde::Deserialize;
use uuid::Uuid;

/// Status classification of an authenticator entry in a FIDO Metadata Service (MDS3) BLOB.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FidoMdsEntry {
    pub aaguid: Uuid,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub statuses: Vec<String>,
}

/// Evaluates WebAuthn AAGUID allowlists and optional FIDO MDS3 metadata status policies.
///
/// Supports loading a pre-verified MDS3 payload JSON file (for air-gapped or local-mounted
/// deployments) and failing closed whenever `require_fido_mds == true`.
#[derive(Debug, Clone, Default)]
pub struct FidoMdsPolicyVerifier {
    entries: BTreeMap<Uuid, FidoMdsEntry>,
    loaded: bool,
    next_update: Option<chrono::NaiveDate>,
}

impl FidoMdsPolicyVerifier {
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Loads authenticator entries from a JSON array or an MDS3-shaped object (`{"entries":[...]}`).
    pub fn from_json_str(raw: &str) -> Result<Self, DomainError> {
        let value: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| DomainError::Validation(format!("invalid FIDO MDS3 JSON: {e}")))?;
        let arr = value
            .get("entries")
            .and_then(|v| v.as_array())
            .or_else(|| value.as_array())
            .ok_or_else(|| {
                DomainError::Validation(
                    "FIDO MDS3 payload must be an array or an object containing 'entries'".into(),
                )
            })?;

        let mut entries = BTreeMap::new();
        for item in arr {
            let Some(aaguid_str) = item.get("aaguid").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(aaguid) = Uuid::parse_str(aaguid_str) else {
                continue;
            };
            let description = item
                .get("metadataStatement")
                .and_then(|m| m.get("description"))
                .or_else(|| item.get("description"))
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let statuses = item
                .get("statusReports")
                .and_then(|v| v.as_array())
                .map(|reports| {
                    reports
                        .iter()
                        .filter_map(|r| r.get("status").and_then(|s| s.as_str()).map(str::to_owned))
                        .collect()
                })
                .or_else(|| {
                    item.get("statuses").and_then(|v| v.as_array()).map(|s| {
                        s.iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    })
                })
                .unwrap_or_default();
            entries.insert(
                aaguid,
                FidoMdsEntry {
                    aaguid,
                    description,
                    statuses,
                },
            );
        }

        let next_update = value
            .get("nextUpdate")
            .and_then(|v| v.as_str())
            .and_then(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok());

        Ok(Self {
            entries,
            loaded: true,
            next_update,
        })
    }

    /// Loads an MDS3 payload from a local/mounted file path.
    pub fn from_file(path: &Path) -> Result<Self, DomainError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            DomainError::Validation(format!(
                "failed to read FIDO MDS3 file '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_json_str(&raw)
    }

    /// Validates an authenticator `aaguid` against the tenant's `WebAuthnPolicy`.
    pub fn verify_aaguid(
        &self,
        policy: &WebAuthnPolicy,
        aaguid: Option<Uuid>,
    ) -> Result<bool, DomainError> {
        if !policy.allowed_aaguids.is_empty() {
            let allowlist: BTreeSet<Uuid> = policy
                .allowed_aaguids
                .iter()
                .filter_map(|s| Uuid::parse_str(s.trim()).ok())
                .collect();
            let Some(id) = aaguid else {
                return Err(DomainError::Validation(
                    "authenticator AAGUID is required by tenant policy".into(),
                ));
            };
            if !allowlist.contains(&id) {
                return Err(DomainError::Validation(format!(
                    "authenticator AAGUID {id} is not in tenant allowlist"
                )));
            }
        }

        if !policy.require_fido_mds {
            return Ok(false);
        }

        if !self.loaded {
            return Err(DomainError::Validation(
                "FIDO MDS3 verification is required by tenant policy, but no MDS metadata is loaded"
                    .into(),
            ));
        }
        if let Some(next_update) = self.next_update
            && next_update < chrono::Utc::now().date_naive()
        {
            return Err(DomainError::Validation(format!(
                "FIDO MDS3 metadata expired on {next_update}; refresh before enrolling authenticators"
            )));
        }

        let Some(id) = aaguid else {
            return Err(DomainError::Validation(
                "authenticator AAGUID is required for FIDO MDS3 verification".into(),
            ));
        };
        let Some(entry) = self.entries.get(&id) else {
            return Err(DomainError::Validation(format!(
                "authenticator AAGUID {id} was not found in FIDO MDS3 metadata"
            )));
        };

        const BLOCKED_STATUSES: &[&str] = &[
            "REVOKED",
            "USER_VERIFICATION_BYPASS",
            "ATTESTATION_KEY_COMPROMISE",
            "USER_KEY_REMOTE_COMPROMISE",
            "USER_KEY_PHYSICAL_COMPROMISE",
        ];
        if entry
            .statuses
            .iter()
            .any(|s| BLOCKED_STATUSES.contains(&s.as_str()))
        {
            return Err(DomainError::Validation(format!(
                "authenticator AAGUID {id} has a compromised or revoked FIDO MDS3 status"
            )));
        }

        Ok(true)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn enforces_aaguid_allowlist_and_mds3_status() {
        let good = Uuid::parse_str("2fc0579f-8113-47ea-b116-bb5a8db9202a").unwrap();
        let bad = Uuid::parse_str("00000000-0000-0000-0000-000000000bad").unwrap();
        let json = serde_json::json!({
            "entries": [
                {
                    "aaguid": good.to_string(),
                    "metadataStatement": { "description": "YubiKey 5" },
                    "statusReports": [{ "status": "FIDO_CERTIFIED_L2" }]
                },
                {
                    "aaguid": bad.to_string(),
                    "metadataStatement": { "description": "Revoked Key" },
                    "statusReports": [{ "status": "REVOKED" }]
                }
            ]
        })
        .to_string();

        let verifier = FidoMdsPolicyVerifier::from_json_str(&json).unwrap();
        let mut policy = WebAuthnPolicy::default();
        assert!(!verifier.verify_aaguid(&policy, None).unwrap());

        policy.allowed_aaguids = vec![good.to_string()];
        assert!(verifier.verify_aaguid(&policy, Some(good)).is_ok());
        assert!(verifier.verify_aaguid(&policy, Some(bad)).is_err());

        policy.allowed_aaguids.clear();
        policy.require_fido_mds = true;
        assert!(verifier.verify_aaguid(&policy, Some(good)).unwrap());
        assert!(verifier.verify_aaguid(&policy, Some(bad)).is_err());
        assert!(
            verifier
                .verify_aaguid(&policy, Some(Uuid::new_v4()))
                .is_err()
        );

        // Fails closed when MDS3 is required but not loaded.
        assert!(
            FidoMdsPolicyVerifier::empty()
                .verify_aaguid(&policy, Some(good))
                .is_err()
        );
    }
}
