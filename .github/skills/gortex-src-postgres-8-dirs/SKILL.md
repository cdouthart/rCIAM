---
name: gortex-src-postgres-8-dirs
description: "Work in the src/postgres +8 dirs area — 320 symbols across 17 files (74% cohesion)"
---

# src/postgres +8 dirs

320 symbols | 17 files | 74% cohesion

## When to Use

Use this skill when working on files in:
- `apps/bff/src/main.rs`
- `apps/bff/src/session_store.rs`
- `crates/adapters-outbound/src/crypto/jwt.rs`
- `crates/adapters-outbound/src/crypto/mod.rs`
- `crates/adapters-outbound/src/federation/mod.rs`
- `crates/adapters-outbound/src/federation/state.rs`
- `crates/adapters-outbound/src/postgres/federation_repo.rs`
- `crates/adapters-outbound/src/postgres/mfa_repo.rs`
- `crates/adapters-outbound/src/postgres/tenant_repo.rs`
- `crates/adapters-outbound/src/postgres/user_repo.rs`
- `crates/adapters-outbound/src/secret_cipher.rs`
- `crates/application/src/admin.rs`
- `crates/domain/src/models/auth_context.rs`
- `crates/domain/src/models/federation.rs`
- `crates/domain/src/models/key.rs`
- `crates/domain/src/ports/federation.rs`
- `crates/domain/src/values/ids.rs`

## Key Files

| File | Symbols |
|------|---------|
| `apps/bff/src/main.rs` | pkce_pair_generates_valid_s256_challenge |
| `apps/bff/src/session_store.rs` | len |
| `crates/adapters-outbound/src/crypto/jwt.rs` | claims, generate_ml_kem_keypair, cty, pem, encrypt_jwe_ml_kem, ... |
| `crates/adapters-outbound/src/crypto/mod.rs` | verify_software_statement_requires_and_enforces_exp, new, input, post_quantum_mlkem_jwe_encrypt_decrypt_nested_jwt_roundtrip, jwks_uri, ... |
| `crates/adapters-outbound/src/federation/mod.rs` | verify_logout_token, h_b64, s_b64, segment, decrypt_keys, ... |
| `crates/adapters-outbound/src/federation/state.rs` | consume_fails_closed_without_synchronous_replication, cmd, url, pool, conn, ... |
| `crates/adapters-outbound/src/postgres/federation_repo.rs` | cipher, cipher, serialize_oidc_config, oidc_config_persistence_round_trip_preserves_logout_fields_and_secrets, oidc_config_encrypts_and_decrypts_secrets_with_cipher, ... |
| `crates/adapters-outbound/src/postgres/mfa_repo.rs` | save_totp, pool, new, enrollment |
| `crates/adapters-outbound/src/postgres/tenant_repo.rs` | cipher, new, pool, decrypt_tenant_settings_secrets, encrypt_tenant_settings_secrets, ... |
| `crates/adapters-outbound/src/postgres/user_repo.rs` | raw, escape_like |
| `crates/adapters-outbound/src/secret_cipher.rs` | default, keys, aad, key_ring_rotation_decrypts_retired_and_reencrypts_under_active, validation_rejects_short_keys_and_bad_key_ids, ... |
| `crates/application/src/admin.rs` | issuer_url, settings, existing, discover_oidc_idp, normalize_and_preserve_tenant_secrets |
| `crates/domain/src/models/auth_context.rs` | ClientCredentials, None, scopes, ExternalApiAuth, client_id, ... |
| `crates/domain/src/models/federation.rs` | client_secret, ClientSecretBasic, format, jwks_uri, auth_method, ... |
| `crates/domain/src/models/key.rs` | as_str |
| `crates/domain/src/ports/federation.rs` | error_stage, identity, OidcCodeExchangeReport, error, _issuer_url, ... |
| `crates/domain/src/values/ids.rs` | value, as_str, parse, try_from, raw |

## Connected Communities

- **application/src +20 dirs** (39 cross-edges)
- **adapters-outbound/src +3 dirs** (13 cross-edges)
- **application/src +4 dirs · type_check** (5 cross-edges)
- **application/src +21 dirs** (2 cross-edges)
- **src/models +1 dirs · SigningAlgorithm** (2 cross-edges)
- **src/crypto +2 dirs** (2 cross-edges)
- **adapters-inbound/src +6 dirs** (1 cross-edges)
- **bff/src · build_router** (1 cross-edges)
- **adapters-inbound/src +5 dirs** (1 cross-edges)
- **adapters-outbound/src · validate_and_resolve_url** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-61")
explore(operation:"context", task:"understand src/postgres +8 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
