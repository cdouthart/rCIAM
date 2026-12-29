---
name: gortex-src-postgres-11-dirs
description: "Work in the src/postgres +11 dirs area — 483 symbols across 37 files (65% cohesion)"
---

# src/postgres +11 dirs

483 symbols | 37 files | 65% cohesion

## When to Use

Use this skill when working on files in:
- `apps/server/src/state.rs`
- `crates/adapters-inbound/src/router.rs`
- `crates/adapters-outbound/src/captcha.rs`
- `crates/adapters-outbound/src/cimd/mod.rs`
- `crates/adapters-outbound/src/mfa/mod.rs`
- `crates/adapters-outbound/src/postgres/client_repo.rs`
- `crates/adapters-outbound/src/postgres/clustering.rs`
- `crates/adapters-outbound/src/postgres/consent_repo.rs`
- `crates/adapters-outbound/src/postgres/federation_repo.rs`
- `crates/adapters-outbound/src/postgres/global_settings_repo.rs`
- `crates/adapters-outbound/src/postgres/key_repo.rs`
- `crates/adapters-outbound/src/postgres/mfa_repo.rs`
- `crates/adapters-outbound/src/postgres/tenant_repo.rs`
- `crates/adapters-outbound/src/postgres/user_repo.rs`
- `crates/adapters-outbound/src/scripting/mod.rs`
- `crates/application/src/admin.rs`
- `crates/application/src/auth_flow.rs`
- `crates/application/src/dcr.rs`
- `crates/application/src/federation.rs`
- `crates/application/src/grants/assertion.rs`
- `crates/application/src/grants/authorization_code.rs`
- `crates/application/src/grants/client_credentials.rs`
- `crates/application/src/grants/device_code.rs`
- `crates/application/src/grants/mod.rs`
- `crates/application/src/grants/refresh_token.rs`
- `crates/application/src/grants/token_exchange.rs`
- `crates/application/src/hooks.rs`
- `crates/application/src/keys.rs`
- `crates/application/src/mfa.rs`
- `crates/application/src/resources.rs`
- `crates/application/src/session.rs`
- `crates/domain/src/models/resource.rs`
- `crates/domain/src/models/tenant.rs`
- `crates/domain/src/ports/crypto.rs`
- `crates/domain/src/ports/repositories.rs`
- `crates/domain/src/ports/scripting.rs`
- `crates/domain/src/values/oauth.rs`

## Key Files

| File | Symbols |
|------|---------|
| `apps/server/src/state.rs` | config_base_url, pii_hasher, secret_cipher, configured_dpop_nonce_secret, allow_localhost_outbound_http, ... |
| `crates/adapters-inbound/src/router.rs` | tenant_id, app, setup_security_harness, keys, device_handler, ... |
| `crates/adapters-outbound/src/captcha.rs` | default, http, new, HttpCaptchaVerifier |
| `crates/adapters-outbound/src/cimd/mod.rs` | cimd_resolve_blocks_private_metadata_and_redirects_and_oversized_bodies, with_allow_localhost, sample_tenant, ttl, cimd, ... |
| `crates/adapters-outbound/src/mfa/mod.rs` | new |
| `crates/adapters-outbound/src/postgres/client_repo.rs` | cipher, with_cipher |
| `crates/adapters-outbound/src/postgres/clustering.rs` | PostgresCacheInvalidator, new, pool, pool |
| `crates/adapters-outbound/src/postgres/consent_repo.rs` | PostgresConsentRepository, pool, pool, new |
| `crates/adapters-outbound/src/postgres/federation_repo.rs` | with_cipher, cipher |
| `crates/adapters-outbound/src/postgres/global_settings_repo.rs` | new, PostgresGlobalSettingsRepository, pool, pool, get, ... |
| `crates/adapters-outbound/src/postgres/key_repo.rs` | cipher, with_cipher |
| `crates/adapters-outbound/src/postgres/mfa_repo.rs` | cipher, with_cipher |
| `crates/adapters-outbound/src/postgres/tenant_repo.rs` | pool, cipher, new, PostgresGlobalScopeRepository, with_cipher, ... |
| `crates/adapters-outbound/src/postgres/user_repo.rs` | pool, new |
| `crates/adapters-outbound/src/scripting/mod.rs` | with_allow_localhost, default, allow_localhost, new, HttpRestHookClient, ... |
| `crates/application/src/admin.rs` | repo, tokens, repo, with_global_settings, with_resources, ... |
| `crates/application/src/auth_flow.rs` | consents, with_dpop_nonce_secret, secret, fetcher, with_resources, ... |
| `crates/application/src/dcr.rs` | DynamicClientRegistrationService, secret, with_dpop_nonce_secret, with_audit_publisher, tenants, ... |
| `crates/application/src/federation.rs` | key_manager, store, with_key_manager, write_new_state, with_state_store |
| `crates/application/src/grants/assertion.rs` | with_federation_repo, grant_type, grant_type, repo |
| `crates/application/src/grants/authorization_code.rs` | hooks, users, new, grant_type, signer, ... |
| `crates/application/src/grants/client_credentials.rs` | keys, signer, ClientCredentialsGrantHandler, grant_type, contracts, ... |
| `crates/application/src/grants/device_code.rs` | users, contracts, tokens, with_resources, tokens, ... |
| `crates/application/src/grants/mod.rs` | tenant, dpop_nonce_for_bucket, tokens, refresh_token, fetcher, ... |
| `crates/application/src/grants/refresh_token.rs` | hooks, keys, keys, new, sessions, ... |
| `crates/application/src/grants/token_exchange.rs` | grant_type |
| `crates/application/src/hooks.rs` | keys, signer, rest_client, with_token_issuer, with_rest_client |
| `crates/application/src/keys.rs` | tenant_id, ensure_active_key |
| `crates/application/src/mfa.rs` | federation, with_clients, clients, with_federation, tenants, ... |
| `crates/application/src/resources.rs` | client, grant_type, client_policy_enforces_deny_by_default_and_rule_overrides, tenant_id, check_client_policy, ... |
| `crates/application/src/session.rs` | grant_type_supports_user_assignments_only_for_interactive_grants |
| `crates/domain/src/models/resource.rs` | ClientResourcePolicy, mode, rules |
| `crates/domain/src/models/tenant.rs` | allowed_grants, blocked_scopes, blocked_domains, block_private_networks, allowed_scopes, ... |
| `crates/domain/src/ports/crypto.rs` | ClientJwksFetcher, jwks_uri, fetch_jwks, force_refresh |
| `crates/domain/src/ports/repositories.rs` | delete, id, key, ResourceRepository, tenant_id, ... |
| `crates/domain/src/ports/scripting.rs` | RestHookClient |
| `crates/domain/src/values/oauth.rs` | raw, f, GrantType, 0, Scope, ... |

## Entry Points

- `crates/adapters-inbound/src/router.rs::sec05_disabling_user_revokes_sessions_refresh_tokens_and_blocks_all_endpoints`

## Connected Communities

- **application/src +20 dirs** (114 cross-edges)
- **src/postgres +8 dirs** (16 cross-edges)
- **adapters-inbound/src +5 dirs** (12 cross-edges)
- **application/src +3 dirs · AuditPublisher** (9 cross-edges)
- **adapters-outbound/src +3 dirs** (9 cross-edges)
- **src/models +1 dirs · run_hook** (6 cross-edges)
- **src/handlers +2 dirs** (6 cross-edges)
- **src/ports +1 dirs** (5 cross-edges)
- **src/federation +2 dirs** (4 cross-edges)
- **adapters-inbound/src +6 dirs** (4 cross-edges)
- **application/src +3 dirs · run_scheduled_sweep** (4 cross-edges)
- **adapters-inbound/src +4 dirs · context** (4 cross-edges)
- **src/mfa · verify_code_at_unix_time** (3 cross-edges)
- **application/src +1 dirs · new** (3 cross-edges)
- **src/grants** (2 cross-edges)
- **application/src · ResourcePolicyService** (2 cross-edges)
- **src/cimd** (2 cross-edges)
- **src/models · evaluate** (1 cross-edges)
- **adapters-inbound/src +4 dirs · Resource** (1 cross-edges)
- **adapters-inbound/src +3 dirs** (1 cross-edges)
- **src/grants +5 dirs** (1 cross-edges)
- **application/src +21 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-125")
explore(operation:"context", task:"understand src/postgres +11 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"crates/adapters-inbound/src/router.rs::sec05_disabling_user_revokes_sessions_refresh_tokens_and_blocks_all_endpoints"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
