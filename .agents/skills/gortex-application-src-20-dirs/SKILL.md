---
name: gortex-application-src-20-dirs
description: "Work in the application/src +20 dirs area — 4868 symbols across 96 files (86% cohesion)"
---

# application/src +20 dirs

4868 symbols | 96 files | 86% cohesion

## When to Use

Use this skill when working on files in:
- `apps/bff/src/main.rs`
- `apps/bff/src/session_store.rs`
- `apps/mcp/src/server.rs`
- `apps/server/src/config.rs`
- `apps/server/src/state.rs`
- `crates/adapters-inbound/src/correlation.rs`
- `crates/adapters-inbound/src/dto/mod.rs`
- `crates/adapters-inbound/src/error.rs`
- `crates/adapters-inbound/src/extractors.rs`
- `crates/adapters-inbound/src/handlers/admin.rs`
- `crates/adapters-inbound/src/handlers/auth_flow.rs`
- `crates/adapters-inbound/src/handlers/auth_ui.rs`
- `crates/adapters-inbound/src/handlers/discovery.rs`
- `crates/adapters-inbound/src/handlers/federation.rs`
- `crates/adapters-inbound/src/handlers/jwks.rs`
- `crates/adapters-inbound/src/handlers/oauth.rs`
- `crates/adapters-inbound/src/handlers/registration.rs`
- `crates/adapters-inbound/src/rate_limit.rs`
- `crates/adapters-inbound/src/router.rs`
- `crates/adapters-inbound/src/templates.rs`
- `crates/adapters-outbound/src/audit/in_memory.rs`
- `crates/adapters-outbound/src/audit/log_consumer.rs`
- `crates/adapters-outbound/src/audit/valkey_streams.rs`
- `crates/adapters-outbound/src/cimd/mod.rs`
- `crates/adapters-outbound/src/crypto/jwt.rs`
- `crates/adapters-outbound/src/crypto/mod.rs`
- `crates/adapters-outbound/src/federation/mod.rs`
- `crates/adapters-outbound/src/federation/state.rs`
- `crates/adapters-outbound/src/mfa/mod.rs`
- `crates/adapters-outbound/src/postgres/auth_flow_repo.rs`
- `crates/adapters-outbound/src/postgres/client_repo.rs`
- `crates/adapters-outbound/src/postgres/clustering.rs`
- `crates/adapters-outbound/src/postgres/consent_repo.rs`
- `crates/adapters-outbound/src/postgres/email_verification_repo.rs`
- `crates/adapters-outbound/src/postgres/federation_repo.rs`
- `crates/adapters-outbound/src/postgres/global_settings_repo.rs`
- `crates/adapters-outbound/src/postgres/key_repo.rs`
- `crates/adapters-outbound/src/postgres/mfa_repo.rs`
- `crates/adapters-outbound/src/postgres/resource_repo.rs`
- `crates/adapters-outbound/src/postgres/session_repo.rs`
- `crates/adapters-outbound/src/postgres/tenant_repo.rs`
- `crates/adapters-outbound/src/postgres/token_contract_repo.rs`
- `crates/adapters-outbound/src/postgres/token_repo.rs`
- `crates/adapters-outbound/src/postgres/user_repo.rs`
- `crates/adapters-outbound/src/scripting/mod.rs`
- `crates/adapters-outbound/tests/client_assignments_postgres.rs`
- `crates/adapters-outbound/tests/session_postgres.rs`
- `crates/application/src/admin.rs`
- `crates/application/src/audit.rs`
- `crates/application/src/auth_flow.rs`
- `crates/application/src/auth_flow_engine.rs`
- `crates/application/src/bootstrap.rs`
- `crates/application/src/cache.rs`
- `crates/application/src/cel.rs`
- `crates/application/src/client_auth.rs`
- `crates/application/src/contracts.rs`
- `crates/application/src/dcr.rs`
- `crates/application/src/discovery.rs`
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
- `crates/application/src/lib.rs`
- `crates/application/src/mfa.rs`
- `crates/application/src/registration.rs`
- `crates/application/src/resources.rs`
- `crates/application/src/secret_rotation.rs`
- `crates/application/src/session.rs`
- `crates/application/src/tenant.rs`
- `crates/domain/src/error.rs`
- `crates/domain/src/models/audit.rs`
- `crates/domain/src/models/auth_flow.rs`
- `crates/domain/src/models/client.rs`
- `crates/domain/src/models/consent.rs`
- `crates/domain/src/models/federation.rs`
- `crates/domain/src/models/key.rs`
- `crates/domain/src/models/mod.rs`
- `crates/domain/src/models/security.rs`
- `crates/domain/src/models/session.rs`
- `crates/domain/src/models/tenant.rs`
- `crates/domain/src/models/token.rs`
- `crates/domain/src/models/token_contract.rs`
- `crates/domain/src/models/user.rs`
- `crates/domain/src/ports/crypto.rs`
- `crates/domain/src/ports/federation.rs`
- `crates/domain/src/ports/repositories.rs`
- `crates/domain/src/values/ids.rs`
- `crates/domain/src/values/oauth.rs`
- `crates/domain/src/values/web.rs`
- `crates/jwt/src/lib.rs`

## Key Files

| File | Symbols |
|------|---------|
| `apps/bff/src/main.rs` | bff_callback, State, csrf_middleware, State, jar, ... |
| `apps/bff/src/session_store.rs` | cmd, execute, take, is_expired, tx_id, ... |
| `apps/mcp/src/server.rs` | read_only_mode_excludes_mutating_tools_and_sets_annotations, allow_writes_mode_includes_curated_mutating_tools_with_typed_schemars_schemas, resource_templates_cover_discovery_settings_scopes_and_jwks |
| `apps/server/src/config.rs` | D, parses_full_bootstrap_yaml_with_applications_groups_and_idps, deserializer, deserialize_optional_non_empty_string |
| `apps/server/src/state.rs` | listener_pid, pool, spawn_cache_invalidation_listener, previous, discovery_invalidation_reaches_replicas_and_recovers_after_disconnect, ... |
| `crates/adapters-inbound/src/correlation.rs` | echo_correlation |
| `crates/adapters-inbound/src/dto/mod.rs` | from, res |
| `crates/adapters-inbound/src/error.rs` | error_description, error, ErrorResponseBody, into_response |
| `crates/adapters-inbound/src/extractors.rs` | TenantContext, 0, state, parts, from_request_parts |
| `crates/adapters-inbound/src/handlers/admin.rs` | Json, headers, list_users, body, info, ... |
| `crates/adapters-inbound/src/handlers/auth_flow.rs` | TenantContext, rp_params, issuer, passkey_step_accepts_omitted_rp_fields_and_derives_from_tenant_issuer, issuer, ... |
| `crates/adapters-inbound/src/handlers/auth_ui.rs` | State, State, TenantContext, TenantContext, jar, ... |
| `crates/adapters-inbound/src/handlers/discovery.rs` | openid_configuration, TenantContext, State, TenantContext, State, ... |
| `crates/adapters-inbound/src/handlers/federation.rs` | TenantContext, State, State, Query, jar, ... |
| `crates/adapters-inbound/src/handlers/jwks.rs` | jwks, State, TenantContext |
| `crates/adapters-inbound/src/handlers/oauth.rs` | method, TenantContext, Form, TenantContext, error, ... |
| `crates/adapters-inbound/src/handlers/registration.rs` | Form, Json, ResendVerificationForm, State, resend_verification_form, ... |
| `crates/adapters-inbound/src/rate_limit.rs` | rate_limit_middleware, State, path, extract_tenant_slug_from_path, req, ... |
| `crates/adapters-inbound/src/router.rs` | user_code, consume_state, tenant_id, NoopCacheInvalidator, tenant_id, ... |
| `crates/adapters-inbound/src/templates.rs` | template_name, ctx, tenant, success, renders_federation_dry_run_complete_safely_with_post_message, ... |
| `crates/adapters-outbound/src/audit/in_memory.rs` | sample_event, snapshot, seq |
| `crates/adapters-outbound/src/audit/log_consumer.rs` | event, handle |
| `crates/adapters-outbound/src/audit/valkey_streams.rs` | sequences, CountingHandler, done, valkey_streams_publish_consume_and_ack_roundtrip, default, ... |
| `crates/adapters-outbound/src/cimd/mod.rs` | host_matches, client_id, allow_localhost, host, cimd_policy_enforces_enabled_domains_and_ssrf, ... |
| `crates/adapters-outbound/src/crypto/jwt.rs` | validation, jwk, decode_header, token, token, ... |
| `crates/adapters-outbound/src/crypto/mod.rs` | expected_issuer, expected_issuers, expected_htm, rs256_keygen_sign_and_private_key_jwt_roundtrip, assertion, ... |
| `crates/adapters-outbound/src/federation/mod.rs` | in_response_to, verify_and_parse_saml_logout_request, decrypt_keys, first_json_string, saml2_sp_builds_and_verifies_signed_logout_request_and_response, ... |
| `crates/adapters-outbound/src/federation/state.rs` | conn, required, setting, confirm_fence_replication |
| `crates/adapters-outbound/src/mfa/mod.rs` | state, rp_origin, rp_id, rp_id, state, ... |
| `crates/adapters-outbound/src/postgres/auth_flow_repo.rs` | pool, flow, cleanup_expired, Error, tenant_id, ... |
| `crates/adapters-outbound/src/postgres/client_repo.rs` | tenant_id, tenant_id, pool, row, new, ... |
| `crates/adapters-outbound/src/postgres/clustering.rs` | topic, tenant_id, ValkeyRegistrationChallengeStore, key, notify, ... |
| `crates/adapters-outbound/src/postgres/consent_repo.rs` | try_from, Error, consent, record, row |
| `crates/adapters-outbound/src/postgres/email_verification_repo.rs` | Error, save, r, invalidate_for_user, user_id, ... |
| `crates/adapters-outbound/src/postgres/federation_repo.rs` | tags, state, list_idps, created_at, slug, ... |
| `crates/adapters-outbound/src/postgres/global_settings_repo.rs` | delete, key, key, value, set |
| `crates/adapters-outbound/src/postgres/key_repo.rs` | key, tenant_id, status, algorithm, created_at, ... |
| `crates/adapters-outbound/src/postgres/mfa_repo.rs` | save_pending_mfa, pending, Error |
| `crates/adapters-outbound/src/postgres/resource_repo.rs` | Error, tenant_id, id, delete |
| `crates/adapters-outbound/src/postgres/session_repo.rs` | at, PostgresSessionRepository, pool, session, session_id, ... |
| `crates/adapters-outbound/src/postgres/tenant_repo.rs` | find_by_issuer, id, TenantRow, enabled, list_all, ... |
| `crates/adapters-outbound/src/postgres/token_contract_repo.rs` | Error, slug, tenant_id, delete |
| `crates/adapters-outbound/src/postgres/token_repo.rs` | tenant_id, session_id, try_from, device_code_hash, resources, ... |
| `crates/adapters-outbound/src/postgres/user_repo.rs` | tenant_id, tenant_id, row, update_password, row, ... |
| `crates/adapters-outbound/src/scripting/mod.rs` | raw_url, rt, execute_quickjs_job, try_submit, base_url, ... |
| `crates/adapters-outbound/tests/client_assignments_postgres.rs` | client_assignments_persist_replace_clear_cascade_and_isolate_tenants |
| `crates/adapters-outbound/tests/session_postgres.rs` | touch_checks_inactivity_and_revocation_atomically, cleanup_is_coordinated_and_removes_expired_replay_entries |
| `crates/application/src/admin.rs` | ctx, id, delete_global_scope, ctx, update_hooks, ... |
| `crates/application/src/audit.rs` | enrich_correlation, F, draft, current_correlation, f, ... |
| `crates/application/src/auth_flow.rs` | make_tenant, cimd, session, tenant_id, authorize_requires_par_when_tenant_policy_enforces_it, ... |
| `crates/application/src/auth_flow_engine.rs` | client_id, 0, save_ceremony, start_registration, finish_authentication, ... |
| `crates/application/src/bootstrap.rs` | list_valid, find_by_id, find_by_slug, import_manifest_as, verify_exchange_subject_token, ... |
| `crates/application/src/cache.rs` | key, value, value, evicts_oldest_when_max_entries_reached, insert_and_get_returns_value_before_ttl, ... |
| `crates/application/src/cel.rs` | a, cel_checked_arithmetic_rejects_i64_min_div_mod_neg_without_panic, sample_ctx, compare_values, b |
| `crates/application/src/client_auth.rs` | sign_jwt, jti, auth_method_label, _expected_htm, required_kid, ... |
| `crates/application/src/contracts.rs` | rejects_all_reserved_jwt_claims_in_contracts, repo, groups, tenant_id, upstream_claims, ... |
| `crates/application/src/dcr.rs` | DcrInput, save_auth_code, get_active_encryption_key, MemClients, tenant, ... |
| `crates/application/src/discovery.rs` | global_scopes, tenant, build_oidc_discovery_with_acr_values, build_oidc_discovery, tenant, ... |
| `crates/application/src/federation.rs` | flow_session_id, consume_state, consume_refresh_token, saml_response_b64, consume_par, ... |
| `crates/application/src/grants/assertion.rs` | _input, verify_software_statement, _algorithm, list_active, verify_jwt_assertion, ... |
| `crates/application/src/grants/authorization_code.rs` | ctx, handle |
| `crates/application/src/grants/client_credentials.rs` | ctx, handle |
| `crates/application/src/grants/device_code.rs` | handle, user_code, user_code, client_id, tenant, ... |
| `crates/application/src/grants/mod.rs` | handle, verify_dpop_proof, auth_scheme, update_status, verify_exchange_subject_token, ... |
| `crates/application/src/grants/refresh_token.rs` | tenant_id, list_active_encryption_keys, list_groups_for_users, last_access_claims, save_auth_code, ... |
| `crates/application/src/grants/token_exchange.rs` | subject_claims, handle, subject_claims, last_claims, CapturingExchangeSigner, ... |
| `crates/application/src/hooks.rs` | HookPipeline, stage, groups, keys, tenant, ... |
| `crates/application/src/keys.rs` | generate_active_key, tenant, tenant_id, tenant, algorithm, ... |
| `crates/application/src/lib.rs` | idps, required_tags, federation, filter_to_defined_tags, users, ... |
| `crates/application/src/mfa.rs` | change_password, mfa_repo, tenant_id, change_password_for_tenant, require_active_session, ... |
| `crates/application/src/registration.rs` | user_id, PendingVerification, return_to, blocked_domains, record, ... |
| `crates/application/src/resources.rs` | raw_resources, identifiers, requested_scopes, token_contract, identifiers, ... |
| `crates/application/src/secret_rotation.rs` | 0, validate_settings, webhook_url, tenant, upsert, ... |
| `crates/application/src/session.rs` | policy, update_user, get_assignments, tokens, set_group_members, ... |
| `crates/application/src/tenant.rs` | upsert, find_by_slug, slug, issuer, id, ... |
| `crates/domain/src/error.rs` | InvalidClient, OAuthErrorCode, as_str, TokenReplayDetected, Validation, ... |
| `crates/domain/src/models/audit.rs` | source, correlation, TokenReplayDetected, UserUpdated, by_id, ... |
| `crates/domain/src/models/auth_flow.rs` | method, record_amr |
| `crates/domain/src/models/client.rs` | resource_policy, auth_flow_slug, client_secret_rotated_at, ClientSecretPost, Confidential, ... |
| `crates/domain/src/models/consent.rs` | raw, parse |
| `crates/domain/src/models/federation.rs` | flow_session_id, raw_id_token, OidcLogoutClaims, dry_run_id, nonce, ... |
| `crates/domain/src/models/key.rs` | KeyStatus, Active, tenant_id, public_jwk, algorithm, ... |
| `crates/domain/src/models/mod.rs` | tags_match_required, TagMap, entity_tags, required |
| `crates/domain/src/models/security.rs` | principal, is_reserved_jwt_claim, principal, RequestContext, new, ... |
| `crates/domain/src/models/session.rs` | tenant_id, to_transient_user, principal_id |
| `crates/domain/src/models/tenant.rs` | created_at, require_pkce_for_public_clients, TenantSettings, key_grace_period_secs, standard, ... |
| `crates/domain/src/models/token.rs` | redirect_uri, jkt, resources, tenant_id, client_id, ... |
| `crates/domain/src/models/token_contract.rs` | Global, fmt, slug, deserialize, scope, ... |
| `crates/domain/src/models/user.rs` | created_at, email, attributes, populate_oidc_profile_claims, tenant_id, ... |
| `crates/domain/src/ports/crypto.rs` | plaintext, expected_htu, expected_audience, claims, hash, ... |
| `crates/domain/src/ports/federation.rs` | _expected_destination, _in_response_to, saml_response_b64, SamlAssertionVerifier, _idp, ... |
| `crates/domain/src/ports/repositories.rs` | tenant_id, password_hash, list_valid, user_code, list_for_tenant_paginated, ... |
| `crates/domain/src/values/ids.rs` | ClientId, f, fmt, value, 0, ... |
| `crates/domain/src/values/oauth.rs` | Error, Error, Error, scope, iter, ... |
| `crates/domain/src/values/web.rs` | from, as_str, raw, tenant_slug_validation, RedirectUri, ... |
| `crates/jwt/src/lib.rs` | expected_alg, validate_aud, expected_audiences, JwtValidation, expected_alg, ... |

## Entry Points

- `crates/application/src/bootstrap.rs::global_settings_service_enforces_validation_audit_precedence_and_preserves_raw_issuer`
- `crates/application/src/grants/token_exchange.rs::TokenExchangeGrantHandler.handle`
- `crates/domain/src/models/audit.rs::all_event_types_roundtrip_json_and_map_to_category`
- `crates/adapters-outbound/tests/client_assignments_postgres.rs::client_assignments_persist_replace_clear_cascade_and_isolate_tenants`
- `crates/application/src/grants/refresh_token.rs::RefreshTokenGrantHandler.handle`

## Connected Communities

- **src/postgres +8 dirs** (55 cross-edges)
- **src/postgres +11 dirs** (30 cross-edges)
- **application/src +21 dirs** (28 cross-edges)
- **adapters-inbound/src +5 dirs** (24 cross-edges)
- **application/src +4 dirs · type_check** (16 cross-edges)
- **src/federation +2 dirs** (10 cross-edges)
- **src/models · evaluate** (9 cross-edges)
- **application/src · evaluate_claim_mappings_and_adv…** (9 cross-edges)
- **adapters-inbound/src +4 dirs · context** (8 cross-edges)
- **application/src +2 dirs** (8 cross-edges)
- **src/handlers · handle_flow_ui_outcome** (8 cross-edges)
- **adapters-outbound/src +3 dirs** (7 cross-edges)
- **application/src +3 dirs · run_scheduled_sweep** (5 cross-edges)
- **application/src +3 dirs · AuditPublisher** (4 cross-edges)
- **application/src · ResourcePolicyService** (4 cross-edges)
- **src/grants** (4 cross-edges)
- **mcp/src +1 dirs** (3 cross-edges)
- **src/crypto +2 dirs** (3 cross-edges)
- **application/src +1 dirs · new** (3 cross-edges)
- **adapters-inbound/src +6 dirs** (3 cross-edges)
- **application/src +5 dirs** (3 cross-edges)
- **bff/src · build_router** (3 cross-edges)
- **server/src +2 dirs** (3 cross-edges)
- **application/src +4 dirs · AuthFlowSession** (3 cross-edges)
- **src/handlers · ConfigFormat** (2 cross-edges)
- **adapters-outbound/src · rejects_non_public_ipv4_ipv6_an…** (2 cross-edges)
- **src/handlers · to_step_submission** (2 cross-edges)
- **bff/src · get** (2 cross-edges)
- **mcp/src · build_tools** (2 cross-edges)
- **src/ports +1 dirs** (2 cross-edges)
- **src/models +1 dirs · run_hook** (2 cross-edges)
- **bff/src · resolve_proxy_target** (2 cross-edges)
- **adapters-outbound/src +1 dirs** (1 cross-edges)
- **application/src · builtin_flow** (1 cross-edges)
- **adapters-inbound/src · extract_trusted_client_ip** (1 cross-edges)
- **adapters-inbound/src · render_qr_svg** (1 cross-edges)
- **bff/src · key** (1 cross-edges)
- **src/handlers +2 dirs** (1 cross-edges)
- **bff/src · refresh_session_token** (1 cross-edges)
- **bff/src · security_headers_middleware** (1 cross-edges)
- **src/models +1 dirs · SigningAlgorithm** (1 cross-edges)
- **application/src · resolve_path** (1 cross-edges)
- **adapters-inbound/src · extract_host_subdomain** (1 cross-edges)
- **src/models · AuditEventType** (1 cross-edges)
- **application/src · derive_federated_principal_id** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-98")
explore(operation:"context", task:"understand application/src +20 dirs", format:"gcx")
relations(operation:"usages", target:{symbol:"crates/application/src/bootstrap.rs::global_settings_service_enforces_validation_audit_precedence_and_preserves_raw_issuer"}, format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
