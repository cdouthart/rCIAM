---
name: gortex-application-src-21-dirs
description: "Work in the application/src +21 dirs area — 2022 symbols across 71 files (80% cohesion)"
---

# application/src +21 dirs

2022 symbols | 71 files | 80% cohesion

## When to Use

Use this skill when working on files in:
- `apps/bff/src/main.rs`
- `apps/cli/src/auth.rs`
- `apps/cli/src/config.rs`
- `apps/mcp/src/main.rs`
- `apps/mcp/src/schemas.rs`
- `apps/mcp/src/server.rs`
- `apps/server/src/config.rs`
- `apps/server/src/main.rs`
- `apps/server/src/state.rs`
- `crates/adapters-inbound/src/dto/mod.rs`
- `crates/adapters-inbound/src/handlers/admin.rs`
- `crates/adapters-inbound/src/handlers/auth_flow.rs`
- `crates/adapters-inbound/src/handlers/auth_ui.rs`
- `crates/adapters-inbound/src/handlers/federation.rs`
- `crates/adapters-inbound/src/handlers/health.rs`
- `crates/adapters-inbound/src/handlers/oauth.rs`
- `crates/adapters-inbound/src/handlers/registration.rs`
- `crates/adapters-inbound/src/qr.rs`
- `crates/adapters-inbound/src/rate_limit.rs`
- `crates/adapters-inbound/src/router.rs`
- `crates/adapters-inbound/src/templates.rs`
- `crates/adapters-outbound/src/audit/in_memory.rs`
- `crates/adapters-outbound/src/audit/log_consumer.rs`
- `crates/adapters-outbound/src/captcha.rs`
- `crates/adapters-outbound/src/cimd/mod.rs`
- `crates/adapters-outbound/src/crypto/mod.rs`
- `crates/adapters-outbound/src/federation/mod.rs`
- `crates/adapters-outbound/src/federation/xmldsig.rs`
- `crates/adapters-outbound/src/mfa/mod.rs`
- `crates/adapters-outbound/src/mfa/smtp.rs`
- `crates/adapters-outbound/src/postgres/federation_repo.rs`
- `crates/adapters-outbound/src/postgres/mfa_repo.rs`
- `crates/adapters-outbound/src/scripting/mod.rs`
- `crates/application/src/admin.rs`
- `crates/application/src/audit.rs`
- `crates/application/src/auth_flow.rs`
- `crates/application/src/auth_flow_engine.rs`
- `crates/application/src/bootstrap.rs`
- `crates/application/src/cache.rs`
- `crates/application/src/cel.rs`
- `crates/application/src/client_auth.rs`
- `crates/application/src/contracts.rs`
- `crates/application/src/discovery.rs`
- `crates/application/src/federation.rs`
- `crates/application/src/grants/assertion.rs`
- `crates/application/src/grants/device_code.rs`
- `crates/application/src/grants/mod.rs`
- `crates/application/src/hooks.rs`
- `crates/application/src/keys.rs`
- `crates/application/src/mfa.rs`
- `crates/application/src/registration.rs`
- `crates/application/src/secret_rotation.rs`
- `crates/application/src/session.rs`
- `crates/domain/src/error.rs`
- `crates/domain/src/models/audit.rs`
- `crates/domain/src/models/auth_context.rs`
- `crates/domain/src/models/auth_flow.rs`
- `crates/domain/src/models/client.rs`
- `crates/domain/src/models/consent.rs`
- `crates/domain/src/models/federation.rs`
- `crates/domain/src/models/key.rs`
- `crates/domain/src/models/mfa.rs`
- `crates/domain/src/models/resource.rs`
- `crates/domain/src/models/session.rs`
- `crates/domain/src/models/tenant.rs`
- `crates/domain/src/models/token.rs`
- `crates/domain/src/models/token_contract.rs`
- `crates/domain/src/ports/crypto.rs`
- `crates/domain/src/ports/repositories.rs`
- `crates/domain/src/values/oauth.rs`
- `crates/jwt/src/lib.rs`

## Key Files

| File | Symbols |
|------|---------|
| `apps/bff/src/main.rs` | AdminForwardHeaders, access_token, request_id, PartialEq, Default, ... |
| `apps/cli/src/auth.rs` | access_token, error, TokenResponse, error_description, refresh_token, ... |
| `apps/cli/src/config.rs` | flag_profile, Env, flag_token, fmt, profiles, ... |
| `apps/mcp/src/main.rs` | bearer_methods_supported, resource_metadata_url, authorization_servers, ProtectedResourceMetadata, HttpAuthState, ... |
| `apps/mcp/src/schemas.rs` | HookStageSchema, captcha, JsonSchema, kind, ClientResourceRuleSchema, ... |
| `apps/mcp/src/server.rs` | Captured, body, path_and_query, method, auth |
| `apps/server/src/config.rs` | retired_master_keys, dir, max_connections, fmt, security_config_defaults_and_effective_master_key, ... |
| `apps/server/src/main.rs` | build_email_sender, cfg |
| `apps/server/src/state.rs` | CacheInvalidationPayload, published_at_ms, tenant_id, topic |
| `crates/adapters-inbound/src/dto/mod.rs` | bearer_methods_supported, keys, HealthResponse, ToSchema, ParResponseDto, ... |
| `crates/adapters-inbound/src/handlers/admin.rs` | allowed_scopes, PatchGroupMembersRequest, BootstrapImportSummaryDto, next_rotation_at, rotated_at, ... |
| `crates/adapters-inbound/src/handlers/auth_flow.rs` | acr_values, client_id, StartFlowRequest, return_to, FlowStepRequest, ... |
| `crates/adapters-inbound/src/handlers/auth_ui.rs` | email, LoginFormInput, node_id, response, email, ... |
| `crates/adapters-inbound/src/handlers/federation.rs` | relay_state, sid, OidcCallbackQuery, relay_state, OidcFrontchannelLogoutQuery, ... |
| `crates/adapters-inbound/src/handlers/health.rs` | healthz |
| `crates/adapters-inbound/src/handlers/oauth.rs` | dpop_jkt, client_assertion, software_id, response_type, extra, ... |
| `crates/adapters-inbound/src/handlers/registration.rs` | name, f, picture, nickname, website_url, ... |
| `crates/adapters-inbound/src/qr.rs` | alignment_centers, g2_data_cw, g2_blocks, g1_blocks, g1_data_cw, ... |
| `crates/adapters-inbound/src/rate_limit.rs` | TrustedProxies, 0, 0, TrustedClientIp |
| `crates/adapters-inbound/src/router.rs` | CapturingAudit, 0 |
| `crates/adapters-inbound/src/templates.rs` | render_with_branding_applies_domain_struct |
| `crates/adapters-outbound/src/audit/in_memory.rs` | group_offsets, base_offset, CapturedAuditLogLayer, InMemoryAuditState, events, ... |
| `crates/adapters-outbound/src/audit/log_consumer.rs` | StructuredAuditLogConsumer |
| `crates/adapters-outbound/src/captcha.rs` | success, policy, remote_ip, SiteVerifyResponse, verify, ... |
| `crates/adapters-outbound/src/cimd/mod.rs` | doc, CachedDocument, expires_at |
| `crates/adapters-outbound/src/crypto/mod.rs` | verifier, challenge, CachedClientJwks, expires_at, jwks, ... |
| `crates/adapters-outbound/src/federation/mod.rs` | last_kid, CachedJwksSlot, state, id_token, generation, ... |
| `crates/adapters-outbound/src/federation/xmldsig.rs` | value, XmlAttribute, namespace_uri, prefix, local_name |
| `crates/adapters-outbound/src/mfa/mod.rs` | BufWriter, 0 |
| `crates/adapters-outbound/src/mfa/smtp.rs` | builds_smtp_sender_for_mailpit_plaintext, tls, username, None, port, ... |
| `crates/adapters-outbound/src/postgres/federation_repo.rs` | client_id, client_secret, PersistedOidcIdpConfig, issuer_url, end_session_endpoint, ... |
| `crates/adapters-outbound/src/postgres/mfa_repo.rs` | consume_pending_mfa, tenant_id, methods, expires_at, created_at, ... |
| `crates/adapters-outbound/src/scripting/mod.rs` | method, OutboundHttpRequest, error, response, url, ... |
| `crates/application/src/admin.rs` | GlobalSettingsView, effective_server_base_url, saml, oidc, tags, ... |
| `crates/application/src/audit.rs` | _event, NoopAuditPublisher, publish |
| `crates/application/src/auth_flow.rs` | state, prompt, request_uri, extra_params, client_name, ... |
| `crates/application/src/auth_flow_engine.rs` | flow_session, tenant, prompt_fields, node_id, build_prompt_options, ... |
| `crates/application/src/bootstrap.rs` | external_apis, tags, dpop, groups, client_id, ... |
| `crates/application/src/cache.rs` | generation, CacheEntry, value, entries, CacheState, ... |
| `crates/application/src/cel.rs` | inferred_type, source, CompiledCel, expr |
| `crates/application/src/client_auth.rs` | verify_pkce_s256, _verifier, _challenge |
| `crates/application/src/contracts.rs` | compile_inner, version, 0, 0, 0, ... |
| `crates/application/src/discovery.rs` | id_token_encryption_alg_values_supported, device_authorization_endpoint, introspection_endpoint, id_token_encryption_enc_values_supported, subject_types_supported, ... |
| `crates/application/src/federation.rs` | error_uri, state, error_description, saml_details, extra_params, ... |
| `crates/application/src/grants/assertion.rs` | verify_pkce_s256, _challenge, _verifier |
| `crates/application/src/grants/device_code.rs` | DeviceAuthorizationResponse, DeviceConsentOutcome, expires_in, user_id, user_code, ... |
| `crates/application/src/grants/mod.rs` | code, dpop_proof, client_assertion, subject_token, audience, ... |
| `crates/application/src/hooks.rs` | rest_hook |
| `crates/application/src/keys.rs` | JwksDocument, keys |
| `crates/application/src/mfa.rs` | consume_pending_mfa, id, tenant_id, method |
| `crates/application/src/registration.rs` | form_token, RegistrationChallenge, captcha_question, captcha_token |
| `crates/application/src/secret_rotation.rs` | secrets_rotated, warnings_sent, RotationSweepSummary |
| `crates/application/src/session.rs` | amr, federated_identity, tenant, new_federated_session |
| `crates/domain/src/error.rs` | Hash |
| `crates/domain/src/models/audit.rs` | MfaFactor, Token, Admin, SessionRevokedBy, f, ... |
| `crates/domain/src/models/auth_context.rs` | redacted, email_verified, UserContext, config, password, ... |
| `crates/domain/src/models/auth_flow.rs` | interactive, prompt_fields, IfEnrolled, CustomScript, required, ... |
| `crates/domain/src/models/client.rs` | allow_impersonation, allowed_subject_clients, ClientOboPolicy, require_actor_token, allowed_audiences |
| `crates/domain/src/models/consent.rs` | ConsentDecision, Denied, as_str, Approved |
| `crates/domain/src/models/federation.rs` | value, additional_fields, access_token_present, nonce_matched, signature_verified, ... |
| `crates/domain/src/models/key.rs` | Sig, as_str, KeyUse, Enc |
| `crates/domain/src/models/mfa.rs` | MfaPendingSession, id, MfaMethod, EmailOtp, expires_at, ... |
| `crates/domain/src/models/resource.rs` | allowed_grants, DenyByDefault, default_client_access, CimdResourcePolicy, default, ... |
| `crates/domain/src/models/session.rs` | principal_id, email_verified, idp_id, display_name, email, ... |
| `crates/domain/src/models/tenant.rs` | email, redacted, ClientSecretRotationTenantPolicy, default, default_dcr_allowed_auth_methods, ... |
| `crates/domain/src/models/token.rs` | Pending, as_str, Denied, Approved, DeviceCodeStatus |
| `crates/domain/src/models/token_contract.rs` | IdToken, name, source, claim_type, required, ... |
| `crates/domain/src/ports/crypto.rs` | verifier, challenge, verify_pkce_s256 |
| `crates/domain/src/ports/repositories.rs` | tenant_id, consume_pending_mfa, id |
| `crates/domain/src/values/oauth.rs` | 0, from, as_str, as_str, from, ... |
| `crates/jwt/src/lib.rs` | JweContentEncryption, A256GCM, from_enc_str, as_str, s |

## Connected Communities

- **application/src +20 dirs** (9 cross-edges)
- **src/postgres +8 dirs** (2 cross-edges)
- **adapters-inbound/src +4 dirs · context** (2 cross-edges)
- **src/mfa · send_verification_email** (2 cross-edges)
- **application/src +4 dirs · type_check** (1 cross-edges)
- **adapters-outbound/src +3 dirs** (1 cross-edges)
- **cli/src · save_profile_credentials** (1 cross-edges)
- **cli/src +1 dirs · build_url_resolves_relative_and…** (1 cross-edges)
- **cli/src +3 dirs** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-100")
explore(operation:"context", task:"understand application/src +21 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
