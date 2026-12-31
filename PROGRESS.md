# rCIAM Implementation Progress

This file tracks milestone progress so any agent or developer can pick up seamlessly in later sessions.

## Environment & Tooling Notes
- **Cargo path:** Standard `cargo` on `PATH` (`rustup` toolchain, Rust 1.94+)
- **Offline builds:** Dependencies can be cached in `~/.cargo`; run `cargo check --workspace --offline`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, and `cargo test --workspace --offline`.
- **SQLx mode:** Uses runtime `sqlx::query` / `sqlx::query_as` so workspace builds and tests do not require a live PostgreSQL instance at compile time.
- **OpenAPI:** Served directly at `/openapi.json` via `utoipa` (no build-time Swagger UI network download).
- **Documentation:** Keep [README.md](README.md) and [PROGRESS.md](PROGRESS.md) updated at each milestone.

---

## Milestones

- [x] **Phase 0: Blueprint** — Workspace layout, `Cargo.toml` architecture, core domain types & ports.
- [x] **Milestone 1: Workspace Skeleton & Discovery**
  - Cargo workspace (`crates/jwt`, `crates/domain`, `crates/application`, `crates/adapters-inbound`, `crates/adapters-outbound`, `apps/server`, `apps/bff`, `apps/mcp`)
  - `figment` layered config (`config/default.toml`, `config/admin-bootstrap.yaml`, `config/bootstrap.example.yaml`, `RCIAM_` env)
  - Consolidated initial schema `migrations/0001_initial_schema.sql` (`tenants`, `clients`, `signing_keys`, `users`, `groups`, `sessions`, tokens, MFA/passkeys, device codes, federation, `background_jobs`, `token_contracts`)
  - `TenantContext` Axum extractor (path `/t/{tenant_slug}/...` + `Host` subdomain)
  - `/healthz`, `/readyz`, `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/openapi.json`
- [x] **Milestone 2: Per-Tenant Key Manager, JWKS & `client_credentials` + `private_key_jwt`**
  - `SigningKey`, `Client`, `KeyRepository`, `ClientRepository`, `TokenSigner`, `SecretHasher`
  - Pure-RustCrypto stack (`ed25519-dalek`, `p256`, `rsa`, `aes-gcm`, `ml-dsa`, `ml-kem`, `argon2`) + shared `crates/jwt` (`rciam-jwt`)
  - `KeyManagerService` (Active -> Retiring -> Retired lifecycle) & `/.well-known/jwks.json`
  - `GrantHandler` trait registry + `ClientCredentialsGrantHandler`
  - `POST /oauth/token` (`client_secret_basic`, `client_secret_post`, `private_key_jwt`)
  - Schema in `0001_initial_schema.sql` + `config/admin-bootstrap.yaml` client & key seeding
- [x] **Milestone 3: Local Users/Sessions, `authorization_code` + PKCE, CIMD & Refresh Rotation**
  - `User`, `Group`, `Session`, `AuthorizationCode`, `RefreshTokenRecord`, `PkceChallenge`, `CodeVerifier`, `EmailAddress`
  - `PostgresUserRepository`, `PostgresSessionRepository`, `PostgresTokenRepository`, `HttpCimdResolver`
  - `AuthService` (`/auth/login`, `/auth/logout`, `/oauth/authorize`, `/oauth/userinfo`)
  - `AuthorizationCodeGrantHandler` (`S256` PKCE, OIDC `id_token`, `offline_access` refresh tokens)
  - `RefreshTokenGrantHandler` (rotation + `family_id` replay detection & revocation) + `/oauth/revoke`
  - Schema in `0001_initial_schema.sql` + `config/admin-bootstrap.yaml` (`admin-spa`, `admin@example.com`)
- [x] **Milestone 3B: Interactive Auth UI, Self-Service, MFA & Passkeys**
  - Customizable HTML templating (`minijinja` with per-tenant template overrides + default theme)
  - Interactive login screen (`/auth/login`, `/auth/login/form`) + MFA verification (`/auth/mfa/verify`)
  - Self-service password change (`/account/password`) & account security (`/account/security`)
  - MFA: TOTP enrollment & verification (`totp-rs`) + Email OTP (`EmailSender` outbound port)
  - Passkey / WebAuthn registration & passwordless login (`webauthn-rs`)
  - Schema in `0001_initial_schema.sql` (hardened in `0009_replay_and_mfa_hardening.sql`)
- [x] **Milestone 4: Device Flow, Token Exchange & Assertion Grants**
  - RFC 8628 Device Authorization Grant (`POST /oauth/device_authorization`, `GET/POST /oauth/device`, `DeviceCodeGrantHandler`)
  - RFC 8693 Token Exchange (`TokenExchangeGrantHandler` with `subject_token`, `actor_token` `act` nesting)
  - RFC 7523 JWT Bearer (`JwtBearerGrantHandler`) & RFC 7522 SAML 2.0 Bearer (`Saml2BearerGrantHandler`)
  - Schema in `0001_initial_schema.sql`
- [x] **Milestone 5: `AuthContext` + Embedded JS Hook Engine (`rquickjs`)**
  - `AuthContext`, `HookStage` (`pre_auth`, `post_auth`, `pre_token_issue`), `TenantHookScripts`, `ScriptEngine` port
  - `QuickJsScriptEngine` (`rquickjs` inside `spawn_blocking` with memory/stack limits)
  - `HookPipeline` wired into `AuthService::authorize` and `AuthorizationCodeGrantHandler` (merges custom claims while protecting reserved JWT claims)
- [x] **Milestone 6: External OIDC & SAML 2.0 Federation + Attribute Mapping**
  - `IdentityProvider`, `OidcIdpConfig`, `SamlIdpConfig`, `AttributeMappingRule`, `FederationRepository`, `OidcFederationClient`, `SamlFederationClient`
  - `HttpOidcFederationClient`, `Saml2SpClient`, `PostgresFederationRepository`
  - `FederationService` (transient federated sessions, attribute mapping, live `AuthContext.upstream_claims` propagation, `PostAuth` hook)
  - Routes: `/federation/oidc/{idp_slug}/{login,callback}`, `/federation/saml/{idp_slug}/{login,acs,metadata}`
  - Migrations: `0002_federation_dry_run.sql`, `0003_federation_state_fences.sql`, `0004_transient_federated_sessions.sql`
- [x] **Milestone 7: Clustering Cache Invalidation & BFF-Secured Management UI**
  - `CacheInvalidator` port + `PostgresCacheInvalidator` (`pg_notify` with typed `CacheTopic`) + `PgListener` cluster listener
  - `background_jobs` table (`0001_initial_schema.sql`) + periodic expired-record GC (`apps/server/src/workers/mod.rs`); `FOR UPDATE SKIP LOCKED` job-claiming helpers remain in `crates/adapters-outbound/src/postgres/clustering.rs` for future background jobs
  - `AdminService` + Bearer/DPoP-protected `/admin/{clients,users,keys,keys/rotate,idps,hooks}` REST APIs
  - OIDC Backend-for-Frontend (`apps/bff`, `rciam-bff`) bundling the modular ES-module Management SPA (`ui/`)
- [x] **Milestone 8: Global & Tenant Token Contracts (Native Path + CEL)**
  - `TokenContract`, `ContractRef`, `ContractClaimRule`, `ClaimSource` (`Path`, `Static`, `Cel`), `ClientContext` on `AuthContext`
  - Schema in `0001_initial_schema.sql` (`token_contracts` table, `clients.token_contract`, seeded `global:default-access-token` & `global:m2m-service`)
  - `PostgresTokenContractRepository` + `CacheTopic::TokenContracts` invalidation
  - Zero-dependency CEL compiler/type-checker (`crates/application/src/cel.rs`) & `TokenContractService` (`crates/application/src/contracts.rs`) with single-level `extends` inheritance and reserved-claim protection
  - Wired into `authorization_code`, `client_credentials`, `refresh_token`, `device_code`, and `token_exchange` grant handlers
  - Admin CRUD & dry-run endpoints (`/admin/contracts`, `/admin/contracts/{slug}/test`, `/admin/global-contracts`) + Admin UI Token Contracts view with Local/Federated Attribute Mapping Assistant
- [x] **Post-Milestone 8 Platform & Security Capabilities**
  - **OAuth 2.1 / Modern Standards:** RFC 8707 Resource Indicators (`0005_client_assignments.sql`), RFC 9126 Pushed Authorization Requests (`POST /oauth/par`), RFC 9449 DPoP with classical & post-quantum `ML-DSA-44/65/87` signing + `ML-KEM-512/768/1024` JWE encryption, and RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
  - **Auth Flows & Admin Extensions:** Server-side `AuthFlowEngine` decision trees, global settings (`0007_global_settings.sql`, `/admin/settings`), config import/export (`/admin/config/{import,export}`), and client secret rotation (`0006_client_secret_rotation.sql`)
  - **MCP Server (`apps/mcp`):** Standalone `rciam-mcp` server exposing read-only diagnostic and gated `--allow-writes` management tools over the core REST API
  - **Audit & Observability:** Asynchronous, PII-safe Valkey Streams audit pipeline (`AsyncAuditPublisher` + `ValkeyStreamsTransport` + `StructuredAuditLogConsumer`)
  - **Security Hardening:** Pure-Rust SAML 2.0 XML-DSig verification, `SsrfHttpClient` outbound DNS/IP pinning, `SecretCipher` (`enc:v1:` AES-256-GCM envelope encryption at rest via `RCIAM_SECURITY__MASTER_KEY`), shared `crates/jwt` BFF decoupling, and replay/MFA/token-integrity migrations (`0008_security_and_token_integrity.sql`, `0009_replay_and_mfa_hardening.sql`)
- [x] **Unified Authenticators Phase 2: Model, Policy & Tamper-Evident Audit**
  - Reversible migration `0012_unified_authenticators_and_audit.sql` (+ `rollback/` down script) introducing `authenticators`, `webauthn_credentials`, `webauthn_challenges`, `registration_intents`, `enrollment_invitations`, `sessions.factor_auth_times`, and hash-chained `audit_events` while backfilling existing `user_totp` and `user_passkeys` rows with zero re-enrollment
  - Domain models (`AuthenticatorKind`, `AuthenticatorStatus`, `AssuranceLevel`, `VerifiedFactor`, `compute_amr_and_acr`, `PrivilegeTier`, granular `PERM_AUTHENTICATORS_*` / `PERM_AUDIT_READ` constants)
  - `TenantSettings.authenticators` policy with default flags (`totp.enabled = true`, `email_otp.enabled = false`, `webauthn.enabled = false`), `require_mfa_on_self_registration = true` (Email OTP alone rejected), RP ID locking, and strict NIST SP 800-63B-4 validation
  - `PostgresAuthenticatorRepository` + `PostgresAuditEventRepository` (per-tenant SHA-256 hash chain with advisory lock), async audit tee in `rciam-server`, and admin audit APIs (`/admin/audit/events`, `/export`, `/verify-chain`)
- [x] **Unified Authenticators Phase 3: Email Verification & Email OTP**
  - `EmailOtpService` (`crates/application/src/email_otp.rs`): unbiased CSPRNG 6–8 digit codes, server-keyed HMAC-SHA256 bound to `(tenant, user, purpose, destination, login_tx)`, constant-time compare, single-use + prior-code invalidation, 5 attempts/code, cumulative consecutive failure limit (`<= 100`, not reset on resend), 30s resend cooldown, 5 sends/hr, enumeration-safe send/verify
  - Atomic `PostgresMfaRepository` row-locked OTP verification + `users.consecutive_otp_failures`, `ValkeyOtpRateLimitStore` (Lua script with cluster hash tags), `PostgresEmailJobDispatcher` (`SecretCipher`-encrypted `background_jobs` payloads), and `spawn_email_job_worker`
  - Tenant-branded, localized (`en`/`es`/`fr`) `EmailSender::send_email_otp_templated` templates with zero login links and strict secret redaction in `Debug`/logs
  - OpenAPI-documented `POST /t/{tenant_slug}/auth/otp/email/{send,verify}` endpoints, `AuthFlowEngine` NIST SP 800-63B-4 enforcement (`amr: ["otp_email"]`, AAL1 only), and `MFA_HTML` lower-assurance label + `inputmode="numeric"` / `autocomplete="one-time-code"`
- [x] **Unified Authenticators Phase 4: Passkeys & FIDO2 (WebAuthn Level 3)**
  - `WebAuthnPasskeyProvider` extended on `webauthn-rs 0.5.5` with multi-origin support, discoverable passkey authentication, security-key registration, backup eligibility/state extraction, and `FidoMdsPolicyVerifier` (AAGUID allowlist + local/mounted MDS3 status verification failing closed)
  - `WebAuthnService` (`crates/application/src/webauthn.rs`): tenant feature-flag gate, RP ID/origin resolution, atomic browser-bound 5-min single-use challenge consumption, cross-tenant + opaque user-handle verification, immediate rejection of suspended/revoked authenticators, UV & backup policy checks, counter regression risk signal (`Authenticator.CounterAnomaly`), and verified `amr`/`acr` session issuance
  - `GET /.well-known/{webauthn,apple-app-site-association,assetlinks.json}` and `POST /t/{tenant_slug}/auth/webauthn/authenticate/{options,verify}` (OpenAPI 3.1 + browser-binding cookie `rciam_webauthn_tx`)
  - Upgraded `LOGIN_HTML` with feature detection, conditional mediation autofill, discoverable/cross-device passkey sign-in, graceful fallback messages, and `rciamSignalUnknownCredential` Signal API helper
- [x] **Unified Authenticators Phase 5: Self-Registration & Self-Service Device Management**
  - `RegistrationIntent` model, `RegistrationIntentRepository` port, and idempotent `PostgresAuthenticatorRepository` implementation preventing pre-registration takeover
  - `SelfServiceAuthenticatorService` (`crates/application/src/self_service.rs`): email-first registration with enumeration-safe sign-in notices and mandatory MFA device enrollment (`passkey` → `totp`), metadata-only list, rename, remove/"lost device" session+refresh revocation, 5-min step-up window, last-factor guard, multi-TOTP & WebAuthn L3 enrollment, verified email change (new verified + old notified), and mandatory user security notifications
  - OpenAPI 3.1 endpoints: `POST /t/{tenant_slug}/auth/register/{start,verify}`, `GET /account/authenticators`, `POST /account/authenticators/{totp,webauthn}/*`, `PATCH/DELETE /account/authenticators/{id}`, and `POST /account/email/change/{start,verify}`
  - Upgraded `ACCOUNT_SECURITY_HTML` with WCAG 2.2 AA mobile-responsive device management, Signal API revocation hint, and non-blocking passkey enrollment nudge
- [x] **Unified Authenticators Phase 6: Tenant Admin Device Management & Downstream Parity**
  - `EnrollmentInvitation` domain model & `PostgresAuthenticatorRepository` methods (`set_user_recovery_required`, `set_user_reenrollment_required`, `save_enrollment_invitation`)
  - `AdminAuthenticatorService` (`crates/application/src/admin_authenticators.rs`): metadata-only list, rename, suspend/reactivate (revoked immutable), revoke one/all (last factor → recovery state), require re-enrollment, verified Email OTP address change, single-use 15-min enrollment invitations, and bulk preview/execute (max 100, per-user audit & notice); enforced granular permissions, phishing-resistant step-up, 3-tier privilege hierarchy, no self-weakening, cross-tenant `404`, and non-suppressible user notifications
  - Core Admin OpenAPI 3.1 routes (`/admin/users/{user_id}/authenticators*`, `/email-otp/change`, `/enrollment-invitations`, `/admin/authenticators/bulk/{preview,execute}`)
  - Downstream parity: Admin Console `Authenticators` card (`ui/js/views/users-groups.js`), read-only MCP tool `list_user_authenticators` (`apps/mcp`) + safety exclusions in `docs/mcp.md`, and CLI subcommand `rciam user authenticators <user_id>` (`apps/cli`) + `docs/cli.md`
- [x] **Unified Authenticators Phase 7: Hardening, Observability, Runbooks, Support Docs & Staged Tenant Rollout**
  - Manual `Debug` redaction for WebAuthn challenge/assertion DTOs in `handlers/webauthn.rs` and `handlers/self_service.rs`, plus unit tests covering `email_otp`, `webauthn`, and `self_service` DTO redaction
  - Structured `rciam::metrics` tracing events (zero PII/secrets/codes) across `EmailOtpService` (`authenticator.otp.send`, `authenticator.otp.verify`), `WebAuthnService` (`authenticator.webauthn.verify`), `AdminAuthenticatorService` (`authenticator.admin.action`), and `spawn_email_job_worker` (`authenticator.mail.delivery`)
  - Added migration `0012` up/rollback symmetry unit test (`authenticator_repo.rs`) and `email-otp-send` / `email-otp-verify` load test scenarios (`tests/performance/load.mjs`, `load.test.mjs`, `README.md`)
  - Created `docs/authenticator-runbook.md` (metrics & alerts, incident playbooks, RP ID/custom domain guidance, audit chain verification, migration rollback, staged tenant rollout, and cross-platform WebAuthn manual matrix) and updated `docs/user-guide/` (`04`, `05`, `README.md`)
  - **Definition of Done Audit:** Automated unit/integration/clippy/fmt/OpenAPI/load-driver checks pass. Live PostgreSQL `0012` migration/rollback execution, Valkey/Mailpit end-to-end runs, OTP load execution against a live stack, and the manual cross-platform WebAuthn browser matrix remain pending a live staging environment.
- [x] **Phase 1 Item 1: OP-Side OIDC Single Logout (RP-Initiated, Back-Channel, Front-Channel)**
  - Reversible migration `0013_oidc_op_logout.sql` (+ `rollback/`) adding `post_logout_redirect_uris`, `backchannel_logout_uri`, `backchannel_logout_session_required`, `frontchannel_logout_uri`, `frontchannel_logout_session_required` to `clients` and creating `session_clients`
  - Domain models (`Client`, `validate_logout_uri`, `SessionClientParticipant`) & ports (`SessionRepository` participation methods, `TokenSigner::{sign_jwt_with_typ,verify_id_token_hint}`, `BackchannelLogoutDispatcher`)
  - Outbound `CryptoProvider` (`typ: "logout+jwt"`, expired `id_token_hint` acceptance per spec), `HttpBackchannelLogoutDispatcher` (SSRF-pinned form-encoded POST with redirects disabled), `PostgresClientRepository`, and `PostgresSessionRepository`
  - `AuthorizationCodeGrantHandler` participation recording, `AuthService::{rp_initiated_logout,logout_with_tenant}`, discovery metadata (`end_session_endpoint`, `backchannel_logout_*`, `frontchannel_logout_*`), OpenAPI-documented `GET`/`POST /oauth/logout`, and branded `logout.html` front-channel iframe template
  - Downstream parity: Admin Console Client modal (`ui/index.html`, `ui/app.js`), MCP `UpsertClientPayload` (`apps/mcp/src/schemas.rs`), and `docs/oauth.md`
- [x] **Phase 1 Item 2: Persistent Per-User Account Lockout, Distributed Valkey HTTP Rate Limiting & HIBP Breached-Password Screening**
  - Schema migration `0014_lockout_and_threat_protection.sql` adding `failed_login_attempts`, `last_failed_login_at`, and `locked_until` on `users` (+ partial index)
  - Domain policies & ports: `LockoutPolicy` (exponential backoff), `BreachedPasswordPolicy` (`block`/`warn`, `fail_open`), `User::is_locked_at`, `FailedLoginResult`, `AuditEventType::{AccountLocked,AccountUnlocked,PasswordBreachDetected}`, `UserRepository::{record_failed_login,reset_failed_logins,unlock_user}`, `RateLimitStore` / `RateLimitDecision`, and `PasswordBreachChecker` / `BreachCheckResult`
  - Outbound adapters: atomic `FOR UPDATE` CTE lockout tracking in `PostgresUserRepository`, standalone + cluster `ValkeyRateLimitStore` (hash-tagged two-bucket sliding-window Lua script), and `HibpKAnonymityChecker` (`SsrfHttpClient`, 5-char SHA-1 prefix, `Add-Padding: true`, bounded cache)
  - Application & server wiring: `threat_protection.rs` enforced across all password login (`auth_flow`, `mfa`, `auth_flow_engine`, `user_stores`) and password creation/change/reset (`registration`, `mfa`, `recovery`) flows; `[rate_limit]` and `hibp_api_base_url` config; `RateLimiter::check_async` with UUID path collapsing and local fallback
  - Core API & downstream parity: `UserSummaryDto` lockout fields, `POST /t/{tenant_slug}/admin/users/{user_id}/unlock`, Admin Console policy & user unlock UI (`ui/`), MCP `unlock_user` + settings allowlist (`apps/mcp`, `docs/mcp.md`), CLI `rciam user unlock` (`apps/cli`, `docs/cli.md`), `docs/security.md`, and E2E suite `tests/functional/suites/09-lockout-ratelimit-hibp.test.mjs`
- [x] **Phase 1 Item 3: Native Observability (Prometheus `/metrics` + OpenTelemetry OTLP)**
  - Added workspace dependencies (`metrics`, `metrics-exporter-prometheus`, `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` over HTTP/protobuf + rustls, `tracing-opentelemetry`) with `metrics` and `otel` Cargo features enabled by default in `apps/server`
  - Instrumented HTTP routes via Axum `route_layer` (`MatchedPath` templates, RAII in-flight gauge), rate-limit decisions, `TtlCache` hit/miss counters by topic, PG `LISTEN`/`NOTIFY` cache invalidation counters, OAuth grant attempts/latencies, upstream OIDC/SAML federation operations, and threat protection counters (lockouts, HIBP checks)
  - Added `apps/server/src/observability.rs`: dedicated internal `/metrics` listener (`server.metrics_bind_addr`, default `127.0.0.1:9090`, startup collision validation), SQLx pool gauge sampler worker, `RciamMetricsBridgeLayer` translating `rciam::metrics` tracing events while dropping `tenant_id`, and OpenTelemetry OTLP HTTP trace exporter with W3C `traceparent` propagation
  - Updated `docker-compose.yml` (loopback-only `9090`), Helm chart (`deploy/helm/rciam` scrape annotations, `metrics` container/service port, optional `ServiceMonitor`, `NetworkPolicy` ingress), `docs/observability.md`, `docs/authenticator-runbook.md`, and E2E suite `tests/functional/suites/10-observability-metrics.test.mjs` (no core REST API / UI / MCP / CLI contract changes)
- [x] **Phase 1 Item 4: Conformance & Live Staging Gate**
  - Verified fresh-start schema (`0001`–`0014`, `14` applied / all succeeded) and passed 8/8 live `#[ignore]` integration tests against PostgreSQL 16, standalone Valkey 8, and a 6-node Valkey 8 Cluster (`valkey_rate_limit_store_cluster_sliding_window_roundtrip` added in `crates/adapters-outbound/src/postgres/clustering.rs`)
  - Verified full Docker Compose E2E suites (`01`–`06`, `08`–`11`) including live HIBP k-anonymity screening and new Playwright WebAuthn passkey/security-key suite `tests/functional/suites/11-webauthn-passkey.test.mjs` (**3/3 passed** on Chromium and Google Chrome; Firefox/Safari/mobile manual checks documented in `docs/authenticator-runbook.md`)
  - Executed live `tests/performance/load.mjs` (`discovery`, `jwks`, `email-otp-send`, `email-otp-verify`) and Prometheus `/metrics` scrape check (recorded in `tests/performance/RESULTS.md`)
  - Enabled and passed all 6 OIDF Conformance Suite plans (`oidcc-config`, `oidcc-basic`, `oidcc-rp-initiated-logout`, `oidcc-backchannel-rp-initiated-logout`, `oidcc-frontchannel-rp-initiated-logout`, `oidcc-dynamic`) with `runner_exit_code: 0` / `script_exit_code: 0` and tightened variant pins in `tests/conformance/expectations/expected-failures.json` (plus `RCIAM_HTTP_EXTRA_CA_FILE` extra root CA support in `SsrfHttpClient`)
  - Passed `cargo-audit v0.23.0` (`--deny warnings`), `cargo-deny v0.22.3`, and inactive-backend `cargo tree` checks; authored repository-grounded threat model and external pentest scope in `docs/threat-model.md` (linked from `docs/security.md` and `README.md`)
  - **Production bugs caught & fixed during live gate (no breaking API changes):**
    1. `PostgresAuditEventRepository::append_chained`: resolved `tenant_slug -> tenant_id` for pre-extractor events (`RateLimit.Exceeded`) so they appear in tenant audit queries
    2. `audit_repo.rs` `extract_str`/`extract_uuid`: read adjacently tagged `details.data` fields so `target_user_id`, `authenticator_id`, `method`, `reason`, and `ip_hash` persist in `audit_events`
    3. `ui/js/views/policy.js`: extracted `applyThreatProtectionPolicies()` so `saveRegistrationPolicy()` no longer drops `lockout_policy` and `breached_password_policy`
    4. `WebAuthnPasskeyProvider::start_registration_l3`: enforced discoverable resident keys and `userVerification: "required"` when `credProtect` demands UV
    5. `TokenService::exchange_token_inner` + `client_auth.rs`: supported RFC 7523 `private_key_jwt` requests omitting optional `client_id` form parameter via unverified `sub` (only when `sub == iss`) strictly for pre-verification client lookup
