# rCIAM Implementation Progress

This file tracks milestone progress so any agent or developer can pick up seamlessly in later sessions.

## Environment & Tooling Notes
- **Cargo path:** Standard `cargo` on `PATH` (`rustup` toolchain, Rust 1.88+)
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
