# rCIAM Implementation Progress

This file tracks milestone progress so any agent or developer can pick up seamlessly in later sessions.

## Environment & Tooling Notes
- **Cargo path:** `/home/cdouthart/.cargo/bin/cargo` (`rustup` toolchain)
- **Offline builds:** Dependencies are cached in `~/.cargo`; run `/home/cdouthart/.cargo/bin/cargo check --workspace --offline`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, and `cargo test --workspace --offline`.
- **SQLx mode:** Uses runtime `sqlx::query` / `sqlx::query_as` so workspace builds and tests do not require a live PostgreSQL instance at compile time.
- **OpenAPI:** Served directly at `/openapi.json` via `utoipa` (no build-time Swagger UI network download).
- **Documentation:** Keep [README.md](README.md) and [PROGRESS.md](PROGRESS.md) updated at each milestone.

---

## Milestones

- [x] **Phase 0: Blueprint** — Workspace layout, `Cargo.toml` architecture, core domain types & ports.
- [x] **Milestone 1: Workspace Skeleton & Discovery**
  - Cargo workspace (`domain`, `application`, `adapters-inbound`, `adapters-outbound`, `apps/server`)
  - `figment` layered config (`config/default.toml`, `config/dev-bootstrap.yaml`, `RCIAM_` env)
  - Migration `0001_initial_schema.sql` (`tenants`)
  - `TenantContext` Axum extractor (path `/t/{tenant_slug}/...` + `Host` subdomain)
  - `/healthz`, `/readyz`, `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/openapi.json`
- [x] **Milestone 2: Per-Tenant Key Manager, JWKS & `client_credentials` + `private_key_jwt`**
  - `SigningKey`, `Client`, `KeyRepository`, `ClientRepository`, `TokenSigner`, `SecretHasher`
  - `CryptoProvider` (`aws-lc-rs` Ed25519 + `jsonwebtoken` + `argon2`)
  - `KeyManagerService` (Active -> Retiring -> Retired lifecycle) & `/.well-known/jwks.json`
  - `GrantHandler` trait registry + `ClientCredentialsGrantHandler`
  - `POST /oauth/token` (`client_secret_basic`, `client_secret_post`, `private_key_jwt`)
  - Migration `0002_clients_and_keys.sql` + dev-bootstrap client & key seeding
- [x] **Milestone 3: Local Users/Sessions, `authorization_code` + PKCE, CIMD & Refresh Rotation**
  - `User`, `Group`, `Session`, `AuthorizationCode`, `RefreshTokenRecord`, `PkceChallenge`, `CodeVerifier`, `EmailAddress`
  - `PostgresUserRepository`, `PostgresSessionRepository`, `PostgresTokenRepository`, `HttpCimdResolver`
  - `AuthService` (`/auth/login`, `/auth/logout`, `/oauth/authorize`, `/oauth/userinfo`)
  - `AuthorizationCodeGrantHandler` (`S256` PKCE, OIDC `id_token`, `offline_access` refresh tokens)
  - `RefreshTokenGrantHandler` (rotation + `family_id` replay detection & revocation) + `/oauth/revoke`
  - Migration `0003_users_sessions_tokens.sql` + dev-bootstrap `dev-spa` & `alice@example.com`
- [x] **Milestone 3B: Interactive Auth UI, Self-Service, MFA & Passkeys**
  - Customizable HTML templating (`minijinja` with per-tenant template overrides + default theme)
  - Interactive login screen (`/auth/login`, `/auth/login/form`) + MFA verification (`/auth/mfa/verify`)
  - Self-service password change (`/account/password`) & account security (`/account/security`)
  - MFA: TOTP enrollment & verification (`totp-rs`) + Email OTP (`EmailSender` outbound port)
  - Passkey / WebAuthn registration & passwordless login (`webauthn-rs`)
  - Migration `0004_mfa_and_passkeys.sql`
- [x] **Milestone 4: Device Flow, Token Exchange & Assertion Grants**
  - RFC 8628 Device Authorization Grant (`POST /oauth/device_authorization`, `GET/POST /oauth/device`, `DeviceCodeGrantHandler`)
  - RFC 8693 Token Exchange (`TokenExchangeGrantHandler` with `subject_token`, `actor_token` `act` nesting)
  - RFC 7523 JWT Bearer (`JwtBearerGrantHandler`) & RFC 7522 SAML 2.0 Bearer (`Saml2BearerGrantHandler`)
  - Migration `0005_device_codes.sql`
- [x] **Milestone 5: `AuthContext` + Embedded JS Hook Engine (`rquickjs`)**
  - `AuthContext`, `HookStage` (`pre_auth`, `post_auth`, `pre_token_issue`), `TenantHookScripts`, `ScriptEngine` port
  - `QuickJsScriptEngine` (`rquickjs` inside `spawn_blocking` with memory/stack limits)
  - `HookPipeline` wired into `AuthService::authorize` and `AuthorizationCodeGrantHandler` (merges custom claims while protecting reserved JWT claims)
- [x] **Milestone 6: External OIDC & SAML 2.0 Federation + Attribute Mapping**
  - `IdentityProvider`, `OidcIdpConfig`, `SamlIdpConfig`, `AttributeMappingRule`, `FederationRepository`, `OidcFederationClient`, `SamlFederationClient`
  - `HttpOidcFederationClient`, `Saml2SpClient`, `PostgresFederationRepository`
  - `FederationService` (JIT user provisioning, attribute mapping, `AuthContext.upstream_claims`, `PostAuth` hook)
  - Routes: `/federation/oidc/{idp_slug}/{login,callback}`, `/federation/saml/{idp_slug}/{login,acs,metadata}`
  - Migration `0006_federation.sql`
- [x] **Milestone 7: Clustering Cache Invalidation & API-Driven Management UI**
  - `CacheInvalidator` port + `PostgresCacheInvalidator` (`pg_notify`) + `PgListener` cluster listener
  - `background_jobs` table (`0007_background_jobs.sql`) + `FOR UPDATE SKIP LOCKED` job worker & expired-record GC (`apps/server/src/workers/mod.rs`)
  - `AdminService` + Bearer-JWT-protected `/admin/{clients,users,keys,keys/rotate,idps,hooks}` REST APIs
  - Decoupled Management SPA (`ui/index.html`, `ui/app.js`) authenticating via OIDC Authorization Code + PKCE (`rciam-admin-ui`)
- [x] **Milestone 8: Global & Tenant Token Contracts (Native Path + CEL)**
  - `TokenContract`, `ContractRef`, `ContractClaimRule`, `ClaimSource` (`Path`, `Static`, `Cel`), `ClientContext` on `AuthContext`
  - Migration `0016_token_contracts.sql` (`token_contracts` table, `clients.token_contract`, seeded `global:default-access-token` & `global:m2m-service`)
  - `PostgresTokenContractRepository` + `pg_notify` `"token_contracts"` cache invalidation
  - Zero-dependency CEL compiler/type-checker (`crates/application/src/cel.rs`) & `TokenContractService` (`crates/application/src/contracts.rs`) with single-level `extends` inheritance and reserved-claim protection
  - Wired into `authorization_code`, `client_credentials`, `refresh_token`, `device_code`, and `token_exchange` grant handlers
  - Admin CRUD & dry-run endpoints (`/admin/contracts`, `/admin/contracts/{slug}/test`, `/admin/global-contracts`) + Admin UI Token Contracts view with Local/Federated Attribute Mapping Assistant
