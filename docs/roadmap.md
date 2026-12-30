# rCIAM Technical Roadmap

**Baseline:** Grounded in the rCIAM codebase through Unified Authenticators Phase 7 and migration `0012_unified_authenticators_and_audit.sql` (December 2026). See [competitive-analysis.md](competitive-analysis.md) for the full market comparison and gap rationale, and [PROGRESS.md](../PROGRESS.md) for completed milestone history.

This roadmap maps each prioritized gap directly onto rCIAM's Hexagonal Architecture (`crates/domain`, `crates/application`, `crates/adapters-inbound`, `crates/adapters-outbound`, `apps/server`, `apps/bff`, `ui/`, `apps/mcp`, `apps/cli`) and Mandatory Downstream Sync Policy.

> **Schema & testing policy:** Because rCIAM has no deployments that cannot be started anew, upcoming phases may evolve database schema cleanly without data backfills or rollback `.down.sql` scripts. Every new feature must include automated E2E functional test coverage under `tests/functional/`.

---

## Phase 1 — Production & Security Hardening (P0, ~4–6 weeks)

### 1. OP-Side OIDC Single Logout (RP-Initiated, Back-Channel, Front-Channel)
- **Domain ([client.rs](../crates/domain/src/models/client.rs)):**
  - Extend `Client` with `post_logout_redirect_uris: Vec<RedirectUri>`, `backchannel_logout_uri: Option<String>`, `backchannel_logout_session_required: bool`, `frontchannel_logout_uri: Option<String>`, and `frontchannel_logout_session_required: bool`.
  - Add `SessionClientParticipant` in [session.rs](../crates/domain/src/models/session.rs) to track which clients received tokens under a given `SessionId` (`sid`).
  - Add `BackchannelLogoutDispatcher` outbound port in [webhook.rs](../crates/domain/src/ports/webhook.rs) and `sign_jwt_with_typ` / `verify_id_token_hint` on `TokenSigner` ([crypto.rs](../crates/domain/src/ports/crypto.rs)).
- **Migration (`migrations/0013_oidc_op_logout.sql` + `rollback/`):**
  - Add logout columns to `clients`.
  - Create `session_clients(tenant_id, session_id, client_id, subject, created_at, logged_out_at)` indexed on `(tenant_id, session_id)`.
- **Application (`crates/application`):**
  - Record client participation during `authorization_code` grant issuance.
  - Extend `AuthService` with `rp_initiated_logout`:
    - Validate `id_token_hint` (accepting expired ID tokens signed by active or retiring tenant keys per OIDC RP-Initiated Logout 1.0).
    - Validate `post_logout_redirect_uri` strictly against the client's registered list.
    - Revoke the OP session and its refresh token family.
    - Construct Back-Channel `logout_token` JWTs (`typ: "logout+jwt"`, `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`, fresh `jti`, `sid` and/or `sub`, **no `nonce`**) and dispatch via `SsrfHttpClient`.
    - Render front-channel logout iframes when participating clients register `frontchannel_logout_uri`, then redirect to `post_logout_redirect_uri`.
- **Inbound (`crates/adapters-inbound`):**
  - Add `GET`/`POST /oauth/logout` and `/t/{tenant_slug}/oauth/logout`.
  - Advertise `end_session_endpoint`, `backchannel_logout_supported`, `backchannel_logout_session_supported`, `frontchannel_logout_supported`, and `frontchannel_logout_session_supported` in discovery.
- **Downstream Parity & Verification:**
  - Update client modal fields in `ui/`, `rciam-mcp` client schema, and `docs/oauth.md`.
  - Enable and pass `oidcc-rp-initiated-logout-certification-test-plan` and `oidcc-backchannel-logout-certification-test-plan` in [plans.txt](../tests/conformance/plans.txt).

### 2. Persistent Per-User Account Lockout, Distributed HTTP Rate Limiting & Breached-Password Screening
- **Domain & Migration (`migrations/0014_lockout_and_threat_protection.sql`):**
  - Add `LockoutPolicy` (`max_failed_attempts`, `base_lockout_secs`, `max_lockout_secs`, `exponential_backoff`, `reset_window_secs`) and `BreachedPasswordPolicy` (`enabled`, `mode: warn | block`, `timeout_ms`) to `TenantSettings` ([tenant.rs](../crates/domain/src/models/tenant.rs)).
  - Add `failed_login_attempts`, `last_failed_login_at`, and `locked_until` on `users` with atomic SQL increment/reset in `PostgresUserRepository` so parallel flow sessions cannot bypass failure counters.
- **Distributed Rate Limiting:**
  - Define a `RateLimitStore` trait in `crates/domain/src/ports/` (mirroring `OtpRateLimitStore`).
  - Keep the existing in-memory [rate_limit.rs](../crates/adapters-inbound/src/rate_limit.rs) implementation as the single-node dev fallback.
  - Add `ValkeyRateLimitStore` in `crates/adapters-outbound` using sliding-window Lua scripts with `{tenant}:{bucket}:{key}` cluster hash tags, and wire it into `RouterOptions` in [main.rs](../apps/server/src/main.rs).
- **Breached-Password Screening:**
  - Add a `PasswordBreachChecker` port in [crypto.rs](../crates/domain/src/ports/crypto.rs).
  - Implement `HibpKAnonymityChecker` (SHA-1 5-char prefix range query via `SsrfHttpClient`, local suffix match, configurable fail-open/fail-closed behavior, Valkey/in-memory prefix cache) invoked during registration, password change, and password reset.
- **Admin & Downstream Parity:**
  - Add `POST /admin/users/{user_id}/unlock`, expose lockout status in `UserSummaryDto`, emit `Account.Locked` / `Account.Unlocked` audit events, add an Unlock action in the Admin Console, and add `rciam user unlock` in `apps/cli`.

### 3. Native Observability (Prometheus `/metrics` + OpenTelemetry OTLP)
- **Workspace Dependencies:**
  - Add `metrics` + `metrics-exporter-prometheus` (or `prometheus-client`) and `opentelemetry` + `opentelemetry-otlp` + `tracing-opentelemetry` behind Cargo features (`metrics`, `otel`, enabled by default in `apps/server`).
- **Inbound & Server Wiring:**
  - Serve `/metrics` on a dedicated internal listener (e.g., `server.metrics_bind_addr = "127.0.0.1:9090"` — never exposed on public ingress).
  - Instrument `TraceLayer` HTTP latency histograms, SQLx pool gauges, `CacheTopic` hit/miss counters, grant issuance/error counters labeled by `grant_type`, and federation latency; bridge existing `rciam::metrics` structured tracing events to real counters/histograms.
  - Update [server.yaml](../deploy/helm/rciam/templates/server.yaml) with Prometheus scrape annotations / optional `ServiceMonitor`.

### 4. Conformance & Live Staging Gate
- Apply schema cleanly from scratch (`0001`–`0014`) against live PostgreSQL 16, Valkey Cluster, and Mailpit.
- Run the Playwright cross-browser WebAuthn matrix and OTP load tests (`tests/performance/load.mjs`).
- Add `oidcc-dynamic-certification-test-plan` and logout plans to [plans.txt](../tests/conformance/plans.txt).
- Run `cargo audit` and scope an external penetration test / formal threat model.

---

## Phase 2 — CIAM & B2B SaaS Unlock (P1, ~6–8 weeks)

### 5. General-Purpose Event Webhooks
- **Reuse existing foundations:** `AuditEvent` streaming over Valkey Streams (`AuditTransportConsumer` / `AuditEventHandler` in [audit.rs](../crates/domain/src/ports/audit.rs)), `compute_webhook_signature` + `SsrfHttpClient` ([webhook.rs](../crates/adapters-outbound/src/webhook.rs)), and `background_jobs` (`FOR UPDATE SKIP LOCKED`).
- **Migration (`migrations/0015_event_webhooks.sql`):**
  - `webhook_subscriptions(id, tenant_id, url, signing_secret_enc, event_types, enabled, max_retries, timeout_ms)`.
  - `webhook_deliveries` tracking status, attempt count, `next_retry_at`, `last_http_status`, and dead-letter state.
- **Application & Outbound:**
  - Implement `WebhookAuditConsumer: AuditEventHandler` on its own Valkey consumer group (`rciam-webhooks`), falling back to direct `background_jobs` enqueueing when Valkey is disabled.
  - Deliver with exponential backoff, strict SSRF pinning, and `X-rCIAM-Signature-256`, `X-rCIAM-Timestamp`, and `X-rCIAM-Delivery-Id` idempotency headers.
- **API & Downstream Parity:**
  - `/admin/webhooks` CRUD, `/admin/webhooks/{id}/test`, `/admin/webhooks/{id}/deliveries`, and dead-letter redrive endpoint.
  - Admin UI Webhooks view, `rciam` CLI subcommands, and read-only MCP inspection tools.

### 6. B2B Organizations & Email-Domain Home-Realm Discovery (HRD)
- **Migration (`migrations/0016_organizations.sql`):**
  - `organizations(id, tenant_id, slug, display_name, verified_domains, branding_override, metadata, enabled)`.
  - `organization_members(org_id, user_id, roles)`.
  - `organization_idps(org_id, idp_id, auto_redirect)` binding tenant IdPs to specific orgs.
  - `organization_invitations(id, org_id, email, token_hash, roles, expires_at)`.
- **Protocol & Flow Engine:**
  - Accept `organization=<slug|id>` on `/oauth/authorize` and `/oauth/par`.
  - Add per-client `organization_mode` (`disabled` | `optional` | `required`).
  - Add `EmailDomainHrd` routing in `AuthFlowEngine` after the `Identifier` step: resolve email domain → matching org → redirect to bound enterprise IdP.
  - Expose `org` (`org_id`, `org_slug`, `org_roles`) on `AuthContext` so `TokenContract` path/CEL rules emit `org_id` cleanly.

### 7. First-Class RBAC & Persistent Federated Account Linking
- **Migration (`migrations/0017_rbac_and_federated_linking.sql`):**
  - **RBAC:** `roles` (tenant- or client-scoped), `permissions` (linked to `resources`/scopes), `role_permissions`, `user_roles`, `group_roles`. Populate `AuthContext.roles` and `AuthContext.permissions` (inheriting group → role → permission) and enforce `SecurityPolicy.all_permissions` ([security.rs](../crates/domain/src/models/security.rs)).
  - **Federated Account Linking:** Extend `IdentityProvider` ([federation.rs](../crates/domain/src/models/federation.rs)) with `provisioning_mode: transient | jit_linked` and add `user_federated_identities(tenant_id, user_id, idp_id, external_subject, email, linked_at)`.
- **Security Invariant:** Never auto-link accounts on unverified email addresses. Require verified email plus explicit user confirmation (or an explicit tenant policy with matching verified email), and provide self-service link/unlink in `/account/security` guarded by last-auth-method protection.

### 8. Social Connector Presets, Magic Links & Notification/SMS Channel Port
- **Outbound Port:** Add `NotificationChannel` / `SmsSender` in [mfa.rs](../crates/domain/src/ports/mfa.rs) with pluggable Twilio/SNS/HTTP-webhook adapters, preserving NIST SP 800-63B-4 AAL gating in `TenantSettings.authenticators` so SMS or email can never satisfy AAL3 / phishing-resistant requirements.
- **Social IdP Adapters:** Extend `FederationProtocol` with OAuth 2.0 presets (GitHub, Meta) and Apple Sign-In support (`response_mode=form_post` callback handling + ES256 dynamically signed `client_secret` JWT generation) under `crates/adapters-outbound/src/federation/`.
- **Passwordless Magic Links:** Single-use HMAC-hashed link flow in `AuthFlowEngine`, classified strictly as AAL1 with optional same-browser cookie binding to deter link forwarding/phishing.

---

## Phase 3 — Enterprise Federation & Provisioning (P1, ~6–8 weeks)

### 9. SCIM 2.0 Provisioning (Inbound Server + Outbound Sync)
- **Inbound Server:** Expose `/t/{tenant_slug}/scim/v2/{Users,Groups,ServiceProviderConfig,Schemas,ResourceTypes}` authenticated with dedicated SCIM bearer tokens (`rciam:scim` scope, tenant- or org-scoped).
  - Support RFC 7643/7644 filtering (`eq`, `co`, `sw`, `and`), pagination (`startIndex`/`count`), `PATCH` operations (`add`/`replace`/`remove`), and `externalId` mapping.
  - **Deprovisioning invariant:** Setting `active: false` must immediately revoke all active sessions and refresh token families.
- **Outbound Sync (Phase 3b):** Event-driven SCIM 2.0 push connector consuming `user.*` / `group.*` events via `background_jobs`.

### 10. SAML 2.0 Identity Provider (IdP) Mode
- **Reuse existing foundations:** Invert the pure-Rust XML-DSig implementation in [xmldsig.rs](../crates/adapters-outbound/src/federation/xmldsig.rs) for enveloped assertion/response signing using the tenant `SigningKey` (SHA-256 + Exclusive C14N), and reuse `TokenContract` (`ContractRef`) for SAML attribute statements.
- **Migration (`migrations/0018_saml_idp.sql`):**
  - `saml_service_providers(id, tenant_id, entity_id, acs_urls, slo_url, sp_certificate_pem, name_id_format, want_assertions_signed, want_response_signed, attribute_contract)`.
- **Routes:**
  - `/t/{tenant_slug}/saml/idp/metadata`
  - `/t/{tenant_slug}/saml/idp/sso` (HTTP-Redirect and HTTP-POST bindings)
  - `/t/{tenant_slug}/saml/idp/slo` (integrated with `AuthFlowEngine`, `Session`, and Phase 1 single-logout fan-out).

---

## Phase 4 — Financial-Grade FAPI 2.0, Key Custody & Ecosystem (P2, ~6–10 weeks)

### 11. FAPI 2.0 Completion (mTLS, JAR, JARM, Pairwise `sub`, CIBA/RAR)
- **mTLS (RFC 8705):** Extract verified client certificates (e.g., `X-SSL-Client-Cert`, accepted **only** from `TrustedProxies`) in Axum middleware; add `TlsClientAuth` and `SelfSignedTlsClientAuth` to `ClientAuthMethod` ([client.rs](../crates/domain/src/models/client.rs)); bind `cnf.x5t#S256` thumbprints alongside `cnf.jkt`.
- **JAR (RFC 9101) & JARM:** Validate signed `request` / `request_uri` JWTs on `/oauth/authorize` and `/oauth/par`; support `response_mode=jwt`, `query.jwt`, and `form_post.jwt` signed by the tenant `SigningKey`.
- **Pairwise `sub`:** Add `subject_type: public | pairwise` and `sector_identifier_uri` on `Client`; derive deterministic `HMAC-SHA256(tenant_pairwise_salt, sector_host || user_id)` so subjects cannot be correlated across relying parties.

### 12. HSM / Cloud KMS / OpenBao Transit Remote Signing & FIPS 140-3 Option
- **Design fit:** `TokenSigner` ([crypto.rs](../crates/domain/src/ports/crypto.rs)) is already an `async_trait`, and OpenBao Helm manifests already exist ([openbao.yaml](../deploy/helm/rciam/templates/openbao.yaml)).
- **Domain:** Extend `SigningKey` with `key_custody: LocalEncrypted | RemoteKms { provider, key_ref }` and make `private_key_pem` optional.
- **Adapters:** Implement `OpenBaoTransitTokenSigner`, `AwsKmsTokenSigner`, and `Pkcs11TokenSigner` delegating `sign_jwt` to remote signing while continuing to serve public JWKS locally.
- **FIPS 140-3:** Add an optional `fips-crypto` Cargo feature backed by `aws-lc-rs` (FIPS mode) for classical algorithms (`RS256`, `ES256`, `AES-256-GCM`) while keeping pure-RustCrypto default for PQC (`ML-DSA`, `ML-KEM`).

### 13. Developer Ecosystem (Terraform Provider & Reference SDKs)
- **Terraform Provider (`terraform-provider-rciam`):** Generate the Go API client directly from `rciam-server --print-openapi` (`openapi.json`), exposing declarative resources for `rciam_tenant`, `rciam_client`, `rciam_idp`, `rciam_user_store`, `rciam_auth_flow`, `rciam_token_contract`, `rciam_resource`, `rciam_webhook`, and `rciam_organization`.
- **Reference SDKs:** Ship thin, standards-compliant wrappers rather than proprietary runtimes—TypeScript/Next.js (OIDC + DPoP helper) and Go/Python/Rust middleware for JWT verification, DPoP validation, and RFC 8693 OBO exchange.

---

## Summary & Sequencing

| Phase | Target Window | Core Deliverables | Key Dependencies | Competitive Unlock |
|---|---|---|---|---|
| **Phase 1 (P0)** | 4–6 weeks | OP OIDC Logout, persistent lockout + Valkey RL + HIBP, Prometheus/OTel, live staging + OIDF cert | Valkey (optional fallback), `background_jobs` | **Production HA readiness** & OIDF certification trust |
| **Phase 2 (P1)** | 6–8 weeks | Event webhooks, B2B Orgs + HRD, RBAC + federated linking, social presets/magic links/SMS port | Phase 1 staging/metrics, Valkey Streams | **B2B SaaS / Auth0 displacement** |
| **Phase 3 (P1)** | 6–8 weeks | SCIM 2.0 (inbound + outbound), SAML 2.0 IdP mode | Phase 1 logout fan-out, Phase 2 orgs/events | **Enterprise / PingFederate & Keycloak displacement** |
| **Phase 4 (P2)** | 6–10 weeks | FAPI 2.0 (mTLS, JAR, JARM, pairwise `sub`), OpenBao/KMS/PKCS#11 signing + FIPS, Terraform & SDKs | OpenAPI 3.1 contract stability, `TrustedProxies` | **Open Banking, Gov/FinTech & platform-engineering adoption** |
