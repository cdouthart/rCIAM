# Authorization & Request Context in rCIAM

This guide explains how rCIAM authorizes API requests and passes authenticated caller information into downstream services. It is written for developers who are new to Rust (especially those coming from Go).

---

## 1. Mental Model: Go's `context.Context` vs. Rust / Axum

In Go, a single `context.Context` parameter carries three things:
1. Request-scoped values (`context.WithValue`)
2. Cancellation & deadlines (`<-ctx.Done()`)
3. Tracing/logging metadata

In Rust (with **Tokio** and **Axum**), those responsibilities are separated so the compiler can enforce types and dependencies at compile time:

| Go Concept | Rust / rCIAM Equivalent | Where to Look |
|---|---|---|
| `context.WithValue` in middleware | Axum extractors (`Authorized<S>`) + `http::Extensions` | `crates/adapters-inbound/src/security.rs` |
| Passing `ctx` to services | Explicit domain `RequestContext` struct | `crates/domain/src/models/security.rs` |
| Structured logging fields | `tracing::Span` / `tracing::info!(...)` | `crates/adapters-inbound/src/security.rs` |
| `<-ctx.Done()` cancellation | Dropping a `Future` cancels it automatically | Built into Tokio / Axum |

---

## 2. How Token & Tenant Authorization Works

Every tenant-issued access token includes:
- `iss` / `aud`: the issuing tenant's issuer URL
- `tenant_id`: the issuing tenant's UUID
- `tenant_slug`: the issuing tenant's URL slug
- `scope` (and/or `scp`): granted OAuth scopes (e.g. `rciam:admin`, `rciam:admin:global`)
- Optional RBAC claims: `roles` / `role` / `realm_access.roles` and `permissions`

### Scopes & Tenant Isolation

rCIAM separates administrative access into two tiers:

1. **Tenant-scoped Admin (`rciam:admin`)**
   - Allowed on all tenant-specific endpoints (clients, users, groups, sessions, keys, IdPs, auth flows, token contracts, hooks, tenant settings, effective scopes).
   - **Enforces tenant binding:** the token's `tenant_id` and `tenant_slug` claims must match the `{tenant_slug}` in the request URI.
   - Rejected (`403 Forbidden`) on global endpoints (`/admin/tenants`, `/admin/scopes/global`, `/admin/global-contracts`, `/admin/settings`, `/admin/config/import`, `/admin/config/export`).

2. **Global Admin (`rciam:admin:global`)**
   - **Required** on global endpoints that manage tenants, global scopes, global token contracts, global settings, and config import/export (`/admin/tenants`, `/admin/scopes/global`, `/admin/scopes/global/{name}`, `/admin/global-contracts`, `/admin/settings`, `/admin/config/import`, `/admin/config/export`).
   - **Also allowed** on all tenant-specific endpoints across any tenant without enforcing `tenant_slug` / `tenant_id` matching.
   - When a `rciam:admin:global` token issued by tenant `A` is used on tenant `B`'s endpoint, `AdminService::authorize_with_dpop` looks up tenant `A` by the token's `iss` claim and verifies the JWT signature against tenant `A`'s JWKS (and any `DPoP` proof binding if `Authorization: DPoP` is used) before evaluating the policy.

### Bearer & DPoP Authorization

Both `Authorized<S>` and `require_security_policy` support `Authorization: Bearer <token>` and `Authorization: DPoP <token>` (RFC 9449). When `DPoP` is used, the `DPoP` proof header is validated against the request HTTP method (`htm`), target URI (`htu`), and the token's `cnf.jkt` thumbprint.

---

## 3. Declarative Route Security (`SecurityPolicy`)

Instead of writing manual `if` checks in every HTTP handler, routes declare their security requirements using `SecurityPolicy` in `crates/domain/src/models/security.rs`.

### Built-in Policies

```rust
pub const TENANT_ADMIN_POLICY: SecurityPolicy = SecurityPolicy::new()
    .any_scopes(&["rciam:admin", "rciam:admin:global"])
    .tenant_isolation(TenantIsolation::EnforceUnlessAnyScope(&["rciam:admin:global"]));

pub const GLOBAL_ADMIN_POLICY: SecurityPolicy = SecurityPolicy::new()
    .all_scopes(&["rciam:admin:global"])
    .tenant_isolation(TenantIsolation::None);
```

### Policy Fields (Including Future RBAC)

- `any_scopes`: caller must have **at least one** of these scopes (ignored if empty).
- `all_scopes`: caller must have **all** of these scopes.
- `any_roles`: caller must have **at least one** of these roles (`roles`, `role`, or `realm_access.roles` claims).
- `all_roles`: caller must have **all** of these roles.
- `all_permissions`: future RBAC extension point (`permissions` claim).
- `tenant_isolation`: `Enforce`, `EnforceUnlessAnyScope(&[...])`, or `None`.

---

## 4. Enforcing Security on a Route

### Option A: Declarative Handler Extractor (`Authorized<S>`) — Recommended

In Axum, any parameter in a handler function that implements `FromRequestParts` runs **automatically before the handler body executes**. If authorization fails, Axum immediately returns `403 Forbidden` and the handler body never runs.

```rust
use crate::security::{Authorized, GlobalAdmin, TenantAdmin};

// Tenant-specific endpoint: requires `rciam:admin` (same tenant) OR `rciam:admin:global`
pub async fn list_clients(
    auth: Authorized<TenantAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<ClientSummaryDto>>, AppError> {
    let clients = admin.list_clients(&auth.context()).await?;
    ...
}

// Global endpoint: requires `rciam:admin:global`
pub async fn list_tenants(
    _auth: Authorized<GlobalAdmin>,
    State(admin): State<AdminService>,
) -> Result<Json<Vec<TenantSummaryDto>>, AppError> {
    let tenants = admin.list_tenants().await?;
    ...
}
```

#### Defining a Custom Route Policy with Roles & Scopes

To protect a new route with custom scopes, roles, or RBAC permissions, define a marker struct and implement `SecuritySpec`:

```rust
use rciam_domain::models::security::{SecurityPolicy, TenantIsolation};
use crate::security::{Authorized, SecuritySpec};

pub struct BillingAuditor;

impl SecuritySpec for BillingAuditor {
    const POLICY: SecurityPolicy = SecurityPolicy::new()
        .any_scopes(&["billing:read", "rciam:admin:global"])
        .any_roles(&["auditor", "finance_admin"])
        .all_permissions(&["invoices:list"]) // future RBAC
        .tenant_isolation(TenantIsolation::EnforceUnlessAnyScope(&["rciam:admin:global"]));
}

pub async fn list_invoices(
    auth: Authorized<BillingAuditor>,
) -> Result<Json<Vec<InvoiceDto>>, AppError> {
    // `auth.principal` and `auth.tenant` are guaranteed verified here.
    ...
}
```

### Option B: Router-Level Middleware (`require_security_policy`)

If you prefer attaching security on the router rather than in handler signatures, use `require_security_policy` in `crates/adapters-inbound/src/security.rs`. It verifies the token against the policy and inserts `PrincipalClaims` and `RequestContext` into request extensions:

```rust
use axum::middleware;
use crate::security::require_security_policy;

Router::new()
    .route("/t/{tenant_slug}/billing/invoices", get(list_invoices))
    .route_layer(middleware::from_fn_with_state(
        (app_state.clone(), BillingAuditor::POLICY),
        require_security_policy,
    ));
```

Handlers behind this middleware can read the verified context with `axum::Extension(ctx): axum::Extension<RequestContext>`.

---

## 5. Passing Authenticated User Details Downstream

Once `Authorized<S>` verifies the token at the HTTP boundary, it provides two pure-domain types from `crates/domain/src/models/security.rs`:

1. **`PrincipalClaims`**: `subject` (`sub`), `issuer` (`iss`), `tenant_id`, `tenant_slug`, `scopes`, `roles`, `permissions`, and `raw` JSON claims.
2. **`RequestContext`**: bundles `tenant: Tenant` and `principal: PrincipalClaims` together (`auth.context()`).

### Why Pass `&RequestContext` Explicitly?

In Rust, passing `&RequestContext` into `rciam-application` services is preferred over hidden thread/task-locals:

```rust
// In crates/application/src/admin.rs
pub async fn upsert_client(
    &self,
    ctx: &RequestContext,
    client: &Client,
) -> Result<(), DomainError> {
    // Both `ctx.tenant` and `ctx.principal` (sub, scopes, roles, permissions)
    // are available for authorization, ownership checks, or auditing.
    self.clients.upsert(client).await?;
    self.invalidator.notify(CacheTopic::Clients, Some(ctx.tenant.id)).await
}
```

Typed cache invalidation topics (`CacheTopic` in `crates/domain/src/ports/repositories.rs`):
`Tenant`, `Clients`, `Jwks`, `TokenContracts`, `AuthFlows`, `GlobalScopes`, `Idps`, and `Resources`.

- **Compile-time safety:** You cannot accidentally forget to supply the caller context in a test or new endpoint.
- **Hexagonal Architecture:** `rciam-application` and `rciam-domain` have zero dependency on Axum or HTTP.
- **Async-safe:** Unlike `task_local!`, `&RequestContext` (or `ctx.clone()`) can be moved into `tokio::spawn` background tasks without losing caller identity.
- **Easy testing:** Unit tests construct `RequestContext::new(tenant, principal)` directly without spinning up an HTTP server.

---

## 6. Transport, Cryptographic & Audit Security

- **Classical & Post-Quantum Cryptography:** Per-tenant keys support classical signing (`EdDSA`, `ES256`, `RS256`), NIST FIPS 204 post-quantum signing (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`), and NIST FIPS 203 post-quantum JWE key encapsulation (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` with `A256GCM`), implemented with RustCrypto crates (`unsafe_code = "forbid"` at the workspace level). Passwords are hashed with Argon2.
- **Shared JWT Crate (`crates/jwt`):** Pure-RustCrypto JWS/JWK/JWE verification and signing primitives are isolated in `rciam-jwt` so downstream binaries like `rciam-bff` verify tokens without pulling in server/domain dependencies.
- **Envelope Encryption at Rest (`SecretCipher`):** Sensitive persisted secrets (signing key private PEMs, client webhook secrets, MFA TOTP secrets, IdP client secrets/private keys, and external API credentials) are encrypted at rest with AES-256-GCM envelopes (`enc:v1:<key_id>:<base64url(nonce || ciphertext || tag)>`) using `RCIAM_SECURITY__MASTER_KEY` (with optional `RCIAM_SECURITY__MASTER_KEY_ID`, default `k1`).
- **Outbound SSRF Protection (`SsrfHttpClient`):** All outbound HTTP fetches (CIMD metadata, remote JWKS, OIDC federation discovery/token/userinfo, REST lifecycle webhooks, and QuickJS script HTTP calls) go through `SsrfHttpClient`, which performs DNS resolution checks and IP pinning to block loopback, link-local, and private network destinations according to policy.
- **Request Correlation & Tamper-Evident Audit Trail:** `correlation_middleware` (`crates/adapters-inbound/src/correlation.rs`) propagates `x-request-id`, W3C `traceparent`, `flow_id`, `session_id`, and `client_id` via `tokio::task_local!`, while `AsyncAuditPublisher` streams strongly typed, HMAC-pseudonymized audit events to Valkey Streams and persists per-tenant SHA-256 hash-chained records to PostgreSQL `audit_events` (see [audit-events.md](audit-events.md)).

---

## 7. Unified Authenticator Model & Assurance Policy

Migration `0012_unified_authenticators_and_audit.sql` unifies TOTP, passkeys, roaming security keys, and Email OTP under a single `authenticators` aggregate (`crates/domain/src/models/mfa.rs`), preserving all existing `user_totp` and `user_passkeys` enrollments with zero re-enrollment.

- **Per-Tenant Feature Flags:** `TenantSettings.authenticators` defaults to `totp.enabled = true`, `email_otp.enabled = false`, and `webauthn.enabled = false`.
- **Mandatory MFA Device Registration on Self-Registration:** `require_mfa_on_self_registration` defaults to `true`. When `self_registration.enabled` is true, tenant policy validation rejects configurations that lack at least one strong MFA device method (`totp` or `webauthn`). **Email OTP alone never satisfies this requirement.**
- **NIST SP 800-63B-4 Assurance Boundary:** `compute_amr_and_acr()` derives `amr` and `acr` strictly from cryptographically verified factors:
  - Password only → `amr: ["pwd"]`, `acr: "urn:rciam:aal1"`
  - Email OTP (alone or with password) → `amr: [..., "otp_email"]`, `acr: "urn:rciam:aal1"` (**never** AAL2+, admin sign-in, or step-up)
  - Password + TOTP → `amr: ["pwd", "otp", "mfa"]`, `acr: "urn:rciam:aal2"`
  - Passkey (`uv = true`) → `amr: ["fido", "uv"]` (+ `"hwk"` if device-bound), `acr: "urn:rciam:aal2"` (`"urn:rciam:aal3"` when device-bound + attested)
  - Password + Security Key → `amr: ["pwd", "hwk", "mfa"]` (+ `"uv"` if UV), `acr: "urn:rciam:aal2"` (`"urn:rciam:aal3"` when `uv && attested`)
- **Relying Party (RP ID) Locking & Shared-Domain Isolation:** Each tenant has an explicit `webauthn.rp_id`. Once passkeys are enrolled (`rp_id_locked = true`), changing `rp_id` is rejected to prevent stranding existing credentials. Shared domains isolate tenants via per-tenant opaque 32-byte `users.webauthn_user_handle` and `UNIQUE (rp_id, credential_id)`. Only exact HTTPS origins (plus `localhost` in dev) are accepted — wildcards are rejected.
- **Session Rotation & Step-Up Tracking:** `sessions.factor_auth_times` records per-assurance timestamps (e.g., `"aal1"`, `"aal2"`, `"phishing_resistant"`) checked via `Session::has_recent_assurance`, and `rotate_session_with_step_up` issues a new session ID on authentication/step-up to prevent session fixation.
- **Admin Privilege Hierarchy:** `PrivilegeTier` (`StandardUser < TenantAdmin < GlobalAdmin`) prevents admins from modifying their own authenticators via the admin path and blocks managing equal/higher-privileged accounts without `authenticators:manage_privileged`.
- **Pre-Registration Takeover Prevention:** Unverified self-registrations are staged in `registration_intents`; no `users` row or authenticator is created until email verification succeeds.
- **Email OTP Controls (Phase 3):** Unbiased CSPRNG 8-digit default codes (configurable 6–8) generated via `getrandom` rejection sampling; 5-minute default TTL (max 10m); single-use with prior-code invalidation on resend; server-keyed HMAC-SHA256 bound to tenant, user, purpose, normalized destination, and login transaction ID with constant-time compare; 5 attempts per code; cumulative account-wide failure cap (max 100, not reset on resend); 30-second resend cooldown and 5 sends/hour; atomic multi-dimensional rate limiting (`OtpRateLimitStore` with Valkey Lua hash-tagged keys for standalone/cluster and in-memory fallback); enumeration-safe responses; and async dispatch via `background_jobs` with `SecretCipher`-encrypted OTP payloads and localized (`en`/`es`/`fr`) templates containing no login links.
- **Passkeys & FIDO2 / WebAuthn Level 3 (Phase 4):** Powered exclusively by `webauthn-rs 0.5.5` (no hand-written CBOR/COSE/signature verification). Supports discoverable/conditional UI passkey autofill (`autocomplete="username webauthn"`), roaming security keys, multi-origin allowlists, WebAuthn L3 Related Origin Requests (`GET /.well-known/webauthn`), Apple Associated Domains (`/.well-known/apple-app-site-association`), and Android Digital Asset Links (`/.well-known/assetlinks.json`). Challenges are single-use, 5-minute TTL, and bound to tenant, ceremony kind, and an `HttpOnly` `SameSite=Lax` browser transaction cookie (`rciam_webauthn_tx`). Suspended/revoked authenticators fail immediately. Signature counter regressions (`prev > 0 && reported <= prev`) emit `Authenticator.CounterAnomaly` while ignoring synced passkeys reporting `0 -> 0`. AAGUID allowlists and local/mounted FIDO MDS3 status verification (`FidoMdsPolicyVerifier`) fail closed when required.
- **Self-Registration & Self-Service Device Management (Phase 5):** Email-first registration stages pending signups in `registration_intents` (browser-bound cookie `rciam_reg_tx`, 24h expiry, idempotent retries) so nothing survives before email verification (pre-registration takeover prevention). Existing owners receive a sign-in notice with an identical `202 Accepted` response. After email verification, `mfa_enrollment_required` enforces enrollment of a strong MFA device (passkey first, then TOTP; Email OTP alone never satisfies MFA). Self-service add/remove/email-change operations require recent authentication within `step_up_window_secs` (default 5 min), block removing the last active policy-satisfying factor, support "lost device" revocation with session/refresh-token revocation, verify new email addresses while notifying the old address, and trigger mandatory security notifications on every factor add/removal/change. The Security page is WCAG 2.2 AA accessible, mobile-responsive, invokes WebAuthn Signal API (`signalUnknownCredential`) on passkey removal, and shows a non-blocking "Add a Passkey" invitation when no passkey is enrolled.
- **Tenant Admin Device Management (Phase 6):** All admin endpoints are strictly tenant-scoped (`404 Not Found` on cross-tenant IDs), metadata-only (never returning TOTP seeds, OTP codes, or key material), and gated by granular least-privilege permissions (`authenticators:{read,write,revoke,recover,manage_privileged}`). Every mutating action requires phishing-resistant admin step-up (`amr` containing `"fido"` or `"hwk"` + recent `auth_time` within `step_up_window_secs`), enforces the 3-tier privilege hierarchy (`StandardUser < TenantAdmin < GlobalAdmin`) and blocks self-weakening, moves accounts into `recovery_required` when the last active strong factor is revoked, forbids reactivating revoked devices, always notifies the target user (non-suppressible), and caps bulk operations at 100 users with preview and per-user audit records.

---

## 8. Persistent Account Lockout, Distributed HTTP Rate Limiting & Breached-Password Screening

- **Persistent Per-User Account Lockout (`migrations/0014_lockout_and_threat_protection.sql`):** Failure tracking lives on `users` (`failed_login_attempts`, `last_failed_login_at`, `locked_until`) rather than ephemeral flow sessions so parallel login attempts cannot bypass lockout counters. `PostgresUserRepository::record_failed_login` executes an atomic `FOR UPDATE` CTE enforcing `TenantSettings.lockout_policy` (reset window, threshold, exponential backoff capped at `max_lockout_secs`), and `update_user` intentionally excludes lockout columns so concurrent admin edits cannot clobber active counters. Enforced across `AuthService::login`, `MfaService::login_with_mfa_check_and_tags`, `AuthFlowEngine` (`Password` and `PasswordLogin` steps), and `UserStoreService::authenticate_identifier`. Emits `Account.Locked` and `Account.Unlocked` audit events; admins can inspect lockout state in `UserSummaryDto` and clear it via `POST /t/{tenant_slug}/admin/users/{user_id}/unlock` (also cleared automatically on successful password reset).
- **Distributed Sliding-Window HTTP Rate Limiting (`ValkeyRateLimitStore`):** Implements `RateLimitStore` using an atomic two-bucket Lua sliding-window script for both standalone Valkey and Valkey Cluster. Both window keys share the sanitized hash tag `rciam:http_rl:{<tenant>:<bucket>:<key>}:<win>` (preventing `CROSSSLOT` errors in cluster mode), and route buckets strip `/t/{slug}` prefixes and collapse UUID path segments to `:id`. Transient Valkey errors log a warning and fall back to the bounded local `InMemoryRateLimitStore`. Configured via `[rate_limit]` (`RCIAM_RATE_LIMIT__*`), falling back to `federation_state.valkey_url`.
- **HIBP k-Anonymity Breached-Password Screening (`HibpKAnonymityChecker`):** Screens candidate passwords on self-registration (before `find_by_email` to preserve anti-enumeration), password change, and password reset (before consuming the reset token). Sends only the 5-character uppercase SHA-1 hex prefix with `Add-Padding: true` via `SsrfHttpClient`, ignores zero-count padding entries, caches prefix responses in memory, logs only the prefix on errors, supports `block` vs `warn` modes and `fail_open` vs fail-closed behavior via `TenantSettings.breached_password_policy`, and emits `Password.BreachDetected` audit events.

---

## 9. Key Files Reference

See also [threat-model.md](threat-model.md) for the formal threat model, prioritized abuse paths, and external penetration test scope.

- `crates/domain/src/models/security.rs` — `SecurityPolicy`, `TenantIsolation`, `PrincipalClaims`, `RequestContext`, `TENANT_ADMIN_POLICY`, `GLOBAL_ADMIN_POLICY`
- `crates/application/src/admin.rs` — `AdminService::authorize_with_dpop` and downstream `RequestContext` usage (`list_clients`, `upsert_client`)
- `crates/adapters-inbound/src/security.rs` — `SecuritySpec`, `TenantAdmin`, `GlobalAdmin`, `Authorized<S>`, `require_security_policy`
- `crates/adapters-inbound/src/correlation.rs` — `correlation_middleware` for request/trace/flow correlation
- `crates/adapters-inbound/src/handlers/admin.rs` — Admin handlers using `Authorized<TenantAdmin>` and `Authorized<GlobalAdmin>`

### Lockout Response Hardening and Operational Notes (PR #43 review follow-up)

- **No lockout oracle:** A locked account returns the *same* `access_denied` error as a wrong password (`invalid email or password` / `invalid username/email or password`) and still performs a password-hash verification so response timing is comparable. The `account_locked` reason is recorded only in the audit log (`Login.Failure`, `reason_code = "account_locked"`) and in `rciam_account_lockouts_total{outcome="blocked_while_locked"}`. Admins see lock state via `UserSummaryDto` and `POST .../unlock`.
- **Denial-of-service tradeoff:** Any per-account lockout lets an attacker who knows a username keep that account locked. Mitigations: per-IP/path rate limiting (runs before lockout), capped exponential backoff (`max_lockout_secs`), admin unlock, and alerting on `rciam_account_lockouts_total{outcome="locked"}`. Operators with high-value accounts should prefer MFA/passkeys and keep `max_lockout_secs` modest.
- **Rate-limit scope hardening:** The tenant scope taken from `/t/{slug}/...` is used only if it is a syntactically valid slug; otherwise the shared `default` scope applies. Buckets are capped at 6 segments of 32 chars. Audit slug-to-tenant resolution rejects invalid slugs without a DB query and caches hits (5 min) and misses (60 s) in a bounded map.
- **Valkey outage semantics:** When the distributed store errors, each node falls back to a bounded in-memory limiter, so limits become *per-node* (effectively `N x` the configured rate across `N` replicas) and the oldest keys are evicted at capacity. The fallback warning is logged at most once every 30 s; alert on `rciam_rate_limit_decisions_total{outcome="fallback"}`.
- **Extra outbound trust roots:** Additional root CAs for SSRF-guarded outbound HTTP (federation, HIBP, webhooks) are loaded only from `RCIAM_HTTP_EXTRA_CA_FILE` (PEM bundle; intended for private PKI and the conformance harness). The generic `SSL_CERT_FILE` is not honored. An unreadable/empty/invalid bundle aborts startup.
- **Event webhook hardening ([webhooks.md](webhooks.md)):** Signing secrets are encrypted at rest with `SecretCipher` (`webhook_subscriptions.signing_secret_enc`, AAD-bound) and returned only once on creation or explicit rotation; outbound deliveries enforce `SsrfHttpClient` IP pinning and redirect rejection, sign `"{timestamp}.{raw_body}"` with HMAC-SHA256 (`X-rCIAM-Signature-256`), and never store or return remote HTTP error response bodies.
