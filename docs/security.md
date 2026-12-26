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
- **Request Correlation & PII-Free Audit Trail:** `correlation_middleware` (`crates/adapters-inbound/src/correlation.rs`) propagates `x-request-id`, W3C `traceparent`, `flow_id`, `session_id`, and `client_id` via `tokio::task_local!`, while `AsyncAuditPublisher` streams strongly typed, HMAC-pseudonymized audit events to Valkey Streams and structured logs (see [audit-events.md](audit-events.md)).

---

## 7. Key Files Reference

- `crates/domain/src/models/security.rs` — `SecurityPolicy`, `TenantIsolation`, `PrincipalClaims`, `RequestContext`, `TENANT_ADMIN_POLICY`, `GLOBAL_ADMIN_POLICY`
- `crates/application/src/admin.rs` — `AdminService::authorize_with_dpop` and downstream `RequestContext` usage (`list_clients`, `upsert_client`)
- `crates/adapters-inbound/src/security.rs` — `SecuritySpec`, `TenantAdmin`, `GlobalAdmin`, `Authorized<S>`, `require_security_policy`
- `crates/adapters-inbound/src/correlation.rs` — `correlation_middleware` for request/trace/flow correlation
- `crates/adapters-inbound/src/handlers/admin.rs` — Admin handlers using `Authorized<TenantAdmin>` and `Authorized<GlobalAdmin>`
