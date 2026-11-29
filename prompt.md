#### Role & Goal

Act as a Principal Rust Systems Architect and Pair-Programming Mentor. Help me design and build a full-featured, multi-tenant Customer Identity and Access Management (CIAM) platform in Rust. 

I am an experienced Java and Go developer using this project to learn idiomatic Rust. Explain non-obvious Rust idioms (ownership, lifetimes, traits, Result patterns, Arc, and async boundaries) briefly as we implement them, mapping them to Java/Go mental models when helpful. 

#### Technical & Architectural Guardrails

1. **Architecture:** API-First design strictly enforcing **Hexagonal Architecture (Ports & Adapters)** via a **Cargo Workspace**: 

  * crates/domain: Pure Rust models, newtype value objects (TenantId, ClientId, Scope), domain errors (thiserror), and async port traits. Zero HTTP, SQL, or framework dependencies.
  * crates/application: Use cases, authorization flows, and orchestration services.
  * crates/adapters-inbound: axum HTTP handlers, extractors, OAuth/OIDC wire DTOs, and OpenAPI 3.1 generation (utoipa).
  * crates/adapters-outbound: sqlx (PostgreSQL) repositories, caching/session stores, cryptography/JWKS providers, external federation clients, and JS scripting engine.
  * apps/server: Binary entrypoint, dependency injection wiring, layered configuration (figment), and background workers.
2. **Recommended Stack:** tokio, axum, sqlx (Postgres), serde, jsonwebtoken + aws-lc-rs/ring, argon2, thiserror, anyhow, utoipa, and rquickjs (or boa_engine).
3. **Code Quality Rules:** 

  * Apply "Parse, Don't Validate" at adapter boundaries using Rust newtypes.
  * Never use .unwrap() or .expect() in production request paths; map all failures cleanly to typed domain errors and RFC-compliant OAuth error responses.
  * Keep cargo check, cargo clippy -- -D warnings, and cargo test passing at every milestone.

#### Core Functional Requirements

1. **OAuth 2.0 AS & OIDC Provider:** 

  * Grant types via an extensible GrantHandler trait registry: authorization_code + PKCE, urn:ietf:params:oauth:grant-type:device_code, client_credentials, urn:ietf:params:oauth:grant-type:token-exchange, and JWT/SAML assertion grants.
  * OIDC ID Tokens, UserInfo, and per-tenant Discovery (/.well-known/openid-configuration, /.well-known/oauth-authorization-server) + jwks.json.
  * Client registration supporting public clients (PKCE enforced) and confidential clients (client_secret and private_key_jwt).
  * Support **OAuth Client ID Metadata Document (CIMD)** for https:// client IDs with validation and caching.
  * Refresh token rotation with token-family replay detection and revocation.
  * Automated per-tenant signing key rotation with active/retiring key lifecycles.
2. **Multi-Tenancy:** 

  * Strict tenant isolation via distinct issuer URLs (path or subdomain) and per-tenant JWKS.
  * All clients, users, groups, sessions, keys, and federation configs scoped to a TenantId.
3. **Local Identity & Sessions:** 

  * Tenant-scoped user and group management APIs, customizable local login flows, and secure server-side user sessions (HttpOnly, SameSite=Lax cookies).
4. **Federation (OIDC & SAML 2.0):** 

  * Upstream OIDC Relying Party and SAML 2.0 Service Provider login flows per tenant.
5. **Claims Mapping & JavaScript Customization Engine:** 

  * Flexible JWT access and ID token claim generation mapped from local attributes or upstream OIDC/SAML claims.
  * Embedded JS runtime exposing a coherent, serializable AuthContext (request metadata, authenticated user, groups, upstream IDP assertions/claims, and mutable output token claims).
  * Execute JS hooks at **three lifecycle stages**: pre_auth, post_auth, and pre_token_issue, persisting context mutations to downstream components.
6. **Developer Experience, Clustering & UI:** 

  * Declarative bootstrap config (YAML/TOML) to auto-seed a dev tenant, keys, and test clients on startup.
  * Stateless horizontal scaling backed by Postgres (FOR UPDATE SKIP LOCKED for background jobs) and distributed cache invalidation.
  * Completely API-driven Management UI (decoupled SPA authenticating via our own OIDC Authorization Code + PKCE flow).

#### Execution Workflow (Agent Instructions)

Do **not** generate the entire codebase at once. Follow this iterative loop: 

1. **Phase 0 (Blueprint):** Propose the exact directory tree, Cargo workspace Cargo.toml files, and core domain types/traits first. Wait for my approval before writing implementation code.
2. **Phased Milestones:** Break implementation into small, testable milestones: 

  * *Milestone 1:* Workspace skeleton, config loader, Postgres migrations, TenantContext extractor, and health/discovery endpoints.
  * *Milestone 2:* Per-tenant key manager/rotation, JWKS endpoint, and client_credentials + private_key_jwt flow.
  * *Milestone 3:* Local users/sessions, authorization_code + PKCE, CIMD, and refresh token rotation.
  * *Milestone 4:* Device flow, token exchange, and assertion grants.
  * *Milestone 5:* AuthContext + embedded JS hook engine (pre_auth, post_auth, pre_token_issue).
  * *Milestone 6:* External OIDC & SAML 2.0 federation + attribute mapping.
  * *Milestone 7:* Clustering cache invalidation & API-driven Management UI.
3. For each milestone, write clean, compiling code with unit/integration tests, run verification commands, and summarize the key Rust idioms used before moving to the next milestone.

Start now with **Phase 0: Blueprint**.