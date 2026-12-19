# rCIAM

**rCIAM is an opinionated, open-source, multi-tenant Customer Identity and Access Management (CIAM) service written in Rust.** It is an API-first OAuth 2.0 Authorization Server and OpenID Connect Provider, with local identity, upstream federation, and a decoupled management console.

The project is under active development and is also a learning project. Its documented milestones cover the main protocol and platform building blocks, but rCIAM has not yet had the independent security review, operational hardening, or production validation expected of a production identity provider. Do not use it to protect production accounts or data without a thorough review and your own security testing.

## What it does

- **OAuth 2.0 and OpenID Connect:** Authorization Code with PKCE, Pushed Authorization Requests (PAR, RFC 9126), Client Credentials, Device Authorization, Token Exchange (with agentic On-Behalf-Of policies; see [docs/agentic-flows.md](docs/agentic-flows.md)), JWT Bearer and SAML 2.0 Bearer assertion grants; OIDC ID tokens, UserInfo, discovery, token introspection (RFC 7662), and token revocation.
- **Client authentication and registration:** Public and confidential clients, client secret and `private_key_jwt` authentication, Dynamic Client Registration (RFC 7591), and OAuth Client ID Metadata Documents (CIMD).
- **Token binding & resource scoping:** Demonstrating Proof-of-Possession (DPoP, RFC 9449) and Resource Indicators (RFC 8707).
- **Tenant-scoped identity:** Tenant-specific issuer URLs, clients, users, sessions, signing/encryption keys, and JWKS. Tenant selection supports path-based routing (`/t/{tenant_slug}/...`) and host-based routing.
- **Local sign-in, registration & flows:** Password-based login, self-service registration with email verification and CAPTCHA, server-side session management, password self-service, TOTP and email OTP MFA, WebAuthn passkeys, and a customizable **Authentication Flow Engine**.
- **Federation:** Upstream OIDC and SAML 2.0 identity providers, just-in-time user provisioning, attribute mapping, and federated logout (OIDC back-channel/front-channel logout and SAML SLO).
- **Token customization & contracts:** Global and tenant-scoped **Token Contracts** with single-level inheritance (`extends`), fast native `path`/`static` claim mapping, and save-time type-checked **CEL** expressions evaluated from a cached AST across all grant types—plus optional JavaScript (`rquickjs`) and REST lifecycle hooks.
- **Key and token lifecycle:** Per-tenant classical (`RS256`, `ES256`, `EdDSA`) and post-quantum (NIST FIPS 204 `ML-DSA` signing, NIST FIPS 203 `ML-KEM` JWE encryption) keys and JWKS, zero-downtime key rotation, refresh-token rotation, and refresh-token replay detection.
- **Management API and UI:** Bearer-protected REST management endpoints and a separate SPA. The development BFF uses OIDC Authorization Code with PKCE and keeps OAuth tokens server-side.
- **Horizontal scaling foundations:** PostgreSQL-backed persistence, database notifications for cache invalidation, and a PostgreSQL-backed background job worker.

Protocol behavior and endpoint details are available from the server's OpenAPI document at `/openapi.json`. OAuth and OIDC discovery documents and JWKS are published per tenant.

## Architecture and design

rCIAM uses a Cargo workspace organized around **Hexagonal Architecture (Ports & Adapters)**. Domain and application logic depend on port traits rather than HTTP, database, or cryptography implementations. Adapters connect those ports to frameworks and infrastructure.

```text
                  OAuth/OIDC clients, browsers, upstream IdPs
                                     |
                       +-------------v-------------+
                       | Inbound adapter           |
                       | Axum routes, HTTP DTOs,   |
                       | tenant context, OpenAPI   |
                       +-------------+-------------+
                                     |
                       +-------------v-------------+
                       | Application                |
                       | Auth flows, grant handlers,|
                       | federation, management     |
                       +-------------+-------------+
                                     |
                       +-------------v-------------+
                       | Domain                     |
                       | Identity models, value     |
                       | types, errors, port traits |
                       +-------------+-------------+
                                     |
             +-----------------------+-----------------------+
             |                                               |
   +---------v----------+                         +----------v----------+
   | Outbound adapters  |                         | Server application |
   | PostgreSQL, crypto,|                         | Config, wiring,    |
   | CIMD, federation   |                         | migrations, workers|
   +--------------------+                         +--------------------+
             |
       PostgreSQL
```

The server is built with Axum and Tokio. The workspace separates:

- `crates/domain` — domain models, validated value types, errors, and ports.
- `crates/application` — use cases and authentication, grant, federation, and management orchestration.
- `crates/adapters-inbound` — HTTP routes and handlers, request/response types, and OpenAPI generation.
- `crates/adapters-outbound` — PostgreSQL repositories, cryptographic operations, CIMD resolution, and federation clients.
- `apps/server` — executable, configuration loading, dependency wiring, migrations, and background workers.
- `apps/bff` — optional Backend-for-Frontend for the management SPA.

API contracts are exposed as OpenAPI JSON and OAuth/OIDC discovery metadata. The system uses PostgreSQL as its shared persistence and coordination layer; tenant-scoped data and keys are resolved through the tenant context rather than shared across tenants.

### Token Contracts & Attribute Mapping

Token claim generation follows a two-stage pipeline so that local users, federated OIDC/SAML users, and M2M `client_credentials` flows share a single contract model:

1. **Identity Normalization → `AuthContext`:** Local user records (`user.*`, `groups`), federated IdP `attribute_mapping` + `upstream_claims`, `tenant.*`, `client.*`, and `request.*` are normalized into a unified `AuthContext`.
2. **Contract Resolution & Evaluation:**
   - **Scope & Inheritance:** Contracts can be **global** (`global:<slug>`, `tenant_id IS NULL`) or **tenant-scoped** (`tenant:<slug>`). A tenant contract may inherit from a global contract (`extends: "global:default-access-token"`) and override or add claims.
   - **Client Binding:** Clients select a contract via `client.token_contract`, falling back to `tenant.settings.default_token_contract`, then `global:default-access-token` (or `global:m2m-service` for client-only grants).
   - **Native Fast-Path & Pre-Compiled CEL:** Each rule targets `access_token`, `id_token`, or `both`, with optional `required_scope` gating and `required` enforcement. `path` and `static` rules resolve directly without a scripting VM; `cel` rules are parsed and statically type-checked against `AuthContext` at save time, cached in memory (invalidated via `pg_notify`), and evaluated from the compiled AST. Reserved OAuth/OIDC claims (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `azp`, `cnf`, `act`) cannot be overridden.
   - **Admin UI & Dry-Run Testing:** The Admin Console (`Customization → Token Contracts`) includes an **Attribute Mapping Assistant** that discovers attributes from the local user store (`user.attributes.*`), federated IdPs (`attribute_mapping` & `upstream_claims.*`), tenant, client, and request metadata, plus a dry-run tester (`POST /admin/contracts/{slug}/test`).

### Granular Audit Events & SIEM Integration

All meaningful identity, authentication, MFA, session, token, client, federation, and administrative interactions emit strongly typed, PII-free audit events asynchronously (`AsyncAuditPublisher` over a bounded `mpsc` channel) without blocking request handlers:

- **Correlation & Ordering:** `correlation_middleware` propagates `x-request-id`, W3C `traceparent` `trace_id`, `flow_id`, `session_id`, and `client_id` via `tokio::task_local!`, and events carry monotonic `sequence` numbers.
- **Transport Abstraction:** `AuditTransportPublisher` and `AuditTransportConsumer` decouple event delivery from storage/brokers (`InMemoryAuditTransport` for tests, `ValkeyStreamsTransport` as the default durable provider).
- **Built-in & External Consumers:** `StructuredAuditLogConsumer` logs ordered events to the `rciam::audit` tracing target, while external SIEM integrations can attach independent Valkey consumer groups. See [docs/audit-events.md](docs/audit-events.md) and [examples/audit-consumers/](examples/audit-consumers/) for details and runnable consumer examples.

## Technology

- Rust 2024 edition (minimum Rust 1.88)
- Tokio, Axum, Tower
- PostgreSQL with SQLx migrations and connection pooling
- Valkey Streams (`redis` client) for durable, ordered audit event streaming
- Serde and Figment for serialization and layered configuration
- `utoipa` for OpenAPI 3.1
- RustCrypto (`ed25519-dalek`, `p256`, `rsa`, `ml-dsa`, `ml-kem`, `aes-gcm`, `argon2`, `sha2`, `hmac`, `hkdf`) for classical and post-quantum cryptography and password hashing
- `minijinja`, `totp-rs`, `webauthn-rs`, and `lettre` for server-rendered auth/registration UI, MFA, passkeys, and SMTP email
- `rquickjs` for optional embedded JavaScript hooks
- `tracing` for structured diagnostics

## Run locally

### Docker Compose

The quickest way to try the server and management console is:

```sh
docker compose up --build
```

Then open:

- Management console: <http://localhost:3000>
- Server health: <http://localhost:8080/healthz>
- OpenAPI document: <http://localhost:8080/openapi.json>
- Tenant OIDC discovery: <http://localhost:8080/t/dev/.well-known/openid-configuration>
- Mailpit (local email inbox): <http://localhost:8025>

Docker Compose starts PostgreSQL, Valkey (for durable audit event streams), Mailpit, `rciam-server` (seeded from `/app/config/bootstrap.d/01-admin-bootstrap.yaml`, mounted from `config/admin-bootstrap.yaml`), and `rciam-bff`. The development bootstrap data and Compose credentials are **for local development only** (and are excluded from the container image itself). Never expose this stack publicly or reuse these credentials. To remove the local volumes and their data:

```sh
docker compose down -v
```

### Run the server with local PostgreSQL

Prerequisites: Rust 1.88 or later, Cargo, and PostgreSQL 15 or later.

Start a local PostgreSQL instance if needed:

```sh
docker run --name rciam-pg \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=rciam \
  -p 5432:5432 \
  -d postgres:16-alpine
```

The server loads settings in this order, with later sources taking precedence:

1. `config/default.toml`
2. `config/local.toml` (optional local overrides)
3. Environment variables prefixed with `RCIAM_`; use `__` for nested fields.

For example:

```sh
export RCIAM_SERVER__BIND_ADDR=0.0.0.0:8080
export RCIAM_DATABASE__URL=postgres://postgres:postgres@localhost:5432/rciam
export RCIAM_BOOTSTRAP__DIR=config/bootstrap.d
cargo run --bin rciam-server
```

At startup the server applies SQLx migrations. If `bootstrap.enabled` is `true` (default) and the configured `bootstrap.dir` directory exists, it loads all non-hidden `.yaml`/`.yml` files in that directory in strict lexicographic order by file name (e.g. `01-XYz.yaml` before `02-ABC.yaml`, similar to systemd drop-in directories) and applies them sequentially to seed:

- `tenants` (including optional `settings`: token TTLs, `allowed_grants`, `supported_scopes`, `cimd`, `hooks`, `external_apis`)
- `groups`
- `clients` and/or `applications` (with `kind`, `auth_method`, `secret`, `jwks`/`jwks_uri`, `redirect_uris`, `allowed_grants`, `allowed_scopes`)
- `users` (including `password`, `attributes`, and `groups` membership)
- `identity_providers` (OIDC and SAML 2.0)

By default (`overwrite: false`), existing records are preserved on restart and only missing entities are created. Set `overwrite: true` in a YAML manifest to update matching records on startup, or set `RCIAM_BOOTSTRAP__ENABLED=false` to disable seeding. See [config/bootstrap.example.yaml](config/bootstrap.example.yaml) for a full template. The supplied `config/admin-bootstrap.yaml` contains development credentials; use a separate, securely managed bootstrap directory—or disable bootstrap—for non-development environments.

Example requests:

```sh
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
curl http://127.0.0.1:8080/t/dev/.well-known/openid-configuration
curl http://127.0.0.1:8080/t/dev/.well-known/jwks.json

curl -X POST http://127.0.0.1:8080/t/dev/oauth/token \
  -u 'dev-confidential:dev-secret' \
  -d 'grant_type=client_credentials&scope=read:users'
```

## Deployment models

Choose a deployment model based on the environment. The included Compose setup is for local development and evaluation, not a production deployment.

### 1. Local development

Run PostgreSQL, `rciam-server`, and the optional management BFF together with Docker Compose. Compose uses a development bootstrap manifest, default credentials, and local HTTP URLs. Keep it bound to a trusted development environment.

### 2. Single server with managed PostgreSQL

Run the `rciam-server` binary or its container as one service and connect it to a separately managed PostgreSQL database. Supply configuration through environment variables or a mounted configuration file. Terminate TLS at a trusted reverse proxy or load balancer, configure the public issuer URLs consistently, and store database credentials and other secrets in a secret manager—not in the image or source tree.

The management BFF is optional if the management API is used directly. If deploying the SPA, serve it through the BFF or another appropriately secured frontend integration.

### 3. Horizontally scaled server

Run multiple `rciam-server` replicas behind a load balancer and use the same PostgreSQL service and configuration for every replica. PostgreSQL provides shared persistence, notification-based cache invalidation, and job coordination. Configure health checks with `/healthz` and `/readyz`; use a durable, backed-up database and consistent external issuer URLs.

This describes the intended server topology, not a certified production deployment. In particular, validate database sizing and availability, proxy and cookie settings, key backup and rotation, rate limits, monitoring, and failure recovery before operating multiple replicas. The current BFF keeps sessions in process memory, so do not horizontally scale BFF instances without adding a shared session store or suitable session affinity.

Kubernetes is one way to run the containerized server using a `Deployment`, `Service`, and ingress controller. Inject non-sensitive settings through a `ConfigMap` and credentials through Kubernetes `Secrets` or an external secret manager. The repository does not currently provide a maintained Helm chart or production-ready Kubernetes manifests.

## Development

Run the workspace checks from the repository root:

```sh
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin rciam-server -- --print-openapi > /tmp/openapi.json
```

The SQLx queries use runtime checking, so these checks do not require a live PostgreSQL server. Integration and manual flow testing may require PostgreSQL and the local stack (`tests/functional/run.sh`).

### CI/CD (GitHub Actions)

The repository defines four workflows under `.github/workflows/`:

- **`ci.yml`:** Pull request and `main` verification (`rustfmt`, `clippy`, `hadolint`, `actionlint`, `shellcheck`, MSRV `1.88` check, unit/integration/doctests + PostgreSQL/Valkey service tests, `cargo-deny` + Dependency Review, Docker Buildx + Trivy vulnerability scans, Playwright functional E2E suites, and a single `ci-gate` required status check).
- **`conformance.yml`:** Weekly, manual (`workflow_dispatch`), and `run-conformance` PR-label runs of the OpenID Foundation conformance plans in `tests/conformance/`.
- **`security.yml`:** CodeQL static analysis (`rust` and `javascript-typescript`) plus twice-weekly `cargo-audit`, `cargo-deny`, and Trivy misconfiguration/secret scans.
- **`release.yml`:** Semantic version tag (`v*.*.*`) pipeline that natively builds `linux/amd64` and `linux/arm64` images (`ghcr.io/<owner>/rciam-{server,bff,ui}`), signs multi-arch OCI manifests keylessly with Sigstore Cosign, publishes SLSA build provenance & SBOMs, and attaches Linux binary tarballs, `openapi.json`, and `SHA256SUMS` to a GitHub Release.

The standalone UI image runs as a non-root user and listens on container port `8080`; map your desired host port to `8080`.

The RustSec workflow temporarily excludes the unmaintained `chrono` and `unsafe-libyaml` advisories pending dependency migration. It also excludes advisories for RSA 0.9 and SQLite in unused SQLx backends; a dependency-graph check fails if either becomes active. Local `cargo audit` reports these advisories without exceptions.

For the architectural and milestone plan, see [PROGRESS.md](PROGRESS.md). Contributions should preserve tenant isolation, follow the domain/application/adapter boundaries, and include focused tests for behavior changes.

## Project status and security

rCIAM is an experimental project under active development. Feature implementation does not imply protocol certification or production readiness. Authentication and authorization software requires careful threat modeling and ongoing maintenance. Before any real deployment, review the implementation and dependencies, run protocol and security tests, configure TLS and secure secrets, and establish monitoring, backup, incident response, and patching processes.

Please do not publish exploit details in public issues. Use GitHub's private vulnerability reporting feature if it is enabled for this repository.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).
