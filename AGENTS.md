# AGENTS.md: Contributing to rCIAM

This document provides guidance for agents (AI or human contributors) working on the **rCIAM** project — a comprehensive, open-source CIAM (Customer Identity and Access Management) solution written in Rust.

## Project Overview

rCIAM is an enterprise-grade identity and access management platform that serves as:
- **OAuth 2.0 Authorization Server** with support for multiple grant types (Code + PKCE, Device Flow, Client Credentials, Token Exchange)
- **OpenID Connect (OIDC) Provider** for federated identity
- **SAML & OIDC Federation** for external IDP integration
- **Multi-tenant system** with isolated issuers and JWKS per tenant
- **Flexible token customization** via JavaScript engines
- **Session management** with comprehensive user/group management
- **Admin UI & Backend-for-Frontend** (`ui/`, `apps/bff`) for browser-based administration over the core REST API
- **MCP Server** (`apps/mcp`) exposing Model Context Protocol tools and resources over the core REST API
- **CLI** (`apps/cli`, binary `rciam`) providing a `gh`-style, agent-friendly command-line interface over the core REST API
- **Horizontally scalable** architecture for clustering

**Key Design Principles:**
- **API as Source of Truth**: The core application API (`crates/adapters-inbound`, served by `apps/server`) is always the single source of truth; the Admin UI application (`ui/` + `apps/bff`) and MCP server (`apps/mcp`) are downstream API consumers that must be updated whenever the core API changes
- API-First design with Hexagonal Architecture
- Developer experience focus
- Configuration-driven customization
- Production-grade security and observability

---

## Repository Structure

### Current Layout (follows Cargo workspace conventions)

```
rCIAM/
├── Cargo.toml                 # Workspace root
├── Cargo.lock                 # Locked dependencies
├── Makefile                   # Common build, test, OpenAPI, and Docker tasks
├── AGENTS.md                  # This file
├── README.md                  # Project overview and quick start
├── PROGRESS.md                # Implementation roadmap and milestone log
├── crates/                    # Core workspace member crates
│   ├── domain/                # Pure domain models, value objects, errors, and port traits
│   ├── application/           # Use cases, grant handlers, auth flows, admin/federation/token services
│   ├── adapters-inbound/      # Axum HTTP handlers, wire DTOs, extractors, router, utoipa OpenAPI 3.1 (core API)
│   ├── adapters-outbound/     # PostgreSQL/SQLx repositories, crypto/JWKS, federation, MFA, scripting, audit, webhooks
│   └── client/                # Shared HTTP API client & path validators for downstream Rust consumers
├── apps/                      # Runnable binaries
│   ├── server/                # rciam-server: binary entrypoint, DI wiring, config, background workers
│   ├── bff/                   # rciam-bff: OIDC Backend-for-Frontend for the Admin UI
│   ├── mcp/                   # rciam-mcp: standalone Model Context Protocol server
│   └── cli/                   # rciam: agent-friendly CLI over the core REST API
├── ui/                        # Admin Console SPA (index.html, app.js, styles.css)
├── migrations/                # SQL schema migrations
├── config/                    # Layered config and bootstrap manifests
├── docs/                      # Architecture, protocol, and user documentation
│   ├── oauth.md               # OAuth 2.0 and OIDC implementation guide
│   ├── security.md            # Architecture and security notes
│   ├── agentic-flows.md       # Agentic authorization flows
│   ├── token-contracts.md     # Token contracts and claim fulfillment
│   ├── audit-events.md        # Audit event design
│   ├── mcp.md                 # MCP server usage, tools, and safety exclusions
│   └── user-guide/            # Admin Console user guide
├── tests/                     # Test suites
│   ├── functional/            # Docker-based functional E2E tests (including Admin UI suite)
│   ├── conformance/           # OpenID Foundation conformance tests
│   └── performance/           # Load tests
├── examples/                  # Example consumers and configurations
└── .github/
    └── workflows/             # CI/CD pipelines
```

---

## Development Guidelines

### Core Principles

#### 1. **Hexagonal Architecture**
- **Domain Layer** (`crates/domain`): Pure business logic, value objects, errors, and port traits, independent of frameworks
- **Application Layer** (`crates/application`): Use cases, grant handlers, authorization flows, and orchestration services
- **Inbound Adapter Layer** (`crates/adapters-inbound`): Axum HTTP handlers, wire DTOs, extractors, router, and OpenAPI 3.1 generation (`utoipa`)
- **Outbound Adapter Layer** (`crates/adapters-outbound`): External dependencies (PostgreSQL/SQLx, crypto/JWKS, federation, MFA, scripting, audit, webhooks)
- **Composition Root** (`apps/server`): Binary entrypoint (`rciam-server`), dependency injection wiring, configuration, and background workers
- **Downstream Consumer Apps** (`apps/bff` + `ui/`, and `apps/mcp`): Sit outside the core server and communicate exclusively through the core application HTTP API
- **Port/Adapter Pattern**: Use traits to define boundaries between layers

**Example:**
```rust
// Domain layer: pure business logic
pub trait TenantRepository {
    fn get_by_id(&self, id: TenantId) -> Result<Tenant>;
    fn create(&self, tenant: Tenant) -> Result<TenantId>;
}

// Infrastructure layer: concrete implementation
pub struct PostgresTenantRepository { /* ... */ }
impl TenantRepository for PostgresTenantRepository { /* ... */ }

// Application layer: use the port (trait)
pub struct GetTenantUseCase<R: TenantRepository> {
    repo: R,
}
```

#### 2. **API-First Design & Source of Truth**
- **Core API is Always the Source of Truth**: `crates/adapters-inbound` (handlers, wire DTOs, router, and the `utoipa` OpenAPI 3.1 specification served by `apps/server`) is the authoritative contract for endpoints, request/response schemas, validation rules, authorization scopes, pagination, and error semantics. Neither the Admin UI (`ui/` + `apps/bff`) nor the MCP server (`apps/mcp`) may invent divergent business logic or drift from the core API contract.
- **Mandatory Downstream Sync Policy**: Whenever a change is made to the core application API (adding, modifying, deprecating, or removing routes, parameters, request/response fields, validation, pagination, or status/error semantics), the same change **must** update all affected downstream consumers:
  1. **Core API & OpenAPI (`crates/adapters-inbound/`)**: Update handlers, DTOs, routes, and `utoipa` annotations (`#[utoipa::path]`, `ToSchema`, `ApiDoc`); verify OpenAPI output via `cargo run --bin rciam-server -- --print-openapi`.
  2. **Admin UI Application (`ui/` and `apps/bff/`)**: Update `ui/index.html`, `ui/app.js`, and `ui/styles.css` (plus `apps/bff/src/main.rs` if proxy routes, OAuth scopes, headers, or session behavior change) so forms, views, requests, response rendering, and validation match the core API. Update relevant UI tests (`tests/functional/suites/02-admin-ui.test.mjs`) and `docs/user-guide/` when console workflows change.
  3. **MCP Server (`apps/mcp/`, `crates/client/`, and `docs/mcp.md`)**: Update `crates/client/src/lib.rs`, `apps/mcp/src/server.rs` (tools, resources, JSON input schemas, path/input validators, tool descriptions, and tests), and `docs/mcp.md` to match the core API:
     - Add/update read-only & diagnostic tools (always enabled) for read/discovery APIs.
     - Add/update curated write tools (gated behind `--allow-writes` / `MCP_ALLOW_WRITES=true`) for safe management APIs.
     - High-risk operations intentionally excluded from `rciam-mcp` (e.g., manual client secret rotation returning plaintext secrets, signing key rotation/deactivation, JS hook deployment, raw config import/export, bulk destructive deletes) must be explicitly evaluated and documented in `docs/mcp.md` rather than silently omitted.
  4. **CLI (`apps/cli/` and `docs/cli.md`)**: Update resource subcommands in `apps/cli/src/` when routes, path parameters, or query parameters change (while `rciam api` and `rciam schema` automatically track the live OpenAPI 3.1 spec).
  5. **Definition of Done**: A core application API change is incomplete until the Admin UI application, MCP server, and CLI have been reviewed and updated (or an explicit reason is documented when an endpoint is strictly non-admin/protocol-only or intentionally excluded by `rciam-mcp` safety policy).
- Define OpenAPI/JSON Schema specifications alongside implementation using `utoipa`
- Document error responses explicitly
- Maintain backward compatibility; version breaking changes

#### 3. **Error Handling**
- Use Rust's `Result` type extensively; avoid panics in production code
- Define domain-specific error types with `thiserror` or `anyhow`
- Map domain errors to HTTP status codes consistently
- Include correlation IDs in error responses for tracing

**Example:**
```rust
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("Invalid client credentials")]
    InvalidCredentials,
    
    #[error("Tenant not found: {id}")]
    TenantNotFound { id: String },
    
    #[error("Internal error: {0}")]
    Internal(String),
}

impl Into<HttpResponse> for AuthError {
    fn into(self) -> HttpResponse {
        match self {
            Self::InvalidCredentials => HttpResponse::Unauthorized().json(ErrorResponse { /* ... */ }),
            // ...
        }
    }
}
```

#### 4. **Dependency Injection**
- Use constructor injection for testability
- Avoid global state and singletons
- Configure dependencies at application startup
- Use builder patterns for complex configurations

#### 5. **Testing Strategy**
- **Unit tests**: Test domain logic, repositories, and utilities in isolation
- **Integration tests**: Test interactions between layers (e.g., API → Domain → DB)
- **Property-based tests**: Use `proptest` for edge cases and invariants
- **E2E tests**: Test real OAuth flows end-to-end
- **Mock external services** in tests; use `mockall` for trait mocking

**Guidelines:**
- Keep test names descriptive and semantic (e.g., `should_return_access_token_when_code_is_valid`)
- Use separate test modules within files or dedicated `tests/` directory
- Aim for >80% coverage on domain and API layers; infrastructure may be lower
- Write tests before implementation (TDD) for critical features

#### 6. **Concurrency & Async/Await**
- Use `tokio` as the async runtime (industry standard)
- Avoid blocking operations; use `tokio::task::spawn_blocking` if needed
- Leverage `rayon` for CPU-bound parallelism
- Document any `unsafe` blocks with safety invariants
- Use channels (`tokio::sync::mpsc`) for inter-task communication

#### 7. **Configuration Management**
- Use `serde` + `serde_yaml` or `serde_json` for configuration files
- Support environment variable overrides for all settings
- Validate configuration at startup; fail fast
- Include comprehensive config documentation

**Example:**
```rust
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub security: SecurityConfig,
}

impl Config {
    pub fn from_file(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: Config = serde_yaml::from_str(&content)?;
        config.validate()?;
        Ok(config)
    }
}
```

---

### Code Style & Quality

#### Rust Idioms
- Use `Option<T>` and `Result<T, E>` instead of nullable references or exceptions
- Leverage the type system to encode invariants (e.g., `newtype` patterns for domain IDs)
- Use `impl Trait` to avoid unnecessary trait object allocations
- Prefer `references` over `clones` where possible (but don't micro-optimize prematurely)
- Use `match` over conditionals for type safety
- Leverage Rust's ownership system to prevent race conditions and resource leaks

**Example:**
```rust
// Strong typing prevents mixing tenant IDs
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TenantId(uuid::Uuid);

pub fn get_tenant(id: TenantId) -> Result<Tenant> { /* ... */ }

// Compile error if passed wrong ID type:
// let user_id = UserId(uuid::Uuid::new_v4());
// get_tenant(user_id); // ❌ type mismatch
```

#### Formatting & Linting
- Run `cargo fmt` before committing
- Run `cargo clippy` and address all suggestions (use `#[allow(...)]` only with justification)
- Enforce these in CI/CD pipelines

#### Documentation
- Write doc comments for public APIs using `///` and `//!`
- Include examples in doc comments where helpful
- Keep README and high-level docs up-to-date
- Document architectural decisions in `docs/adr/` (Architecture Decision Records)

**Example:**
```rust
/// Generates a JWT token for the given claims and tenant.
///
/// # Arguments
/// * `claims` - The token claims to encode
/// * `tenant_id` - The tenant issuing the token
///
/// # Returns
/// A compact JWT string ready for transmission
///
/// # Errors
/// Returns `TokenError::SigningFailed` if the signing key is unavailable
///
/// # Example
/// ```ignore
/// let token = generate_token(claims, tenant_id)?;
/// ```
pub fn generate_token(claims: Claims, tenant_id: TenantId) -> Result<String> {
    // ...
}
```

#### Performance Considerations
- Profile before optimizing; use `cargo flamegraph` or `perf`
- Document performance-critical sections
- Use connection pooling for database access
- Implement caching strategies for JWKS and discovery documents
- Monitor and log slow operations

---

## Working with Features

### Feature Flags
Use Cargo feature flags for optional functionality:

```toml
[features]
default = ["postgres"]
postgres = ["sqlx/postgres"]
mysql = ["sqlx/mysql"]
federation-oidc = ["openidconnect"]
federation-saml = ["samael"]
```

Enable features during development:
```bash
cargo build --features federation-oidc,federation-saml
cargo test --features postgres
```

---

## Security Practices

1. **Secrets Management**
   - Never commit secrets (use `.gitignore` for `.env` files)
   - Use environment variables or secure vaults (e.g., HashiCorp Vault)
   - Rotate signing keys periodically

2. **Input Validation**
   - Validate all user inputs at API boundaries
   - Use `serde` validators or dedicated validation libraries
   - Sanitize outputs to prevent injection attacks

3. **Cryptography**
   - Use established libraries (`openssl`, `ring`, `argon2`)
   - Avoid implementing crypto primitives
   - Use HTTPS in production; redirect HTTP to HTTPS
   - Implement rate limiting to prevent brute force attacks

4. **SQL Injection Prevention**
   - Use parameterized queries (e.g., `sqlx` prepared statements)
   - Never construct SQL strings manually

5. **Logging & Monitoring**
   - Log security-relevant events (login attempts, token refresh, etc.)
   - Sanitize logs to avoid leaking sensitive data
   - Use structured logging (`tracing`, `slog`) for aggregation

---

## Development Workflow

### Setting Up the Environment

```bash
# Clone the repository
git clone <repo-url>
cd rCIAM

# Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update

# Install useful tools
cargo install cargo-watch cargo-audit cargo-tarpaulin sqlx-cli

# Set up pre-commit hooks (optional)
# Install pre-commit: https://pre-commit.com/
# pre-commit install
```

### Building & Testing

```bash
# Check code (fast, doesn't build)
cargo check

# Format code
cargo fmt

# Lint with clippy
cargo clippy --all-targets --all-features

# Run tests
cargo test --all
cargo test --all --lib                 # Unit tests only
cargo test --all --test '*'            # Integration tests only

# Run with logging
RUST_LOG=debug cargo test -- --nocapture

# Build release binary
cargo build --release

# Run specific test
cargo test tenant::create_should -- --exact
```

### Local Development Server

Release builds produce Linux binaries (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) and multi-arch Linux containers (`linux/amd64`, `linux/arm64`). On macOS, Windows, and other non-Linux hosts, run rCIAM using Docker or Podman.

```bash
# Start full local stack (Postgres, Valkey, Mailpit, server, BFF/UI, MCP)
docker compose up --build
# Or with Podman:
podman compose up --build

# Or run individual workspace binaries (Linux)
cargo run --bin rciam-server
cargo run --bin rciam-bff
cargo run --bin rciam-mcp
cargo run --bin rciam -- --help

# Common Makefile shortcuts (override DOCKER=podman for container/compose targets)
make build     # Build rciam-server, rciam-bff, rciam-mcp, and rciam
make openapi   # Generate openapi.json from rciam-server
make ci        # Run fmt-check, clippy, test, and test-doc
```

### Git Workflow

1. **Create a feature branch**
   ```bash
   git checkout -b feature/oauth-device-flow
   ```

2. **Commit often with clear messages**
   ```bash
   git commit -m "feat: implement device authorization endpoint
   
   - Add /device_authorization endpoint
   - Implement device flow polling
   - Add tests for valid and invalid scenarios"
   ```

3. **Push and create a Pull Request**
   - Ensure all checks pass (CI/CD)
   - Request review from domain experts
   - Address feedback and re-request review

4. **Merge and clean up**
   ```bash
   git checkout main
   git pull
   git branch -d feature/oauth-device-flow
   ```

---

## AI Agent Guidelines

When acting as an agent on this project:

### Before Implementation
1. **Understand the existing architecture** — read relevant docs and source files
2. **Identify the right layer** — domain, application, inbound/outbound adapter, or downstream consumer app?
3. **Consider hexagonal boundaries** — keep layers loosely coupled
4. **Check for existing patterns** — follow established conventions
5. **Review domain logic** — ensure correctness against OIDC/OAuth specs
6. **Identify downstream API impact** — before changing any core API endpoint or DTO, identify what must change in the Admin UI (`ui/`, `apps/bff`), MCP server (`apps/mcp`, `docs/mcp.md`), and CLI (`apps/cli`, `docs/cli.md`)

### During Implementation
1. **Write tests first** (or alongside code) for critical features
2. **Core API first, then consumers** — implement and finalize changes in `crates/adapters-inbound` (the source of truth) first, then update the Admin UI (`ui/`, `apps/bff`), MCP server (`apps/mcp`, `docs/mcp.md`), and CLI (`apps/cli`, `docs/cli.md`) to match the finalized contract and OpenAPI schema
3. **Use strong typing** — leverage the type system to encode invariants
4. **Handle errors explicitly** — no silent failures or generic exceptions
5. **Document non-obvious decisions** — especially security-related choices
6. **Avoid premature optimization** — correctness first, then measure and optimize
7. **Keep functions focused** — single responsibility, testable in isolation

### After Implementation
1. **Run all checks**
   ```bash
   cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
   ```
   (or run `make ci`)

2. **Verify API consumer parity** — confirm `crates/adapters-inbound` (including OpenAPI via `cargo run --bin rciam-server -- --print-openapi`), `ui/` + `apps/bff`, `apps/mcp` (`docs/mcp.md`), and `apps/cli` (`docs/cli.md`) are all in sync with zero unaddressed drift
3. **Review the diff** — ensure no unintended changes
4. **Update documentation** — keep README, `docs/mcp.md`, `docs/cli.md`, `docs/user-guide/`, and related docs in sync
5. **Consider edge cases** — what could go wrong? Add guards.
6. **Performance review** — are there obvious bottlenecks?

### Common Tasks

#### Adding a New Feature
1. Define domain types and port traits in `crates/domain`
2. Implement use cases and orchestration in `crates/application`
3. Implement persistence/external adapters in `crates/adapters-outbound`
4. Add HTTP handlers, wire DTOs, routes, and `utoipa` OpenAPI annotations in `crates/adapters-inbound` (source of truth)
5. Update the Admin UI application (`ui/` and `apps/bff` if proxy routes/scopes change)
6. Update the MCP server (`apps/mcp` tools/resources/schemas/validators and `docs/mcp.md`, or explicitly document any safety exclusion) and CLI (`apps/cli` subcommands and `docs/cli.md`)
7. Add unit, integration, and functional tests (`tests/functional/suites/02-admin-ui.test.mjs` for UI workflows, `apps/cli/tests/cli_integration.rs` for CLI workflows) and update user documentation

#### Modifying the Core Application API
1. Update handlers, DTOs, routes, and `utoipa` OpenAPI annotations in `crates/adapters-inbound` first (source of truth) and verify with `cargo run --bin rciam-server -- --print-openapi`
2. Update the Admin UI (`ui/index.html`, `ui/app.js`, `ui/styles.css`) and `apps/bff/src/main.rs` (if proxy routes, scopes, headers, or session behavior changed) to match the updated API contract
3. Update the MCP server (`crates/client/src/lib.rs`, `apps/mcp/src/server.rs`, and `docs/mcp.md`) and CLI (`apps/cli/src/` and `docs/cli.md`) — read-only tools for read/discovery APIs, curated `--allow-writes` tools for safe management APIs, and explicit documentation in `docs/mcp.md` for any intentionally excluded high-risk operation
4. Update affected tests (API, MCP, CLI, and `tests/functional/suites/02-admin-ui.test.mjs`) and user guide docs (`docs/user-guide/`)

#### Fixing a Bug
1. Write a failing test that reproduces the bug
2. Implement the fix
3. If the bug fix changes an API contract, validation rule, or payload shape, propagate the change to `ui/` / `apps/bff` and `apps/mcp`
4. Verify the test passes
5. Check for similar issues elsewhere
6. Update changelog or commit message

#### Refactoring
1. Ensure full test coverage exists
2. Run tests frequently during refactoring
3. Avoid mixing refactoring and feature work
4. Document the reason for refactoring in commit message

#### Adding Dependencies
1. Evaluate alternatives (license, maintenance, security)
2. Keep dependency count low to reduce supply chain risk
3. Use feature flags for optional dependencies
4. Document why each dependency is needed
5. Add `# SAFETY:` comments for unsafe dependencies

---

## CI/CD Expectations

The project uses GitHub Actions (or equivalent) to enforce:
- Code formatting (`cargo fmt --check`)
- Linting (`cargo clippy`)
- Unit tests (`cargo test --lib`)
- Integration tests (`cargo test --test '*'`)
- Security audit (`cargo audit`)
- Code coverage reporting

**Before pushing:**
```bash
cargo fmt && cargo clippy --all-targets --all-features && cargo test --all && cargo audit
```

---

## Resources & References

- [The Rust Book](https://doc.rust-lang.org/book/)
- [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)
- [Hexagonal Architecture (Alistair Cockburn)](https://alistair.cockburn.us/hexagonal-architecture/)
- [OAuth 2.0 Specification](https://tools.ietf.org/html/rfc6749)
- [OpenID Connect Specification](https://openid.net/connect/)
- [OWASP Top 10 for Identity & Access Management](https://owasp.org/www-project-top-10/)
- **Project Docs:** See `/docs` directory for architecture and API specifications

---

## Questions or Clarifications?

Refer to:
1. `README.md` for project overview and quick start
2. `PROGRESS.md` for the implementation roadmap and milestone status
3. `docs/oauth.md` for OAuth 2.0 and OIDC implementation details
4. `docs/security.md` for architecture and security notes
5. `docs/mcp.md` for MCP server tools, configuration, and safety exclusions
6. `docs/cli.md` for `rciam` CLI commands, configuration profiles, and scripting recipes
7. `docs/user-guide/README.md` for Admin Console workflows
8. GitHub Issues and Pull Request discussions for feature requests, bugs, and design questions

---

**Last Updated:** 2026-12-23
**Maintainer:** rCIAM Community

<!-- gortex:communities:start -->
## Community Skills

| Area | Description | Explore |
|------|-------------|---------|
| Conformance Suite Src Environment | 5121 symbols | `analyze(operation:"communities", id:"community-236")` |
| Application Src 20 Dirs | 4868 symbols | `analyze(operation:"communities", id:"community-98")` |
| Openid Conformance Callandstoponfailure Condition | 3027 symbols | `analyze(operation:"communities", id:"community-323")` |
| Conformance Suite Src Execute | 2900 symbols | `analyze(operation:"communities", id:"community-205")` |
| Application Src 21 Dirs | 2022 symbols | `analyze(operation:"communities", id:"community-100")` |
| Conformance Suite Src Callandcontinueonfailure | 1297 symbols | `analyze(operation:"communities", id:"community-322")` |
| Js 8 Dirs | 647 symbols | `analyze(operation:"communities", id:"community-388")` |
| Impeccable Scripts 2 Dirs | 513 symbols | `analyze(operation:"communities", id:"community-15")` |
| Src Postgres 11 Dirs | 483 symbols | `analyze(operation:"communities", id:"community-125")` |
| Conformance Suite Src Variant Init | 469 symbols | `analyze(operation:"communities", id:"community-301")` |
| Adapters Inbound Src 4 Dirs Context | 411 symbols | `analyze(operation:"communities", id:"community-54")` |
| Openid Conformance Condition | 389 symbols | `analyze(operation:"communities", id:"community-324")` |
| Src Postgres 8 Dirs | 320 symbols | `analyze(operation:"communities", id:"community-61")` |
| Condition Client Validate Abstractvalidatejsonarray | 303 symbols | `analyze(operation:"communities", id:"community-216")` |
| Src Federation 2 Dirs | 284 symbols | `analyze(operation:"communities", id:"community-65")` |
| Conformance Suite Src Testinfo | 271 symbols | `analyze(operation:"communities", id:"community-283")` |
| Openid Conformance Callandcontinueonfailure | 231 symbols | `analyze(operation:"communities", id:"community-316")` |
| Application Src 4 Dirs Type Check | 229 symbols | `analyze(operation:"communities", id:"community-85")` |
| Openid Conformance Callandstoponfailure Addobintentidtoidtokenclaims | 204 symbols | `analyze(operation:"communities", id:"community-318")` |
| 3 Dirs | 203 symbols | `analyze(operation:"communities", id:"community-199")` |

<!-- gortex:communities:end -->
