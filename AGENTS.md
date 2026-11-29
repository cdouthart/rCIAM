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
- **Horizontally scalable** architecture for clustering

**Key Design Principles:**
- API-First design with Hexagonal Architecture
- Developer experience focus
- Configuration-driven customization
- Production-grade security and observability

---

## Repository Structure

### Expected Layout (follows Cargo conventions)

```
rCIAM/
├── Cargo.toml                 # Workspace root
├── Cargo.lock                 # Locked dependencies (commit if library, track if app)
├── AGENTS.md                  # This file
├── README.md                  # Project overview and quick start
├── CONTRIBUTING.md            # Contribution guidelines
├── docs/                      # Architecture and design documentation
│   ├── architecture.md        # Hexagonal architecture overview
│   ├── data-model.md          # Domain entities and relationships
│   └── api-specification.md   # API contracts and OpenAPI specs
├── crates/                    # Workspace member crates
│   ├── rciam-core/            # Domain logic and business rules
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── domain/        # Domain entities, value objects, aggregates
│   │       ├── errors.rs      # Domain error types
│   │       └── mod.rs
│   ├── rciam-persistence/     # Data access layer
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── migrations/    # SQL migrations
│   │       ├── repositories/  # Data access implementations
│   │       └── models.rs      # Database schemas
│   ├── rciam-oidc/            # OIDC/OAuth protocols
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── flows/         # OAuth flows (code, device, cc, etc.)
│   │       ├── jwt.rs         # Token signing and validation
│   │       └── discovery.rs   # OIDC discovery documents
│   ├── rciam-federation/      # External IDP integration
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── oidc.rs        # OIDC federation
│   │       └── saml.rs        # SAML federation
│   ├── rciam-customization/   # JavaScript engine for token claims
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── js_engine.rs   # JavaScript runtime
│   │       └── context.rs     # Authorization context
│   ├── rciam-api/             # HTTP API layer
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── handlers/      # HTTP request handlers
│   │       ├── middleware/    # Authentication, logging, error handling
│   │       ├── extractors.rs  # Request extractors and validators
│   │       └── routes.rs      # Route definitions
│   └── rciam-cli/             # Optional: CLI tools
│       └── src/
├── tests/                     # Integration tests
│   ├── e2e/                   # End-to-end test scenarios
│   └── common/                # Shared test utilities
├── examples/                  # Example configurations and usage
└── .github/
    └── workflows/             # CI/CD pipelines
```

---

## Development Guidelines

### Core Principles

#### 1. **Hexagonal Architecture**
- **Domain Layer** (`rciam-core`): Pure business logic, independent of frameworks
- **Application Layer** (`rciam-api`): HTTP handlers, request/response marshaling
- **Infrastructure Layer** (`rciam-persistence`, `rciam-federation`): External dependencies (DB, HTTP clients, caches)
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

#### 2. **API-First Design**
- Define OpenAPI/JSON Schema specifications before implementation
- Use `utoipa` or `aide` for automatic OpenAPI spec generation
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

```bash
# Install dependencies (if using database)
# docker run -d -e POSTGRES_PASSWORD=password -p 5432:5432 postgres:15

# Run database migrations
sqlx migrate run

# Start server with hot reload
cargo watch -x "run --bin rciam-api"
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
2. **Identify the right layer** — domain, application, or infrastructure?
3. **Consider hexagonal boundaries** — keep layers loosely coupled
4. **Check for existing patterns** — follow established conventions
5. **Review domain logic** — ensure correctness against OIDC/OAuth specs

### During Implementation
1. **Write tests first** (or alongside code) for critical features
2. **Use strong typing** — leverage the type system to encode invariants
3. **Handle errors explicitly** — no silent failures or generic exceptions
4. **Document non-obvious decisions** — especially security-related choices
5. **Avoid premature optimization** — correctness first, then measure and optimize
6. **Keep functions focused** — single responsibility, testable in isolation

### After Implementation
1. **Run all checks**
   ```bash
   cargo fmt && cargo clippy --all-targets --all-features && cargo test --all
   ```

2. **Review the diff** — ensure no unintended changes
3. **Update documentation** — keep README and docs in sync
4. **Consider edge cases** — what could go wrong? Add guards.
5. **Performance review** — are there obvious bottlenecks?

### Common Tasks

#### Adding a New Feature
1. Create a new crate or module in `rciam-*`
2. Define domain types and traits
3. Implement core logic with tests
4. Add HTTP handlers in `rciam-api`
5. Update OpenAPI spec
6. Add integration tests

#### Fixing a Bug
1. Write a failing test that reproduces the bug
2. Implement the fix
3. Verify the test passes
4. Check for similar issues elsewhere
5. Update changelog or commit message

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
1. `README.md` for project overview
2. `CONTRIBUTING.md` for contribution guidelines
3. `docs/architecture.md` for design decisions
4. GitHub Issues for feature requests and bug reports
5. Pull Request discussions for implementation questions

---

**Last Updated:** 2026-11-26
**Maintainer:** rCIAM Community
