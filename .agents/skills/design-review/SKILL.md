---
name: design-review
description: Reviews rCIAM architecture, API contracts, downstream UI and MCP parity, Rust boundaries, security, documentation, and Admin Console UX without modifying code.
---

# rCIAM Design Review

## Scope

This skill performs read-only architectural, API, UI/UX, MCP, security, documentation, and implementation reviews of rCIAM. It must not edit files, create patches, or run destructive commands.

When a review covers code, begin by reading [AGENTS.md](../../../AGENTS.md) and [PRODUCT.md](../../../PRODUCT.md). Treat the core application API in `crates/adapters-inbound/` as authoritative and the downstream BFF/UI and MCP surfaces as required consumers.

## Repository Map

- `crates/domain/`: pure models, value objects, errors, and repository/use-case port traits.
- `crates/application/`: OAuth/OIDC grants, federation, sessions, admin use cases, and token services.
- `crates/adapters-inbound/`: Axum handlers, wire DTOs, extractors, routing, and `utoipa` OpenAPI 3.1.
- `crates/adapters-outbound/`: PostgreSQL/SQLx, crypto/JWKS, federation, MFA, scripting, audit, and webhooks.
- `apps/server/`: composition root, configuration, dependency wiring, and background workers.
- `apps/bff/`: OIDC BFF proxy and server-side bearer-token/session handling.
- `apps/mcp/`: management, discovery, diagnostic, and opt-in write tools for the core API.
- `ui/`: vanilla Admin Console HTML, CSS, and JavaScript.
- `migrations/`: PostgreSQL schema changes.
- `docs/`: protocol, security, MCP, audit, token, and user documentation.
- `tests/functional/`, `tests/conformance/`, `tests/performance/`, and `tests/ui/`: end-to-end, conformance, load, and UI unit coverage.

## Review Procedure

1. **Define boundaries first.** Identify whether the change belongs in domain, application, inbound/outbound adapters, composition, BFF/UI, MCP, migrations, or documentation. Reject framework or persistence concerns leaking into the domain layer.
2. **Trace behavior end to end.** Follow a request from UI or MCP through BFF/server routing, application use cases, domain rules, outbound adapters, persistence, and response/error mapping.
3. **Check API-First parity.** For every core API route or DTO change, compare `crates/adapters-inbound/`, generated OpenAPI, `apps/bff/`, `ui/`, `apps/mcp/`, `docs/mcp.md`, relevant tests, and `docs/user-guide/`.
4. **Verify protocol and tenant invariants.** Check issuer and JWKS isolation, tenant slug/ID handling, redirect URIs, PKCE, grant restrictions, scope authorization, DPoP/sender constraints, refresh/replay behavior, federation state, session boundaries, and signing-key lifecycle.
5. **Inspect persistence and concurrency.** Check SQLx parameterization and migrations, uniqueness/conflict behavior, transaction boundaries, idempotency, retries, state fences, races, and horizontal-scaling assumptions.
6. **Inspect security boundaries.** Check secrets, cookies, authorization scopes, bearer-token forwarding, CSRF where applicable, SSRF and callback validation, secret rotation, audit events, log redaction, and operationally safe MCP write behavior.
7. **Inspect the Admin Console.** Review state synchronization, loading/empty/error states, destructive confirmation, tenant context, keyboard and screen-reader behavior, validation, and responsive layout. Use a browser only when a local stack is available.
8. **Run narrow validation only when needed.** Prefer targeted tests and commands over broad suites. Report commands that could not be run and results without inventing success.

## Review Checklist

### Hexagonal Architecture and Rust Quality

- Domain code is framework-independent and uses typed IDs/value objects for invariants.
- Application use cases depend on port traits, not concrete PostgreSQL or HTTP implementations.
- Inbound DTOs are wire contracts; outbound implementations satisfy application/domain ports.
- Constructor injection and composition roots remain explicit; avoid hidden globals or duplicate state.
- `Option`/`Result` are handled explicitly; production code does not rely on panics.
- Async code avoids blocking work, unbounded spawning, and lock-held-over-I/O patterns.
- Public APIs have accurate Rust documentation and domain errors map consistently to HTTP status/error semantics.
- AI-assisted changes do not introduce hallucinated abstractions, dead or duplicate helpers, or patterns inconsistent with neighboring code.

### Core API and OpenAPI

- Routes, DTO fields, validation, pagination, authorization scopes, error responses, and status codes are represented in `utoipa` annotations.
- OpenAPI 3.1 output is consistent with handlers and test coverage.
- The API preserves backward compatibility; deprecations and breaking changes are explicit.
- Correlation IDs and security-relevant audit records are preserved through errors and retries.
- Protocol-only endpoints are not incorrectly exposed or managed through administrative consumers.

### BFF and Admin UI Parity

- `ui/app.js` uses `/bff/api` and same-origin credentials consistently with the BFF proxy.
- Tenant/global mode, route tenant selection, cookies, refresh behavior, scopes, and re-authentication match `apps/bff/src/main.rs`.
- UI payload keys, enums, optional fields, pagination, and error/status handling match core DTOs.
- Loading, re-authentication, network failure, invalid input, and partial response states are explicit and usable.
- High-risk controls have clear confirmation and do not expose plaintext secrets or unnecessary sensitive state.
- Existing branding and console workflows remain intact while preserving keyboard and screen-reader access.

### MCP Parity and Safety

- MCP read/discovery tools stay aligned with core API responses and JSON schemas.
- Curated writes remain gated by `--allow-writes` / `MCP_ALLOW_WRITES=true`.
- MCP validates tenant slugs, IDs, UUIDs, pagination, and required objects before forwarding.
- Caller bearer authorization is forwarded without storing or logging credentials.
- High-risk operations remain excluded unless explicitly and safely designed: secret rotation, signing-key lifecycle, JavaScript hook deployment, raw config import/export, global base-URL mutation, and bulk destructive deletes.
- Tool descriptions, resources, mode behavior, transport behavior, and `docs/mcp.md` match implementation.

### Security and Privacy

- Authentication and authorization follow least privilege across tenant and global administration.
- Tenant isolation cannot be bypassed through IDs, slugs, headers, query parameters, proxy paths, or MCP inputs.
- Cookies use appropriate security attributes and in-memory state never persists secrets beyond the required lifetime.
- SQL, SSRF, redirect, federation, scripting, webhook, and token-signing inputs have relevant validation.
- Logs and UI/MCP responses do not expose secrets, plaintext private keys, or unnecessary identity data.
- Audit events cover security-sensitive administrative operations and do not duplicate sensitive payload values.

### Documentation

- [README.md](../../../README.md), `docs/`, `docs/user-guide/`, `docs/mcp.md`, and `PROGRESS.md` reflect implemented behavior.
- Protocol and security docs accurately describe supported grants, federation, tenant behavior, and exclusions.
- Comments explain non-obvious invariants rather than restating code.
- Review findings and follow-up documentation identify intentional exclusions and compatibility constraints.

## Validation Commands

Use the narrowest applicable commands:

- Rust formatting: `cargo fmt --all -- --check`
- Rust lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Workspace tests: `cargo test --workspace`
- UI unit tests: `make test-ui`
- OpenAPI: `cargo run --bin rciam-server -- --print-openapi`
- Functional E2E: `make test-functional`
- Live integration: `make test-integration`
- Conformance: `make test-conformance`
- Full local CI: `make ci`

For API review, verify OpenAPI and downstream parity before or instead of broad test suites. For UI review, start the compose stack with `docker compose up --build` or `podman compose up --build` when browser validation is needed.

## Output Contract

Produce a Markdown review artifact named `design-review.md` unless the caller specifies another path or requests inline findings. Findings must be evidence-based and cite exact repository paths and line numbers, route names/paths, DTO/tool names, or UI components.

Structure findings as:

1. **Critical Architectural Risks**: security, tenant/data isolation, integrity, and broken core/downstream contracts.
2. **Structural and Maintainability Issues**: module boundaries, coupling, state management, redundancy, and Rust quality.
3. **UI/UX and Visual Findings**: behavior, hierarchy, accessibility, responsive layout, error/loading states, and browser evidence if applicable.
4. **API and Consumer Parity**: core handler/DTO/OpenAPI drift across BFF/UI/MCP and documentation.
5. **Documentation and Comments**: inaccurate, missing, or misleading implementation guidance.
6. **Security and Privacy**: authentication, authorization, secret handling, logging, and MCP safety.
7. **Prioritized Action Plan**: ordered by impact, with the smallest verification needed for each action.

Severity labels:

- **Critical**: exploitable security issue, tenant/data isolation failure, corrupting behavior, or contract break.
- **High**: likely data loss/security exposure, major workflow break, or significant architecture violation.
- **Medium**: contained correctness, maintainability, accessibility, or parity issue.
- **Low**: documentation, polish, or low-risk cleanup.

For each finding include: severity, affected location(s), evidence, impact, and a concrete recommended remediation. Do not report speculative issues as confirmed findings.
