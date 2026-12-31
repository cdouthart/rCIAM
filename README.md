# rCIAM

[![CI](https://github.com/cdouthart/rCIAM/actions/workflows/ci.yml/badge.svg)](https://github.com/cdouthart/rCIAM/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](https://www.rust-lang.org/)

rCIAM is an open-source, multi-tenant Customer Identity and Access Management platform written in Rust. It provides OAuth 2.0 and OpenID Connect services, local authentication, external identity federation, and a browser-based management console.

> [!WARNING]
> rCIAM is experimental and under active development. It has not received independent security certification or the operational validation required for a production identity provider. Review and test it thoroughly before using it with sensitive accounts or data.

## What you can build with rCIAM

- **OAuth 2.0 and OpenID Connect**
  - Authorization Code with PKCE, Pushed Authorization Requests, Client Credentials, Device Authorization, Refresh Token, Token Exchange, JWT Bearer, and SAML 2.0 Bearer grants
  - Discovery, JWKS, ID tokens, UserInfo, introspection, revocation, DPoP, and resource indicators
- **Identity**
  - Tenant-scoped users, groups, sessions, registration, password reset, forgot username, TOTP, email OTP, WebAuthn passkeys, and single-use MFA recovery codes
  - Pluggable user stores (LDAP directories and external PostgreSQL databases alongside built-in local Postgres) with JIT provisioning and `memberOf` / `isMemberOf` group sync
  - Configurable server-side authentication flows (including per-store scoping and `user_store_is` conditions)
  - OIDC and SAML 2.0 federation with transient federated sessions, attribute mapping, and live `upstream_claims` propagation
- **Multi-tenancy**
  - Separate issuer URLs, clients, users, keys, sessions, and OAuth configuration per tenant
  - Path-based routing and host-based tenant resolution
- **Management**
  - Bearer-protected REST management API
  - Separate management SPA and OIDC-secured Backend-for-Frontend
  - Agent-friendly CLI (`rciam`) and standalone Model Context Protocol server (`rciam-mcp`)
- **Token customization**
  - Native claim mapping, CEL expressions, inheritance, JavaScript hooks, and REST lifecycle hooks
- **Operations**
  - PostgreSQL persistence, background workers, cache invalidation, durable Valkey audit streams, structured audit logging, and Docker Compose for local development

For a protocol reference and endpoint examples, see [OAuth and OIDC support](docs/oauth.md). The full admin workflow is documented in the [Admin Console user guide](docs/user-guide/README.md). For Kubernetes deployment (local, tenant-isolated, and HA SaaS multi-tenant via Helm, Ingress, and OpenBao), see the [Kubernetes deployment guide](docs/kubernetes.md).

## Quick start

The fastest way to run rCIAM locally is Docker Compose (or Podman Compose). Compose starts PostgreSQL, Valkey, Mailpit, LLDAP (pre-seeded LDAP test directory), the server, the management console, and the MCP server.

> Native binary builds target Linux only (`x86_64` and `aarch64`). On macOS, Windows, and other non-Linux platforms, run rCIAM using containers with Docker or Podman.

Prerequisites:

- Docker with Docker Compose, or Podman with Podman Compose
- Ports `3000`, `3890`, `5432`, `6379`, `8025`, `8080`, `8090`, `1025`, and `17170` available

```bash
docker compose up --build
# Or with Podman:
podman compose up --build
```

Open:

- [Management console](http://localhost:3000)
- [Server health](http://localhost:8080/healthz)
- [OpenAPI 3.1](http://localhost:8080/openapi.json)
- [Development tenant discovery](http://localhost:8080/t/admin/.well-known/openid-configuration)
- [Mailpit](http://localhost:8025)
- [LLDAP Web UI](http://localhost:17170) (LDAP endpoint on `localhost:3890`)

The development bootstrap creates a local tenant and example users and clients. Its credentials are for local development only. Do not expose or reuse this stack and do not use the example secrets outside an isolated development environment.

Stop the stack and remove local volumes:

```bash
docker compose down -v
# Or with Podman:
podman compose down -v
```

### Run a local 2-node cluster

To test clustering behavior locally, use [docker-compose.cluster.yml](docker-compose.cluster.yml). It starts two `rciam-server` nodes (`rciam-1` and `rciam-2`) behind an Nginx load balancer ([docker/nginx-cluster.conf](docker/nginx-cluster.conf)) sharing PostgreSQL (persistence, sessions, and federation state), Valkey (registration challenges and audit streams), and Mailpit, plus the BFF/UI and MCP server connected through the load balancer.

Additional ports required: `8081` (node 1) and `8082` (node 2), alongside the single-node ports above.

```bash
make cluster-up      # foreground (add DOCKER=podman for Podman)
make cluster-up-d    # detached
make cluster-ps      # check service status
make cluster-logs    # tail logs
```

Or invoke Compose directly:

```bash
docker compose -f docker-compose.cluster.yml up --build
```

Verify load balancing across both nodes (inspect the `X-Upstream-Addr` response header):

```bash
curl -i http://localhost:8080/healthz
curl http://localhost:8081/readyz   # rciam-1 direct
curl http://localhost:8082/readyz   # rciam-2 direct
```

Stop the cluster and remove its volumes:

```bash
make cluster-down-v  # or make cluster-down to keep volumes
```

The cluster Compose file uses an isolated project name (`rciam-cluster`), separate volumes, and local-only development secrets.

## Run without Compose

Running native rCIAM binaries directly is supported on Linux (`x86_64` and `aarch64`). On macOS, Windows, and other non-Linux platforms, use Docker or Podman containers as shown in [Quick start](#quick-start).

Prerequisites:

- Linux (`x86_64` or `aarch64`)
- Rust 1.94 or later
- Cargo
- PostgreSQL 15 or later

Start PostgreSQL with Docker (or replace `docker` with `podman`):

```bash
docker run --name rciam-pg \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=rciam \
  -p 5432:5432 \
  -d postgres:16-alpine
```

Prepare a local bootstrap directory from the development manifest:

```bash
mkdir -p config/bootstrap.d
cp config/admin-bootstrap.yaml config/bootstrap.d/01-admin-bootstrap.yaml
```

Run the server:

```bash
export RCIAM_DATABASE__URL='postgres://postgres:postgres@localhost:5432/rciam'
export RCIAM_SERVER__BIND_ADDR='127.0.0.1:8080'
export RCIAM_BOOTSTRAP__DIR='config/bootstrap.d'

cargo run --bin rciam-server
```

Configuration is loaded in this order:

1. `config/default.toml`
2. `config/local.toml`, if present
3. Environment variables prefixed with `RCIAM_`

Use `__` for nested keys, for example `RCIAM_DATABASE__MAX_CONNECTIONS=30`.

At startup, rCIAM applies SQL migrations and, when bootstrap is enabled, loads YAML manifests from `RCIAM_BOOTSTRAP__DIR`. See [the bootstrap example](config/bootstrap.example.yaml) for tenants, clients, users, groups, and identity providers.

Federation state defaults to PostgreSQL. An optional Valkey backend requires a dedicated state store and synchronous PostgreSQL replication for replay fencing; see the [Kubernetes deployment reference](deploy/kubernetes/README.md) for consistency and rollout requirements.

## Try an endpoint

Check server health:

```bash
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
```

Read tenant discovery and JWKS metadata:

```bash
curl http://127.0.0.1:8080/t/admin/.well-known/openid-configuration
curl http://127.0.0.1:8080/t/admin/.well-known/jwks.json
```

Request a client-credentials token from the development tenant:

```bash
curl -X POST http://127.0.0.1:8080/t/admin/oauth/token \
  -u 'admin-confidential:dev-secret' \
  -d 'grant_type=client_credentials&scope=read:users'
```

## Supported platforms and releases

Official builds produce Linux binaries and multi-arch Linux container images:

- **Native release archives (Linux only):** `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (`.tar.gz` containing `rciam-server`, `rciam-bff`, `rciam-mcp`, and `rciam`, plus default config and migrations)
- **Container images (`linux/amd64`, `linux/arm64`):** `rciam-server`, `rciam-bff` (bundles `ui/`), and `rciam-mcp`
- **macOS, Windows, and other non-Linux platforms:** Run rCIAM using the container images with Docker or Podman. All container `Makefile` targets honor `DOCKER=podman` (for example, `make compose-up DOCKER=podman` or `make docker-build DOCKER=podman`).

## Architecture

rCIAM uses Hexagonal Architecture with a Cargo workspace. The core API (`adapters-inbound`, served by `rciam-server`) is the single source of truth; the Admin Console SPA/BFF, `rciam-mcp`, and `rciam` CLI are downstream HTTP consumers.

![rCIAM System Architecture](docs/assets/rciam-architecture.svg)

*Key boundaries:* `domain` has zero HTTP or SQL dependencies; `rciam-jwt` isolates classical and post-quantum crypto so `rciam-bff` verifies tokens without server dependencies; `rciam-client` shares HTTP validation across `rciam-mcp` and `rciam`; all outbound federation, webhook, and QuickJS HTTP calls pass through `SsrfHttpClient`. Editable diagram source: [docs/assets/rciam-architecture.json](docs/assets/rciam-architecture.json).

Workspace members:

| Path | Responsibility |
| --- | --- |
| `crates/jwt` | Shared pure-RustCrypto JWS/JWK/JWE primitives (classical + PQC) decoupled from server/domain crates |
| `crates/domain` | Domain entities, value types, errors, and port traits |
| `crates/application` | Application use cases and protocol orchestration |
| `crates/adapters-inbound` | HTTP routes, middleware, handlers, and API contracts |
| `crates/adapters-outbound` | PostgreSQL, cryptography, federation, scripting, and audit transports |
| `crates/client` | Shared HTTP API client and path/URL validators used by `rciam-mcp` and `rciam` |
| `apps/server` | Server executable, configuration, wiring, migrations, and workers |
| `apps/bff` | OIDC Backend-for-Frontend that serves the bundled management SPA (`ui/`) |
| `apps/mcp` | Standalone Model Context Protocol (MCP) server over the core REST API |
| `apps/cli` | Agent-friendly CLI (`rciam`) over the core REST API |
| `ui` | Browser-based management console assets (modular ES modules bundled into `rciam-bff`) |
| `tests/functional` | Docker-based functional test suites |
| `tests/conformance` | OpenID Foundation conformance test setup |

## Development

Format and verify the workspace:

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Print the server OpenAPI document:

```bash
cargo run --bin rciam-server -- --print-openapi > openapi.json
```

The repository includes functional and conformance test infrastructure:

```bash
tests/functional/run.sh
tests/conformance/run.sh
```

The management console image (`rciam-bff`) bundles `ui/`, runs as a non-root user, and listens on container port `3000`; map your desired host port to `3000`.

The RustSec workflow temporarily excludes the unmaintained `chrono` and `unsafe-libyaml` advisories pending dependency migration. It also excludes advisories for RSA 0.9 and SQLite in unused SQLx backends; a dependency-graph check fails if either becomes active. Local `cargo audit` reports these advisories without exceptions.

For the architectural and milestone plan, see [PROGRESS.md](PROGRESS.md). Contributions should preserve tenant isolation, follow the domain/application/adapter boundaries, and include focused tests for behavior changes.

## Documentation and support

- [OAuth 2.0 and OIDC implementation guide](docs/oauth.md)
- [Pluggable user stores and account recovery](docs/user-stores.md)
- [Token contracts and claim fulfillment](docs/token-contracts.md)
- [Admin Console user guide](docs/user-guide/README.md)
- [Architecture and security notes](docs/security.md)
- [Threat model and external pentest scope](docs/threat-model.md)
- [Observability (Prometheus and OpenTelemetry)](docs/observability.md)
- [Agentic authorization flows](docs/agentic-flows.md)
- [Audit event design](docs/audit-events.md)
- [General-purpose event webhooks](docs/webhooks.md)
- [B2B organizations and email-domain HRD](docs/organizations.md)
- [MCP server guide](docs/mcp.md)
- [CLI user guide](docs/cli.md)
- [Competitive analysis and feature gap assessment](docs/competitive-analysis.md)
- [Technical roadmap](docs/roadmap.md)
- [GitHub Discussions](https://github.com/cdouthart/rCIAM/discussions)
- [GitHub Issues](https://github.com/cdouthart/rCIAM/issues)

For security reports, use GitHub's private vulnerability reporting feature if it is enabled for the repository. Avoid publishing unreviewed exploit details in public issues.

## Contributing

Contributions are welcome. Before submitting a change:

1. Follow the existing Hexagonal Architecture and tenant-isolation boundaries.
2. Add focused tests for behavior changes.
3. Run formatting, checks, Clippy, and workspace tests.
4. Update directly related documentation.

Project conventions and AI-agent guidance are collected in [AGENTS.md](AGENTS.md). Review [PROGRESS.md](PROGRESS.md) for the implementation roadmap before starting large features.

## Maintainers

rCIAM is maintained by [cdouthart](https://github.com/cdouthart) with community contributions.

## License

rCIAM is licensed under the [MIT License](LICENSE).
