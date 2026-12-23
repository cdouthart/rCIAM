# rCIAM MCP Server (`rciam-mcp`)

`rciam-mcp` is a standalone [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for inspecting and (optionally) managing **rCIAM** tenants, OAuth 2.0/OIDC clients, scopes, resources, users, groups, sessions, identity providers, public signing keys, token contracts, and authentication flows.

It mirrors the `apps/bff` companion-app pattern: it runs as a separate process, talks exclusively to rCIAM's REST API over HTTP, and forwards caller `Authorization: Bearer <token>` headers verbatim so all tenant isolation, rate limits, and audit events remain enforced by `rciam-server`.

## RFC 9728 Protected Resource Metadata

`rciam-server` exposes RFC 9728 OAuth 2.0 Protected Resource Metadata at:

- `GET /.well-known/oauth-protected-resource`
- `GET /t/{tenant_slug}/.well-known/oauth-protected-resource`

In Streamable HTTP mode, `rciam-mcp` exposes its own RFC 9728 metadata at both:

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`

and responds to unauthenticated `/mcp` requests with `401 Unauthorized` and a `WWW-Authenticate: Bearer resource_metadata="..."` header so MCP clients can automatically discover the rCIAM authorization server.

## Modes & Transports

### 1. Local `stdio` Mode (default)

Ideal for local IDEs, desktop clients, and CLI agents. Logs are written to `stderr` so `stdout` remains pure JSON-RPC. Native release binaries target Linux (`x86_64` and `aarch64`); on macOS, Windows, or other non-Linux platforms, run `rciam-mcp` in `stdio` mode inside a container with `docker run -i --rm` or `podman run -i --rm`.

```bash
export MCP_RCIAM_URL="http://127.0.0.1:8080"
export MCP_TENANT="admin"
export MCP_BEARER_TOKEN="<access-token>"

cargo run --bin rciam-mcp
```

Example container invocation for non-Linux hosts (replace `docker` with `podman` if preferred):

```bash
docker run -i --rm \
  -e MCP_RCIAM_URL="http://host.docker.internal:8080" \
  -e MCP_TENANT="admin" \
  -e MCP_BEARER_TOKEN="<access-token>" \
  rciam-mcp:local
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "rciam": {
      "command": "rciam-mcp",
      "args": ["--rciam-url", "http://127.0.0.1:8080", "--tenant", "admin"],
      "env": {
        "MCP_BEARER_TOKEN": "<access-token>"
      }
    }
  }
}
```

### 2. Remote Streamable HTTP Mode

Mounts the MCP Streamable HTTP endpoint at `/mcp` with `/healthz` and `/.well-known/oauth-protected-resource`.

```bash
cargo run --bin rciam-mcp -- \
  --transport http \
  --bind-addr 127.0.0.1:8090 \
  --rciam-url http://127.0.0.1:8080 \
  --public-url http://127.0.0.1:8090 \
  --tenant admin
```

Callers pass their own `Authorization: Bearer <token>` header on every request. (Sender-constrained `DPoP` proofs cannot be forwarded verbatim across HTTP hops because RFC 9449 binds `htm`/`htu` to the downstream URL; `rciam-mcp` rejects `DPoP` headers with `401 Unauthorized`.) For agentic delegation flows, use RFC 8693 Token Exchange (see [Agentic Flows Guide](agentic-flows.md)) so rCIAM preserves the `act` actor chain in audit logs.

### 3. Containers (Docker / Podman) & Local Compose

Native builds target Linux (`x86_64` and `aarch64`). On macOS, Windows, and other non-Linux platforms, run `rciam-mcp` via Docker or Podman containers.

`rciam-mcp` is included in the workspace `Makefile`, multi-arch Linux container builds (`linux/amd64`, `linux/arm64`), and Compose stacks:

- `make build` builds `rciam-server`, `rciam-bff`, and `rciam-mcp` (Linux native).
- `make run-mcp` runs `rciam-mcp` locally.
- `make docker-build-mcp` builds the `rciam-mcp:local` image from `docker/mcp.Dockerfile` (override with `DOCKER=podman` for Podman).
- `docker compose up --build` (or `podman compose up --build`) starts `rciam-mcp` in Streamable HTTP mode at `http://localhost:8090/mcp` (health check at `http://localhost:8090/healthz`).

## Configuration

| Environment Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `MCP_TRANSPORT` | `--transport` | `stdio` | `stdio` or `http` |
| `MCP_BIND_ADDR` | `--bind-addr` | `127.0.0.1:8090` | Listen address for HTTP mode |
| `MCP_RCIAM_URL` | `--rciam-url` | `http://127.0.0.1:8080` | Base URL of `rciam-server` |
| `MCP_PUBLIC_URL` | `--public-url` | `http://<bind-addr>` | Public URL advertised in RFC 9728 metadata |
| `MCP_TENANT` | `--tenant` | unset | Default tenant slug when omitted in tool calls |
| `MCP_BEARER_TOKEN` | `--bearer-token` | unset | Optional static token for `stdio` mode (never logged) |
| `MCP_ALLOW_WRITES` | `--allow-writes` / `--read-only` | `false` | Opt-in flag enabling curated mutating tools |

## Tools & Resources

### Resources (when `MCP_TENANT` is configured)

- `rciam://{tenant}/discovery` — OIDC Discovery / OAuth 2.0 AS metadata
- `rciam://{tenant}/settings` — Tenant policy settings
- `rciam://{tenant}/scopes` — Effective scopes

### Read-Only & Diagnostic Tools (always enabled)

`get_discovery`, `get_protected_resource_metadata`, `list_tenants`, `get_global_settings`, `get_tenant_settings`, `list_effective_scopes`, `list_clients`, `get_client_assignments`, `get_client_secret_rotation`, `list_resources`, `list_users` (supports optional `limit`/`offset` pagination), `get_user`, `list_groups`, `list_sessions` (transient federated sessions have a nil `user_id` and set `upstream_idp_slug`), `list_idps`, `discover_oidc_idp`, `list_keys` (public metadata only), `list_contracts`, `list_global_contracts`, `test_contract`, `list_auth_flows`, `get_auth_flow`.

### Curated Write Tools (only when `--allow-writes` / `MCP_ALLOW_WRITES=true`)

`upsert_client`, `set_client_assignments`, `update_client_secret_rotation`, `delete_client_secret_webhook`, `upsert_resource`, `upsert_group`, `revoke_session`, `extend_session`, `upsert_contract`, `upsert_global_contract`, `update_tenant_settings`.

High-risk operations (manual client secret rotation via `POST /admin/clients/{client_id}/rotate-secret` which rotates live credentials and returns plaintext secrets, signing key rotation/deactivation, JavaScript hook deployment, global server base URL mutation via `PUT /admin/settings`, raw config import/export, and bulk destructive deletes) are intentionally excluded from `rciam-mcp`.
