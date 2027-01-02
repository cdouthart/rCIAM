# rCIAM MCP Server (`rciam-mcp`)

`rciam-mcp` is a standalone [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for inspecting and (optionally) managing **rCIAM** tenants, OAuth 2.0/OIDC clients, scopes, resources, users, groups, sessions, identity providers, user stores, public signing/encryption keys, token contracts, and authentication flows.

It mirrors the `apps/bff` companion-app pattern: it runs as a separate process, talks exclusively to rCIAM's REST API over HTTP, and forwards caller `Authorization: Bearer <token>` headers (matching `Bearer` case-insensitively) so all tenant isolation, rate limits, and audit events remain enforced by `rciam-server`.

## RFC 9728 Protected Resource Metadata & Transport Hardening

`rciam-server` exposes RFC 9728 OAuth 2.0 Protected Resource Metadata at:

- `GET /.well-known/oauth-protected-resource`
- `GET /t/{tenant_slug}/.well-known/oauth-protected-resource`

In Streamable HTTP mode, `rciam-mcp` exposes its own RFC 9728 metadata at both:

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`

and responds to unauthenticated `/mcp` requests with `401 Unauthorized` and a `WWW-Authenticate: Bearer resource_metadata="..."` header so MCP clients can automatically discover the rCIAM authorization server.

- **Split Internal vs. Public Authorization Server URLs:** When `rciam-mcp` reaches `rciam-server` over an internal container/cluster URL (`MCP_RCIAM_URL=http://rciam:8080`), configure `MCP_RCIAM_PUBLIC_URL` (e.g., `http://localhost:8080` or `https://auth.example.com`) so RFC 9728 `authorization_servers` advertises the externally reachable issuer URL (with `/t/{tenant_slug}` appended when `MCP_TENANT` is set).
- **DNS Rebinding & Cross-Origin Protection:** Streamable HTTP mode derives allowed `Host` authorities from `MCP_PUBLIC_URL` (adding loopback defaults `localhost`, `127.0.0.1`, and `[::1]` when `MCP_PUBLIC_URL` is a loopback address) plus any comma-separated entries in `MCP_ALLOWED_HOSTS`. Browser `Origin` headers are rejected with `403 Forbidden` by default unless explicitly allowlisted via `MCP_ALLOWED_ORIGINS` (non-browser MCP clients that omit `Origin` are permitted).
- **Secret Hygiene & Startup Validation:** `MCP_RCIAM_URL`, `MCP_PUBLIC_URL`, and `MCP_RCIAM_PUBLIC_URL` are validated as `http://` or `https://` URLs with a host at startup, `MCP_TENANT` is validated as a safe path slug, and `MCP_BEARER_TOKEN` is stored in `secrecy::SecretString` with `[REDACTED]` `Debug` formatting (and is never attached in Streamable HTTP mode).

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
  --bind-addr 0.0.0.0:8090 \
  --rciam-url http://rciam.internal:8080 \
  --rciam-public-url https://auth.example.com \
  --public-url https://mcp.example.com \
  --allowed-hosts mcp.example.com \
  --tenant admin
```

Callers pass their own `Authorization: Bearer <token>` header on every request (`Bearer` and `DPoP` schemes are matched case-insensitively). Sender-constrained `DPoP` proofs cannot be forwarded verbatim across HTTP hops because RFC 9449 binds `htm`/`htu` to the downstream URL; `rciam-mcp` rejects `DPoP` headers with `401 Unauthorized` and an RFC 9728 `WWW-Authenticate` challenge. For agentic delegation flows, use RFC 8693 Token Exchange (see [Agentic Flows Guide](agentic-flows.md)) so rCIAM preserves the `act` actor chain in audit logs.

### 3. Containers (Docker / Podman) & Local Compose

Native builds target Linux (`x86_64` and `aarch64`). On macOS, Windows, and other non-Linux platforms, run `rciam-mcp` via Docker or Podman containers.

`rciam-mcp` is included in the workspace `Makefile`, multi-arch Linux container builds (`linux/amd64`, `linux/arm64`), and Compose stacks:

- `make build` builds `rciam-server`, `rciam-bff`, and `rciam-mcp` (Linux native).
- `make run-mcp` runs `rciam-mcp` locally.
- `make docker-build-mcp` builds the `rciam-mcp:local` image from `docker/mcp.Dockerfile` (override with `DOCKER=podman` for Podman).
- `docker compose up --build` (or `podman compose up --build`) starts `rciam-mcp` in Streamable HTTP mode at `http://localhost:8090/mcp` (health check at `http://localhost:8090/healthz`), pre-configured with `MCP_RCIAM_URL=http://rciam:8080`, `MCP_RCIAM_PUBLIC_URL=http://localhost:8080`, and `MCP_ALLOWED_HOSTS` covering both host and internal Compose service names.

## Configuration

| Environment Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `MCP_TRANSPORT` | `--transport` | `stdio` | `stdio` or `http` (`streamable-http`) |
| `MCP_BIND_ADDR` | `--bind-addr` | `127.0.0.1:8090` | Listen socket address for Streamable HTTP mode |
| `MCP_RCIAM_URL` | `--rciam-url` | `http://127.0.0.1:8080` | Base `http(s)://` URL of `rciam-server` used for API calls |
| `MCP_RCIAM_PUBLIC_URL` | `--rciam-public-url` | falls back to `MCP_RCIAM_URL` | External `http(s)://` rCIAM URL advertised in RFC 9728 `authorization_servers` |
| `MCP_PUBLIC_URL` | `--public-url` | `http://<bind-addr>` | Public `http(s)://` URL of `rciam-mcp` advertised in RFC 9728 `resource` & `WWW-Authenticate` |
| `MCP_ALLOWED_HOSTS` | `--allowed-hosts` | derived from `MCP_PUBLIC_URL` (+ loopback defaults when loopback) | Comma-separated additional `Host` / `host:port` authorities accepted on `/mcp` |
| `MCP_ALLOWED_ORIGINS` | `--allowed-origins` | empty (rejects all browser `Origin` headers) | Comma-separated allowed browser `Origin` values (e.g., `https://console.example.com:443`) |
| `MCP_TENANT` | `--tenant` | unset | Default tenant slug when omitted in tool calls (validated at startup) |
| `MCP_BEARER_TOKEN` | `--bearer-token` | unset | Optional static token for `stdio` mode (`SecretString`, redacted in `Debug`, never used in HTTP mode) |
| `MCP_ALLOW_WRITES` | `--allow-writes` / `--read-only` | `false` | Opt-in flag enabling curated mutating tools |

## Resources & Resource Templates

### URI Resource Templates (`resources/templates/list` — always available)

- `rciam://{tenant}/discovery` — OIDC Discovery / OAuth 2.0 Authorization Server metadata (`GET /t/{tenant}/.well-known/openid-configuration`)
- `rciam://{tenant}/settings` — Tenant metadata and redacted policy settings (`GET /t/{tenant}/admin/tenant/settings`)
- `rciam://{tenant}/scopes` — Global, tenant, and effective OAuth/OIDC scopes (`GET /t/{tenant}/admin/scopes`)
- `rciam://{tenant}/jwks` — Public JSON Web Key Set (`GET /t/{tenant}/.well-known/jwks.json`)

### Concrete Resources (`resources/list` — populated when `MCP_TENANT` is configured)

When `MCP_TENANT` is set (for example `admin`), `resources/list` pre-populates concrete `rciam://{MCP_TENANT}/{discovery,settings,scopes,jwks}` entries. Any tenant's resource can always be read directly via `resources/read` using the `rciam://{tenant}/...` templates above.

## Tools

All write and dry-run payload tools publish typed JSON Schema 2020-12 `inputSchema` definitions generated via `schemars` matching the core OpenAPI 3.1 DTOs in `crates/adapters-inbound`.

### Read-Only & Diagnostic Tools (always enabled)

- **Metadata & Keys:** `get_discovery`, `get_protected_resource_metadata`, `get_jwks`, `list_keys` (public signing/encryption key metadata only; private key material is never exposed).
- **Platform & Tenant Settings:** `list_tenants` (requires `rciam:admin:global`), `get_global_settings` (requires `rciam:admin:global`), `get_tenant_settings`, `list_effective_scopes`.
- **Clients & Protected Resources:** `list_clients` (secrets never returned), `get_client_assignments`, `get_client_secret_rotation` (webhook secrets never returned), `list_resources`.
- **Users, Groups & Sessions:** `list_users` (`limit` validated in `1..=200`, `offset >= 0`, optional case-insensitive `search` on email or display name), `get_user`, `list_user_authenticators` (metadata only; never returns secrets, seeds, or key material), `list_groups`, `get_group_members`, `list_sessions` (transient federated sessions carry a nil `user_id` and populate `upstream_idp_slug`).
- **Audit Diagnostics:** `list_audit_events` (`GET /t/{tenant}/admin/audit/events` — queries tamper-evident hash-chained audit events with optional `target_user_id`, `category`, `event_type`, `limit`, and `before_seq` filters), `verify_audit_chain` (`GET /t/{tenant}/admin/audit/verify-chain` — verifies SHA-256 hash chain integrity for the tenant).
- **Event Webhooks:** `list_webhooks` (`GET /t/{tenant}/admin/webhooks` — metadata only, signing secrets never returned), `get_webhook` (`GET /t/{tenant}/admin/webhooks/{webhook_id}`, UUID-validated), `list_webhook_deliveries` (`GET /t/{tenant}/admin/webhooks/{webhook_id}/deliveries` — UUID-validated with optional `status`, `event_type`, `limit` in `1..=200`, `offset >= 0`), `list_webhook_event_types` (`GET /t/{tenant}/admin/webhooks/event-types`).
- **Organizations (B2B & HRD):** `list_organizations` (`GET /t/{tenant}/admin/organizations`, optional `q`), `get_organization` (`GET /t/{tenant}/admin/organizations/{org_id}` — UUID or slug), `list_organization_members` (`GET /t/{tenant}/admin/organizations/{org_id}/members`, optional `q`, `limit` in `1..=200`, `offset >= 0`), `list_organization_idps` (`GET /t/{tenant}/admin/organizations/{org_id}/idps`), `list_organization_invitations` (`GET /t/{tenant}/admin/organizations/{org_id}/invitations` — raw invitation tokens are never returned).
- **RBAC (Roles, Permissions & Effective Access):** `list_roles` (`GET /t/{tenant}/admin/roles`), `get_role` (`GET /t/{tenant}/admin/roles/{role_id}`), `list_permissions` (`GET /t/{tenant}/admin/permissions`, optional `resource_id`), `list_user_roles` (`GET /t/{tenant}/admin/users/{user_id}/roles`), `list_group_roles` (`GET /t/{tenant}/admin/groups/{group_id}/roles`), `list_client_roles` (`GET /t/{tenant}/admin/clients/{client_id}/roles`), `get_user_effective_access` (`GET /t/{tenant}/admin/users/{user_id}/effective-access`, optional `client_id`, `organization`, `resource`, `scope`).
- **Federated Account Linking:** `list_user_federated_identities` (`GET /t/{tenant}/admin/users/{user_id}/identities`).
- **Federation Diagnostics:** `list_idps`, `discover_oidc_idp` (marked with `openWorldHint: true` because `rciam-server` queries an external OIDC issuer URL), `get_idp_dry_run` (`GET /t/{tenant}/admin/idps/{slug}/dry-run/{dry_run_id}` — inspects status and captured claim-mapping diagnostics for an IdP dry-run session).
- **User Stores:** `list_user_stores`, `get_user_store` (write-only secrets redacted), `test_user_store` (tests connectivity, bind/auth, and optional user/group lookup).
- **Token Contracts & Auth Flows:** `list_contracts`, `list_global_contracts` (requires `rciam:admin`), `test_contract` (read-only dry-run evaluation against a typed `AuthContext`), `list_auth_flows`, `get_auth_flow`.

### Curated Write Tools (only when `--allow-writes` / `MCP_ALLOW_WRITES=true`)

- `upsert_client` (`POST /t/{tenant}/admin/clients`) — Includes optional `organization_mode` (`disabled`, `optional`, `required`). **Safety guards:**
  - Always rejects payloads containing `secret_rotation_webhook_secret` (plaintext webhook signing secrets are prohibited on `upsert_client`).
  - If the payload includes a non-null `secret`, queries `GET /t/{tenant}/admin/clients` first and **rejects** the call if a client with the same `id` already exists so live client credentials cannot be silently overwritten via MCP. Creating a brand-new confidential client or updating non-secret fields on an existing client (with `secret` omitted or `null`) remains permitted.
- `set_client_assignments` (`PUT /t/{tenant}/admin/clients/{client_id}/assignments`) — Replaces local user/group login restrictions on a client.
- `update_client_secret_rotation` (`PUT /t/{tenant}/admin/clients/{client_id}/secret-rotation`) — Updates automatic `client_secret` rotation policy, admin notification email, and/or webhook settings.
- `delete_client_secret_webhook` (`DELETE /t/{tenant}/admin/clients/{client_id}/secret-rotation/webhook`) — Unregisters a client's secret-rotation webhook.
- `upsert_resource` (`POST /t/{tenant}/admin/resources`) — Creates or updates an RFC 8707 protected resource definition.
- `upsert_group` (`POST /t/{tenant}/admin/groups`) — Creates or updates a tenant group definition.
- `update_group` (`PUT /t/{tenant}/admin/groups/{group_id}`) — Updates an existing tenant group's name and description by UUID.
- `unlock_user` (`POST /t/{tenant}/admin/users/{user_id}/unlock`) — Unlocks a locked user account and clears persisted failed login counters (UUID-validated).
- `revoke_session` (`DELETE /t/{tenant}/admin/sessions/{session_id}`) — Revokes a single active session by UUID.
- `extend_session` (`POST /t/{tenant}/admin/sessions/{session_id}/extend`) — Extends an active session's expiry.
- `upsert_contract` (`PUT /t/{tenant}/admin/contracts/{slug}`) — Creates or updates a tenant-scoped token contract (type-checked CEL/path/static claim rules).
- `upsert_global_contract` (`PUT /t/{tenant}/admin/global-contracts/{slug}`) — Creates or updates a global token contract (requires `rciam:admin:global`).
- `update_tenant_settings` (`PUT /t/{tenant}/admin/tenant/settings`) — **Safety guards:**
  - Always rejects payloads containing `hooks` or `external_apis` keys (JavaScript hook scripts and external REST API credentials/endpoints cannot be mutated through MCP).
  - Fetches the tenant's current settings via `GET /t/{tenant}/admin/tenant/settings` and merges **only** the caller-provided top-level policy keys (including `lockout_policy` and `breached_password_policy`) onto the existing `TenantSettings` object before `PUT`ting, preventing partial payloads from wiping existing branding, policies, hooks, or external API configurations.
- `create_organization` (`POST /t/{tenant}/admin/organizations`) — Creates a B2B organization with optional verified domains, branding override, metadata, and enabled state.
- `update_organization` (`PUT /t/{tenant}/admin/organizations/{org_id}`) — Updates an existing organization (accepts UUID or slug).
- `add_organization_member` (`POST /t/{tenant}/admin/organizations/{org_id}/members`) — Adds a local user (UUID) to an organization with optional org-scoped roles.
- `remove_organization_member` (`DELETE /t/{tenant}/admin/organizations/{org_id}/members/{user_id}`) — Removes a user (UUID) from an organization.
- `bind_organization_idp` (`POST /t/{tenant}/admin/organizations/{org_id}/idps`) — Binds an existing tenant upstream IdP (UUID) to an organization with optional `auto_redirect`.
- `unbind_organization_idp` (`DELETE /t/{tenant}/admin/organizations/{org_id}/idps/{idp_id}`) — Unbinds an upstream IdP (UUID) from an organization.
- `create_role` (`POST /t/{tenant}/admin/roles`) — Creates a tenant- or client-scoped RBAC role.
- `update_role` (`PATCH /t/{tenant}/admin/roles/{role_id}`) — Updates `display_name` or `description` on a non-system role.
- `create_permission` (`POST /t/{tenant}/admin/permissions`) — Creates a tenant-global or RFC 8707 resource-bound permission.
- `set_role_permissions` (`PUT /t/{tenant}/admin/roles/{role_id}/permissions`) — Replaces the permissions attached to a non-system role (enforces server-side anti-escalation for granular tokens).
- `assign_user_roles` (`PUT /t/{tenant}/admin/users/{user_id}/roles`) — Replaces direct RBAC role assignments for a user (optionally scoped to `organization_id`).
- `assign_group_roles` (`PUT /t/{tenant}/admin/groups/{group_id}/roles`) — Replaces RBAC role assignments for a group (optionally scoped to `organization_id`).
- `assign_client_roles` (`PUT /t/{tenant}/admin/clients/{client_id}/roles`) — Replaces M2M RBAC roles assigned to an OAuth client.

## Excluded Core Admin Endpoints & Safety Rationale

Every administrative route in `crates/adapters-inbound/src/router.rs` not listed under the tools above is intentionally excluded from `rciam-mcp` to prevent plaintext credential leakage in LLM transcripts, arbitrary script deployment, cryptographic signing disruption, authentication-flow weakening, or high-blast-radius destructive mutations:

| Method & Core Route | Safety Rationale for Exclusion |
| --- | --- |
| `POST /t/{tenant_slug}/admin/clients/{client_id}/rotate-secret` | Immediately rotates a live `client_secret` and returns the new plaintext secret in the response, risking credential exposure in LLM context and logs (and overwriting live client secrets via `upsert_client` is likewise blocked). |
| `POST /t/{tenant_slug}/admin/users` | Creates local user identities and accepts plaintext user `password` fields, risking password exposure in prompts/transcripts and unauthorized account provisioning. |
| `PUT /t/{tenant_slug}/admin/users/{user_id}` | Mutates user credentials (`password`), email address, email-verification status, and account enablement, risking account takeover or user lockout. |
| `PUT /t/{tenant_slug}/admin/users/{user_id}/groups` | Direct user group-membership assignment can escalate user authorization privileges and group-derived JWT claims. |
| `PUT /t/{tenant_slug}/admin/users/{user_id}/tags` | User selection tags control runtime authentication flow, IdP, and policy selection; mutating tags via an agent risks bypassing step-up or routing controls. |
| `PATCH /t/{tenant_slug}/admin/groups/{group_id}/members` | Incremental addition/removal of group members can still grant or revoke group-gated privileges across users; excluded alongside bulk member replacement (current members remain inspectable via `get_group_members`). |
| `PUT /t/{tenant_slug}/admin/groups/{group_id}/members` | Bulk replacement of all members in a group can grant or revoke group-gated privileges across many users in one operation. |
| `POST /t/{tenant_slug}/admin/keys/generate` | Generates new active tenant signing or encryption keys, altering the tenant JWKS and token cryptographic state. |
| `POST /t/{tenant_slug}/admin/keys/{key_id}/deactivate` | Deactivates tenant cryptographic keys; accidental deactivation can break token verification or decryption for relying parties. |
| `POST /t/{tenant_slug}/admin/keys/rotate` | Rotates all active signing or encryption keys for a tenant; high-impact cryptographic lifecycle action reserved for human operators or dedicated automation. |
| `POST /t/{tenant_slug}/admin/idps` | Creates or updates upstream OIDC/SAML federation trust roots and handles sensitive credentials (`client_secret`, `private_key_pem`, SAML X.509 certificates). |
| `POST /t/{tenant_slug}/admin/idps/{idp_slug}/dry-run` | Initiates an interactive browser-based upstream IdP login redirect/callback flow unsuitable for headless MCP execution (inspect existing dry-run sessions via `get_idp_dry_run`). |
| `GET /t/{tenant_slug}/admin/hooks` | Returns raw server-side JavaScript lifecycle hook source code and REST hook wiring (policy metadata without secrets remains inspectable via `get_tenant_settings`). |
| `PUT /t/{tenant_slug}/admin/hooks` | Deploys executable JavaScript (`rquickjs`) and outbound REST hook endpoints into the authentication/token pipeline (code-execution and SSRF/exfiltration risk; `hooks` and `external_apis` are also blocked in `update_tenant_settings`). |
| `POST /t/{tenant_slug}/admin/tenants` | Creates tenants or mutates tenant issuer URLs, enablement state, and full embedded `TenantSettings` (including hooks/external APIs) with tenant-wide or platform-wide blast radius. |
| `GET /t/{tenant_slug}/admin/scopes/global` | Global scope definitions are already surfaced in the `global` field of `list_effective_scopes` (`GET /t/{tenant_slug}/admin/scopes`); the standalone global scope catalog endpoints are paired with global scope mutations. |
| `POST /t/{tenant_slug}/admin/scopes/global` | Mutates instance-wide global custom OAuth scopes affecting every tenant on the platform. |
| `DELETE /t/{tenant_slug}/admin/scopes/global/{name}` | Destructive deletion of an instance-wide global custom OAuth scope across all tenants. |
| `POST /t/{tenant_slug}/admin/config/import` | Bulk declarative bootstrap manifest import (with `overwrite` support) capable of overwriting tenants, users, clients, secrets, IdPs, and hooks across the entire platform. |
| `GET /t/{tenant_slug}/admin/config/export` | Bulk multi-tenant configuration export dumping users, clients, IdPs, hooks, and platform topology in a single manifest. |
| `PUT /t/{tenant_slug}/admin/settings` | Mutates the global `server_base_url`, rewriting OIDC issuer URLs, discovery metadata, and federation callback URLs across every tenant. |
| `DELETE /t/{tenant_slug}/admin/contracts/{slug}` | Destructive deletion of a token contract that active clients, protected resources, or tenant defaults may depend on. |
| `DELETE /t/{tenant_slug}/admin/global-contracts/{slug}` | Destructive deletion of an instance-wide global token contract that tenant contracts, clients, protected resources, or tenant defaults across the platform may extend or depend on. |
| `DELETE /t/{tenant_slug}/admin/resources/{id}` | Destructive deletion of an RFC 8707 protected resource definition referenced by client resource policies and token audiences. |
| `POST /t/{tenant_slug}/admin/auth-flows` | Creates custom authentication decision trees (MFA, passkey, IdP, and step-up routing); misconfiguration can weaken authentication requirements. |
| `PUT /t/{tenant_slug}/admin/auth-flows/{slug}` | Modifies live authentication flow graphs (e.g., removing MFA or step-up branches), risking authentication bypass or tenant lockout. |
| `DELETE /t/{tenant_slug}/admin/auth-flows/{slug}` | Destructive deletion of a custom authentication flow that clients or tenant defaults may reference. |
| `POST /t/{tenant_slug}/admin/user-stores` | Creates external user stores carrying sensitive credentials (`bind_password`, external Postgres `connection_url`) and raw SQL queries (read-only inspection and connectivity testing remain exposed via `list_user_stores`, `get_user_store`, and `test_user_store`). |
| `PUT /t/{tenant_slug}/admin/user-stores/{slug}` | Updates external user store credentials, LDAP filters, or SQL queries, risking credential leakage or authentication bypass. |
| `DELETE /t/{tenant_slug}/admin/user-stores/{slug}` | Destructive deletion of a user store; cascades removal of synced group memberships and breaks logins for bound users. |
| `GET /t/{tenant_slug}/admin/audit/events/export` | Bulk JSONL/CSV audit export is excluded from `rciam-mcp` to avoid pulling large potentially PII-bearing payloads into LLM context; use `list_audit_events` (bounded pagination) and `verify_audit_chain` for diagnostics, or `rciam api` for full exports. |
| `POST/PATCH /t/{tenant_slug}/admin/users/{user_id}/authenticators/*`, `/email-otp/change`, `/enrollment-invitations`, `/admin/authenticators/bulk/*` | Excluded from `rciam-mcp` because every mutation requires interactive phishing-resistant admin step-up (`fido`/`hwk` + recent `auth_time`) and explicit human confirmation (`confirm: true`). Metadata-only inspection is exposed via read-only tool `list_user_authenticators`. |
| `POST/PUT/DELETE /t/{tenant_slug}/admin/webhooks*`, `POST .../webhooks/{id}/test`, `POST .../deliveries/{delivery_id}/redrive` | Excluded from `rciam-mcp` because webhook creation/rotation returns plaintext HMAC signing secrets (risking exposure in LLM transcripts) and mutations redirect outbound tenant audit event streams to arbitrary URLs. Read-only inspection is exposed via `list_webhooks`, `get_webhook`, `list_webhook_deliveries`, and `list_webhook_event_types`. |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}` | Cascading destructive deletion of an organization together with its memberships, IdP bindings, and invitations. Use the Admin Console or `rciam org delete --yes`. |
| `POST /t/{tenant_slug}/admin/organizations/{org_id}/invitations` | Returns a plaintext one-time invitation token (`orginv_...`) in the response, risking credential leakage in LLM transcripts. Use the Admin Console or `rciam org invite`. |
| `DELETE /t/{tenant_slug}/admin/organizations/{org_id}/invitations/{invitation_id}` | Revoking pending invitations is excluded alongside creation to keep invitation lifecycle operations in human-operated workflows. Read-only inspection is exposed via `list_organization_invitations`. |
| `DELETE /t/{tenant_slug}/admin/roles/{role_id}` | Destructive deletion of an RBAC role cascades across all user, group, and client assignments. Use the Admin Console or `rciam role delete --yes`. |
| `DELETE /t/{tenant_slug}/admin/permissions/{permission_id}` | Destructive deletion of an RBAC permission detaches it from all roles and may break API authorization policies. Use the Admin Console or `rciam permission delete --yes`. |
| Mutating `is_system = true` RBAC roles/permissions | Blocked unconditionally by the core API (`409 Conflict`) to preserve built-in platform permission invariants. |
| `DELETE /t/{tenant_slug}/admin/users/{user_id}/identities/{identity_id}` | Force-unlinking a user's federated identity revokes IdP-synced memberships/roles and may disrupt user sign-in access. Read-only inspection is exposed via `list_user_federated_identities`; use the Admin Console or `rciam user unlink-identity --yes`. |
