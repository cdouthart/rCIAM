# Agentic Flows Guide

This guide describes how to configure and operate **agentic identity and delegation flows** in **rCIAM** using both the **Admin Console UI** and the **Admin/OAuth REST APIs**, along with common token request and exchange scenarios.

---

## Overview

rCIAM supports modern AI agent and service-to-service identity patterns built on standard OAuth 2.0 / OIDC protocols:

| Pattern | Grant / Mechanism | Identity & Delegation Semantics |
| :--- | :--- | :--- |
| **Autonomous Agent** | `client_credentials` | Agent acts under its own client identity (`sub = client_id`). |
| **User-Delegated Agent (OBO)** | `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) | Agent exchanges a user's token for a downscoped, audience-targeted token carrying an `act` (actor) claim. |
| **Multi-Hop Agent Chain** | Chained RFC 8693 Token Exchange | Downstream agents exchange an already-exchanged token; rCIAM nests `act` claims and enforces `max_delegation_depth`. |
| **Zero-Registration Agent** | Client ID Metadata Documents (CIMD) | Agent identifies itself with an `https://` URL pointing to a hosted metadata JSON document (with SSRF protections and `private_key_jwt` enforcement for OBO). |
| **Dynamically Registered Agent** | Dynamic Client Registration (RFC 7591) | Agents self-register via `POST /t/{tenant_slug}/oauth/register`, optionally gated by an Initial Access Token (`rciam:dcr`) or trusted Software Statement JWKS. |
| **Headless / CLI Agent** | Device Authorization Grant (RFC 8628) or Auth Code + PKCE (+ PAR) | Interactive user approval for CLI or local agents, optionally followed by token exchange for downstream tool calls. |
| **Sender-Constrained Agent** | DPoP (RFC 9449) | Binds issued/exchanged tokens to the agent's asymmetric keypair (`cnf.jkt`). |

All OAuth/OIDC protocol endpoints are tenant-scoped under `/t/{tenant_slug}/oauth/...`:
- Token endpoint: `POST /t/{tenant_slug}/oauth/token`
- Authorization endpoint: `GET /t/{tenant_slug}/oauth/authorize`
- Pushed Authorization Requests (PAR): `POST /t/{tenant_slug}/oauth/par`
- Device Authorization endpoint: `POST /t/{tenant_slug}/oauth/device_authorization`
- Dynamic Client Registration: `POST /t/{tenant_slug}/oauth/register`

---

## UI-Driven Configuration (Admin Console)

Sign in to the rCIAM Admin Console (for local Docker Compose, `http://localhost:3000`) and select your target tenant in the top bar.

### 1. Tenant Token Exchange & Agentic OBO Policy

Navigate to **Customization → Tenant Settings** and scroll to **Token Exchange & Agentic OBO Policy (RFC 8693)**:

- **Enabled OAuth 2.0 Grant Types**: Ensure `urn:ietf:params:oauth:grant-type:token-exchange` (and `client_credentials` / `urn:ietf:params:oauth:grant-type:device_code` as needed) are checked.
- **Token Exchange Enabled** (`polTeEnabled`, default: `true`): Master toggle for RFC 8693 token exchange in the tenant.
- **Require Scope Downscoping** (`polTeDownscope`, default: `true`): Ensures requested scopes in an exchange cannot exceed the scopes present in `subject_token` and must also be in the exchanging client's `allowed_scopes`.
- **Allow Impersonation (no `act`)** (`polTeAllowImpersonation`, default: `false`): When disabled, public clients (`auth_method = none`) cannot perform token exchange without an explicit `actor_token`. Confidential clients automatically record their `client_id` in the `act` claim.
- **Require `actor_token`** (`polTeRequireActorToken`, default: `false`): Requires an explicit `actor_token` parameter on every token exchange request.
- **Max Delegation Depth** (`polTeMaxDepth`, default: `3`, range `1..10`): Maximum nesting depth of the `act` claim in multi-hop agent chains.
- **Max Exchanged Token TTL** (`polTeMaxTtl`, default: `5m` / `300`s): Upper bound on exchanged token lifetime (accepts CLDR narrow duration like `5m`, `1m 30s`, or raw seconds). Effective TTL is `min(tenant.access_token_ttl_secs, max_ttl_secs, subject_token.exp - now)`.
- **Blocked Scopes (space-separated)** (`polTeBlockedScopes`, default: `rciam:admin rciam:admin:global offline_access`): Scopes that can never be issued via token exchange.
- **Allowed Target Audiences (comma-separated)** (`polTeAllowedAudiences`, default: empty = any): Restricts the `audience` or `resource` values an exchanged token may target (the tenant issuer itself is always permitted).

In the same **Tenant Settings** view, you can also configure **DPoP Proof-of-Possession Policy (RFC 9449)** (`DPoP Enabled`, `Require DPoP for Public Clients`, `Require DPoP-Nonce`, `Proof Max Age`, `Allowed Algorithms`).

### 2. Per-Client Agentic OBO Policy

Navigate to **Identity & Access → Applications / Clients**, click **+ New Client** (or **Edit** on an existing client), and configure:

- **Client Kind & Auth Method**: Prefer `confidential` with `private_key_jwt`, `client_secret_basic`, or `client_secret_post` for backend/orchestrator agents.
- **Allowed Grants**: Include `urn:ietf:params:oauth:grant-type:token-exchange` (and `client_credentials` if the agent also acts autonomously).
- **Allowed Scopes**: Space-separated scopes the agent client is permitted to request or receive.
- **Require DPoP-Bound Access Tokens (RFC 9449)**: Optionally require DPoP proofs on all token requests from this client.
- **Agentic OBO Policy (RFC 8693)** (bottom section of the client modal):
  - **Allowed Subject Clients** (comma-separated, empty = any): Restricts which upstream `client_id`s' tokens this agent is allowed to exchange (e.g., `dev-spa, orchestrator-agent`).
  - **Allowed Target Audiences** (comma-separated, empty = inherit tenant): Overrides the tenant's `allowed_audiences` for this specific client.
  - **Impersonation**: `Inherit tenant` | `Allow` | `Disallow` (`obo_policy.allow_impersonation`).
  - **Require `actor_token`**: `Inherit tenant` | `Require` | `Optional` (`obo_policy.require_actor_token`).

### 3. CIMD Policy (URL-Based Agent Clients)

Navigate to **Identity & Access → CIMD Policy**:

- **Enable CIMD (`https://` `client_id` resolution)** (default: `true`): Allows agents to use an `https://` metadata URL as their `client_id` without pre-registration.
- **Block private, loopback, and internal networks (SSRF protection)** (default: `true`): Blocks fetches to localhost, RFC 1918, and link-local addresses.
- **Allowed Domains / Blocked Domains**: Comma-separated hostnames or wildcard patterns (e.g., `agents.example.com, *.partner.org`).
- **Allowed CIMD Scopes / Allowed CIMD Grant Types**: Caps what scopes and grants CIMD-resolved clients may use (empty grants defaults to `authorization_code` and `refresh_token`; add `urn:ietf:params:oauth:grant-type:token-exchange` to permit CIMD agents to perform OBO).
- **Require `private_key_jwt` for CIMD Token Exchange (OBO)** (default: `true`): Enforces asymmetric client authentication (`private_key_jwt`) whenever a CIMD client requests `token-exchange`.
- **CIMD Resource Policy**: Controls RFC 8707 `resource` access (`deny_all` by default, `allow_policy_list`, or `allow_all_tenant_resources`, plus `Honor CIMD Document resources`).

### 4. Dynamic Client Registration (DCR)

Navigate to **Identity & Access → Dynamic Client Reg. (DCR)**:

- **DCR Enabled** (default: `false`): Enables `POST /t/{tenant_slug}/oauth/register`.
- **Require Initial Access Token** (default: `true`) & **Required Initial Access Scope** (default: `rciam:dcr`): Gates registration with a bearer token.
- **Allowed Auth Methods / Allowed Grants / Blocked Scopes / Allowed Scopes**: Constrains what dynamically registered agent clients can request.
- **Trusted Software Statement JWKS**: Optional JWKS JSON used to verify signed `software_statement` JWTs submitted by agent frameworks.

---

## API-Driven Configuration

### 1. Obtain an Admin Access Token

Use a confidential admin client with `rciam:admin` (or `rciam:admin:global`) scope:

```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost:8080/t/admin/oauth/token \
  -u "admin-confidential:dev-secret" \
  -d "grant_type=client_credentials" \
  -d "scope=rciam:admin" | jq -r '.access_token')
```

### 2. Configure Tenant Token Exchange & CIMD Settings

Fetch the current tenant settings (`GET /t/{tenant_slug}/admin/tenant/settings`), update `token_exchange` and/or `cimd`, and `PUT` the full settings object back:

```bash
curl -s -X PUT http://localhost:8080/t/my-tenant/admin/tenant/settings \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "access_token_ttl_secs": 900,
    "id_token_ttl_secs": 900,
    "refresh_token_ttl_secs": 2592000,
    "allowed_grants": [
      "authorization_code",
      "client_credentials",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:device_code",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "token_exchange": {
      "enabled": true,
      "allow_impersonation": false,
      "require_actor_token": false,
      "require_scope_downscoping": true,
      "max_delegation_depth": 3,
      "max_ttl_secs": 300,
      "blocked_scopes": ["rciam:admin", "rciam:admin:global", "offline_access"],
      "allowed_audiences": ["https://mcp-tools.internal", "https://billing-api.internal"]
    },
    "cimd": {
      "enabled": true,
      "block_private_networks": true,
      "allowed_domains": ["agents.example.com", "*.partner.org"],
      "blocked_domains": [],
      "allowed_scopes": ["openid", "profile", "tools:read", "tools:write"],
      "allowed_grants": [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange"
      ],
      "require_private_key_jwt_for_obo": true
    }
  }'
```

### 3. Register or Update an Agent Client with OBO Policy

Use `POST /t/{tenant_slug}/admin/clients` (upserts by `id`):

```bash
curl -s -X POST http://localhost:8080/t/my-tenant/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "orchestrator-agent",
    "name": "Orchestrator Agent",
    "kind": "confidential",
    "auth_method": "client_secret_basic",
    "secret": "orchestrator-secret",
    "allowed_grants": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": "tools:read tools:write",
    "consent_required": false,
    "dpop_bound_access_tokens": false,
    "enabled": true,
    "obo_policy": {
      "allow_impersonation": false,
      "require_actor_token": false,
      "allowed_subject_clients": ["web-app", "cli-agent"],
      "allowed_audiences": ["https://mcp-tools.internal"]
    }
  }'
```

### 4. Dynamic Client Registration (RFC 7591)

When DCR is enabled on the tenant, an agent can self-register at `POST /t/{tenant_slug}/oauth/register`:

```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/register \
  -H "Authorization: Bearer $DCR_INITIAL_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "ephemeral-research-agent",
    "token_endpoint_auth_method": "private_key_jwt",
    "grant_types": ["client_credentials"],
    "scope": "tools:read",
    "jwks_uri": "https://agents.example.com/.well-known/jwks.json",
    "dpop_bound_access_tokens": true
  }'
```

### 5. Declarative Bootstrap YAML

For Infrastructure-as-Code setups, place numbered YAML files inside `bootstrap.dir` (e.g., `config/bootstrap.d/02-agentic-flows.yaml`); files are applied in strict lexicographic order on startup.

The example manifest below provisions the `my-tenant` tenant, policies (`token_exchange`, `cimd`, `dpop`, `dcr`), and clients (`web-app`, `cli-agent`, `orchestrator-agent`, `sql-worker-agent`) used in the scenarios below:

```yaml
# config/bootstrap.d/02-agentic-flows.yaml
overwrite: false

tenants:
  - slug: my-tenant
    display_name: "Agentic Flows Demo"
    issuer: "http://localhost:8080/t/my-tenant"
    enabled: true
    settings:
      access_token_ttl_secs: 900
      id_token_ttl_secs: 900
      refresh_token_ttl_secs: 2592000
      require_pkce_for_public_clients: true
      allowed_grants:
        - authorization_code
        - client_credentials
        - refresh_token
        - urn:ietf:params:oauth:grant-type:device_code
        - urn:ietf:params:oauth:grant-type:token-exchange
      supported_scopes:
        - name: "tools:read"
          description: "Read-only access to MCP tools"
        - name: "tools:write"
          description: "Write access to MCP tools"
      token_exchange:
        enabled: true
        allow_impersonation: false
        require_actor_token: false
        require_scope_downscoping: true
        max_delegation_depth: 3
        max_ttl_secs: 300
        blocked_scopes:
          - rciam:admin
          - rciam:admin:global
          - offline_access
        allowed_audiences:
          - https://mcp-tools.internal
          - https://db-proxy.internal
          - https://billing-api.internal
      cimd:
        enabled: true
        block_private_networks: true
        allowed_domains:
          - agents.example.com
          - "*.partner.org"
        blocked_domains: []
        allowed_scopes:
          - openid
          - profile
          - tools:read
          - tools:write
        allowed_grants:
          - authorization_code
          - refresh_token
          - urn:ietf:params:oauth:grant-type:token-exchange
        require_private_key_jwt_for_obo: true
      dpop:
        enabled: true
        require_dpop_for_public_clients: false
        require_nonce: false
      dcr:
        enabled: true
        require_initial_access_token: true
        required_initial_access_scope: rciam:dcr
        allowed_auth_methods:
          - private_key_jwt
          - client_secret_basic
        allowed_grants:
          - client_credentials
        allowed_scopes:
          - tools:read
    clients:
      - id: web-app
        name: "Web Application"
        kind: public
        auth_method: none
        redirect_uris:
          - http://localhost:3000/callback
        allowed_grants:
          - authorization_code
          - refresh_token
        allowed_scopes: "openid profile tools:read tools:write"
        consent_required: false

      - id: cli-agent
        name: "CLI Agent"
        kind: public
        auth_method: none
        allowed_grants:
          - urn:ietf:params:oauth:grant-type:device_code
          - refresh_token
        allowed_scopes: "openid profile tools:read"
        consent_required: false

      - id: orchestrator-agent
        name: "Orchestrator Agent"
        kind: confidential
        auth_method: client_secret_basic
        secret: "orchestrator-secret"
        allowed_grants:
          - client_credentials
          - urn:ietf:params:oauth:grant-type:token-exchange
        allowed_scopes: "tools:read tools:write"
        consent_required: false
        dpop_bound_access_tokens: false
        obo_policy:
          allow_impersonation: false
          require_actor_token: false
          allowed_subject_clients:
            - web-app
            - cli-agent
          allowed_audiences:
            - https://mcp-tools.internal

      - id: sql-worker-agent
        name: "SQL Worker Agent"
        kind: confidential
        auth_method: client_secret_basic
        secret: "worker-secret"
        allowed_grants:
          - urn:ietf:params:oauth:grant-type:token-exchange
        allowed_scopes: "tools:read"
        consent_required: false
        obo_policy:
          allow_impersonation: false
          require_actor_token: false
          allowed_subject_clients:
            - orchestrator-agent
          allowed_audiences:
            - https://db-proxy.internal
    users:
      - email: "user@example.com"
        display_name: "Demo User"
        password: "Password123!"
        email_verified: true
```

---

## Common Token Request & Exchange Scenarios

### Scenario 1: Autonomous Agent (`client_credentials`)

An autonomous background agent authenticates as itself without a human user context.

**Request:**
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -u "orchestrator-agent:orchestrator-secret" \
  -d "grant_type=client_credentials" \
  -d "scope=tools:read" \
  -d "resource=https://mcp-tools.internal"
```

**Resulting JWT claims (key fields):**
```json
{
  "iss": "http://localhost:8080/t/my-tenant",
  "sub": "orchestrator-agent",
  "aud": "https://mcp-tools.internal",
  "client_id": "orchestrator-agent",
  "scope": "tools:read"
}
```
> **Note:** Public clients (`kind = public`) are rejected for `client_credentials` with `unauthorized_client`.

---

### Scenario 2: User-Delegated Agent (Single-Hop OBO Token Exchange)

A user signs into `web-app` and receives a user access token (`USER_TOKEN` with `sub: "user-123"`, `client_id: "web-app"`, `scope: "openid profile tools:read tools:write"`). `web-app` calls `orchestrator-agent`, which exchanges `USER_TOKEN` for a downscoped token targeted at `https://mcp-tools.internal`.

**Request:**
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -u "orchestrator-agent:orchestrator-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=${USER_TOKEN}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "audience=https://mcp-tools.internal" \
  -d "scope=tools:read"
```

**Response:**
```json
{
  "access_token": "<jwt>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "tools:read"
}
```

**Resulting JWT claims:**
```json
{
  "iss": "http://localhost:8080/t/my-tenant",
  "sub": "user-123",
  "aud": "https://mcp-tools.internal",
  "client_id": "orchestrator-agent",
  "scope": "tools:read",
  "act": {
    "sub": "orchestrator-agent"
  }
}
```

**How rCIAM enforces guardrails here:**
1. Verifies `subject_token` (decrypting first if it is a JWE) against the tenant's JWKS and issuer.
2. Checks `client.obo_policy.allowed_subject_clients` (if non-empty, `subject_token.client_id` must match).
3. Sets `act` to `{"sub": "orchestrator-agent"}` because the client authenticated (not `auth_method = none`).
4. Enforces `require_scope_downscoping`: `tools:read` must be in both `subject_token.scope` and `orchestrator-agent.allowed_scopes`, and not in `blocked_scopes`.
5. Clamps `exp` to `min(tenant.access_token_ttl_secs, token_exchange.max_ttl_secs, subject_token.exp - now)`.

---

### Scenario 3: Explicit Actor Delegation (`actor_token`)

When `require_actor_token = true` (at tenant or client level), or when a shared gateway exchanges a token on behalf of a specific sub-agent identity, pass both `subject_token` and `actor_token`.

**Request:**
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -u "orchestrator-agent:orchestrator-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=${USER_TOKEN}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "actor_token=${AGENT_TOKEN}" \
  -d "actor_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "audience=https://mcp-tools.internal" \
  -d "scope=tools:read"
```

Supported values for `subject_token_type` and `actor_token_type` are:
- `urn:ietf:params:oauth:token-type:access_token`
- `urn:ietf:params:oauth:token-type:jwt`

The `act` claim's `sub` is populated from `actor_token.sub`.

---

### Scenario 4: Multi-Hop Agent-to-Agent Delegation Chain

`orchestrator-agent` passes its exchanged token (`OBO_TOKEN_1`, which already contains `"act": {"sub": "orchestrator-agent"}`) to `sql-worker-agent`. `sql-worker-agent` exchanges `OBO_TOKEN_1` for a token targeting `https://db-proxy.internal`.

**Request (from `sql-worker-agent`):**
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -u "sql-worker-agent:worker-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=${OBO_TOKEN_1}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "audience=https://db-proxy.internal" \
  -d "scope=tools:read"
```

**Resulting `act` claim (nested chain):**
```json
{
  "sub": "user-123",
  "act": {
    "sub": "sql-worker-agent",
    "act": {
      "sub": "orchestrator-agent"
    }
  }
}
```

If the resulting `act` chain depth exceeds `token_exchange.max_delegation_depth` (default `3`), rCIAM rejects the request with `403` / `access_denied`.

---

### Scenario 5: CIMD-Identified Agent (`https://` `client_id`)

An external agent hosts a Client ID Metadata Document at `https://agents.example.com/planner.json` containing its `jwks` / `jwks_uri`, `grant_types`, and `token_endpoint_auth_method: "private_key_jwt"`.

When `cimd.require_private_key_jwt_for_obo = true` (default), any CIMD client requesting `urn:ietf:params:oauth:grant-type:token-exchange` **must** authenticate using `private_key_jwt`:

```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "client_id=https://agents.example.com/planner.json" \
  -d "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  -d "client_assertion=${CLIENT_ASSERTION_JWT}" \
  -d "subject_token=${USER_TOKEN}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "audience=https://mcp-tools.internal" \
  -d "scope=tools:read"
```

---

### Scenario 6: CLI / Headless Agent Authorization (Device Flow)

For a local CLI agent that cannot receive browser redirects:

1. **Initiate device authorization:**
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/device_authorization \
  -d "client_id=cli-agent" \
  -d "scope=openid profile tools:read"
```
2. Display `verification_uri_complete` (or `verification_uri` + `user_code`) to the user.
3. **Poll `/oauth/token`** at the returned `interval` until the user approves:
```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  -d "client_id=cli-agent" \
  -d "device_code=${DEVICE_CODE}"
```
4. The CLI agent can then use the issued access token directly, or pass it to a backend agent for RFC 8693 OBO token exchange.

---

### Scenario 7: Sender-Constrained Agent Tokens (DPoP, RFC 9449)

When `dpop_bound_access_tokens = true` on the client (or `dpop.require_dpop_for_public_clients = true` on the tenant), the agent includes a signed `DPoP` proof JWT header on its `/oauth/token` request:

```bash
curl -s -X POST http://localhost:8080/t/my-tenant/oauth/token \
  -H "DPoP: ${DPOP_PROOF_JWT}" \
  -u "orchestrator-agent:orchestrator-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=${USER_TOKEN}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "scope=tools:read"
```

If `dpop.require_nonce = true` and no valid `DPoP-Nonce` was included, rCIAM responds with `400 Bad Request` (`error: "use_dpop_nonce"`) and a `DPoP-Nonce` response header for the agent to retry. On success, `token_type` is `"DPoP"` and the JWT includes `"cnf": {"jkt": "<thumbprint>"}`.

---

## Error Reference & Observability

| OAuth Error | HTTP Status | Common Cause in Agentic Flows |
| :--- | :--- | :--- |
| `unauthorized_client` | 400 / 401 | `token_exchange.enabled = false`, client lacks `token-exchange` grant, or CIMD client attempted OBO without `private_key_jwt`. |
| `invalid_request` | 400 | Missing `subject_token` / `subject_token_type`, unsupported token type, `require_actor_token = true` without `actor_token`, or `audience` not in `allowed_audiences`. |
| `invalid_grant` | 400 | `subject_token` or `actor_token` signature/issuer/expiry validation failed, or missing `sub` claim. |
| `access_denied` | 403 | `subject_token.client_id` not in `allowed_subject_clients`, public client attempted exchange with `allow_impersonation = false`, or `act` chain exceeded `max_delegation_depth`. |
| `invalid_scope` | 400 | Requested scope is in `blocked_scopes`, missing from client's `allowed_scopes`, or exceeds `subject_token` scopes when `require_scope_downscoping = true`. |
| `invalid_target` | 400 | RFC 8707 `resource` parameter is not permitted by `allowed_audiences` or resource policy. |

All token issuance, token exchange, DCR, and admin policy changes emit structured, PII-safe audit events. See [Audit Events & SIEM Integration](file:///home/cdouthart/dev/rCIAM/docs/audit-events.md) for details.
