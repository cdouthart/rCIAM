# rCIAM CLI User Guide (`rciam`)

`rciam` is an agent-friendly, `gh`-style command-line interface for **rCIAM** built in [`apps/cli`](../apps/cli). It communicates exclusively with `rciam-server` over HTTP via the shared [`rciam-client`](../crates/client) crate, keeping the core REST API and OpenAPI 3.1 specification as the single source of truth.

Every command outputs structured JSON to `stdout` and errors/diagnostics to `stderr`, with deterministic exit codes and built-in `--dry-run` support for safe automation and agentic workflows.

---

## Table of Contents

- [Installation & Building](#installation--building)
- [Quick Start](#quick-start)
- [Configuration & Profiles](#configuration--profiles)
- [Global Flags](#global-flags)
- [Exit Codes](#exit-codes)
- [Authentication (`rciam auth`)](#authentication-rciam-auth)
- [Live Schema Discovery (`rciam schema`)](#live-schema-discovery-rciam-schema)
- [Raw API Escape Hatch (`rciam api`)](#raw-api-escape-hatch-rciam-api)
- [Command Reference](#command-reference)
  - [Discovery (`rciam discovery`)](#discovery-rciam-discovery)
  - [Tenants & Settings (`rciam tenant`)](#tenants--settings-rciam-tenant)
  - [Clients (`rciam client`)](#clients-rciam-client)
  - [Protected Resources (`rciam resource`)](#protected-resources-rciam-resource)
  - [Users (`rciam user`)](#users-rciam-user)
  - [Groups (`rciam group`)](#groups-rciam-group)
  - [Sessions (`rciam session`)](#sessions-rciam-session)
  - [Scopes (`rciam scope`)](#scopes-rciam-scope)
  - [Token Contracts (`rciam contract`)](#token-contracts-rciam-contract)
  - [Authentication Flows (`rciam auth-flow`)](#authentication-flows-rciam-auth-flow)
  - [Identity Providers (`rciam idp`)](#identity-providers-rciam-idp)
  - [User Stores (`rciam user-stores`)](#user-stores-rciam-user-stores)
  - [Event Webhooks (`rciam webhook`)](#event-webhooks-rciam-webhook)
  - [Organizations (`rciam org`)](#organizations-rciam-org)
  - [Keys & JWKS (`rciam key`)](#keys--jwks-rciam-key)
- [Agentic & Scripting Recipes](#agentic--scripting-recipes)
- [Safety & `rciam` vs `rciam-mcp`](#safety--rciam-vs-rciam-mcp)
- [Troubleshooting](#troubleshooting)

---

## Installation & Building

Build the binary from the workspace root:

```bash
# Debug build
cargo build --bin rciam

# Release build (target/release/rciam)
cargo build --release --bin rciam

# Run directly via Cargo
cargo run --bin rciam -- --help
```

To build all workspace binaries (including `rciam`):

```bash
make build
```

Verify your installation:

```bash
rciam --version
rciam --help
```

---

## Quick Start

```bash
# 1. Authenticate (non-interactive token from environment)
printenv MY_RCIAM_TOKEN | rciam auth login \
  --url http://127.0.0.1:8080 \
  --tenant admin \
  --token-stdin

# 2. Check active configuration (never prints the raw token)
rciam auth status

# 3. Inspect live API endpoints
rciam schema --summary

# 4. List clients in the active tenant
rciam client list

# 5. Preview a mutating request without sending it
rciam api POST /t/admin/admin/clients --input payload.json --dry-run
```

---

## Configuration & Profiles

### Resolution Precedence

Settings are resolved in the following order (highest priority first):

1. **CLI flags**: `--url`, `--tenant` (`-t`), `--token`, `--profile` (`-P`)
2. **Environment variables**: `RCIAM_URL`, `RCIAM_TENANT`, `RCIAM_TOKEN`, `RCIAM_PROFILE`
3. **Active profile** in the CLI config file
4. **Built-in defaults**: URL `http://127.0.0.1:8080`, profile `default`

### Config File Location & Format

The CLI stores profiles at:

1. `$RCIAM_CONFIG` if set
2. `$XDG_CONFIG_HOME/rciam/config.json` if set
3. `~/.config/rciam/config.json`

On Unix systems, the config file is automatically written with **`0600`** permissions.

Example multi-profile config:

```json
{
  "active_profile": "local",
  "profiles": {
    "local": {
      "url": "http://127.0.0.1:8080",
      "tenant": "admin",
      "access_token": "<token>"
    },
    "staging": {
      "url": "https://auth.staging.example.com",
      "tenant": "ops",
      "client_id": "rciam-cli",
      "access_token": "<token>",
      "refresh_token": "<refresh-token>"
    }
  }
}
```

Switch profiles per command with `-P` / `--profile` or `RCIAM_PROFILE`:

```bash
rciam --profile staging client list
RCIAM_PROFILE=staging rciam user list --limit 10
```

### Environment Variables

| Variable | Description |
| --- | --- |
| `RCIAM_URL` | Base `http(s)://` URL of `rciam-server` |
| `RCIAM_TENANT` | Default tenant slug (validated against path traversal/special characters) |
| `RCIAM_TOKEN` | Bearer access token (overrides saved profile token) |
| `RCIAM_PROFILE` | Named profile to load from the config file |
| `RCIAM_CONFIG` | Explicit path to the CLI JSON config file |

---

## Global Flags

All global flags can be placed before or after the subcommand.

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--url <URL>` | | `http://127.0.0.1:8080` | Base URL of `rciam-server` (`env: RCIAM_URL`) |
| `--tenant <SLUG>` | `-t` | profile / unset | Default tenant slug (`env: RCIAM_TENANT`) |
| `--token <TOKEN>` | | profile / unset | Bearer access token (`env: RCIAM_TOKEN`; prefer `RCIAM_TOKEN` or `auth login --token-stdin` on multi-user hosts to keep tokens out of process arguments) |
| `--profile <NAME>` | `-P` | `default` | Named profile in the config file (`env: RCIAM_PROFILE`) |
| `--compact` | | `false` | Emit compact single-line JSON output |
| `--dry-run` | | `false` | Print `{ dry_run, method, url, body }` JSON without sending the HTTP request |
| `--help` | `-h` | | Print help for the command or subcommand |
| `--version` | `-V` | | Print CLI version |

---

## Exit Codes

`rciam` returns deterministic exit codes so scripts and agents can branch reliably without parsing error strings:

| Code | Meaning | Common Causes |
| --- | --- | --- |
| `0` | Success | Request succeeded (`HTTP 2xx`) or `--dry-run` completed |
| `1` | API / transport error | `HTTP 5xx`, `HTTP 400`/`409`/`422`, connection refused, timeout, invalid JSON response |
| `2` | Usage / validation error | Missing `--yes` on destructive action, invalid UUID/slug/`client_id`, invalid URL, cross-origin `api` path, unreadable input file |
| `3` | Auth error | `HTTP 401 Unauthorized`, `HTTP 403 Forbidden`, expired/denied device flow |
| `4` | Not found | `HTTP 404 Not Found` |

Example check in bash:

```bash
if ! rciam user get "$USER_ID" > user.json; then
  code=$?
  case "$code" in
    3) echo "Authentication failed — run 'rciam auth login'" >&2 ;;
    4) echo "User not found" >&2 ;;
    *) echo "Request failed (exit $code)" >&2 ;;
  esac
  exit "$code"
fi
```

---

## Authentication (`rciam auth`)

### Save a token non-interactively (`--token-stdin`)

Reading the token from `stdin` keeps secrets out of shell history and process arguments:

```bash
printenv MY_TOKEN | rciam auth login \
  --url http://127.0.0.1:8080 \
  --tenant admin \
  --token-stdin
```

To save into a specific named profile:

```bash
printenv STAGING_TOKEN | rciam --profile staging auth login \
  --url https://auth.staging.example.com \
  --tenant admin \
  --token-stdin
```

### Interactive login via OAuth 2.0 Device Flow

Ideal for headless terminals, SSH sessions, and CLI workflows:

```bash
rciam auth login \
  --url http://127.0.0.1:8080 \
  --tenant admin \
  --client-id rciam-cli \
  --scope "openid profile email rciam:admin"
```

The local development bootstrap ([`config/admin-bootstrap.yaml`](../config/admin-bootstrap.yaml)) pre-registers a public `rciam-cli` client enabled for the Device Authorization grant (`urn:ietf:params:oauth:grant-type:device_code`). `rciam` fetches `/t/{tenant}/.well-known/openid-configuration`, validates that the discovery endpoints match the configured origin, requests a device code, prints the verification URL and user code to `stderr`, polls the token endpoint (handling `authorization_pending` and `slow_down`), and atomically stores the resulting `access_token` (and `refresh_token`, if returned) in the active profile.

### Inspect active status

```bash
rciam auth status
```

Example output (raw tokens are never printed):

```json
{
  "authenticated": true,
  "config_path": "/home/alice/.config/rciam/config.json",
  "profile": "default",
  "tenant": "admin",
  "token_source": "profile",
  "url": "http://127.0.0.1:8080"
}
```

`token_source` is one of `flag`, `env`, `profile`, or `none`.

### Log out

Clears `access_token` and `refresh_token` from the active profile while keeping its `url` and `tenant`:

```bash
rciam auth logout
```

---

## Live Schema Discovery (`rciam schema`)

`rciam schema` fetches `/openapi.json` directly from the live `rciam-server`, allowing humans and agents to inspect exact routes and request/response schemas without guessing.

```bash
# Full OpenAPI 3.1 document
rciam schema

# Compact list of all endpoints ({method, path, summary})
rciam schema --summary

# Filter compact endpoints by substring (matches path, method, or summary)
rciam schema contracts --summary

# Inspect full OpenAPI path objects matching a substring
rciam schema /admin/clients

# Inspect component schemas matching a substring
rciam schema AuthContext --schemas
```

---

## Raw API Escape Hatch (`rciam api`)

Like `gh api`, `rciam api` lets you call **any** endpoint on `rciam-server` immediately—even endpoints without a dedicated resource subcommand—using the configured base URL, auth token, and correlation IDs.

```text
rciam api <METHOD> <PATH> [-f|--input <FILE|->] [-H|--header <NAME: VALUE>]... [--raw]
```

Examples:

```bash
# Simple GET
rciam api GET /t/admin/admin/clients

# Compact single-line output for piping
rciam api GET /t/admin/admin/clients --compact | jq '.[].id'

# PUT JSON from a file
rciam api PUT /t/admin/admin/contracts/default --input contract.json

# POST JSON from stdin
echo '{"name":"engineering","description":"Eng team"}' | \
  rciam api POST /t/admin/admin/groups --input -

# Custom request headers (repeatable)
rciam api POST /t/admin/admin/clients \
  -H "x-caller-agent: ci-bot" \
  -H "content-type: application/json" \
  -f client.json

# Raw response body (skip JSON pretty-printing, useful for YAML/text)
rciam api GET /openapi.yaml --raw

# Preview request without executing
rciam api DELETE /t/admin/admin/resources/00000000-0000-0000-0000-000000000001 --dry-run
```

**Origin safety guard:** `rciam api` only accepts relative paths (e.g. `/t/admin/...` or `/openapi.json`) and rejects absolute URLs or paths that resolve outside the configured `--url` origin (exit code `2`).

---

## Command Reference

All resource commands below use the active `--tenant` (from flag, `RCIAM_TENANT`, or profile) unless noted otherwise. Pass `--input -` to read JSON payloads from `stdin`, or `--input path/to/file.json` to read from a file.

### Discovery (`rciam discovery`)

```bash
# OIDC Discovery metadata (/.well-known/openid-configuration)
rciam discovery openid

# RFC 8414 OAuth 2.0 Authorization Server Metadata (/.well-known/oauth-authorization-server)
rciam discovery oauth-authorization-server

# RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
rciam discovery protected-resource

# Public JSON Web Key Set (JWKS)
rciam discovery jwks
```

### Tenants & Settings (`rciam tenant`)

```bash
# List all tenants (requires rciam:admin:global)
rciam tenant list

# Create or update a tenant from JSON (requires rciam:admin:global)
rciam tenant upsert --input tenant.json

# Fetch tenant metadata and policy settings (returns TenantSummaryDto)
rciam tenant settings

# Update tenant settings (fetches current settings and merges top-level keys by default;
# also unwraps TenantSummaryDto.settings when piped from `rciam tenant settings`)
echo '{"access_token_ttl_secs": 1800}' | rciam tenant update-settings --input -

# Replace the entire TenantSettings object instead of merging
rciam tenant update-settings --input full-tenant-settings.json --replace

# Preview a settings update without sending it
rciam tenant update-settings --input tenant-settings.json --dry-run

# Fetch global platform settings (requires rciam:admin:global)
rciam tenant global-settings

# Update global platform settings (requires rciam:admin:global)
echo '{"server_base_url": "https://auth.example.com"}' | rciam tenant update-global-settings --input -
```

### Clients (`rciam client`)

```bash
# List OAuth 2.0 / OIDC clients in the active tenant
rciam client list

# Get user/group login assignments for a client
rciam client assignments my-web-app

# Create or update a client from JSON (supports optional "organization_mode": "disabled"|"optional"|"required")
rciam client upsert --input client.json

# Replace user/group assignments for a client
rciam client set-assignments my-web-app --input assignments.json

# Inspect client secret rotation policy
rciam client secret-rotation my-web-app

# Update client secret rotation policy
rciam client update-secret-rotation my-web-app --input rotation.json

# Delete client secret-rotation webhook (requires --yes)
rciam client delete-secret-webhook my-web-app --yes
```

### Protected Resources (`rciam resource`)

```bash
# List RFC 8707 protected resources
rciam resource list

# Create or update a protected resource
rciam resource upsert --input resource.json

# Delete a protected resource by UUID (requires --yes)
rciam resource delete 00000000-0000-0000-0000-000000000001 --yes
```

### Users (`rciam user`)

```bash
# List users (limit must be 1..=200)
rciam user list
rciam user list --limit 25 --offset 50 --search alice

# Get a single user by UUID
rciam user get 00000000-0000-0000-0000-000000000001

# List metadata-only authenticators enrolled by a user
rciam user authenticators 00000000-0000-0000-0000-000000000001

# Unlock a locked user account and reset failed login counters
rciam user unlock 00000000-0000-0000-0000-000000000001
```

### Groups (`rciam group`)

```bash
# List groups in the active tenant
rciam group list

# List members of a group by UUID
rciam group members 00000000-0000-0000-0000-000000000001

# Create or update a group
rciam group upsert --input group.json

# Update an existing group's name/description by UUID
rciam group update 00000000-0000-0000-0000-000000000001 --input group-update.json
```

### Sessions (`rciam session`)

```bash
# List active sessions
rciam session list

# Extend a session by a duration in seconds (or via --input extend.json)
rciam session extend 00000000-0000-0000-0000-000000000001 --seconds 3600
rciam session extend 00000000-0000-0000-0000-000000000001 --input extend.json

# Revoke a single session by UUID (requires --yes)
rciam session revoke 00000000-0000-0000-0000-000000000001 --yes
```

### Scopes (`rciam scope`)

```bash
# List global, tenant, and effective OAuth/OIDC scopes
rciam scope list
```

### Token Contracts (`rciam contract`)

```bash
# List tenant token contracts
rciam contract list

# List global token contracts (requires rciam:admin:global)
rciam contract list-global

# Dry-run evaluate a contract against an AuthContext (or full TestTokenContractRequest)
# Pass --global to test a global token contract instead of a tenant contract.
rciam contract test default --input - <<'EOF'
{
  "stage": "pre_token_issue",
  "tenant_id": "00000000-0000-0000-0000-000000000001",
  "tenant_slug": "admin",
  "request": {
    "client_id": "my-web-app",
    "scopes": ["openid", "profile", "email"]
  },
  "user": {
    "id": "00000000-0000-0000-0000-000000000042",
    "email": "alice@example.com",
    "email_verified": true
  },
  "groups": ["engineering"]
}
EOF

# Create or update a tenant token contract
rciam contract upsert default --input contract.json

# Create or update a global token contract (requires rciam:admin:global)
rciam contract upsert-global base-claims --input global-contract.json

# Delete a tenant token contract (requires --yes)
rciam contract delete old-contract --yes

# Delete a global token contract (requires --yes and rciam:admin:global)
rciam contract delete-global old-global-contract --yes
```

### Authentication Flows (`rciam auth-flow`)

```bash
# List custom authentication flows
rciam auth-flow list

# Get a single authentication flow by slug
rciam auth-flow get step-up-mfa
```

### Identity Providers (`rciam idp`)

```bash
# List configured upstream identity providers
rciam idp list

# Discover metadata from an external OIDC issuer URL
rciam idp discover https://accounts.example.com

# Initiate a new IdP dry-run diagnostic session
rciam idp start-dry-run okta-prod

# Inspect an IdP dry-run diagnostic session
rciam idp dry-run okta-prod 00000000-0000-0000-0000-000000000001
```

### User Stores (`rciam user-stores`)

Manage pluggable per-tenant user stores (LDAP directories and external PostgreSQL databases). Secrets (`bind_password`, `connection_url`) are write-only, encrypted at rest, and redacted in `list`/`get` responses (`has_bind_password` / `has_connection_url`).

```bash
# List configured user stores (secrets redacted)
rciam user-stores list

# Get a single user store by slug (secrets redacted)
rciam user-stores get corp-ldap

# Create a user store from a file or stdin (`-`)
rciam user-stores create --input - <<'EOF'
{
  "slug": "corp-ldap",
  "display_name": "Corporate LDAP (LLDAP)",
  "kind": "ldap",
  "priority": 10,
  "enabled": true,
  "allow_email_linking": false,
  "ldap": {
    "url": "ldap://lldap:3890",
    "tls_mode": "none",
    "bind_dn": "uid=admin,ou=people,dc=rciam,dc=local",
    "bind_password": "adminpass",
    "user_search_base": "ou=people,dc=rciam,dc=local",
    "user_search_filter": "(|(uid={0})(mail={0}))",
    "member_of_attribute": "memberOf",
    "extract_cn_from_dn": true,
    "password_reset_mode": "self_service_url",
    "self_service_reset_url": "http://localhost:17170/reset-password/step1"
  }
}
EOF

# Update an existing user store (omit secret fields to keep stored credentials)
rciam user-stores update corp-ldap --input ldap-store.json

# Test connectivity, bind/auth, and optional user/group lookup
rciam user-stores test corp-ldap --identifier jdoe

# Delete a user store by slug (requires --yes; preview with --dry-run)
rciam user-stores delete corp-ldap --dry-run
rciam user-stores delete corp-ldap --yes
```

To wire a user store into an authentication flow from the CLI (e.g. LDAP-only login with required TOTP MFA), use `rciam api`:

```bash
rciam api POST /t/admin/admin/auth-flows --input - <<'EOF'
{
  "slug": "ldap-mfa",
  "display_name": "LDAP + Required TOTP MFA",
  "enabled": true,
  "root": {
    "type": "sub_flow",
    "id": "root",
    "name": "LDAP + MFA",
    "requirement": "required",
    "steps": [
      {
        "type": "sub_flow",
        "id": "primary",
        "name": "Primary Auth",
        "requirement": "required",
        "steps": [
          {
            "type": "authenticator",
            "id": "ldap-password",
            "kind": "password",
            "requirement": "required",
            "config": { "user_store_slugs": ["corp-ldap"] }
          }
        ]
      },
      {
        "type": "sub_flow",
        "id": "mfa",
        "name": "Second Factor",
        "requirement": "required",
        "steps": [
          {
            "type": "authenticator",
            "id": "totp",
            "kind": "totp",
            "requirement": "required",
            "config": { "mfa_enforcement": "required_with_inline_enrollment" }
          }
        ]
      }
    ]
  }
}
EOF
```

See [Pluggable User Stores & Account Recovery](user-stores.md) for external PostgreSQL, multi-store hybrid flows, and identifier-first examples.

### Event Webhooks (`rciam webhook`)

```bash
# List available audit event types and wildcard prefixes
rciam webhook event-types

# List subscriptions (signing secrets are never returned)
rciam webhook list

# Get a subscription by UUID
rciam webhook get 01950f4b-0000-7000-8000-000000000001

# Create a subscription (signing_secret is returned once)
rciam webhook create --input - <<'EOF'
{
  "name": "CRM Sync",
  "url": "https://hooks.example.com/rciam",
  "event_types": ["User.*", "Login.Success"],
  "max_retries": 5,
  "timeout_ms": 10000
}
EOF

# Update a subscription (set rotate_signing_secret: true to rotate)
rciam webhook update 01950f4b-0000-7000-8000-000000000001 --input webhook.json

# Send a synchronous Webhook.Test event
rciam webhook test 01950f4b-0000-7000-8000-000000000001

# Inspect dead-letter deliveries
rciam webhook deliveries 01950f4b-0000-7000-8000-000000000001 --status dead_letter --limit 25

# Redrive a dead-letter delivery (preserves X-rCIAM-Delivery-Id)
rciam webhook redrive 01950f4b-0000-7000-8000-000000000001 01950f4c-0000-7000-8000-000000000002

# Delete a subscription (requires --yes; preview with --dry-run)
rciam webhook delete 01950f4b-0000-7000-8000-000000000001 --dry-run
rciam webhook delete 01950f4b-0000-7000-8000-000000000001 --yes
```

See [General-Purpose Event Webhooks](webhooks.md) for payload envelopes, HMAC-SHA256 verification, and retry semantics.

### Organizations (`rciam org`)

Alias: `rciam organization`.

```bash
# List organizations (optional search filter)
rciam org list --q acme

# Inspect a single organization by UUID or slug
rciam org get acme-b2b

# Create or update an organization from JSON
rciam org create --input org.json
rciam org update acme-b2b --input org-patch.json

# Manage members (paginated)
rciam org members acme-b2b --limit 50 --offset 0
rciam org add-member acme-b2b --user-id 01950f4b-0000-7000-8000-000000000001 --role org_admin --role billing
rciam org remove-member acme-b2b 01950f4b-0000-7000-8000-000000000001 --yes

# Manage upstream IdP bindings & Home-Realm Discovery (HRD)
rciam org idps acme-b2b
rciam org bind-idp acme-b2b --idp-id 01950f4c-0000-7000-8000-000000000002 --auto-redirect
rciam org unbind-idp acme-b2b 01950f4c-0000-7000-8000-000000000002 --yes

# Manage invitations (raw tokens are returned once on create and redacted on list)
rciam org invitations acme-b2b
rciam org invite acme-b2b --email alice@acme-b2b.test --role member --ttl-secs 604800 --send-email
rciam org revoke-invitation acme-b2b 01950f4d-0000-7000-8000-000000000003 --yes

# Delete an organization (cascades members, IdP bindings, invitations; requires --yes)
rciam org delete acme-b2b --dry-run
rciam org delete acme-b2b --yes
```

See [B2B Organizations & Email-Domain HRD](organizations.md) for OAuth parameter rules, HRD resolution, branding overrides, and token contract claims.

### RBAC (`rciam role`, `rciam permission`, assignments & simulator)

```bash
# Roles (tenant-scoped or client-scoped via --client-id)
rciam role list
rciam role create --name billing_manager --display-name "Billing Manager"
rciam role create --name editor --client-id web-spa
rciam role get <role-uuid>
rciam role update <role-uuid> --description "Manages billing"
rciam role permissions <role-uuid>
rciam role set-permissions <role-uuid> --permission-id <perm-uuid>
rciam role delete <role-uuid> --yes

# Permissions (tenant-global or RFC 8707 resource-bound via --resource-id)
rciam permission list
rciam permission list --resource-id <resource-uuid>
rciam permission create --name orders:write --resource-id <resource-uuid>
rciam permission delete <perm-uuid> --yes

# Role assignments & Effective Access Simulator
rciam user roles <user-uuid>
rciam user set-roles <user-uuid> --role-id <role-uuid> [--organization-id <org-uuid>]
rciam user effective-access <user-uuid> --client-id web-spa --organization acme --resource https://api.example/orders --scope "openid orders:read"
rciam user identities <user-uuid>
rciam user unlink-identity <user-uuid> <identity-uuid> --yes
rciam group roles <group-uuid>
rciam group set-roles <group-uuid> --role-id <role-uuid> [--organization-id <org-uuid>]
rciam client roles <client-id>
rciam client set-roles <client-id> --role-id <role-uuid>
```

See [RBAC](rbac.md) for token emission rules, audience filtering, B2B organization unification, and transient federated IdP mapping.

### Keys & JWKS (`rciam key`)

```bash
# List public signing/encryption key metadata (private keys are never returned)
rciam key list

# Fetch the tenant public JWKS document
rciam key jwks
```

---

## Agentic & Scripting Recipes

### Discover → Inspect → Call

When an agent needs to call an endpoint that isn't a dedicated subcommand:

```bash
# 1. Find the endpoint
rciam schema audit --summary --compact

# 2. Check the exact request/response schema
rciam schema /admin/audit --compact

# 3. Execute with --dry-run first, then drop --dry-run
rciam api GET /t/admin/admin/clients --dry-run
rciam api GET /t/admin/admin/clients --compact | jq 'length'
```

### Pipe payloads between commands

```bash
# Export a contract, transform to an UpsertTokenContractRequest payload with jq, and dry-run the update
rciam contract list --compact \
  | jq '.[] | select(.slug == "default") | {display_name, extends, claims}' \
  | rciam contract upsert default --input - --dry-run

# Inspect current tenant settings, tweak one field, and dry-run the merged update
rciam tenant settings --compact \
  | jq '.settings | {access_token_ttl_secs: (.access_token_ttl_secs + 300)}' \
  | rciam tenant update-settings --input - --dry-run
```

### Find and revoke stale sessions safely

```bash
rciam session list --compact | jq -r '.[].id' | while read -r sid; do
  rciam session revoke "$sid" --dry-run
done
```

---

## Safety & `rciam` vs `rciam-mcp`

- **Destructive action guard**: `client delete-secret-webhook`, `resource delete`, `session revoke`, `contract delete`, `contract delete-global`, `user-stores delete`, `webhook delete`, `org delete`, `org remove-member`, `org unbind-idp`, and `org revoke-invitation` refuse to run without `--yes` (exit code `2`). Passing `--dry-run` skips the check and prints the request preview without executing it.
- **No secret leakage in status/debug & atomic `0600` credentials**: `rciam auth status` never prints raw access/refresh tokens, `Debug` implementations redact bearer tokens, and `config.json` is written atomically via a `0600` temporary file inside a `0700` directory. On shared hosts, prefer `RCIAM_TOKEN` or `rciam auth login --token-stdin` over `--token <TOKEN>`.
- **Path, redirect & origin validation**: `rciam-client` disables automatic HTTP redirect following, validates tenant slugs, contract/flow slugs, `client_id` values, and UUIDs before issuing requests, and `rciam api` blocks cross-origin URLs and `..` path traversal.
- **High-risk & specialized endpoints via `rciam api`**: Sensitive lifecycle operations—such as manual client secret rotation (`POST .../clients/{id}/rotate-secret`), signing-key generation/rotation/deactivation (`POST .../keys/{generate,rotate}`, `POST .../keys/{id}/deactivate`), JavaScript hook deployment (`GET`/`PUT .../admin/hooks`), bulk configuration import/export (`POST`/`GET .../admin/config/{import,export}`), and user/IdP/auth-flow mutations—are intentionally accessed explicitly through `rciam api` (paired with `rciam schema` and `--dry-run`) rather than convenience subcommands. For user authenticators, `rciam user authenticators <user_id>` provides read-only metadata listing, while mutating actions (`suspend`, `reactivate`, `revoke`, `revoke-all`, `require-reenrollment`, `email-otp/change`, `enrollment-invitations`, and `bulk/{preview,execute}`) and audit endpoints (`GET .../admin/audit/{events,events/export,verify-chain}`) are accessed via `rciam api`.
- **When to use `rciam` vs `rciam-mcp`**:
  - Use **`rciam` (CLI)** for shell-capable coding agents, CI/CD pipelines, scripting with `jq`, lower context overhead (on-demand `--help` / `rciam schema`), and full API access via `rciam api`.
  - Use **`rciam-mcp`** ([docs/mcp.md](mcp.md)) for protocol-native IDE/desktop MCP clients that benefit from strict tool allowlists, `--allow-writes` gating, and RFC 9728 OAuth discovery.

---

## Troubleshooting

- **`error: tenant is required`**: Pass `--tenant <slug>`, set `RCIAM_TENANT`, or run `rciam auth login --tenant <slug>`.
- **`error: refusing to ... without --yes`**: Re-run with `--dry-run` to preview or add `--yes` to confirm.
- **Exit code `3` (`HTTP 401` / `403`)**: Run `rciam auth status` to verify which `token_source` (`flag`, `env`, `profile`, `none`) is active and whether your token has the required scope (e.g., `rciam:admin:global` for `tenant list`, `tenant global-settings`, and global contract operations).
- **Exit code `2` on `rciam api`**: Pass a relative path starting with `/` (e.g., `/t/admin/admin/clients`), not a full `https://...` URL.
