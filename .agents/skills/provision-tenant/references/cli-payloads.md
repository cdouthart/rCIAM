# `rciam` CLI Provisioning Payloads & Command Reference

All payloads below match the core HTTP API contracts in `crates/adapters-inbound/src/handlers/admin.rs` and domain models in `crates/domain/src/models/`. Always pipe payloads containing secrets or passwords via `--input -` (`stdin`).

If the live server version may differ, inspect its live OpenAPI 3.1 schema directly:

```bash
rciam schema --summary
rciam schema <path-or-keyword>
rciam schema <SchemaName> --schemas
```

---

## Quick Map: CLI Subcommands vs `rciam api`

| Entity / Action | Command | Required Scope |
| --- | --- | --- |
| List tenants | `rciam --tenant admin tenant list` | `rciam:admin:global` |
| Create / update tenant | `rciam --tenant admin tenant upsert --input -` | `rciam:admin:global` |
| Inspect global base URL | `rciam --tenant admin tenant global-settings` | `rciam:admin:global` |
| Inspect tenant settings | `rciam --tenant <slug> tenant settings` | `rciam:admin` |
| Merge-update tenant settings | `rciam --tenant <slug> tenant update-settings --input -` | `rciam:admin` |
| List keys / JWKS | `rciam --tenant <slug> key list` / `rciam --tenant <slug> key jwks` | `rciam:admin` |
| Rotate signing/enc key | `rciam --tenant <slug> api POST /t/<slug>/admin/keys/rotate --input -` | `rciam:admin` |
| Generate signing/enc key | `rciam --tenant <slug> api POST /t/<slug>/admin/keys/generate --input -` | `rciam:admin` |
| Upsert token contract | `rciam --tenant <slug> contract upsert <contract_slug> --input -` | `rciam:admin` |
| Dry-run test contract | `rciam --tenant <slug> contract test <contract_slug> --input -` | `rciam:admin` |
| Discover OIDC IdP | `rciam --tenant <slug> idp discover <issuer_url>` | `rciam:admin` |
| Create / update IdP | `rciam --tenant <slug> api POST /t/<slug>/admin/idps --input -` | `rciam:admin` |
| Create custom auth flow | `rciam --tenant <slug> api POST /t/<slug>/admin/auth-flows --input -` | `rciam:admin` |
| Create / update group | `rciam --tenant <slug> group upsert --input -` | `rciam:admin` |
| List effective scopes | `rciam --tenant <slug> scope list` | `rciam:admin` |
| Create / update resource | `rciam --tenant <slug> resource upsert --input -` | `rciam:admin` |
| Create local user | `rciam --tenant <slug> api POST /t/<slug>/admin/users --input -` | `rciam:admin` |
| Update local user | `rciam --tenant <slug> api PUT /t/<slug>/admin/users/<user_uuid> --input -` | `rciam:admin` |
| Set user's groups | `rciam --tenant <slug> api PUT /t/<slug>/admin/users/<user_uuid>/groups --input -` | `rciam:admin` |
| Patch group members | `rciam --tenant <slug> api PATCH /t/<slug>/admin/groups/<group_uuid>/members --input -` | `rciam:admin` |
| Create / update client | `rciam --tenant <slug> client upsert --input -` | `rciam:admin` |
| Restrict client login | `rciam --tenant <slug> client set-assignments <client_id> --input -` | `rciam:admin` |
| Update secret rotation | `rciam --tenant <slug> client update-secret-rotation <client_id> --input -` | `rciam:admin` |
| Export tenant YAML | `rciam api GET "/t/admin/admin/config/export?tenant=<slug>&format=yaml" --raw` | `rciam:admin:global` |

---

## 1. Tenant Upsert (`UpsertTenantRequest`)

Run against the bootstrap admin tenant (e.g., `--tenant admin`):

```bash
rciam --tenant admin tenant upsert --input - <<'EOF'
{
  "slug": "acme",
  "display_name": "Acme Corp",
  "issuer": "http://127.0.0.1:8080/t/acme",
  "enabled": true,
  "attributes": {
    "plan": "enterprise",
    "customerId": "cust-acme-001"
  }
}
EOF
```

- `upsert_tenant` automatically creates an active signing key (`EdDSA` by default) and the default `rciam-admin-bff` client.
- Keep `settings` omitted on initial upsert and apply partial/merged settings in Step 7 via `rciam --tenant <slug> tenant update-settings --input -`, which fetches current `TenantSettings` and merges top-level keys cleanly.

---

## 2. Keys (`KeyOperationRequestDto`)

- **Signing algorithms** (`SigningAlgorithm`): `"EdDSA"` (default), `"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"`
- **Encryption algorithms** (`EncryptionAlgorithm`): `"ML-KEM-512"`, `"ML-KEM-768"`, `"ML-KEM-1024"`

```bash
# Rotate active signing key to ES256 (retains old key in retiring grace period)
echo '{"algorithm": "ES256"}' | rciam --tenant acme api POST /t/acme/admin/keys/rotate --input -

# Optional on a greenfield tenant: deactivate the default EdDSA key created by `tenant upsert`
# so JWKS only advertises the newly rotated signing algorithm.
# rciam --tenant acme api POST /t/acme/admin/keys/<INITIAL_EDDSA_KID>/deactivate

# Generate a post-quantum JWE encryption key alongside the active signing key
echo '{"algorithm": "ML-KEM-768"}' | rciam --tenant acme api POST /t/acme/admin/keys/generate --input -
```

---

## 3. Token Contracts (`UpsertTokenContractRequest`)

- `target`: `"access_token"` (default), `"id_token"`, `"both"`
- `claim_type`: `"string"`, `"bool"`, `"int"`, `"string_list"`, `"json"` (default)
- `source`:
  - `{"kind": "path", "value": "user.attributes.department"}`
  - `{"kind": "static", "value": "acme-platform"}`
  - `{"kind": "cel", "value": "'tenant-admins' in groups"}`
- `extends`: optional `"global:<slug>"` or `"tenant:<slug>"`

```bash
rciam --tenant acme contract upsert acme-claims --input - <<'EOF'
{
  "display_name": "Acme Custom Claims",
  "extends": null,
  "claims": [
    {
      "name": "department",
      "target": "both",
      "claim_type": "string",
      "required": false,
      "required_scope": "profile",
      "source": {
        "kind": "path",
        "value": "user.attributes.department"
      }
    },
    {
      "name": "is_tenant_admin",
      "target": "access_token",
      "claim_type": "bool",
      "required": true,
      "required_scope": null,
      "source": {
        "kind": "cel",
        "value": "'tenant-admins' in groups"
      }
    }
  ]
}
EOF
```

Dry-run evaluate the contract immediately after saving:

```bash
rciam --tenant acme contract test acme-claims --input - <<'EOF'
{
  "stage": "pre_token_issue",
  "tenant_id": "00000000-0000-0000-0000-000000000001",
  "tenant_slug": "acme",
  "request": {
    "client_id": "acme-web",
    "scopes": ["openid", "profile", "email"]
  },
  "user": {
    "id": "00000000-0000-0000-0000-000000000042",
    "email": "alice@acme.example",
    "email_verified": true,
    "attributes": {
      "department": "engineering"
    }
  },
  "groups": ["tenant-admins", "engineering"]
}
EOF
```

---

## 4. Upstream Identity Providers (`UpsertIdpRequest`)

### OIDC Identity Provider

First discover endpoints from the upstream issuer:

```bash
rciam --tenant acme idp discover https://sso.acme.example
```

Then register the IdP (`protocol`: `"oidc"`, `auth_method`: `"client_secret_basic"` | `"client_secret_post"` | `"private_key_jwt"`):

```bash
jq -n --arg secret "$UPSTREAM_OIDC_CLIENT_SECRET" '{
  slug: "corporate-sso",
  display_name: "Acme Corporate SSO",
  protocol: "oidc",
  enabled: true,
  oidc: {
    issuer_url: "https://sso.acme.example",
    client_id: "rciam-acme-sp",
    auth_method: "client_secret_basic",
    client_secret: $secret,
    authorization_endpoint: "https://sso.acme.example/oauth2/authorize",
    token_endpoint: "https://sso.acme.example/oauth2/token",
    jwks_uri: "https://sso.acme.example/.well-known/jwks.json",
    scopes: "openid profile email"
  },
  attribute_mapping: [
    { "source_claim": "department", "target_attribute": "department" }
  ],
  tags: {}
}' | rciam --tenant acme api POST /t/acme/admin/idps --input -
```

### SAML 2.0 Identity Provider

```bash
jq -n --rawfile cert /path/to/idp-cert.pem '{
  slug: "okta-saml",
  display_name: "Okta SAML 2.0",
  protocol: "saml2",
  enabled: true,
  saml: {
    entity_id: "http://www.okta.com/exk123456",
    sso_url: "https://acme.okta.com/app/rciam/exk123456/sso/saml",
    slo_url: null,
    idp_certificate_pem: $cert
  },
  attribute_mapping: [
    { "source_claim": "department", "target_attribute": "department" }
  ],
  tags: {}
}' | rciam --tenant acme api POST /t/acme/admin/idps --input -
```

---

## 5. Authentication Flows (`UpsertAuthFlowRequest`)

Built-in `auth_flow_slug` values available out of the box in every tenant:
- `"browser-default"`: Password, Passkey, or Identity Provider with conditional MFA
- `"local-mfa-required"`: Local authentication with mandatory MFA (inline enrollment if unenrolled)
- `"federated-only"`: Upstream Identity Provider authentication only

Only call `POST /t/<slug>/admin/auth-flows` if the user wants a custom `FlowNode` tree beyond the three built-in flows (inspect an existing flow's structure via `rciam --tenant <slug> auth-flow get browser-default`).

---

## 6. Groups (`UpsertGroupRequest`)

Capture each group's `.id` UUID for user memberships and client assignments:

```bash
ADMINS_GROUP_ID=$(echo '{"name":"tenant-admins","description":"Tenant administrators"}' \
  | rciam --tenant acme group upsert --input - --compact | jq -r '.id')

ENG_GROUP_ID=$(echo '{"name":"engineering","description":"Engineering team"}' \
  | rciam --tenant acme group upsert --input - --compact | jq -r '.id')
```

---

## 7. Tenant Settings & Custom Scopes (`TenantSettings`)

`rciam --tenant <slug> tenant update-settings --input -` fetches the current `TenantSettings`, merges top-level keys from your JSON input, and `PUT`s the full object.

### Valid `GrantType` Strings
- `"authorization_code"`
- `"client_credentials"`
- `"refresh_token"`
- `"urn:ietf:params:oauth:grant-type:device_code"`
- `"urn:ietf:params:oauth:grant-type:token-exchange"`
- `"urn:ietf:params:oauth:grant-type:jwt-bearer"`
- `"urn:ietf:params:oauth:grant-type:saml2-bearer"`

### Example Merged `TenantSettings` Payload

```bash
rciam --tenant acme tenant update-settings --input - <<'EOF'
{
  "access_token_ttl_secs": 900,
  "id_token_ttl_secs": 900,
  "refresh_token_ttl_secs": 2592000,
  "default_signing_algorithm": "EdDSA",
  "require_pkce_for_public_clients": true,
  "include_groups_in_access_token": true,
  "include_groups_in_id_token": true,
  "allowed_grants": [
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "supported_scopes": [
    {
      "name": "read:orders",
      "description": "Read customer orders",
      "standard": false
    },
    {
      "name": "write:orders",
      "description": "Create and update customer orders",
      "standard": false
    }
  ],
  "resource_policy": {
    "require_registered_resources": true,
    "default_client_access": "deny_by_default"
  },
  "session_policy": {
    "max_ttl_secs": 43200,
    "inactivity_timeout_secs": 3600
  },
  "password_policy": {
    "min_length": 12,
    "max_length": 128,
    "require_uppercase": true,
    "require_lowercase": true,
    "require_digit": true,
    "require_special": true,
    "disallow_email_substring": true,
    "forbidden_passwords": []
  },
  "self_registration": {
    "enabled": false,
    "allowed_email_domains": [],
    "blocked_email_domains": [],
    "allowed_ip_cidrs": [],
    "blocked_ip_cidrs": [],
    "require_email_verification": true,
    "verification_token_ttl_secs": 86400,
    "default_groups": [],
    "rate_limit_max_requests": 10,
    "rate_limit_window_secs": 300,
    "captcha": {
      "enabled": false,
      "provider": "builtin"
    },
    "bot_detection": {
      "honeypot_enabled": true,
      "min_submit_secs": 2,
      "block_suspicious_user_agents": true
    }
  },
  "client_secret_rotation": {
    "policy": "90_days",
    "grace_period_secs": 86400,
    "default_admin_email": "security@acme.example"
  },
  "branding": {
    "display_name": "Acme Identity",
    "tagline": "Sign in to Acme Cloud",
    "preset": "modern",
    "color_mode": "auto",
    "layout": "centered",
    "primary_color": "#2563EB",
    "border_radius": "rounded",
    "font_family": "sans",
    "support_url": "https://acme.example/support",
    "privacy_url": "https://acme.example/privacy",
    "terms_url": "https://acme.example/terms"
  },
  "default_auth_flow_slug": "browser-default",
  "default_token_contract": "tenant:acme-claims"
}
EOF
```

**Branding Enum Values**:
- `preset`: `"modern"` | `"minimal"` | `"corporate"`
- `color_mode`: `"auto"` | `"light"` | `"dark"`
- `layout`: `"centered"` | `"split_screen"`
- `border_radius`: `"sharp"` | `"rounded"` | `"pill"`
- `font_family`: `"system"` | `"sans"` | `"serif"` | `"mono"`
- Colors must be `#RGB`, `#RRGGBB`, or `#RRGGBBAA`; URLs must be `https://...`, `http://localhost...`, or relative `/...` (not `//...`).

**Secret Rotation Policy Enum Values**:
- `"manual"` (default), `"30_days"`, `"60_days"`, `"90_days"`, `"180_days"`, `"365_days"`
- Webhook URLs require public `https://` hosts (private IPs, `.local`, `.internal`, and `localhost` are blocked by SSRF policy unless server localhost allowance is enabled in dev).

---

## 8. Protected Resources (`UpsertResourceRequest`)

```bash
rciam --tenant acme resource upsert --input - <<'EOF'
{
  "identifier": "https://api.acme.example/orders",
  "name": "Acme Orders API",
  "description": "Order management resource server",
  "enabled": true,
  "allowed_scopes": "read:orders write:orders",
  "token_ttl_secs": 600,
  "token_contract": "tenant:acme-claims"
}
EOF
```

---

## 9. Users & Group Memberships (`CreateUserRequest` & `SetUserGroupsRequest`)

**Password Policy Guardrail**: By default, passwords must be >= 8 characters, include uppercase, lowercase, digit, and special character, and **must not contain the user's email or email username prefix** (when local-part >= 3 chars). Generate compliant random passwords via `openssl rand` or Python `secrets` rather than weak placeholders like `AcmeAdmin123!` for `admin@acme.example`.

```bash
# Create user via rciam api and capture UUID (keeping password out of argv)
ADMIN_USER_ID=$(jq -n --arg pw "$GENERATED_USER_PASSWORD" '{
  email: "alice@acme.example",
  display_name: "Alice Admin",
  password: $pw,
  email_verified: true,
  enabled: true,
  attributes: {
    department: "engineering"
  },
  tags: {}
}' | rciam --tenant acme api POST /t/acme/admin/users --input - --compact | jq -r '.id')

# Assign group memberships by group UUIDs
jq -n --arg g1 "$ADMINS_GROUP_ID" --arg g2 "$ENG_GROUP_ID" '{
  group_ids: [$g1, $g2]
}' | rciam --tenant acme api PUT "/t/acme/admin/users/${ADMIN_USER_ID}/groups" --input -
```

---

## 10. Applications / Clients (`UpsertClientRequest` & `ClientAssignmentsDto`)

- `kind`: `"public"` | `"confidential"`
- `auth_method`: `"none"` | `"client_secret_basic"` | `"client_secret_post"` | `"private_key_jwt"`
- `resource_policy.mode`: `"inherit_tenant_default"` | `"allow_list"` | `"deny_list"` | `"allow_all_registered"`

### Public SPA / Native App (Authorization Code + PKCE)

```bash
rciam --tenant acme client upsert --input - <<'EOF'
{
  "id": "acme-portal",
  "name": "Acme Customer Portal (SPA)",
  "kind": "public",
  "auth_method": "none",
  "redirect_uris": [
    "https://app.acme.example/callback"
  ],
  "allowed_grants": [
    "authorization_code",
    "refresh_token"
  ],
  "allowed_scopes": "openid profile email offline_access read:orders",
  "consent_required": false,
  "dpop_bound_access_tokens": false,
  "enabled": true,
  "resource_policy": {
    "mode": "allow_list",
    "rules": [
      {
        "resource_identifier": "https://api.acme.example/orders",
        "allowed_scopes": ["read:orders"],
        "allowed_grants": ["authorization_code", "refresh_token"]
      }
    ]
  }
}
EOF
```

### Confidential Backend / M2M Client

```bash
jq -n --arg secret "$GENERATED_CLIENT_SECRET" '{
  id: "acme-orders-worker",
  name: "Acme Orders Background Worker",
  kind: "confidential",
  auth_method: "client_secret_basic",
  secret: $secret,
  redirect_uris: [],
  allowed_grants: [
    "client_credentials"
  ],
  allowed_scopes: "read:orders write:orders",
  consent_required: false,
  enabled: true,
  admin_email: "security@acme.example",
  secret_rotation_policy: "90_days",
  resource_policy: {
    "mode": "allow_list",
    "rules": [
      {
        "resource_identifier": "https://api.acme.example/orders"
      }
    ]
  }
}' | rciam --tenant acme client upsert --input -
```

### Restricting Client Login to Specific Groups / Users

Only applies to clients supporting user-interactive grants (`authorization_code`, `device_code`). Passing empty arrays (`{"user_ids": [], "group_ids": []}`) allows all enabled tenant users.

```bash
jq -n --arg gid "$ADMINS_GROUP_ID" '{
  user_ids: [],
  group_ids: [$gid]
}' | rciam --tenant acme client set-assignments acme-admin-tool --input -
```
