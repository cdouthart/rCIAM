# Pluggable User Stores & Account Recovery

rCIAM supports per-tenant **pluggable user stores** alongside its built-in `local` PostgreSQL user store. External **LDAP** directories (Active Directory, OpenLDAP, FreeIPA, 389 Directory Server, LLDAP) and **external PostgreSQL** databases participate directly in the tenant's username/password login screen, populate group memberships automatically, integrate with **Authentication Flows** for MFA/step-up enforcement, and support enumeration-safe account recovery.

For protocol details see [OAuth 2.0 & OIDC support](oauth.md). For console workflows see [Users, Groups, Registration & Sessions](user-guide/04-users-groups-and-sessions.md) and [Authentication Flows](user-guide/06-authentication-flows.md).

---

## Architecture & Core Concepts

- **Store Kinds**:
  - `local` — The built-in rCIAM PostgreSQL user table (always available unless excluded by an authentication flow's `user_store_slugs`).
  - `ldap` — Any LDAPv3 directory (`ldap://`, `start_tls`, or `ldaps://`).
  - `external_postgres` — An external PostgreSQL database queried with parameterized SQL.
- **Priority Ordering**: Enabled stores are evaluated in ascending `priority` order (lower numbers are tried first).
- **Strict Store Binding**: Once a user is linked to a user store (`users.user_store_id` + `users.external_id`), subsequent logins authenticate that user **only** against their bound store.
- **Email Collision Policy (`allow_email_linking`)**: An unlinked `local` user with the same email address is **not** silently linked to an external store unless `allow_email_linking: true` is explicitly configured on that store.
- **Just-In-Time (JIT) Provisioning**: External users are materialized into rCIAM's `users` table **only after password verification succeeds**. Linked records store `username`, `user_store_id`, and `external_id` with no local `password_hash`, enabling full MFA enrollment, session tracking, group claims, and Admin Console visibility. *(By contrast, OIDC/SAML federated logins create transient sessions without creating `users` rows.)*
- **Source-Tracked Group Sync**: Group memberships synced from a user store record `user_groups.source_store_id`. On each login, rCIAM adds and removes **only** memberships owned by that store, preserving manually assigned local groups (`source_store_id IS NULL`).
- **Write-Only Encrypted Secrets**: `ldap.bind_password` and `external_postgres.connection_url` are encrypted at rest and never returned by `GET` or `LIST` endpoints. Responses expose boolean flags (`has_bind_password`, `has_connection_url`) instead. When updating an existing store, omit or pass `null` for a secret field to retain the stored credential.

---

## Configuring an LDAP User Store

Create an LDAP store via `POST /t/{tenant}/admin/user-stores` (requires `rciam:admin` or `rciam:admin:global`), the Admin Console (**Auth & Security → User Stores**), or `rciam user-stores create`.

### Example Payload (Local LLDAP Service)

```json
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
    "connect_timeout_secs": 10,
    "bind_dn": "uid=admin,ou=people,dc=rciam,dc=local",
    "bind_password": "adminpass",
    "user_search_base": "ou=people,dc=rciam,dc=local",
    "user_search_filter": "(|(uid={0})(mail={0}))",
    "external_id_attribute": "uid",
    "username_attribute": "uid",
    "email_attribute": "mail",
    "display_name_attribute": "cn",
    "group_resolution_mode": "attribute",
    "member_of_attribute": "memberOf",
    "group_name_attribute": "cn",
    "extract_cn_from_dn": true,
    "password_reset_mode": "self_service_url",
    "self_service_reset_url": "http://localhost:17170/reset-password/step1"
  }
}
```

### Key LDAP Options

| Field | Values / Notes |
| --- | --- |
| `tls_mode` | `none`, `start_tls`, or `ldaps`. The URL scheme must match the TLS mode (`ldap://` for `none` / `start_tls`; `ldaps://` for `ldaps`). |
| `user_search_filter` | Must contain `{0}`, which is replaced with the RFC 4515-escaped login identifier. |
| `group_resolution_mode` | `attribute` (read `member_of_attribute`), `group_search` (search `group_search_base` with `group_search_filter`), or `both`. |
| `member_of_attribute` | Typically `memberOf` (Active Directory, OpenLDAP, LLDAP) or `isMemberOf` (FreeIPA, 389 Directory Server). |
| `extract_cn_from_dn` | When `true`, extracts the `CN` value from DN entries such as `cn=engineering,ou=groups,dc=rciam,dc=local` → `engineering`. |
| `password_reset_mode` | `disabled`, `rfc3062` (LDAP Password Modify Extended Op), `user_password_modify` (replace `userPassword`), or `self_service_url` (email users a link to `self_service_reset_url`). |
| `ca_cert_pem` | Optional PEM-encoded CA certificate for custom/private LDAP TLS certificates. |

### Test Connectivity & Group Resolution

Verify service-account bind, latency, user lookup, and resolved groups:

```bash
curl -X POST http://localhost:8080/t/admin/admin/user-stores/corp-ldap/test \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"identifier": "jdoe"}'
```

The response reports `success`, `latency_ms`, `message`, `resolved_dn`, and (when `identifier` is supplied) `sample_user` including the resolved `groups` list.

---

## Configuring an External PostgreSQL User Store

Connect an existing PostgreSQL user table using parameterized SQL queries:

```json
{
  "slug": "legacy-pg",
  "display_name": "Legacy Customer DB",
  "kind": "external_postgres",
  "priority": 20,
  "enabled": true,
  "allow_email_linking": false,
  "external_postgres": {
    "connection_url": "postgres://ro_user:secret@legacy-db.internal:5432/customers",
    "connect_timeout_secs": 10,
    "lookup_query": "SELECT id::text AS external_id, username, email, display_name, password_hash FROM accounts WHERE (username = $1 OR email = $1) AND active = true",
    "groups_query": "SELECT group_name FROM account_groups WHERE account_id = $1::uuid",
    "password_update_query": "UPDATE accounts SET password_hash = $2 WHERE id = $1::uuid",
    "hash_algorithm": "auto"
  }
}
```

- `lookup_query` receives `$1` = login identifier (username or email).
- `groups_query` (optional) receives `$1` = `external_id`.
- `password_update_query` (optional) receives `$1` = `external_id`, `$2` = new hashed password.
- `hash_algorithm` supports `auto`, `argon2`, `bcrypt`, `scrypt`, and `pbkdf2`.
- If the external database is read-only, omit `password_update_query` and optionally set `self_service_reset_url`.

---

## Using User Stores in Authentication Flows

Authentication flows integrate with user stores through two mechanisms on `FlowNode`:

1. **`config.user_store_slugs` on `password` and `identifier` steps**
   - Empty array `[]` (default): tries all enabled stores in ascending `priority` order, including `local`.
   - Non-empty array (e.g., `["corp-ldap"]` or `["corp-ldap", "local"]`): restricts that login step strictly to the listed store slugs.
2. **`condition: { "type": "user_store_is", "slug": "<store-slug>" }`**
   - Evaluates to `true` when the active flow session authenticated against `<store-slug>`.
   - Attach this condition to any downstream stage or authenticator step (for example, requiring MFA for LDAP users while leaving local users optional).

> **Binding a Flow:** After creating a flow via `POST /t/{tenant}/admin/auth-flows`, activate it as the **tenant default**, assign it as a **client-level Authentication Flow Override**, or request it at runtime via `acr_values` on `/oauth/authorize`. Flow resolution order is: `acr_values` → client override → tenant default → built-in `browser-default`.

### Example 1: LDAP-Only Login with Required TOTP MFA

Restricts password authentication exclusively to `corp-ldap` and requires TOTP MFA (with inline enrollment if not yet enrolled):

```json
{
  "slug": "ldap-mfa",
  "display_name": "LDAP + Required TOTP MFA",
  "acr_value": "urn:rciam:acr:ldap-mfa",
  "description": "Authenticates against corp-ldap and enforces TOTP MFA.",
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
            "config": {
              "user_store_slugs": ["corp-ldap"]
            }
          }
        ]
      },
      {
        "type": "sub_flow",
        "id": "second-factor",
        "name": "Second Factor",
        "requirement": "required",
        "steps": [
          {
            "type": "authenticator",
            "id": "totp-required",
            "kind": "totp",
            "requirement": "required",
            "config": {
              "mfa_enforcement": "required_with_inline_enrollment"
            }
          }
        ]
      }
    ]
  }
}
```

### Example 2: Multi-Store Login (LDAP + Local) with Conditional MFA for LDAP Users

Accepts credentials from `corp-ldap` or `local`, and enforces TOTP MFA **only** when the user authenticated via `corp-ldap`:

```json
{
  "slug": "corp-hybrid-mfa",
  "display_name": "Hybrid LDAP/Local (MFA for LDAP)",
  "description": "Allows corp-ldap or local logins; requires TOTP MFA for LDAP users.",
  "enabled": true,
  "root": {
    "type": "sub_flow",
    "id": "root",
    "name": "Hybrid Auth",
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
            "id": "hybrid-password",
            "kind": "password",
            "requirement": "required",
            "config": {
              "user_store_slugs": ["corp-ldap", "local"]
            }
          }
        ]
      },
      {
        "type": "sub_flow",
        "id": "mfa",
        "name": "Conditional MFA",
        "requirement": "conditional",
        "condition": {
          "type": "user_store_is",
          "slug": "corp-ldap"
        },
        "steps": [
          {
            "type": "authenticator",
            "id": "ldap-totp",
            "kind": "totp",
            "requirement": "required",
            "config": {
              "mfa_enforcement": "required_with_inline_enrollment"
            }
          }
        ]
      }
    ]
  }
}
```

### Example 3: Identifier-First Flow Scoped to a User Store

Collects the username/email first (scoped to `corp-ldap`), then prompts for the password from the same store, followed by TOTP MFA if enrolled:

```json
{
  "slug": "ldap-identifier-first",
  "display_name": "LDAP Identifier-First",
  "description": "Prompts for LDAP username/email before password and MFA.",
  "enabled": true,
  "root": {
    "type": "sub_flow",
    "id": "root",
    "name": "Identifier-First",
    "requirement": "required",
    "steps": [
      {
        "type": "sub_flow",
        "id": "identify",
        "name": "Identify User",
        "requirement": "required",
        "steps": [
          {
            "type": "authenticator",
            "id": "ldap-identifier",
            "kind": "identifier",
            "requirement": "required",
            "config": {
              "user_store_slugs": ["corp-ldap"]
            }
          }
        ]
      },
      {
        "type": "sub_flow",
        "id": "verify-password",
        "name": "Verify Password",
        "requirement": "required",
        "steps": [
          {
            "type": "authenticator",
            "id": "ldap-password",
            "kind": "password",
            "requirement": "required",
            "config": {
              "user_store_slugs": ["corp-ldap"]
            }
          }
        ]
      },
      {
        "type": "sub_flow",
        "id": "mfa",
        "name": "Second Factor",
        "requirement": "conditional",
        "condition": {
          "type": "user_has_mfa_enrolled"
        },
        "steps": [
          {
            "type": "authenticator",
            "id": "totp-if-enrolled",
            "kind": "totp",
            "requirement": "required",
            "config": {
              "mfa_enforcement": "if_enrolled"
            }
          }
        ]
      }
    ]
  }
}
```

### Example 4: Executing the Flow via the Auth Flow API

```bash
# 1. Start a flow session (pass acr_values or client_id to select a specific flow)
FLOW_ID=$(curl -s -X POST http://localhost:8080/t/admin/auth/flow/start \
  -H "Content-Type: application/json" \
  -d '{"acr_values": "urn:rciam:acr:ldap-mfa"}' | jq -r '.prompt.flow_session_id')

# 2. Submit LDAP username/password
curl -s -X POST "http://localhost:8080/t/admin/auth/flow/${FLOW_ID}/step" \
  -H "Content-Type: application/json" \
  -d '{"kind": "password", "identifier": "jdoe", "password": "TestPassword123!"}' | jq
```

If an MFA stage follows, submit the TOTP code or a single-use backup recovery code on the same `/step` endpoint:

```bash
curl -s -X POST "http://localhost:8080/t/admin/auth/flow/${FLOW_ID}/step" \
  -H "Content-Type: application/json" \
  -d '{"kind": "recovery_code", "code": "XXXX-XXXX"}' | jq
```

---

## Account Recovery

All recovery endpoints are enumeration-safe and return uniform success responses whether or not an account matches:

| Endpoint | Purpose |
| --- | --- |
| `POST /t/{tenant}/auth/password-reset` | Accepts `{"identifier": "..."}` and emails a single-use, 30-minute SHA-256-hashed reset link (or the store's `self_service_reset_url` for read-only directories). |
| `POST /t/{tenant}/auth/password-reset/confirm` | Accepts `{"token": "...", "new_password": "..."}`. Validates the token before updating the external store (so transient errors do not burn the token), consumes the token atomically after success, and revokes all active sessions and refresh token families. |
| `POST /t/{tenant}/auth/forgot-username` | Accepts `{"email": "..."}` and sends a reminder email containing the user's login username. |
| `POST /t/{tenant}/auth/account/recovery-codes/regenerate` | Authenticated endpoint (with same-origin CSRF check) that generates 10 single-use recovery codes (shown once, stored as SHA-256 hashes). |

---

## Local Development with LLDAP

The local Compose stack (`docker-compose.yml`) includes an **LLDAP** directory pre-seeded for testing:

| Setting | Value |
| --- | --- |
| Internal LDAP URL (from `rciam` container) | `ldap://lldap:3890` |
| Host LDAP URL | `ldap://localhost:3890` |
| LLDAP Web UI | `http://localhost:17170` |
| Base DN | `dc=rciam,dc=local` |
| Admin Bind DN / Password | `uid=admin,ou=people,dc=rciam,dc=local` / `adminpass` |
| Seeded Users | `jdoe` (`jdoe@rciam.local`), `asmith` (`asmith@rciam.local`) — password `TestPassword123!` |
| Seeded Groups | `engineering`, `ldap-admins` |

Because LLDAP uses OPAQUE rather than LDAP Password Modify extended operations, configure `password_reset_mode: "self_service_url"` pointing to `http://localhost:17170/reset-password/step1` (or `http://lldap:17170/reset-password/step1` inside Compose).

Run the live LDAP end-to-end test suite against a running Compose stack:

```bash
RCIAM_ADMIN_TOKEN="<admin-bearer-token>" \
  node --test tests/functional/suites/07-ldap-user-stores-and-recovery.test.mjs
```
