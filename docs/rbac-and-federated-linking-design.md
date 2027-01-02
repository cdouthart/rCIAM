# Phase 2, Item 7 — RBAC & Persistent Federated Account Linking Design

**Status:** Approved Design (ready for implementation)  
**Roadmap Reference:** [docs/roadmap.md](roadmap.md#7-first-class-rbac--persistent-federated-account-linking)  
**Related Docs:** [token-contracts.md](token-contracts.md), [organizations.md](organizations.md), [user-stores.md](user-stores.md), [security.md](security.md)  
**Delivery Split:** Two sequential feature branches/PRs off `main`:
- **PR 7a (`feat/phase2-rbac`)** — Migration `migrations/0017_rbac.sql`: First-class RBAC, User Store group-to-role inheritance, `transient` federated IdP claim-to-group/role mapping, token/UserInfo/OBO emission, `AuthContext` + CEL + `FlowCondition::{HasRole, HasPermission}`, `SecurityPolicy` wiring, full downstream parity, and E2E suite `14-rbac.test.mjs`.
- **PR 7b (`feat/phase2-federated-linking`)** — Migration `migrations/0018_federated_account_linking.sql`: Persistent Federated Account Linking (`jit_linked`), `user_federated_identities`, `source_idp_id` provenance sync on `user_groups` and `user_roles`, verified-email confirmation flow, `/account/security` self-service link/unlink with last-auth-method protection, full downstream parity, and E2E suite `15-federated-linking.test.mjs`.

> **Schema & testing policy:** Because rCIAM has no deployments that cannot be started anew, migrations evolve the schema cleanly without data backfills or rollback `.down.sql` scripts. Every new feature requires automated E2E functional test coverage under `tests/functional/suites/`.

---

## 1. Design Goals & Core Distinctions

1. **Keep OAuth Scopes and RBAC Permissions Distinct:**
   - **OAuth Scopes (`scope`)** express *delegated client capability & consent boundaries* (what a client is allowed to request).
   - **RBAC Permissions (`permissions`)** express *principal entitlements* inherited from assigned roles.
   - An optional `intersect_permissions_with_scopes` setting allows least-privilege delegation (consent / OBO) to narrow effective permissions without conflating the two concepts.
2. **Work Uniformly Across Every rCIAM Identity Source:**
   - Local users, User Store users (LDAP / External Postgres), `jit_linked` federated users, **transient** federated users (zero shadow-user rows), and M2M clients (`client_credentials`).
3. **Zero Privilege Bleed Across Tenants, Clients, Resources, and B2B Organizations:**
   - Tenant-wide roles, client-scoped roles, and organization-scoped role assignments remain unambiguously separated.
   - Access-token `permissions` are filtered by RFC 8707 audience (`resources`), preventing unrelated API permissions from leaking or bloating JWTs.
4. **Composable with Token Contracts, Hooks, and Auth Flows:**
   - Built-in defaults emit clean, standards-aligned claims (`roles`, `client_roles`, `permissions`), while `AuthContext` exposes them to CEL Token Contracts, JS/REST lifecycle hooks, and `AuthFlowEngine` step-up conditions.
5. **Flat Roles in v1:**
   - Roles are **flat** (users and groups may hold multiple roles directly). Composite/hierarchical role inheritance (`role_implications` DAGs) is intentionally deferred to keep evaluation simple, fast, and cycle-free.

---

## 2. Role & Permission Model

### 2.1 Entities

| Entity | Scope | Key Fields | Notes |
| :--- | :--- | :--- | :--- |
| **Permission** | Tenant + optional `resource_id` ([resource.rs](../crates/domain/src/models/resource.rs)) | `id`, `tenant_id`, `resource_id: Option<Uuid>`, `name` (`^[a-z0-9][a-z0-9:._-]{0,127}$`), `description`, `is_system` | `resource_id = Some(...)` binds the permission to an RFC 8707 API (e.g., `orders:write` on `https://api.acme/orders`). `resource_id = None` is a tenant/platform permission (e.g., `authenticators:read`, `audit:read`). |
| **Role** | Tenant + optional `client_id` ([client.rs](../crates/domain/src/models/client.rs)) | `id`, `tenant_id`, `client_id: Option<String>`, `name` (`^[a-z0-9][a-z0-9:._-]{1,63}$`), `display_name`, `description`, `is_system` | `client_id = None` is a **tenant-scoped role** (usable across apps and in B2B organizations). `client_id = Some(...)` is a **client-scoped role** (prevents role name collisions between apps). |
| **RolePermission** | M:N | `(tenant_id, role_id, permission_id)` | Associates any tenant or resource permission with a role. |
| **UserRole** | M:N (+ optional `organization_id`) | `(tenant_id, user_id, role_id, organization_id, granted_by, created_at)` *(+ `source_idp_id` in PR 7b)* | Direct assignment to a local, User Store, or `jit_linked` user. `organization_id = None` applies tenant-wide; `Some(org_id)` applies **only** when that org is active. |
| **GroupRole** | M:N (+ optional `organization_id`) | `(tenant_id, group_id, role_id, organization_id, granted_by, created_at)` | Primary enterprise assignment path. Every member of `group_id` inherits `role_id` (and its permissions). |
| **ClientRole** | M:N | `(tenant_id, client_id, role_id, granted_by, created_at)` | Direct tenant-role assignment to confidential M2M clients for `client_credentials` tokens. |

### 2.2 PostgreSQL Schema

Partial unique indexes provide unambiguous `NULL` semantics, and tenant-prefixed composite indexes cover every resolution lookup path.

#### PR 7a — `migrations/0017_rbac.sql`

```sql
CREATE TABLE permissions (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    resource_id UUID REFERENCES resources (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_permissions_tenant_global_name
    ON permissions (tenant_id, lower(name)) WHERE resource_id IS NULL;
CREATE UNIQUE INDEX idx_permissions_tenant_resource_name
    ON permissions (tenant_id, resource_id, lower(name)) WHERE resource_id IS NOT NULL;
CREATE INDEX idx_permissions_resource
    ON permissions (tenant_id, resource_id);

CREATE TABLE roles (
    id           UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id    TEXT,
    name         TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    is_system    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_roles_tenant_name
    ON roles (tenant_id, lower(name)) WHERE client_id IS NULL;
CREATE UNIQUE INDEX idx_roles_client_name
    ON roles (tenant_id, client_id, lower(name)) WHERE client_id IS NOT NULL;

CREATE TABLE role_permissions (
    tenant_id     UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    role_id       UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id)
);
CREATE INDEX idx_role_permissions_perm
    ON role_permissions (tenant_id, permission_id);

CREATE TABLE user_roles (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id         UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    organization_id UUID REFERENCES organizations (id) ON DELETE CASCADE,
    granted_by      TEXT,
    created_at      TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_user_roles_tenant_wide
    ON user_roles (tenant_id, user_id, role_id) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX idx_user_roles_org_scoped
    ON user_roles (tenant_id, user_id, role_id, organization_id) WHERE organization_id IS NOT NULL;
CREATE INDEX idx_user_roles_user
    ON user_roles (tenant_id, user_id, organization_id);
CREATE INDEX idx_user_roles_role
    ON user_roles (tenant_id, role_id);

CREATE TABLE group_roles (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    group_id        UUID NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    role_id         UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    organization_id UUID REFERENCES organizations (id) ON DELETE CASCADE,
    granted_by      TEXT,
    created_at      TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_group_roles_tenant_wide
    ON group_roles (tenant_id, group_id, role_id) WHERE organization_id IS NULL;
CREATE UNIQUE INDEX idx_group_roles_org_scoped
    ON group_roles (tenant_id, group_id, role_id, organization_id) WHERE organization_id IS NOT NULL;
CREATE INDEX idx_group_roles_group
    ON group_roles (tenant_id, group_id, organization_id);

CREATE TABLE client_roles (
    tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    client_id  TEXT NOT NULL,
    role_id    UUID NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    granted_by TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, client_id, role_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE
);
```

#### PR 7b — `migrations/0018_federated_account_linking.sql`

```sql
ALTER TABLE identity_providers
    ADD COLUMN provisioning_mode TEXT NOT NULL DEFAULT 'transient'
        CHECK (provisioning_mode IN ('transient', 'jit_linked')),
    ADD COLUMN email_linking_policy TEXT NOT NULL DEFAULT 'require_confirmation'
        CHECK (email_linking_policy IN ('require_confirmation', 'auto_link_verified_email', 'reject_conflict'));

CREATE TABLE user_federated_identities (
    id               UUID PRIMARY KEY,
    tenant_id        UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    idp_id           UUID NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    external_subject TEXT NOT NULL,
    email            TEXT,
    email_verified   BOOLEAN NOT NULL DEFAULT FALSE,
    linked_at        TIMESTAMPTZ NOT NULL,
    last_login_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, idp_id, external_subject)
);
CREATE INDEX idx_user_federated_identities_user
    ON user_federated_identities (tenant_id, user_id);

-- Mirror user_groups.source_store_id provenance for upstream IdPs:
--   source_idp_id IS NULL     => manual or user-store membership (preserved on IdP sync)
--   source_idp_id IS NOT NULL => synced/managed by that identity provider
ALTER TABLE user_groups
    ADD COLUMN source_idp_id UUID REFERENCES identity_providers (id) ON DELETE CASCADE;
CREATE INDEX idx_user_groups_idp
    ON user_groups (tenant_id, user_id, source_idp_id);

ALTER TABLE user_roles
    ADD COLUMN source_idp_id UUID REFERENCES identity_providers (id) ON DELETE CASCADE;
CREATE INDEX idx_user_roles_idp
    ON user_roles (tenant_id, user_id, source_idp_id);
```

*(Note: verify whether `identity_providers` stores claim/group/role mapping fields in a JSONB config column or dedicated columns when implementing 7a/7b and follow the existing repository convention.)*

### 2.3 Interaction with B2B Organization Roles (Item 6)

In Phase 2 Item 6 ([organization.rs](../crates/domain/src/models/organization.rs)), `organization_members.roles` stores `TEXT[]` role strings per `(org_id, user_id)`, exposed via `AuthContext.org.roles` (CEL `org_roles`). To preserve backward compatibility while unifying with RBAC:

- When a token is issued with an active `organization_id`:
  1. Resolve org-scoped `user_roles` and `group_roles` where `organization_id = active_org_id`.
  2. Match `organization_members.roles` strings against tenant-scoped `roles.name` (`client_id IS NULL`): any matching `Role` expands its `role_permissions` into the token's effective permissions, while unmatched free-form strings remain in `org.roles` as before.
  3. **Strict Org Isolation Invariant:** Roles assigned with `organization_id = org_A` **never** appear in tokens issued for `org_B` or without an active organization.

---

## 3. Assignment Across All Identity Sources

```mermaid
flowchart LR
    subgraph Sources["Principal & Membership Sources"]
        L["Local User\n(users table)"]
        US["User Store User\n(LDAP / External PG)\nsync_store_groups()"]
        FJ["Federated User\n(jit_linked, PR 7b)\nsync_idp_groups() +\nuser_federated_identities"]
        FT["Federated User\n(transient, PR 7a)\nSession.federated_identity\n(no users row)"]
        M2M["M2M Client\n(client_credentials)"]
    end

    subgraph Assignments["RBAC Resolution Inputs"]
        UR["user_roles\n(tenant + active org)"]
        UG["user_groups -> group_roles\n(manual + store + IdP provenance)"]
        OM["organization_members.roles\n(active org only)"]
        IM["Transient group names -> group_roles\n+ IdP role_mapping_rules"]
        CR["client_roles"]
    end

    subgraph Eval["RbacService::resolve_effective_rbac()"]
        R["Effective Roles\n- tenant roles\n- client_roles (for client_id)\n- org_roles (for active org)"]
        P["Effective Permissions\n- filtered by RFC 8707 aud\n- optional scope intersection\n- OBO downscoping"]
    end

    subgraph Out["Downstream Consumers"]
        AC["AuthContext\n(Hooks + Token Contracts + AuthFlow)"]
        AT["Access Token\nroles, client_roles, permissions"]
        IT["ID Token / UserInfo\nroles, client_roles\n(permissions off by default)"]
    end

    L --> UR & UG & OM
    US --> UR & UG & OM
    FJ --> UR & UG & OM
    FT --> IM
    M2M --> CR

    UR & UG & OM & IM & CR --> R --> P --> AC --> AT & IT
```

### 3.1 Local Users
- Direct assignment via `user_roles` (tenant-wide or org-scoped).
- Inherited via manual `user_groups` (`source_store_id IS NULL`, and `source_idp_id IS NULL` once PR 7b lands) → `group_roles`.

### 3.2 User Store Users (LDAP / Active Directory / External Postgres)
rCIAM's existing `UserStoreService::upsert_and_sync_store_user` ([user_stores.rs](../crates/application/src/user_stores.rs)) already JIT-upserts a shadow `User` row (`user_store_id`, `external_id`) and calls `sync_store_groups` ([user_repo.rs](../crates/adapters-outbound/src/postgres/user_repo.rs)) using `user_groups.source_store_id` provenance:

- **Group-based RBAC works seamlessly:** Admins create (or reuse synced) tenant `Group`s matching directory group names (e.g., `CN=SRE-Admins` → `SRE-Admins`) and bind roles via `group_roles`. Pre-creating groups before any directory user logs in already works because `sync_store_groups` upserts with `ON CONFLICT (tenant_id, name)`.
- **Automatic revocation on directory removal:** Because `sync_store_groups` deletes stale rows scoped to `source_store_id = store.id`, removing a user from an LDAP group removes their inherited roles on next authentication while preserving manually assigned local memberships (`source_store_id IS NULL`).
- **Direct user-role overrides:** Admins can assign roles directly to the shadow `User.id` via `user_roles` without modifying LDAP/External PG.
- **Case matching:** Add an optional `group_name_case_insensitive: bool` normalization option on `UserStore` (useful for Active Directory CN casing differences).
- **Group freshness (v1 decision):** Keep `sync_store_groups` on **interactive login only** (no LDAP/External PG round-trip on `refresh_token` rotation). Rely on short access token TTLs; a `resync_groups_on_refresh` option is deferred unless later required.

### 3.3 Federated Users — Two Modes (`transient` in PR 7a, `jit_linked` in PR 7b)

Extend `IdentityProvider` ([federation.rs](../crates/domain/src/models/federation.rs)) with:

- **PR 7a (mapping for both modes):**
  - `group_claim: Option<String>` (e.g., `"groups"` for OIDC, `"memberOf"` / Microsoft groups URI for SAML)
  - `group_value_mapping: BTreeMap<String, String>` (maps opaque upstream values such as Azure AD group GUIDs or SAML DNs → tenant `Group.name`)
  - `role_mapping_rules: Vec<IdpRoleMappingRule>` (`{ source_claim, match_value, target_role_name, client_id?, organization_slug? }`)
- **PR 7b (persistent linking):**
  - `provisioning_mode: FederationProvisioningMode` (`Transient` [default, preserves existing behavior] | `JitLinked`)
  - `email_linking_policy: EmailLinkingPolicy` (`RequireConfirmation` [default] | `AutoLinkVerifiedEmail` | `RejectConflict`)

#### Mode A: `transient` (Zero Shadow Users — PingFederate Style, PR 7a)
- No row is created in `users`.
- On federated callback ([federation.rs](../crates/application/src/federation.rs)), rCIAM extracts upstream groups via `group_claim` + `group_value_mapping` and matched roles via `role_mapping_rules`, runs the `post_auth` hook (which can inspect/modify `ctx.groups` and `ctx.roles`), and stores `groups: Vec<String>` and `mapped_roles: Vec<String>` inside `TransientFederatedUser` ([session.rs](../crates/domain/src/models/session.rs)).
- `resolve_principal` ([grants/mod.rs](../crates/application/src/grants/mod.rs)) returns `fed.groups` (instead of `Vec::new()`) plus `fed.mapped_roles`.
- At token issuance, `RbacService` resolves `fed.groups` **by group name** against `groups` → `group_roles` → `roles` → `role_permissions`, and merges `fed.mapped_roles` (looked up in `roles` to expand permissions).
- **Result:** Transient federated users receive full RBAC (`roles`, `client_roles`, `permissions`) without persisting a user row.

#### Mode B: `jit_linked` (Persistent Federated Account Linking, PR 7b)
- On login:
  1. Existing link `(tenant_id, idp_id, external_subject)` → log in as linked `User` and update `last_login_at`.
  2. No link, matching email found:
     - **Hard Security Invariant:** Never auto-link when either upstream `email_verified == false` or local `user.email_verified == false`.
     - `RequireConfirmation` (default): store a short-lived signed pending-link token and require user authentication + explicit confirmation before creating `user_federated_identities`.
     - `AutoLinkVerifiedEmail` (opt-in): link only when both sides have `email_verified == true`.
     - `RejectConflict`: reject and instruct the user to link from `/account/security`.
  3. No link, no email match → JIT-provision `User` (`password_hash = None`) + `user_federated_identities` row.
- Sync IdP-derived groups via `sync_idp_groups(tenant_id, user_id, idp_id, &mapped_groups)` (and IdP-mapped roles via `user_roles.source_idp_id = idp.id`), adding new grants and revoking removed upstream grants while never touching manual or User Store memberships.
- **Self-service `/account/security`:** Users can link/unlink upstream IdPs, guarded by **last-auth-method protection** (cannot unlink the last federated identity if the user has neither a local password nor an active passkey).

### 3.4 M2M Clients & Agentic Token Exchange (OBO)
- **`client_credentials` ([client_credentials.rs](../crates/application/src/grants/client_credentials.rs)):** Resolves `client_roles` for `ctx.client.id` and populates `roles` + audience-filtered `permissions` on the M2M access token (and `AuthContext`).
- **RFC 8693 `token-exchange` ([token_exchange.rs](../crates/application/src/grants/token_exchange.rs)):**
  - When exchanging a user's `subject_token` for target `aud`/resource(s):
    - If `sub` resolves to a tenant user (or active federated session via `sid`), live-resolve effective roles & permissions for the **target resource(s)**, then **intersect** permissions with the exchanged token's granted scopes (when scope intersection is enabled) and ensure permissions cannot escalate if the target audience equals the subject token's audience.
    - Strip privileged/blocked admin permissions when `token_exchange.blocked_scopes` blocks `rciam:admin`.
- **RFC 7522 / 7523 Assertion Grants (`jwt-bearer`, `saml2-bearer`):** When the assertion maps to a tenant `User` (or mapped IdP groups), resolve effective RBAC identically to `authorization_code`.

---

## 4. Representation in ID Tokens, Access Tokens, UserInfo & Token Contracts

### 4.1 Tenant RBAC Settings (`TenantSettings.rbac`)

Mirrors existing `include_groups_in_access_token` / `include_groups_in_id_token` ([tenant.rs](../crates/domain/src/models/tenant.rs)):

```rust
pub struct RbacSettings {
    pub include_roles_in_access_token: bool,       // default: true
    pub include_permissions_in_access_token: bool, // default: true
    pub include_roles_in_id_token: bool,           // default: true
    pub include_permissions_in_id_token: bool,     // default: false (avoids cookie / id_token_hint bloat)
    pub require_roles_scope: bool,                 // default: false (if true, emit roles only when `roles` scope granted)
    pub intersect_permissions_with_scopes: bool,   // default: false (can also be overridden per Resource)
    pub max_roles_per_token: usize,                // default: 100
    pub max_permissions_per_token: usize,          // default: 200
}
```

### 4.2 Access Token Claims (API Authorization Artifact)

```json
{
  "iss": "https://auth.acme.example/t/acme",
  "sub": "0195a3c4-...",
  "aud": "https://api.acme.example/orders",
  "client_id": "orders-web",
  "tenant_id": "0195a300-...",
  "tenant_slug": "acme",
  "scope": "openid profile orders:read orders:write",
  "org_id": "0195a399-...",
  "roles": ["billing_manager", "org_admin"],
  "client_roles": ["editor"],
  "permissions": ["orders:read", "orders:write"]
}
```

Key rules:
1. **`roles`**: Sorted, deduplicated tenant-scoped roles + active-org roles. Omitted when empty.
2. **`client_roles`**: Sorted, deduplicated roles scoped to `client_id` (`roles.client_id = ctx.client.id`). Kept separate from `roles` so a client-local `admin` role can never be confused with a tenant-wide `admin` role. Omitted when empty.
3. **`permissions`**: Sorted, deduplicated effective permissions flattened from all effective roles (`roles` ∪ `client_roles`), **filtered by audience**:
   - When RFC 8707 `resources` are present: emit only permissions where `permission.resource_id` matches an effective resource in `aud` (plus `resource_id IS NULL` permissions only if `tenant.issuer` is also in `aud`).
   - When no RFC 8707 `resources` are present (`aud == tenant.issuer`): emit tenant-global (`resource_id IS NULL`) permissions.
   - When `intersect_permissions_with_scopes` is enabled (tenant or resource setting): emit `effective_permissions ∩ granted_scopes`.
   - Omitted when empty.
4. **Token-bloat guard:** If effective roles or permissions exceed `max_roles_per_token` / `max_permissions_per_token`, emit a structured warning + Prometheus counter (`rciam_rbac_token_overage_total`) and handle deterministically (truncate + set `"rbac_overage": true`, or fail-closed — callers can inspect full entitlements via `/oauth/introspect` or the admin effective-access API).

### 4.3 ID Token Claims (Client Identity / UI Artifact)

```json
{
  "iss": "https://auth.acme.example/t/acme",
  "sub": "0195a3c4-...",
  "aud": "orders-web",
  "nonce": "...",
  "roles": ["billing_manager", "org_admin"],
  "client_roles": ["editor"]
}
```

- **`roles` and `client_roles`** are included by default when non-empty (`include_roles_in_id_token: true`), giving SPAs/BFFs immediate coarse role info for navigation/UI gating.
- **`permissions` are omitted by default** (`include_permissions_in_id_token: false`) because permissions are API-authorization data and embedding large permission arrays bloats session cookies and risks exceeding URL limits on `GET /oauth/logout?id_token_hint=...`. Tenants needing them in ID tokens can enable `include_permissions_in_id_token` or emit a filtered subset via a **Token Contract** (`target: "id_token"`).

### 4.4 `/oauth/userinfo` & `/oauth/introspect`
- **`/oauth/userinfo`** ([auth_flow.rs](../crates/application/src/auth_flow.rs)): Mirrors ID token policy — emits `roles` and `client_roles` (evaluated live for local/linked users or from the active federated session for transient users) when enabled (and `roles` scope is present if `require_roles_scope` is true). Does not leak unrelated Resource Server permissions.
- **`/oauth/introspect`**: Automatically surfaces the token's `roles`, `client_roles`, and `permissions` claims to Resource Servers using introspection.

### 4.5 `AuthContext`, Token Contracts, Hooks, and Auth Flows

1. **Extend `AuthContext`** ([auth_context.rs](../crates/domain/src/models/auth_context.rs)):
   - Add `roles: Vec<String>`, `client_roles: Vec<String>`, `permissions: Vec<String>`.
   - Expose all three as `CelType::List(Box::new(CelType::String))` in [cel.rs](../crates/application/src/cel.rs).
2. **Evaluation Order at Token Issuance:**
   1. `resolve_principal` (user, groups, upstream_claims, transient mapped_roles)
   2. `RbacService::resolve_effective_rbac` (populates `ctx.roles`, `ctx.client_roles`, `ctx.permissions`)
   3. `pre_token_issue` REST & JS hooks (can inspect, filter, enrich, or deny via `ctx.denied_reason`)
   4. Emit built-in claims according to `TenantSettings.rbac`
   5. Evaluate `TokenContract` (can project/reshape claims into any custom format, e.g., Auth0-style `https://app.example/roles`, Keycloak-style `resource_access`, or scope-gated `permissions` in ID token)
   6. Merge `pre_token_issue` explicit claim overrides & sign JWT.
3. **Auth Flow Conditions** ([auth_flow.rs](../crates/domain/src/models/auth_flow.rs)):
   - Add `FlowCondition::HasRole { role: String }` and `FlowCondition::HasPermission { permission: String }`, enabling rules such as *"Require phishing-resistant WebAuthn step-up whenever `HasRole("tenant_admin")` or `HasPermission("billing:refund")`."*

---

## 5. Enforcing `SecurityPolicy` Inside rCIAM

`SecurityPolicy` and `PrincipalClaims` in [security.rs](../crates/domain/src/models/security.rs) already parse `roles` / `permissions` and evaluate `any_roles`, `all_roles`, and `all_permissions`:

- Seed built-in system permissions for rCIAM's admin API (`authenticators:read`, `authenticators:write`, `authenticators:revoke`, `authenticators:recover`, `authenticators:manage_privileged`, `audit:read`, `rbac:read`, `rbac:write`, `users:read`, `users:write`) and system roles (`rciam_tenant_admin`, `rciam_security_auditor`, `rciam_helpdesk`).
- Preserve the existing backward-compatibility pattern from [admin_authenticators.rs](../crates/application/src/admin_authenticators.rs): coarse `rciam:admin` / `rciam:admin:global` tokens with an empty `permissions` claim continue to work, while tokens carrying fine-grained `permissions` are strictly gated by `SecurityPolicy.all_permissions`.
- **Anti-Escalation Guardrails:**
  - `scope` / `scp` remain in `RESERVED_JWT_CLAIMS`, so a non-admin client can never obtain `rciam:admin` via a Token Contract.
  - Modifying RBAC definitions or assigning roles requires `rciam:admin` (and `rbac:write` when granular permissions are present); admins cannot grant a permission they do not hold themselves when operating under granular least-privilege tokens.
  - `is_system = true` roles and permissions cannot be deleted or renamed.

---

## 6. Implementation Plan Split (Mandatory Downstream Sync Policy)

Per [AGENTS.md](../AGENTS.md), each PR updates core API/OpenAPI, Admin UI, MCP server, CLI, documentation, and E2E functional tests together.

### PR 7a — `feat/phase2-rbac` (`migrations/0017_rbac.sql`)

| Layer | Additions / Updates |
| :--- | :--- |
| **Domain** (`crates/domain`) | `models/rbac.rs` (`Permission`, `Role`, `RoleAssignment`, `EffectiveRbac`, slug/name validators); `RbacSettings` on `TenantSettings`; `roles`, `client_roles`, `permissions` on `AuthContext`; `FlowCondition::{HasRole, HasPermission}`; `group_claim`, `group_value_mapping`, `role_mapping_rules` on `IdentityProvider`; `groups` & `mapped_roles` on `TransientFederatedUser`; `group_name_case_insensitive` on `UserStore`; `RbacRepository` port; `Rbac.*` audit events. |
| **Outbound** (`crates/adapters-outbound`) | `postgres/rbac_repo.rs` implementing `RbacRepository` (atomic role/permission assignment, batched effective-RBAC resolution for user/group/org/client/transient inputs); `migrations/0017_rbac.sql`; optional case-insensitive group name normalization in user-store sync. |
| **Application** (`crates/application`) | `rbac.rs` (`RbacService` with tenant scoping, system role guards, anti-escalation checks, audience-filtered permission resolution, overage metric counter); update `resolve_principal` for transient `groups`/`mapped_roles`; wire into `authorization_code`, `refresh_token`, `device_code`, `client_credentials`, `token_exchange`, assertion grants, `userinfo`, `cel.rs`, `contracts.rs`, `hooks.rs`, and `auth_flow_engine.rs`; seed system roles/permissions. |
| **Core API & OpenAPI** (`crates/adapters-inbound`) | `/t/{tenant_slug}/admin/roles` (CRUD, permissions attach/detach, list assignees), `/admin/permissions` (CRUD, filter by `resource_id`), `/admin/users/{id}/roles`, `/admin/groups/{id}/roles`, `/admin/clients/{id}/roles`, `/admin/users/{id}/effective-access?client_id=&organization=&resource=`, updated IdP & tenant settings DTOs, `utoipa` schemas. |
| **Admin UI** (`ui/`) | New **Roles & Permissions** console view (role CRUD, permission catalog grouped by Resource, assignment tabs, interactive **Effective Access Simulator**); role chips/pickers on Users, Groups, and Clients; claim/group/role mapping editor on Identity Providers; RBAC token toggles in Settings; `HasRole`/`HasPermission` conditions in Auth Flows; Node UI unit tests (`tests/ui/`). |
| **MCP Server** (`apps/mcp/`, `docs/mcp.md`) | **Read tools (always on):** `list_roles`, `get_role`, `list_permissions`, `get_user_effective_access`. **Write tools (`--allow-writes`):** `create_role`, `update_role`, `create_permission`, `set_role_permissions`, `assign_user_roles`, `assign_group_roles`. **Safety exclusions documented in `docs/mcp.md`:** deleting roles/permissions, mutating `is_system` / privileged `rciam_*` admin roles. |
| **CLI** (`apps/cli/`, `docs/cli.md`) | `rciam role {list,get,create,update,delete,permissions,assign-permission,remove-permission}`, `rciam permission {list,create,delete}`, `rciam user {roles,assign-role,remove-role,effective-access}`, `rciam group {roles,assign-role,remove-role}`, `rciam client {roles,assign-role,remove-role}`. |
| **Docs & User Guide** | New `docs/rbac.md` and `docs/user-guide/12-rbac.md`; update `docs/token-contracts.md`, `docs/user-guide/{README,04,05,06,08,09}.md`. |
| **E2E Functional Suite** | `tests/functional/suites/14-rbac.test.mjs` (registered in `tests/functional/run.sh`): local user + group inheritance, RFC 8707 audience-filtered permissions, ID vs. Access token emission & toggles, `client_roles` separation, org-scoped role isolation & `organization_members.roles` matching, User Store (LDAP / External PG) group → role inheritance, transient federated IdP claim → group/role mapping, Token Contract CEL on `roles`/`permissions`, `HasRole` step-up flow condition, M2M `client_roles`, and OBO downscoping. |

### PR 7b — `feat/phase2-federated-linking` (`migrations/0018_federated_account_linking.sql`)

| Layer | Additions / Updates |
| :--- | :--- |
| **Domain** (`crates/domain`) | `FederationProvisioningMode` (`Transient` \| `JitLinked`), `EmailLinkingPolicy` (`RequireConfirmation` \| `AutoLinkVerifiedEmail` \| `RejectConflict`), `UserFederatedIdentity`, `FederatedIdentityRepository` port, `Federation.AccountLinked` / `Federation.AccountUnlinked` audit events. |
| **Outbound** (`crates/adapters-outbound`) | `migrations/0018_federated_account_linking.sql`; `user_federated_identities` repository; `sync_idp_groups` (`user_groups.source_idp_id`) and `sync_idp_roles` (`user_roles.source_idp_id`) preserving manual and user-store grants. |
| **Application** (`crates/application`) | `FederationService` `jit_linked` login flow (existing link → verified-email policy check → JIT create), signed pending-link confirmation flow, hard unverified-email auto-link prohibition, self-service link/unlink with last-auth-method protection. |
| **Core API, Hosted UI & OpenAPI** (`crates/adapters-inbound`) | `/admin/users/{id}/identities` (list/unlink), hosted `/account/security` self-service IdP link/unlink + pending-link confirmation template, `provisioning_mode` & `email_linking_policy` on IdP DTOs. |
| **Admin UI** (`ui/`) | `provisioning_mode` & `email_linking_policy` controls on Identity Providers; Linked Federated Identities section on User details drawer. |
| **MCP Server** (`apps/mcp/`, `docs/mcp.md`) | **Read tool (always on):** `list_user_federated_identities`. **Safety exclusion documented in `docs/mcp.md`:** force-unlinking user federated identities. |
| **CLI** (`apps/cli/`, `docs/cli.md`) | `rciam user {identities,unlink-identity}`. |
| **Docs & User Guide** | Update `docs/rbac.md`, `docs/user-guide/05-identity-providers-and-federation.md`, and `docs/user-guide/12-rbac.md` (or add `13-federated-account-linking.md`). |
| **E2E Functional Suite** | `tests/functional/suites/15-federated-linking.test.mjs` (registered in `tests/functional/run.sh`): `jit_linked` provisioning, IdP group/role provenance sync & revocation, unverified-email auto-link rejection, `RequireConfirmation` explicit link flow, `AutoLinkVerifiedEmail` opt-in flow, `RejectConflict`, and `/account/security` unlink last-auth-method guard. |

---

## 7. Record of Approved Design Decisions

| # | Decision | Approved Choice |
| :--- | :--- | :--- |
| 1 | Role hierarchy | **Flat roles only in v1** (multiple roles per user/group; defer composite role inheritance / DAGs). |
| 2 | Client-scoped roles claim | **Separate claims:** `roles` (tenant + active org) and `client_roles` (requesting client). |
| 3 | B2B Organization unification | **Optional `organization_id` on `user_roles` / `group_roles`**, plus resolving `organization_members.roles` strings by name against tenant roles when that org is active. |
| 4 | ID Token emission defaults | **Emit `roles` by default, omit `permissions` by default** (`include_roles_in_id_token: true`, `include_permissions_in_id_token: false`; opt-in toggle or Token Contract for ID tokens). |
| 5 | User Store group sync freshness | **Sync on interactive login only for v1** (rely on short access token TTLs; no refresh-time LDAP round-trip). |
| 6 | Branch / PR granularity | **Two sequential PRs:** PR 7a (`feat/phase2-rbac`, `0017_rbac.sql`) then PR 7b (`feat/phase2-federated-linking`, `0018_federated_account_linking.sql`). |
