# Role-Based Access Control (RBAC)

rCIAM implements flat, multi-tenant **RBAC** (`migrations/0017_rbac.sql`) keeping **OAuth scopes** (delegated client capability) distinct from **RBAC permissions** (principal entitlements inherited from roles).

See [rbac-and-federated-linking-design.md](rbac-and-federated-linking-design.md) for the full design rationale (covering both Item 7a RBAC and Item 7b persistent federated account linking).

## Core Concepts

- **Permissions:** Tenant-global (`resource_id = NULL`) or bound to an RFC 8707 protected resource (`resource_id = Some(...)`). Normalized to lowercase (`^[a-z0-9][a-z0-9:._-]{0,127}$`).
- **Roles:** Flat (no hierarchy in v1), tenant-scoped (`client_id = NULL`) or client-scoped (`client_id = Some(...)`). Normalized to lowercase (`^[a-z0-9][a-z0-9:._-]{1,63}$`).
- **Assignments:**
  - **Direct user roles** (`user_roles`, optional `organization_id` scope).
  - **Group roles** (`group_roles`, optional `organization_id` scope) — works automatically for local users and User Store users (LDAP / External Postgres) via `sync_store_groups`.
  - **Client roles** (`client_roles`) — emitted on `client_credentials` M2M access tokens.
  - **B2B organization member roles** — when an organization is active, `organization_members.roles` strings matching a tenant-scoped `roles.name` expand their `role_permissions`; org-scoped roles never bleed across organizations or into non-org tokens.
  - **Transient federated IdPs** (`identity_providers.rbac_mapping`) — `group_claim`, `group_value_mapping` (acts as an allow-list when non-empty), and `role_mapping_rules` derive `groups` and `mapped_roles` stored on the session without persisting shadow user rows.
  - **JIT-linked federated IdPs** (`provisioning_mode: "jit_linked"`, `migrations/0018_federated_account_linking.sql`) — persists a local `users` row linked in `user_federated_identities` and synchronizes IdP-derived groups/roles via `source_idp_id` provenance (`user_groups.source_idp_id`, `user_roles.source_idp_id`), revoking stale upstream grants on login/unlink while preserving manual and user-store assignments. Auto-linking is **never** performed unless both the upstream IdP and local user report `email_verified = true`.

## Token Representation (`TenantSettings.rbac`)

| Setting | Default | Effect |
| :--- | :---: | :--- |
| `include_roles_in_access_token` | `true` | Emit `roles` and `client_roles` on access tokens |
| `include_permissions_in_access_token` | `true` | Emit audience-filtered `permissions` on access tokens |
| `include_roles_in_id_token` | `true` | Emit `roles` and `client_roles` on ID tokens and `/oauth/userinfo` |
| `include_permissions_in_id_token` | `false` | Omit `permissions` from ID tokens by default to avoid cookie / `id_token_hint` bloat |
| `require_roles_scope` | `false` | Gate `roles` / `client_roles` emission on the `roles` scope |
| `intersect_permissions_with_scopes` | `false` | Narrow emitted permissions to `effective_permissions ∩ granted_scopes` |
| `max_roles_per_token` / `max_permissions_per_token` | `100` / `200` | Truncates over-limit claims and sets `rbac_overage: true` |

- **Audience filtering:** When RFC 8707 `resources` are present, only permissions bound to those resources are emitted. When `aud == tenant.issuer`, only tenant-global permissions are emitted.
- **OBO (`token-exchange`):** Live-resolves RBAC for the target audience, strips internal admin permissions (`authenticators:*`, `audit:*`, `rbac:*`) when admin scopes are blocked, and prevents escalation on same-audience exchanges.
- **Token Contracts & Auth Flows:** `AuthContext` exposes `roles`, `client_roles`, and `permissions` (also available in CEL and JS/REST hooks). Auth Flows support `FlowCondition::HasRole { role }` and `FlowCondition::HasPermission { permission }`.

## API & Audit Events

- `GET/POST /t/{tenant}/admin/roles`, `GET/PATCH/DELETE /t/{tenant}/admin/roles/{role_id}`, `GET/PUT /t/{tenant}/admin/roles/{role_id}/permissions`
- `GET/POST /t/{tenant}/admin/permissions` (optional `?resource_id=`), `DELETE /t/{tenant}/admin/permissions/{permission_id}`
- `GET/PUT /t/{tenant}/admin/users/{user_id}/roles`, `GET /t/{tenant}/admin/users/{user_id}/effective-access?client_id=&organization=&resource=&scope=`
- `GET/PUT /t/{tenant}/admin/groups/{group_id}/roles`, `GET/PUT /t/{tenant}/admin/clients/{client_id}/roles`
- `GET /t/{tenant}/admin/users/{user_id}/identities`, `DELETE /t/{tenant}/admin/users/{user_id}/identities/{identity_id}`
- `GET /t/{tenant}/account/identities`, `DELETE /t/{tenant}/account/identities/{identity_id}`, `GET /t/{tenant}/account/identities/link/{idp_slug}`, `POST /t/{tenant}/federation/link/confirm`
- Audit events: `Role.Created`, `Role.Updated`, `Role.Deleted`, `Permission.Created`, `Permission.Deleted`, `Role.AssignmentChanged`, `Federation.AccountLinked`, `Federation.AccountUnlinked`.
- Security: Coarse `rciam:admin` tokens remain backward compatible; tokens carrying granular `permissions` require `rbac:read` / `rbac:write` and cannot escalate permissions they do not hold. `is_system = true` rows cannot be modified or deleted.
