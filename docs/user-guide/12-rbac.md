# 12. Roles & Permissions (RBAC)

Use **Roles & Permissions** in the Admin Console sidebar to define tenant- or client-scoped roles, create platform or API-bound permissions, assign roles to users, groups, and M2M clients, and simulate effective access.

1. **Create permissions:** Open **Permissions** → **+ Create Permission**. Bind to a Protected Resource (RFC 8707) to restrict emission to tokens targeting that API, or leave as **Tenant-global**.
2. **Create roles & attach permissions:** Open **Roles** → **+ Create Role**. Leave **Client Scope** blank for tenant-wide roles or select a client for app-local `client_roles`. Click **Permissions** on any role to attach/detach permissions.
3. **Assign roles:**
   - Open a **User** or **Group** detail page and click **Roles** (optionally enter an Organization ID to scope the assignment to a single B2B organization).
   - For M2M clients, assign client roles via the CLI (`rciam client set-roles`) or MCP (`assign_client_roles`).
   - For external **Identity Providers**, expand **RBAC Group & Role Mapping** in the IdP modal to configure `group_claim`, `group_value_mapping` (`upstream=tenant_group`), and `role_mapping_rules` (`claim=value->role_name`). In **JIT-Linked** mode, derived groups and tenant-scoped roles are synced onto the linked local user with `source_idp_id` provenance and revoked automatically when removed upstream or unlinked (manual and user-store grants remain untouched).
4. **Configure token claims:** Under **Security & Token Policy**, toggle `roles`/`client_roles`/`permissions` emission for Access and ID tokens, `require_roles_scope`, and `intersect_permissions_with_scopes`.
5. **Simulate access:** Open **Effective Access Simulator**, select a user, optional client, organization, resource(s), and scopes, and click **Simulate Effective Access**.
6. **Step-up flows:** In **Authentication Flows**, use the **User has role** (`has_role`) or **User has permission** (`has_permission`) condition to require MFA or WebAuthn step-up for privileged roles.
