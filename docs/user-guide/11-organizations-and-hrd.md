# 11. Organizations & Email-Domain HRD

Navigate to **Directory → Organizations** (`#/organizations`) to manage B2B customer organizations, verified email domains for Home-Realm Discovery (HRD), per-organization branding overrides, member roles, upstream IdP bindings, and single-use invitations.

## Organizations List & Creating an Organization

Use the **Filter organizations...** search box to filter by slug, display name, or verified domain. Each row displays the organization name and slug, **Custom Branding** badge (when an override is set), verified domain badges, enabled status, and **Manage**, **Edit**, and **Delete** actions.

Click **+ New Organization** (or **Edit**) to configure:
- **Slug**: Tenant-unique lowercase identifier (alphanumeric and hyphens; cannot be a UUID). Passed via `?organization=<slug>` or PAR.
- **Display Name**: Human-readable customer organization name.
- **Verified Domains**: Comma- or newline-delimited domains (e.g., `acme-b2b.test`). Normalized to lowercase and enforced unique across enabled and disabled organizations within the same tenant.
- **Metadata (JSON object, optional)**: Arbitrary key-value metadata exposed in `AuthContext.org.metadata`.
- **Organization Enabled**: Disabling an organization blocks new OAuth logins and immediately fails subsequent refresh token rotations for that organization.

### Per-Organization Branding Override
Any populated branding field overrides the tenant's base branding on hosted login and consent screens whenever the flow carries that organization; blank fields inherit the tenant defaults:
- **Display Name**, **Logo URL**, **Tagline**, **Primary Color**, **Accent Color**, **Color Mode**, and **Auth Layout**.

---

## Managing an Organization (`#/organizations/<id>`)

Click **Manage** on any organization row to open its detail view with three management tabs/sections:

### Members & Org-Scoped Roles
- Add existing local tenant users by user ID with optional comma-separated **Organization Roles** (e.g., `org_admin, billing`).
- Update roles or remove members from the organization. Removing a member immediately causes subsequent refresh token rotations scoped to that organization to fail.

### Upstream Identity Provider Bindings (HRD)
- Bind one or more existing tenant OIDC/SAML identity providers to the organization.
- Optionally enable **Auto-redirect** on **at most one** bound enabled IdP. When enabled, logins scoped to this organization (or matched via Email-Domain HRD) automatically redirect the browser to that upstream IdP.
- When bindings exist without `auto_redirect`, hosted sign-in filters external IdP buttons to the organization's bound IdPs.

### Invitations
- Enter an **Invitee Email**, optional **Roles**, optional **TTL**, and choose whether to send an email via the tenant mailer.
- On creation, rCIAM displays the raw one-time invitation token (`orginv_...`) and acceptance URL (`/t/{tenant}/auth/invitations/accept?token=...`) in a dismissible banner with a **Copy URL** button. Only the SHA-256 hash is stored in the database; subsequent listings never reveal the raw token.
- Invitation acceptance requires a signed-in user whose **verified email** matches the invited email (case-insensitively) and is strictly single-use.

---

## Enabling Organizations on OAuth Clients

Edit a client in **Applications → Clients** and configure **Organization Mode (B2B)**:
- **Disabled** *(default)*: Rejects requests carrying an `organization` parameter on `/oauth/authorize` and `/oauth/par`.
- **Optional**: Enforces org membership/IdP access and emits org context when `organization` is supplied (or resolved via HRD).
- **Required**: Rejects `/oauth/authorize` and `/oauth/par` requests that omit `organization` (unless resolved via `identifier-first-hrd` HRD flow).

---

## Configuring Email-Domain HRD & Token Claims

1. **Assign `identifier-first-hrd`** as the client's **Authentication Flow Override** (or tenant default), or enable **Email-Domain Home-Realm Discovery (HRD)** (`enable_email_domain_hrd`) on an `Identifier (Email First)` step in a custom flow. See [Authentication Flows](06-authentication-flows.md#b2b-home-realm-discovery-hrd--organization-conditions).
2. **Map org claims in a Token Contract** under **Customization → Scopes & Contracts → Token Contracts**:
   - `org.id` → `org_id`
   - `org.slug` → `org_slug`
   - `org.roles` → `org_roles`
   - `org.metadata` → custom claim or CEL expression.
3. Attach the Token Contract to the client (or tenant default).

For full REST API schemas, OAuth/PAR invariants, audit events, and security model, see [B2B Organizations & Email-Domain HRD Reference](../organizations.md).
