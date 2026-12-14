# 8. Token Policies, Scopes & Resources (RFC 8707)

## Token Policy

Navigate to **Customization → Token Policy** to configure tenant-wide token, session, and OAuth protocol guardrails.

![Token Policy](assets/08-token-policy.png)

- **Token & Session Lifetimes**: Access Token TTL, ID Token TTL, Refresh Token TTL, Deactivated Key JWKS Grace, Session Max TTL (default `43200`s / 12h), and optional Session Inactivity Timeout.
- **Core Token Flags & Grants**: `Enforce PKCE (S256) for public clients`, `Include groups claim in Access Tokens`, `Include groups claim in ID Tokens`, and **Enabled OAuth 2.0 Grant Types**.
- **Token Exchange & Agentic OBO Policy (RFC 8693)**: Toggle Token Exchange, Require Scope Downscoping, Allow Impersonation (no `act`), Require `actor_token`, Max Delegation Depth, Max Exchanged Token TTL, Blocked Scopes, and Allowed Target Audiences.
- **DPoP Proof-of-Possession Policy (RFC 9449)**: DPoP Enabled, Require DPoP for Public Clients, Require `DPoP-Nonce`, Proof Max Age, Allowed DPoP Algorithms.
- **Pushed Authorization Requests (RFC 9126)**: PAR Enabled, Require PAR (reject unpushed `/authorize`), Request URI TTL.
- **Tenant Attributes (JSON)**: Custom key-value JSON exposed as `ctx.tenant.attributes` in all lifecycle hooks.

Click **Save Token Policy** to apply changes.

---

## Scope Management

Navigate to **Customization → Scope Management** to manage standard and custom scopes published in `scopes_supported`.

![Scope Management](assets/08-scope-management.png)

- **Global Scopes (Global-only)**: View standard OIDC scopes and add/remove global custom scopes available to all tenants.
- **Tenant-Specific Custom Scopes**: Add or remove custom scopes scoped exclusively to the active tenant.

---

## Resources (RFC 8707)

Navigate to **Customization → Resources (RFC 8707)** to register protected APIs/resource servers and configure tenant-level resource access defaults.

![Tenant Resources List](assets/08-resources-list.png)

### Creating or Editing a Resource
Click **+ New Resource** (or **Edit** on a row) to open the **Create / Update Tenant Resource** modal:

![Tenant Resource Modal](assets/08-resource-modal.png)

- **Resource Identifier**: RFC 8707 URI (without fragment) or opaque ID (e.g., `https://api.example.com`).
- **Display Name** & **Description**.
- **Allowed Scopes**: Space-delimited list (leave empty to allow any tenant scope).
- **Token TTL Override (s, optional)** & **Token Contract (optional)**.
- **Resource Enabled** checkbox.

### Tenant Resource Policy
Below the table, configure **Require Registered Tenant Resources** and **Default Client Access** (`Deny by Default` or `Allow by Default` for clients set to `Inherit Tenant Default`), then click **Save Resource Policy**.
