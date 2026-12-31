# 8. Security & Token Policy, Scopes & Protected Resources

## Security & Token Policy

Navigate to **Auth & Security → Security & Token Policy** (`#/policies`) to configure tenant-wide token, session, client secret rotation, and OAuth protocol guardrails. The view is organized into five focused in-page tabs:

1. **Tokens & Sessions** — Access/ID/Refresh Token TTLs, JWKS grace, Session Max TTL & Inactivity Timeout, PKCE/groups flags, Default Signing/Encryption Algorithms, and Default Token Contract.
2. **Grants & Security** — Enabled OAuth 2.0 Grant Types, DPoP Proof-of-Possession (RFC 9449), and Pushed Authorization Requests (RFC 9126).
3. **Token Exchange (OBO)** — RFC 8693 delegation guardrails, scope downscoping, impersonation, `actor_token`, depth/TTL caps, blocked scopes, and allowed audiences.
4. **Secret Rotation** — Tenant-wide default rotation policy, grace period, fallback admin email, and fallback HMAC-signed webhook settings.
5. **Custom Attributes** — Key-value JSON exposed as `ctx.tenant.attributes` in all lifecycle hooks.

![Tenant Settings](assets/08-token-policy.png)

- Duration fields display and accept Unicode CLDR narrow format (e.g. `15m`, `12h`, `1d`, `7d`, `1m 30s`) as well as plain seconds.
- Click **Review & Save** (or use the sticky unsaved-changes bar) to open a **diff-based review modal** showing only the settings that changed (`before → after`) across all five tabs before applying. *(Other policy sections—such as **DCR Policy**, **CIMD Policy**, **Self-Registration** including **Account Lockout Policy** & **Breached-Password Screening (HIBP)**, **Resource Policy**, and **Branding & Theme**—are saved independently on their respective pages.)*

---

## Scopes & Contracts (Scopes Tab)

Navigate to **Customization → Scopes & Contracts** (default **Scopes** tab) to manage standard and custom scopes published in `scopes_supported`.

![Scope Management](assets/08-scope-management.png)

- **Global Scopes**: View standard OIDC scopes and global custom scopes available to all tenants. Tenant-scoped admins can inspect these read-only; adding or removing global scopes requires **Global Admin** (`rciam:admin:global`).
- **Tenant-Specific Custom Scopes**: Add or remove custom scopes scoped exclusively to the active tenant.

---

## Protected Resources (RFC 8707)

Navigate to **Applications → Protected Resources** to register protected APIs/resource servers and configure tenant-level resource access defaults. Row actions use a sticky **Actions** column with a destructive **Delete** button styled in red.

![Tenant Resources List](assets/08-resources-list.png)

### Creating or Editing a Resource
Click **+ New Resource** (or **Edit** on a row) to open the **Create / Update Tenant Resource** modal:

![Tenant Resource Modal](assets/08-resource-modal.png)

- **Resource Identifier**: RFC 8707 URI (without fragment) or opaque ID (e.g., `https://api.example.com`).
- **Display Name** & **Description**.
- **Allowed Scopes**: Space-delimited list (leave empty to allow any tenant scope).
- **Token TTL Override (optional)** & **Token Contract (optional)** (accepts CLDR narrow durations like `15m`, `1h`, or raw seconds).
- **Resource Enabled** checkbox.

### Tenant Resource Policy
Below the table, configure **Require Registered Tenant Resources** and **Default Client Access** (`Deny by Default` or `Allow by Default` for clients set to `Inherit Tenant Default`), then click **Save Resource Policy**.
