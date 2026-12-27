# 8. Tenant Settings, Scopes & Resources (RFC 8707)

## Tenant Settings

Navigate to **Customization → Tenant Settings** to configure tenant-wide token, session, client secret rotation, and OAuth protocol guardrails.

![Tenant Settings](assets/08-token-policy.png)

- **Token & Session Lifetimes**: Duration fields display and accept Unicode CLDR narrow format (e.g. `15m`, `12h`, `1d`, `7d`, `1m 30s`) as well as plain seconds. Covers Access Token TTL, ID Token TTL, Refresh Token TTL, Deactivated Key JWKS Grace, Session Max TTL (default `12h`), and optional Session Inactivity Timeout.
- **Core Token Flags & Grants**: `Enforce PKCE (S256) for public clients`, `Include groups claim in Access Tokens`, `Include groups claim in ID Tokens`, and **Enabled OAuth 2.0 Grant Types**.
- **Token Exchange & Agentic OBO Policy (RFC 8693)**: Toggle Token Exchange, Require Scope Downscoping, Allow Impersonation (no `act`), Require `actor_token`, Max Delegation Depth, Max Exchanged Token TTL, Blocked Scopes, and Allowed Target Audiences.
- **Default Cryptographic Algorithms & Token Contract**: Configure the tenant defaults used when generating keys or issuing tokens without a resource/client override:
  - **Default Signing Algorithm** (`default_signing_algorithm`): `EdDSA`, `ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`.
  - **Default Encryption Algorithm** (`default_encryption_algorithm`, optional): `None (signing only)` or post-quantum `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`.
  - **Default Token Contract** (`default_token_contract`): `None (built-in claims)` or any global/tenant token contract.
- **DPoP Proof-of-Possession Policy (RFC 9449)**: DPoP Enabled, Require DPoP for Public Clients, Require `DPoP-Nonce`, Proof Max Age, and Allowed DPoP Algorithms (including classical `ES256`, `ES384`, `EdDSA`, `RS256` and post-quantum `ML-DSA-*` algorithms).
- **Pushed Authorization Requests (RFC 9126)**: PAR Enabled, Require PAR (reject unpushed `/authorize`), Request URI TTL.
- **Client Secret Rotation Policy**: Tenant-wide defaults for confidential clients using `client_secret_basic` or `client_secret_post`, including default rotation interval (`manual`, `30_days`, `60_days`, `90_days`, `180_days`, or `365_days`), previous secret grace period (`0s`–`7d`), fallback admin email, fallback `https://` webhook URL, and fallback HMAC-SHA256 webhook signing secret (leave blank to preserve an existing secret, or check **Clear stored fallback signing secret** to remove it).
- **Tenant Attributes (JSON)**: Custom key-value JSON exposed as `ctx.tenant.attributes` in all lifecycle hooks.

Click **Save Tenant Settings** to review and apply changes in this view. *(Other policy sections—such as **DCR Policy**, **CIMD Policy**, **User Registration & Password Policy**, **Resource Policy**, and **Branding & Theme**—are saved independently on their respective pages.)*

---

## Scope Management

Navigate to **Customization → Scope Management** to manage standard and custom scopes published in `scopes_supported`.

![Scope Management](assets/08-scope-management.png)

- **Global Scopes**: View standard OIDC scopes and global custom scopes available to all tenants. Tenant-scoped admins can inspect these read-only; adding or removing global scopes requires **Global Admin** (`rciam:admin:global`).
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
- **Token TTL Override (optional)** & **Token Contract (optional)** (accepts CLDR narrow durations like `15m`, `1h`, or raw seconds).
- **Resource Enabled** checkbox.

### Tenant Resource Policy
Below the table, configure **Require Registered Tenant Resources** and **Default Client Access** (`Deny by Default` or `Allow by Default` for clients set to `Inherit Tenant Default`), then click **Save Resource Policy**.
