# rCIAM Admin Console User Guide

Welcome to the **rCIAM Admin Console** user guide. This guide covers every administrative view, policy, and workflow in the web console (`ui/index.html`) served by `rciam-bff`.

## Table of Contents

1. [Getting Started & Platform Overview](01-getting-started.md) — Signing in, Dashboard KPIs, Quick Endpoints, OIDC Discovery, and OpenAPI 3.1 (RapiDoc).
2. [Tenants & Bulk Configuration](02-tenants-and-configuration.md) — Managing multi-tenant isolation, tenant attributes, and bulk JSON/YAML import & export.
3. [Applications, OAuth Clients, DCR & CIMD](03-applications-and-clients.md) — Registering clients, `private_key_jwt` browser-side keygen, RFC 8707 resource rules, Agentic OBO, Dynamic Client Registration (RFC 7591), and CIMD policy.
4. [Users, Groups, Registration & Sessions](04-users-groups-and-sessions.md) — Managing local users, group memberships, user tags, self-registration & password complexity policies, and active user sessions.
5. [Signing Keys (JWKS) & Identity Providers](05-security-keys-and-federation.md) — Tenant JWKS key rotation, client credential public keys, and external OIDC / SAML 2.0 federation.
6. [Authentication Flows & Visual Flow Builder](06-authentication-flows.md) — Configuring tenant defaults, cloning built-in flows, and building multi-stage login/MFA journeys visually or via `FlowNode` JSON.
7. [Branding & Theme Customization](07-branding-and-themes.md) — Customizing tenant sign-in identity, layout presets, color tokens, and testing with the Live Sign-In Preview.
8. [Tenant Settings, Scopes & Resources (RFC 8707)](08-tokens-scopes-and-resources.md) — Token & session TTLs, PKCE, OBO, DPoP, PAR, client secret rotation, global/tenant scopes, and RFC 8707 resource servers.
9. [Token Contracts & JS Lifecycle Hooks](09-token-contracts-and-hooks.md) — Native `path` & CEL token contracts, dry-run testing, external REST API connections, and QuickJS lifecycle hooks.

---

## Console Modes & Entry Routes

The Admin Console supports two distinct operating modes depending on the URL you visit:

| Entry URL | Mode | Required Scope | Capabilities |
| :--- | :--- | :--- | :--- |
| `/` (redirects to `/console`) or `/console` | **Global Admin Console** | `rciam:admin:global` | Full platform access, including the **Tenants** view, **Global Scopes**, **Global Token Contracts**, **Bulk Import/Export**, **Server Settings**, and the Topbar **Tenant Switcher**. |
| `/t/{tenant}/console` | **Tenant-Scoped Admin Console** | Tenant admin scope | Locked to a single tenant (`{tenant}`). Global-only views and cards (`data-global-only="true"`) are hidden, while **Global Scopes** and **Global Token Contracts** may be viewed read-only (mutations remain Global Admin only). |

### Login Gate

When you visit either route without an active BFF session (`/bff/me`), the console presents the **Login Gate**:

- **Global Admin Login Gate** (`/console`):

![Global Admin Login Gate](assets/00-login-gate-global.png)

- **Tenant-Scoped Login Gate** (`/t/dev/console`):

![Tenant Admin Login Gate](assets/00-login-gate-tenant.png)

Authentication uses a confidential OIDC Backend-for-Frontend (`rciam-bff`) with PKCE (`S256`) and an `HttpOnly` session cookie. All console API calls are proxied through `/bff/api/...` with server-side Bearer tokens.

---

## Navigation, Topbar & Error Handling

Once signed in, the console layout consists of:

- **Left Sidebar**: Organized into five sections:
  - **Overview**: Dashboard
  - **Identity & Access**: Tenants *(global-only)*, Applications / Clients, Dynamic Client Reg. (DCR), CIMD Policy, Users, User Sessions, User Registration, Groups
  - **Security & Federation**: Signing Keys (JWKS), Identity Providers, Authentication Flows
  - **Customization**: Branding & Theme, Tenant Settings, Scope Management, Resources (RFC 8707), Token Contracts, JS Lifecycle Hooks
  - **Platform**: Server Settings *(global-only)*
- **Topbar**:
  - **Active Tenant** badge (and **Tenant Switcher** dropdown in Global mode)
  - **OIDC Discovery** link (`/t/{tenant}/.well-known/openid-configuration`)
  - **OpenAPI 3.1 (RapiDoc)** link (`/rapidoc`)
  - **Sign Out** button (`POST /bff/logout`)
- **Error Banner & Toasts**: If an API call fails or your session expires, a dismissible error banner appears beneath the topbar with **Re-authenticate**, **Retry**, and **Dismiss** actions.
