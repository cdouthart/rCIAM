# rCIAM Admin Console User Guide

Welcome to the **rCIAM Admin Console** user guide. This guide covers every administrative view, policy, and workflow in the web console (`ui/index.html`) served by `rciam-bff`.

## Table of Contents

1. [Getting Started & Platform Overview](01-getting-started.md) — Signing in, Dashboard KPI drill-downs, Tenant Readiness checklist, Quick Endpoints, and Topbar Developer Tools.
2. [Tenants & Bulk Configuration](02-tenants-and-configuration.md) — Managing multi-tenant isolation, tenant attributes, quick tenant switching, bulk JSON/YAML import & export, and Server Settings.
3. [Applications, OAuth Clients, DCR & CIMD](03-applications-and-clients.md) — Registering clients in the tabbed modal, `private_key_jwt` browser-side keygen, RFC 8707 resource rules, Agentic OBO, Dynamic Client Registration (RFC 7591), and CIMD policy.
4. [Users, Groups, Registration, User Stores & Sessions](04-users-groups-and-sessions.md) — Managing local and JIT-provisioned external users, group memberships, self-registration & password complexity policies, active sessions, pluggable LDAP/PostgreSQL user stores, and account recovery.
5. [Signing Keys (JWKS) & Identity Providers](05-security-keys-and-federation.md) — Tenant JWKS key rotation, client credential public keys, and external OIDC / SAML 2.0 federation with dry-run diagnostics.
6. [Authentication Flows & Visual Flow Builder](06-authentication-flows.md) — Configuring tenant defaults, cloning built-in flows, scoping steps to user stores (`user_store_slugs` / `user_store_is`), and building multi-stage login/MFA journeys visually or via `FlowNode` JSON.
7. [Branding & Theme Customization](07-branding-and-themes.md) — Customizing tenant sign-in identity, layout presets, color tokens, WCAG contrast ratios, and testing with the Live Sign-In Preview.
8. [Security & Token Policy, Scopes & Protected Resources](08-tokens-scopes-and-resources.md) — Tabbed Security & Token Policy with diff-based review, global/tenant scopes, and RFC 8707 resource servers.
9. [Token Contracts & Lifecycle Hooks](09-token-contracts-and-hooks.md) — Native `path` & CEL token contracts, 2-row rule cards, dry-run testing, external REST API connections, and QuickJS lifecycle hooks.
10. [Event Webhooks](10-event-webhooks.md) — Asynchronous HMAC-signed event subscriptions, wildcard event patterns, one-time signing secret reveal, synchronous testing, delivery history inspection, and dead-letter redrive.
11. [Organizations & Email-Domain HRD](11-organizations-and-hrd.md) — B2B multi-organization tenancy, verified email domains, per-organization branding overrides, member roles, IdP bindings with auto-redirect, invitations, client `organization_mode`, and Home-Realm Discovery (HRD).
12. [Roles & Permissions (RBAC)](12-rbac.md) — Flat tenant- and client-scoped roles, platform or RFC 8707 resource-bound permissions, user/group/client assignments, transient federated IdP claim mapping, token toggles, `has_role`/`has_permission` flow conditions, and the Effective Access Simulator.

### Operations & Security References
- [B2B Organizations & Email-Domain HRD Reference](../organizations.md) — Architecture, OAuth `organization` & PAR rules, `AuthContext.org`, refresh-token re-verification, HRD resolution, invitation security, and REST API reference.
- [Role-Based Access Control (RBAC) Reference](../rbac.md) — Role/permission schema, audience filtering, B2B org unification, transient IdP mapping, OBO downscoping, and REST API reference.
- [General-Purpose Event Webhooks Reference](../webhooks.md) — REST API schemas, canonical JSON envelope, HMAC-SHA256 verification, Valkey Streams vs. PostgreSQL fallback, and SSRF hardening.
- [Observability (Prometheus & OpenTelemetry)](../observability.md) — Internal `/metrics` listener, Prometheus alert rules, SQLx pool gauges, OTLP HTTP tracing, and Helm `ServiceMonitor`.
- [Authenticator Operations Runbook](../authenticator-runbook.md) — Metrics/alerts, incident playbooks, RP ID guidance, migration rollback, staged tenant rollout, and WebAuthn manual test matrix.

---

## Console Modes & Entry Routes

The Admin Console supports two distinct operating modes depending on the URL you visit:

| Entry URL | Mode | Required Scope | Capabilities |
| :--- | :--- | :--- | :--- |
| `/` (redirects to `/console`) or `/console` | **Global Admin Console** | `rciam:admin:global` | Full platform access, including the **Tenants** view, **Global Scopes**, **Global Token Contracts**, **Bulk Import/Export**, **Server Settings**, and the Topbar **Tenant Switcher**. |
| `/t/{tenant}/console` | **Tenant-Scoped Admin Console** | Tenant admin scope | Locked to a single tenant (`{tenant}`). Global-only views and cards (`data-global-only="true"`) are hidden, while **Global Scopes** and **Global Token Contracts** may be viewed read-only (mutations remain Global Admin only). |

### Login Gate

When you visit either route without an active BFF session (`/bff/me`), the console presents the **Login Gate** with a mode badge (`Global Admin` or `Tenant Console`) and a collapsible **How admin sign-in works** explanation:

- **Global Admin Login Gate** (`/console`):

![Global Admin Login Gate](assets/00-login-gate-global.png)

- **Tenant-Scoped Login Gate** (`/t/dev/console`):

![Tenant Admin Login Gate](assets/00-login-gate-tenant.png)

Authentication uses a confidential OIDC Backend-for-Frontend (`rciam-bff`) with PKCE (`S256`) and an `HttpOnly` session cookie. All console API calls are proxied through `/bff/api/...` with server-side Bearer tokens.

---

## Navigation, URL Routing, Topbar & Error Handling

Once signed in, the console layout consists of:

- **Left Sidebar**: Consolidated into six focused sections (17 top-level items):
  - **Overview**: Dashboard
  - **Directory**: Users, Groups, Organizations, Active Sessions, Self-Registration
  - **Applications**: Clients *(sub-tabs: Directory · Dynamic Registration (DCR) · CIMD Policy)*, Protected Resources
  - **Auth & Security**: Authentication Flows, Identity Providers, User Stores, Signing Keys, Security & Token Policy
  - **Customization**: Branding & Theme, Scopes & Contracts *(sub-tabs: Scopes · Token Contracts)*, Lifecycle Hooks & APIs, Webhooks
  - **Platform** *(global-only)*: Tenants, Server Settings
- **URL Hash Routing & Breadcrumbs**: Navigation syncs with `location.hash` (e.g., `#/clients`, `#/clients/dcr`, `#/users/<id>`, `#/groups/<id>`, `#/organizations`, `#/organizations/<id>`, `#/policies/<tab>`, `#/webhooks`), supporting browser Back/Forward, deep linking, and refresh persistence. Detail views keep their parent sidebar item highlighted and render a breadcrumb trail.
- **Topbar**:
  - **Active Tenant** badge, **Global / Tenant** mode pill, and **Tenant Switcher** dropdown (Global mode)
  - **Developer Tools** dropdown containing **OIDC Discovery** (`/t/{tenant}/.well-known/openid-configuration`), **OpenAPI 3.1 (RapiDoc)** (`/rapidoc`), and **User Guide Docs**
  - Signed-in **admin identity pill** (from `/bff/me`)
  - **Sign Out** button (`POST /bff/logout`)
- **Error Banner, Unsaved-Changes Bars & Toasts**: Failed API calls show a dismissible error banner beneath the topbar with **Re-authenticate**, **Retry**, and **Dismiss** actions. Policy, branding, registration, DCR, CIMD, and hook forms display a sticky bottom **unsaved-changes bar** with **Discard** and **Save** actions when edited.
