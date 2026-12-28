# 1. Getting Started & Platform Overview

## Signing In

Start the local stack with `docker compose up --build` (or `podman compose up --build`). Native binary builds target Linux only, so Docker or Podman containers are the supported way to run rCIAM on macOS, Windows, and other non-Linux platforms.

1. Open the Global Admin Console at `http://localhost:3000` (or a tenant-specific console at `http://localhost:3000/t/{tenant}/console`).
2. Click **Sign in to administer rCIAM** in Global mode, or **Sign in to administer {tenant}** in Tenant mode.
3. You are redirected to the rCIAM OIDC authorization endpoint via `rciam-bff`. Enter your administrator credentials and approve consent if prompted.
4. Upon callback, the Admin Console loads the **Platform Overview** dashboard.

---

## Dashboard (`Platform Overview`)

The **Dashboard** is the default landing view (`data-view="dashboard"`).

![Platform Overview Dashboard](assets/01-dashboard-overview.png)

### KPI Cards (Clickable Drill-Downs)
At the top of the dashboard, clickable KPI cards summarize the active tenant's state and navigate straight to each management view. Global mode also shows the total tenant count; Tenant mode hides that platform-wide metric and labels the dashboard with the active tenant.
- **Tenants**: Total configured tenants (links to **Platform → Tenants**).
- **Clients**: Registered OAuth 2.0 / OIDC applications in the active tenant (links to **Applications → Clients**).
- **Users**: Local user accounts in the active tenant (links to **Directory → Users**). *(Federated logins create transient server-side sessions without creating local `users` rows.)*
- **Valid Keys**: Active and grace-period signing keys in the tenant's JWKS (links to **Auth & Security → Signing Keys**).
- **External IdPs**: Configured external OIDC and SAML 2.0 identity providers (links to **Auth & Security → Identity Providers**).

### Tenant Readiness Checklist
A compact **Tenant Readiness** card highlights first-time setup status for the active tenant—checking whether an active signing key exists, at least one OAuth client is registered, an external IdP is configured, and branding has been customized—with direct **View** / **Configure** links.

### Quick Endpoints
Beneath the readiness checklist, the **Quick Endpoints** card lists the active tenant's core protocol URLs (prefixed with the effective Server Base URL when configured), each paired with a one-click **Copy** button:
- **Issuer**: `/t/{tenant}`
- **Discovery**: `/t/{tenant}/.well-known/openid-configuration`
- **JWKS**: `/t/{tenant}/.well-known/jwks.json`
- **Token**: `/t/{tenant}/oauth/token`
- **Authorize**: `/t/{tenant}/oauth/authorize`
- **PAR**: `/t/{tenant}/oauth/par`

### Topbar Utilities
- **Active Tenant / Mode Pill / Tenant Switcher**: Displays the active tenant badge and `Global` / `Tenant` mode pill. In Global mode, use the dropdown in the top-left to switch between tenants; every view refreshes automatically for the selected tenant.
- **Developer Tools Dropdown**: Consolidates **OIDC Discovery** (`/t/{tenant}/.well-known/openid-configuration`), **OpenAPI 3.1 (RapiDoc)** (`/rapidoc`), and **User Guide Docs** into a single menu.
- **Admin Identity Pill**: Displays the signed-in administrator's email or subject from `/bff/me`.
- **Sign Out**: Clears the `rciam-bff` session cookie and returns to the Login Gate.
