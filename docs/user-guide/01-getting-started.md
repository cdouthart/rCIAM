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

### KPI Cards
At the top of the dashboard, KPI cards summarize the active tenant's state. Global mode also shows the total tenant count; Tenant mode hides that platform-wide metric and labels the dashboard with the active tenant.
- **Tenants**: Total configured tenants.
- **Clients**: Registered OAuth 2.0 / OIDC applications in the active tenant.
- **Users**: Local user accounts in the active tenant. *(Federated logins create transient server-side sessions without creating local `users` rows.)*
- **Valid Keys**: Active and grace-period signing keys in the tenant's JWKS.
- **External IdPs**: Configured external OIDC and SAML 2.0 identity providers.

### Quick Endpoints
Beneath the KPI cards, the **Quick Endpoints** card lists the active tenant's core protocol URLs:
- **Issuer**: `/t/{tenant}`
- **Discovery**: `/t/{tenant}/.well-known/openid-configuration`
- **JWKS**: `/t/{tenant}/.well-known/jwks.json`
- **Token**: `/t/{tenant}/oauth/token`
- **Authorize**: `/t/{tenant}/oauth/authorize`
- **PAR**: `/t/{tenant}/oauth/par`

### Topbar Utilities
- **Active Tenant / Tenant Switcher**: In Global mode, use the dropdown in the top-left to switch between tenants; every view refreshes automatically for the selected tenant.
- **OIDC Discovery**: Opens `/t/{tenant}/.well-known/openid-configuration` in a new tab.
- **OpenAPI 3.1 (RapiDoc)**: Opens `/rapidoc` in a new tab to inspect and test the REST API interactively.
- **Sign Out**: Clears the `rciam-bff` session cookie and returns to the Login Gate.
