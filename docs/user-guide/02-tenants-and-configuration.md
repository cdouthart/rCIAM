# 2. Tenants & Bulk Configuration

> **Note:** The **Tenants** view (`data-view="tenants"`) and bulk configuration import/export require Global Admin mode (`rciam:admin:global`).

## Viewing Tenants

Navigate to **Platform → Tenants** to view all tenants on the platform.

![Tenants List](assets/02-tenants-list.png)

Each row displays:
- **Tenant**: Human-readable display name with the unique URL-safe `slug` underneath.
- **Issuer URL**: Full OIDC issuer URL (e.g., `http://localhost:8080/t/dev`).
- **Capabilities**: Active protocol badges (`DPoP`, `PAR`, `DCR`, `CIMD`, `OBO`).
- **Attributes**: Count badge for custom JSON key-value attributes exposed to lifecycle hooks (`ctx.tenant.attributes`); edit the tenant to inspect or modify the full JSON.
- **Status**: `Enabled` or `Disabled`.
- **Access TTL**: Default access token lifetime (displayed in CLDR narrow duration format, e.g., `15m`).
- **Actions**: `Switch` (activates the tenant immediately; displays `Active` for the current tenant), `Edit`, `YAML` (export single tenant), `JSON` (export single tenant).

---

## Creating & Editing a Tenant

Click **+ New Tenant** (or **Edit** on an existing row) to open the **Create / Update Tenant** modal:

![Tenant Modal](assets/02-tenant-modal.png)

- **Slug**: Tenant identifier (e.g., `acme-corp`).
- **Display Name**: Friendly name (e.g., `Acme Corp`).
- **Issuer URL**: Base issuer URL (e.g., `http://localhost:8080/t/acme-corp`).
- **Tenant Attributes (JSON)**: Optional JSON object (e.g., `{"customerId": "cust-123"}`).
- **Tenant Enabled**: Toggle whether the tenant accepts authentication and token requests.

Click **Save Tenant** to apply changes.

---

## Bulk Configuration Import & Export

The Tenants toolbar provides declarative configuration management:

- **Export JSON** / **Export YAML**: Downloads the full configuration (or use a row's `JSON`/`YAML` button for a single tenant).
- **Import JSON/YAML**: Opens the **Bulk Configuration Import** modal to import global scopes, tenants, settings, groups, clients, users, and identity providers in one operation.

![Bulk Configuration Import Modal](assets/02-config-import-modal.png)

1. Choose **Format** (`Auto-detect`, `YAML`, or `JSON`).
2. Either upload a `.yaml`, `.yml`, or `.json` file or paste the manifest directly into **Manifest Payload**.
3. Check **Overwrite existing entities** if you want imported records to update existing ones.
4. Click **Import Configuration**.

---

## Server Settings (Global Base URL)

Navigate to **Platform → Server Settings** (Global Admin mode only, `rciam:admin:global`) to manage instance-wide settings applied across all tenants.

### Endpoints & Base URL

The **Server Base URL** (`scheme://host[:port]`, without a path, query, fragment, or userinfo credentials) overrides the origin advertised for every tenant's:
- Issuer URL (`issuer`) in tenant API responses and JWT `iss` claims
- OIDC / OAuth discovery metadata endpoints
- Device verification URIs
- Federation callback and SAML ACS URLs

Stored tenant issuer rows in PostgreSQL remain unchanged so clearing the override restores each tenant's original stored issuer.

### Precedence

1. **Static configuration override** (`server.base_url` in `config/*.toml` or `RCIAM_SERVER__BASE_URL` env var) — always takes precedence when set. The UI displays a **Config Override** badge and notice when active.
2. **Database override** — managed via **Platform → Server Settings** (`GET` / `PUT /t/{tenant_slug}/admin/settings`). Displays a **Database** badge when active.
3. **Unset** — each tenant advertises its own stored issuer URL.

### Updating or Clearing

- Enter a base URL (e.g., `http://localhost:8081` or `https://auth.example.com`) in **Persisted Override (Database)** and click **Save Server Settings**. Input validation runs inline before saving (rejecting paths, query strings, fragments, and trailing slashes).
- A live **Issuer URL preview** card updates as you type (e.g., `https://auth.example.com/t/{slug}`).
- Click **Clear Override** (or submit an empty string / `null` via the API) to delete the persisted database value.
- After a live base URL change, existing admin tokens issued under the previous origin are automatically refreshed by `rciam-bff` on the next request.
