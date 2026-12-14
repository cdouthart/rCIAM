# 2. Tenants & Bulk Configuration

> **Note:** The **Tenants** view (`data-view="tenants"`) and bulk configuration import/export require Global Admin mode (`rciam:admin:global`).

## Viewing Tenants

Navigate to **Identity & Access → Tenants** to view all tenants on the platform.

![Tenants List](assets/02-tenants-list.png)

Each row displays:
- **Slug**: Unique URL-safe tenant identifier (used in `/t/{slug}/...`).
- **Display Name**: Human-readable name.
- **Issuer URL**: Full OIDC issuer URL (e.g., `http://localhost:8080/t/dev`).
- **Capabilities**: Active protocol badges (`DPoP`, `PAR`, `DCR`, `CIMD`, `OBO`).
- **Attributes**: Custom JSON key-value attributes exposed to lifecycle hooks (`ctx.tenant.attributes`).
- **Status**: `Enabled` or `Disabled`.
- **Access TTL**: Default access token lifetime in seconds.
- **Actions**: `Edit`, `YAML` (export single tenant), `JSON` (export single tenant).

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
