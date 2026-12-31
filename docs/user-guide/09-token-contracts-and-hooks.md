# 9. Token Contracts & Lifecycle Hooks

## Token Contracts (Native Path + CEL)

Navigate to **Customization → Scopes & Contracts → Token Contracts** (`#/scopes/contracts`) to define declarative claim-mapping contracts for access and ID tokens. For contract schemas, inheritance rules, and claim-fulfillment flows across local users, federated IdPs, and external REST services, see [Token Contracts](../token-contracts.md).

![Token Contracts](assets/09-token-contracts.png)

- **Tenant Token Contracts**: Scoped to the active tenant; can extend a global contract (e.g., `global:default-access-token`) by up to one level.
- **Global Token Contracts**: Platform-wide contracts available to all tenants as `global:<slug>`. Tenant-scoped admins can inspect these read-only; creating or editing global contracts requires **Global Admin** (`rciam:admin:global`).

### Creating or Editing a Token Contract
Click **+ New Tenant Contract** (or **+ New Global Contract** / **Edit**) to open the **Token Contract Editor**:

![Token Contract Editor Modal](assets/09-contract-editor-modal.png)

- **Slug**, **Display Name**, and optional **Extends Parent Contract**.
- **Claim Rules (2-row labeled cards)**:
  - *Top row:* **Claim Name**, **Target** (`access_token` / `id_token` / `both`), **Type**, optional **Required Scope**, and **Required** checkbox.
  - *Bottom row:* **Source Kind** (`path` / `cel` / `static`), full-width monospace **Source Expression**, and remove icon button.
- **Attribute Mapping Assistant (collapsible)**: Expand to browse discovered attributes from the local user store and federated IdPs; click an attribute to add a rule or insert it into the focused source input. Includes one-click **CEL Snippets** for **Filter & Strip Group Prefix**, **Attribute with Fallback**, and **Check Scope**.

### Dry-Run Testing
Click **Test** on any listed contract to open the **Test Token Contract** modal, select a sample user, sample client, and scopes, edit the `AuthContext` JSON if needed, and click **Run Dry-Run Evaluation** to preview the resulting claims.

### Organization Context (`AuthContext.org`)
When an authorization code or refresh token is issued in the context of a B2B organization (via `?organization=<slug>`, PAR, or Email-Domain HRD), `AuthContext` exposes:
- **`org`** object: `org.id` (UUID), `org.slug`, `org.display_name`, `org.roles` (string array), and `org.metadata` (JSON object).
- **Top-level aliases** (for CEL convenience): `org_id`, `org_slug`, and `org_roles`.

Map these directly using `path` rules (e.g., `org.id` → `org_id`, `org.slug` → `org_slug`, `org.roles` → `org_roles`) or reference them in CEL expressions and JavaScript hooks (`ctx.org`). On every refresh token rotation, rCIAM re-verifies that the organization is still enabled and the user remains authorized, immediately failing refresh if membership is removed.

---

## Lifecycle Hooks & External REST APIs

Navigate to **Customization → Lifecycle Hooks & APIs** to configure external REST API connections, REST webhooks, and QuickJS JavaScript hooks.

![JS Lifecycle Hooks and External REST APIs](assets/09-hooks-and-apis.png)

### External REST API Connections
Click **+ Add API Connection** (or **Edit** on an existing connection) to configure a named API reusable across webhooks and `rciam.api.*` JavaScript helpers:

![External API Connection Modal](assets/09-api-connection-modal.png)

- **Connection Name**, **Base URL**, and **Timeout** (CLDR narrow duration like `5s` or `500ms`, or raw milliseconds).
- **Authentication Type**:
  - `None`
  - `Basic Auth` (Username & Password)
  - `Static API Key` (Header Name, optional Prefix, API Key)
  - `Internal client_credentials JWT` (Client ID/Subject, optional Audience, Scopes, Token TTL)

### Hook Stages (`pre_auth`, `post_auth`, `pre_token_issue`)
Each stage tab displays a **status dot** indicating whether a JavaScript hook or external REST webhook is configured for that stage. Select a stage tab to configure:
1. **Optional External REST Webhook** (runs before the JS hook): Endpoint URL or relative path, External API Connection, Timeout (CLDR narrow duration like `5s` or `500ms`, or raw milliseconds), and `Fail open on network/5xx error`.
2. **JavaScript Hook (QuickJS)**: Mutate `ctx.access_token_claims`, `ctx.id_token_claims`, `ctx.groups`, or set `ctx.denied_reason = "..."`. Click **Insert Starter Template** for scaffolding (if the editor already contains a script, a confirmation dialog protects against accidental overwrites).

Click **Save All Hooks** (or use the sticky unsaved-changes bar) to persist changes across all stages.
