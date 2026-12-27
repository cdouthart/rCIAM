# 9. Token Contracts & JS Lifecycle Hooks

## Token Contracts (Native Path + CEL)

Navigate to **Customization → Token Contracts** to define declarative claim-mapping contracts for access and ID tokens. For contract schemas, inheritance rules, and claim-fulfillment flows across local users, federated IdPs, and external REST services, see [Token Contracts](../token-contracts.md).

![Token Contracts](assets/09-token-contracts.png)

- **Tenant Token Contracts**: Scoped to the active tenant; can extend a global contract (e.g., `global:default-access-token`) by up to one level.
- **Global Token Contracts**: Platform-wide contracts available to all tenants as `global:<slug>`. Tenant-scoped admins can inspect these read-only; creating or editing global contracts requires **Global Admin** (`rciam:admin:global`).

### Creating or Editing a Token Contract
Click **+ New Tenant Contract** (or **+ New Global Contract** / **Edit**) to open the **Token Contract Editor**:

![Token Contract Editor Modal](assets/09-contract-editor-modal.png)

- **Slug**, **Display Name**, and optional **Extends Parent Contract**.
- **Claim Rules**: Add rules using fast native `path` lookups or save-time type-checked `cel` expressions.
- **Attribute Mapping Assistant**: Displays discovered attributes from the local user store and federated IdPs; click an attribute to add a rule or insert it into the focused source input.
- **CEL Snippets**: One-click snippets for **Filter & Strip Group Prefix**, **Attribute with Fallback**, and **Check Scope**.

### Dry-Run Testing
Click **Test** on any listed contract to open the **Test Token Contract** modal, select a sample user, sample client, and scopes, edit the `AuthContext` JSON if needed, and click **Run Dry-Run Evaluation** to preview the resulting claims.

---

## JS Lifecycle Hooks & External REST APIs

Navigate to **Customization → JS Lifecycle Hooks** to configure external REST API connections, REST webhooks, and QuickJS JavaScript hooks.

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
Select a stage tab to configure:
1. **Optional External REST Webhook** (runs before the JS hook): Endpoint URL or relative path, External API Connection, Timeout (CLDR narrow duration like `5s` or `500ms`, or raw milliseconds), and `Fail open on network/5xx error`.
2. **JavaScript Hook (QuickJS)**: Mutate `ctx.access_token_claims`, `ctx.id_token_claims`, `ctx.groups`, or set `ctx.denied_reason = "..."`. Use `Insert Starter Template` for scaffolding and `rciam.api.get/post` or `rciam.http.request` examples.

Click **Save All Hooks** to persist changes across all stages.
