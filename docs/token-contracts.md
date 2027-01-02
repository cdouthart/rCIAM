# Token Contracts

A **Token Contract** is a declarative, versioned policy that defines how custom claims are populated in issued **access tokens** and **ID tokens**. Contracts separate standard claim mapping from imperative code:

- **Token Contracts** handle declarative mappings using fast native path lookups, static values, and statically type-checked [CEL](https://cel.dev/) expressions.
- **Lifecycle Hooks** (`pre_auth`, `post_auth`, `pre_token_issue`) handle side effects, policy denials, and outbound calls to external REST APIs via webhooks or QuickJS scripts.

---

## 1. Defining a Token Contract

Contracts are stored in PostgreSQL and referenced as `global:<slug>` or `tenant:<slug>` (a bare `<slug>` defaults to `tenant:<slug>`).

- **Global contracts (`tenant_id = NULL`)**: Shared across all tenants (e.g., `global:default-access-token`, `global:m2m-service`).
- **Tenant contracts (`tenant_id = Some(...)`)**: Scoped to a single tenant and isolated from other tenants.

### Inheritance

A contract may extend one parent contract via `extends` (maximum depth of **1**; a child cannot extend a contract that itself extends another). Child rules override parent rules with the same `(target, name)` pair.

### Claim Rule Schema

Each entry in `claims` defines one output claim:

| Field | Type | Description |
| :--- | :--- | :--- |
| `name` | `string` | Output JWT claim name. Cannot be empty or a reserved claim (see below). |
| `target` | `access_token` \| `id_token` \| `both` | Which token(s) receive the claim. Defaults to `access_token`. |
| `claim_type` | `string` \| `bool` \| `int` \| `string_list` \| `json` | Expected output type. Checked at save time (for CEL) and at runtime. Defaults to `json`. |
| `required` | `bool` | If `true`, token issuance fails when the source resolves to missing or `null`. |
| `required_scope` | `string \| null` | Optional scope gate; the rule is skipped unless the requested/granted scopes include this value. |
| `source` | object | One of `path`, `static`, or `cel` (see below). |

**Source types:**

- **`path`**: Dot-separated lookup into `AuthContext` with no VM overhead (e.g., `user.attributes.dept`, `tenant.slug`).
- **`static`**: Constant JSON value defined directly in the contract.
- **`cel`**: Pre-compiled, type-checked CEL expression evaluated against `AuthContext` (e.g., `groups.filter(g, g.startsWith('app:')).map(g, g.substring(4))`).

**Reserved claims:** Contracts cannot override core OAuth/OIDC protocol claims:
`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `azp`, `cnf`, `act`.

### Example Contract

```json
{
  "slug": "partner-api-access",
  "display_name": "Partner API Access Token",
  "extends": "global:default-access-token",
  "claims": [
    {
      "name": "issuer_profile",
      "target": "access_token",
      "claim_type": "string",
      "required": true,
      "source": { "kind": "static", "value": "partner-v1" }
    },
    {
      "name": "department",
      "target": "access_token",
      "claim_type": "string",
      "required": false,
      "source": { "kind": "path", "value": "user.attributes.dept" }
    },
    {
      "name": "app_roles",
      "target": "access_token",
      "claim_type": "string_list",
      "required": false,
      "required_scope": "profile",
      "source": {
        "kind": "cel",
        "value": "groups.filter(g, g.startsWith('app:')).map(g, g.substring(4))"
      }
    }
  ]
}
```

### Built-in Global Contracts

Two global contracts are seeded automatically:

| Contract Ref | Purpose | Default Claims |
| :--- | :--- | :--- |
| `global:default-access-token` | User-delegated tokens | `tenant_slug`, plus scope-gated `email`, `email_verified` (`email`), and `name` (`profile`) |
| `global:m2m-service` | Machine-to-machine tokens | `tenant_slug`, `client_kind` |

---

## 2. Contract Resolution Order

When issuing a token, `TokenContractService` resolves the effective contract in this order:

1. **Client override** (`client.token_contract`)
2. **Tenant default** (`tenant.settings.default_token_contract`)
3. **Built-in fallback**:
   - `global:default-access-token` when a user is present (`has_user = true`)
   - `global:m2m-service` when no user is present (`has_user = false`, e.g., `client_credentials`)

If a client or tenant explicitly references a contract that does not exist (or extends a missing parent), token issuance **fails closed**. Compiled contracts are cached in memory per `(tenant_id, slug)`.

---

## 3. Claim Sources & `AuthContext`

All contract rules and lifecycle hooks operate on `AuthContext`:

| Information Source | `AuthContext` Field(s) | Description |
| :--- | :--- | :--- |
| **Contract itself** | `source.kind = "static"` | Constant values declared directly in the contract rule. |
| **Tenant & Client** | `tenant.*`, `tenant_id`, `tenant_slug`, `client.*`, `request.*` | Tenant metadata/attributes, client metadata/policy, `grant_type`, granted `scopes`, and requested `resources`. |
| **Local user store** | `user.id`, `user.email`, `user.email_verified`, `user.display_name`, `user.attributes`, `groups` | Stored user profile, custom attributes, and resolved group names. |
| **RBAC entitlements** | `roles`, `client_roles`, `permissions` | Effective tenant/org roles, requesting-client roles, and audience-filtered permissions resolved by `RbacService` (usable in CEL rules such as `roles.exists(r, r == 'admin')` or `permissions.filter(p, p.startsWith('orders:'))`). |
| **Federated IdP** | `upstream_claims` (and mapped `user.attributes`) | Raw OIDC/SAML claims from the external Identity Provider. |
| **External REST service** | `rest_response` (or JS hook claim mutations) | JSON payload returned by a configured REST webhook or external API call. |

---

## 4. Fulfillment Flow During Authentication & Token Issuance

```mermaid
flowchart TD
    A["Authentication"] --> B["Local User Login / MFA"]
    A --> C["Federated IdP Login (OIDC / SAML 2.0)"]
    A --> D["M2M Client Credentials"]

    C --> C1["Map IdP claims via attribute_mapping"]
    C1 --> C2["Run post_auth hook (has upstream_claims)"]
    C2 --> C3["Persist transient federated session\n(mapped attributes + raw upstream_claims)"]

    B --> E["Local User + Groups"]
    C3 --> E["Session Principal + Mapped Attributes\n(+ upstream_claims for federated sessions)"]

    E --> F["Token Endpoint / Grant Handler"]
    D --> F

    F --> G["pre_token_issue REST webhook & JS hook\n(external REST calls -> rest_response / custom claims)"]
    G --> H["Build AuthContext & evaluate Token Contract\n(static + path + CEL rules)"]
    H --> I["Merge contract claims into access/id token"]
    I --> J["Merge pre_token_issue hook claim overrides"]
    J --> K["Apply DPoP binding (if any) & sign JWT"]
```

### Local Users

1. The user authenticates locally (password, passkey, OTP, or auth flow) and establishes a session.
2. At token issuance, the grant handler loads the local `User` record and resolved `groups` from the tenant store.
3. The effective token contract is evaluated against `tenant`, `client`, `request`, `user`, and `groups` (plus any `static` rules in the contract).
4. Matching claims are merged into the access token (and ID token when `target` is `id_token` or `both`).

### Federated Users (OIDC / SAML 2.0)

1. rCIAM validates the upstream OIDC token or SAML assertion and extracts `raw_claims`.
2. The IdP's `attribute_mapping` rules copy or transform upstream claims into the user's `attributes` map.
3. The `post_auth` lifecycle hook executes with `ctx.upstream_claims` populated so you can inspect raw IdP claims, enforce access rules, or deny sign-in.
4. rCIAM stores a **transient federated session** (`federated_session`) containing the mapped `user.attributes` and raw `upstream_claims` without creating a permanent local `User` record.
5. At token issuance (`authorization_code`, `refresh_token`, and `device_code`), `resolve_principal` loads the transient federated session and passes both the mapped `user.attributes` and raw `upstream_claims` into live token-contract evaluation and lifecycle hooks.

### External REST Services

External data (e.g., entitlements, subscription tiers, risk scores) is fetched via **External REST API Connections** and lifecycle hooks configured per tenant:

1. **Declarative REST webhook** (runs before the JS script for a stage): posts `AuthContext` to the configured endpoint and stores the JSON response in `ctx.rest_response`. Supports `fail_open` for network/5xx resilience.
2. **QuickJS script hook**: can call named external APIs (`rciam.api.get/post`) or HTTP endpoints (`rciam.http.request`), read `ctx.rest_response`, and write computed values to `ctx.access_token_claims`, `ctx.id_token_claims`, or `ctx.groups` (or abort via `ctx.denied_reason`).
3. In the Authorization Code flow, `pre_token_issue` runs before `apply_token_contract`, and hook-emitted claims are merged after contract claims—so external REST data enriches or overrides contract outputs while keeping core protocol claims protected.

> [!NOTE]
> **Runtime Handoff:** For transient federated sessions, grant handlers (`authorization_code`, `refresh_token`, `device_code`) populate both mapped `user.attributes` and raw `ctx.upstream_claims` during live token-contract evaluation and hook execution. For local users, `ctx.upstream_claims` is `None`. `ctx.rest_response` is populated during `pre_token_issue` REST webhook / JS hook execution and in dry-run contract testing (`apply_token_contract` itself does not issue outbound REST calls).

---

## 5. Validation & Dry-Run Testing

- **Save-time validation**: Empty claim names, reserved JWT claim names, invalid inheritance depth (`> 1`), and CEL type mismatches against `claim_type` are rejected when saving a contract.
- **Runtime enforcement**: `required` claims fail token issuance if missing/`null`, and every evaluated value is checked against its declared `claim_type`.
- **Dry-run evaluation**: In the Admin Console (**Customization → Token Contracts → Test**), you can evaluate any contract against a custom `AuthContext` JSON—including simulated `user`, `groups`, `upstream_claims`, and `rest_response` payloads—without issuing a real token.

For Admin Console walkthroughs and hook configuration details, see [Token Contracts & JS Lifecycle Hooks](user-guide/09-token-contracts-and-hooks.md).

