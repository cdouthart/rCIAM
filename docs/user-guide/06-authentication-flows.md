# 6. Authentication Flows & Visual Flow Builder

Navigate to **Auth & Security → Authentication Flows** to manage stage-by-stage login, MFA, federation, and custom script journeys.

![Authentication Flows List](assets/06-auth-flows-list.png)

## Tenant Default Flow & Resolution Order

At the top of the page, select the **Tenant Default Authentication Flow** and click **Save Default Flow**. Flows are resolved in the following order:
1. `acr_values` query parameter on `/oauth/authorize`
2. Client-level **Authentication Flow Override**
3. **Tenant Default** flow
4. Built-in `browser-default`

## Flow Cards

Each flow card displays its **Display Name**, **Slug**, optional **ACR Value**, **Built-in / Custom** badge, **Enabled / Disabled** badge, and structured **stage pill chips** (e.g., `Primary Auth: Password / Passkey` → `Second Factor: TOTP MFA`):
- **Built-in flows** offer **Clone & Customize** to create an editable tenant copy.
- **Custom flows** offer **Edit**, **Clone**, and **Delete**.

---

## Visual Flow Builder

Click **+ New Flow**, **Edit**, or **Clone & Customize** to open the **Authentication Flow Builder** modal:

![Visual Authentication Flow Builder](assets/06-auth-flow-builder.png)

- **Sticky Header & Live Summary**: The modal header, real-time **Live Summary**, and footer actions remain pinned while scrolling multi-stage flows.
- **Metadata**: **Flow Slug**, **Display Name**, optional **ACR Value**, **Description**, and **Flow Enabled** checkbox.
- **Inline Validation**: Saving is blocked with an inline alert if Slug/Display Name is missing or if any enabled stage has zero active steps.
- **Stages & Steps**:
  - Click **+ Add Stage** to append a stage, rename it, reorder (`↑` / `↓`), or remove it (`✕`).
  - Inside each stage, click **+ Add Step** and choose an authenticator kind:
    - `Password` (accepts optional comma-separated **User Store Slugs** to restrict allowed stores; leave blank for all enabled stores in priority order)
    - `Passkey (WebAuthn)`
    - `External IDP` (with comma-separated IdP slugs)
    - `TOTP MFA`, `Email OTP`, or `Inline MFA Enrollment` (with enforcement mode: `Optional`, `If Enrolled`, or `Required (Inline Enrollment)`)
    - `Identifier (Email First)` (accepts optional comma-separated **User Store Slugs** and **Enable Email-Domain Home-Realm Discovery (HRD)** checkbox — enabled by default)
    - `Custom JS / REST Step` (with prompt fields and script/REST endpoint configuration)
  - Set each step's **Requirement**: `Required`, `Alternative (OR)`, `Conditional`, or `Disabled`.
  - For `Conditional` steps, choose a condition: `Tenant has ≥ 1 enabled Identity Provider`, `User already has MFA enrolled`, `Primary auth method matches`, `User store slug matches`, `Has active organization`, `Organization slug matches`, `Required tag matches`, or `Custom CEL expression`.

### B2B Home-Realm Discovery (HRD) & Organization Conditions

rCIAM includes the built-in **`identifier-first-hrd`** flow, which prompts for the user's email address before showing password/passkey or external IdP options:

1. **Email-Domain HRD (`enable_email_domain_hrd`)**: When enabled on an `Identifier (Email First)` step (on by default), rCIAM extracts the email domain and looks up an enabled organization with a matching verified domain.
2. **Automatic IdP Redirect & Filtering**:
   - If the resolved organization (from either `?organization=<slug>` / PAR or HRD) has a single bound enabled IdP with `auto_redirect: true`, rCIAM automatically redirects the browser to that upstream IdP.
   - Otherwise, external IdP buttons on the sign-in screen are filtered to the organization's bound IdPs (if any bindings exist).
3. **Organization Conditions**: Gate downstream stages (such as requiring MFA for specific B2B customers) using `Has active organization` (`has_organization`) or `Organization slug matches` (`organization_is` with `slug`).

See [Organizations & Email-Domain HRD](11-organizations-and-hrd.md) for the full B2B setup walkthrough.

### Using User Stores in Authentication Flows

To authenticate users against a configured LDAP or external PostgreSQL store (such as `corp-ldap`) and enforce MFA:

1. In the **Primary Auth** stage, add a `Password` (or `Identifier (Email First)`) step and set **User Store Slugs** to `corp-ldap` (or `corp-ldap, local` to allow fallback). Leaving it blank tries all enabled stores in ascending priority order.
2. In the **Second Factor** stage, add a `TOTP MFA` step:
   - To require MFA for **every** user in this flow, set **Requirement** to `Required` and **Enforcement** to `Required (Inline Enrollment)`.
   - To require MFA **only** for users authenticated via `corp-ldap`, set **Requirement** to `Conditional`, choose **`User store slug matches`**, and enter `corp-ldap`.
3. Click **Save Flow**, then assign it as the **Tenant Default Authentication Flow**, as a client override, or invoke it via `acr_values`.

In **Show Raw JSON** mode, this maps to `config.user_store_slugs` and `condition.type: "user_store_is"`:

```json
{
  "type": "sub_flow",
  "id": "root",
  "name": "Hybrid Auth",
  "requirement": "required",
  "steps": [
    {
      "type": "sub_flow",
      "id": "primary",
      "name": "Primary Auth",
      "requirement": "required",
      "steps": [
        {
          "type": "authenticator",
          "id": "password",
          "kind": "password",
          "requirement": "required",
          "config": {
            "user_store_slugs": ["corp-ldap", "local"]
          }
        }
      ]
    },
    {
      "type": "sub_flow",
      "id": "mfa",
      "name": "Conditional MFA",
      "requirement": "conditional",
      "condition": {
        "type": "user_store_is",
        "slug": "corp-ldap"
      },
      "steps": [
        {
          "type": "authenticator",
          "id": "totp",
          "kind": "totp",
          "requirement": "required",
          "config": {
            "mfa_enforcement": "required_with_inline_enrollment"
          }
        }
      ]
    }
  ]
}
```

For full LDAP-only, multi-store, and identifier-first examples, see [Pluggable User Stores & Account Recovery](../user-stores.md#using-user-stores-in-authentication-flows).

### Raw JSON Mode
Click **Show Raw JSON** to inspect or directly edit the underlying `FlowNode` JSON structure, then click **Save Flow**:

![Authentication Flow Raw JSON Mode](assets/06-auth-flow-raw-json.png)
