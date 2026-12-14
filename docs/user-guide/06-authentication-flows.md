# 6. Authentication Flows & Visual Flow Builder

Navigate to **Security & Federation → Authentication Flows** to manage stage-by-stage login, MFA, federation, and custom script journeys.

![Authentication Flows List](assets/06-auth-flows-list.png)

## Tenant Default Flow & Resolution Order

At the top of the page, select the **Tenant Default Authentication Flow** and click **Save Default Flow**. Flows are resolved in the following order:
1. `acr_values` query parameter on `/oauth/authorize`
2. Client-level **Authentication Flow Override**
3. **Tenant Default** flow
4. Built-in `browser-default`

## Flow Cards

Each flow card displays its **Display Name**, **Slug**, optional **ACR Value**, **Built-in / Custom** badge, **Enabled / Disabled** badge, and a stage-by-stage summary:
- **Built-in flows** offer **Clone & Customize** to create an editable tenant copy.
- **Custom flows** offer **Edit**, **Clone**, and **Delete**.

---

## Visual Flow Builder

Click **+ New Flow**, **Edit**, or **Clone & Customize** to open the **Authentication Flow Builder** modal:

![Visual Authentication Flow Builder](assets/06-auth-flow-builder.png)

- **Metadata**: **Flow Slug**, **Display Name**, optional **ACR Value**, and **Flow Enabled** checkbox.
- **Live Summary**: Updates in real time as you add or modify stages and steps.
- **Stages & Steps**:
  - Click **+ Add Stage** to append a stage, rename it, reorder (`↑` / `↓`), or remove it (`✕`).
  - Inside each stage, click **+ Add Step** and choose an authenticator kind:
    - `Password`
    - `Passkey (WebAuthn)`
    - `External IDP` (with comma-separated IdP slugs)
    - `TOTP MFA`, `Email OTP`, or `Inline MFA Enrollment` (with enforcement mode: `Optional`, `If Enrolled`, or `Required (Inline Enrollment)`)
    - `Identifier (Email First)`
    - `Custom JS / REST Step` (with prompt fields and script/REST endpoint configuration)
  - Set each step's **Requirement**: `Required`, `Alternative (OR)`, `Conditional`, or `Disabled`.
  - For `Conditional` steps, choose a condition: `Tenant has ≥ 1 enabled Identity Provider`, `User already has MFA enrolled`, `Primary auth method matches`, `Required tag matches`, or `Custom CEL expression`.

### Raw JSON Mode
Click **Show Raw JSON** to inspect or directly edit the underlying `FlowNode` JSON structure, then click **Save Flow**:

![Authentication Flow Raw JSON Mode](assets/06-auth-flow-raw-json.png)
