# 3. Applications, OAuth Clients, DCR & CIMD

## Applications / Clients

Navigate to **Identity & Access → Applications / Clients** to manage OAuth 2.0 and OIDC clients for the active tenant. Use the **Filter clients...** search box to filter by Client ID or Name.

![Applications and OAuth Clients List](assets/03-clients-list.png)

### Registering or Editing a Client

Click **+ New Client** (or **Edit** on an existing client) to open the **Register / Update OAuth Client** modal.
Enter the core application settings first. Open **Advanced OAuth, resource, and agentic settings** only when the
client needs protocol-specific resources, contracts, grants, DPoP, or On-Behalf-Of controls. Existing fields remain
available and unchanged in Edit mode.

![Client Modal Basic Settings](assets/03-client-modal-basic.png)

#### Core Settings
- **Client ID** & **Client Name**
- **Client Type**: `public` (e.g., SPAs, mobile apps) or `confidential` (backend services).
- **Auth Method**: `none (public)`, `client_secret_basic`, `client_secret_post`, or `private_key_jwt`.
- **Client Secret**: Shown for secret-based confidential clients.
- **Secret Rotation Policy** & **Client Admin Email (rotation alerts, optional)**: Shown for secret-based confidential clients to override the tenant default rotation interval and notification email.
- **Redirect URIs**: One URI per line.
- **Allowed Scopes**: Space-delimited scope list (e.g., `openid profile email offline_access`).
- **Token Contract (optional)**: Override the tenant/global default token contract for this client.
- **Authentication Flow Override (optional)**: Override the tenant default authentication flow.
- **Allowed Grants**: Checkboxes for `authorization_code`, `client_credentials`, `refresh_token`, `device_code`, `token-exchange`, `jwt-bearer`, and `saml2-bearer`.
- **Flags**: `Client Enabled`, `Require User Consent`, `Require DPoP-Bound Access Tokens (RFC 9449)`.

#### `private_key_jwt` Credential Keys
When **Auth Method** is set to `private_key_jwt`, the modal reveals the **Client Credential Public Keys** panel:

![Client Modal JWKS and Keypair Generator](assets/03-client-modal-jwks-keygen.png)

- **JWKS URI (optional)**: Remote JWKS endpoint for the client.
- **Registered Client Public Keys / JWKS (JSON)**: View, add, or remove individual JWKs. *(Note: Client credential public keys are never published in the tenant's `/.well-known/jwks.json`.)*
- **Generate Keypair (Browser-Side)**: Select an algorithm (`ES256`, `ES384`, `EdDSA`, `RS256`) and optional Key ID (`kid`), then click **Generate Keypair**. The public JWK is added to the client's JWKS automatically, and a one-time **Download Private Key (.pem / .json)** or **Copy PEM** box appears (rCIAM never stores client private keys).
- **Import Existing Public Key**: Paste or upload a `.pem`, `.jwk`, `.json`, or `.pub` public key and click **Import Key into JWKS**.

#### Resource Access Policy (RFC 8707)
Control which tenant resources the client may request:
- **Access Mode**: `Inherit Tenant Default`, `Allow List (Explicit Rules)`, `Deny List (Block Listed)`, or `Allow All Registered Tenant Resources`.
- **Resource Rules**: Click **+ Add Rule** to specify a resource identifier along with optional space-separated scope overrides and comma-separated grant overrides.

#### Agentic OBO Policy (RFC 8693)
Configure On-Behalf-Of delegation rules per client:
- **Allowed Subject Clients** (comma-separated)
- **Allowed Target Audiences** (comma-separated)
- **Impersonation**: `Inherit tenant`, `Allow`, or `Disallow`
- **Require `actor_token`**: `Inherit tenant`, `Require`, or `Optional`

### Client User & Group Assignments (Optional Access Control)

For clients that allow at least one user-based grant (`authorization_code` or `device_code`), tenant admins (`rciam:admin`) and global admins (`rciam:admin:global`) can optionally restrict which local users and/or groups may complete a login flow for that client.

- **Default (unrestricted):** When no users or groups are assigned, **all** eligible tenant users (including federated users) may log in to the client.
- **Restricted:** When one or more local users and/or groups are assigned, **only** the listed local users and local users belonging to any listed group may complete a login flow. Every other user (including unassigned local users and transient federated users) receives the same error response as an unknown user so account existence is not disclosed.
- **Existing sessions and refresh tokens:** Assignment checks are enforced during login, authorization (`/oauth/authorize`), consent (`/oauth/consent`), and device approval (`/oauth/device`). Existing refresh tokens remain valid until expiry or manual session revocation; revoke active sessions to immediately cut off access for a newly unassigned user.
- **Non-user-based grants:** Clients that do not enable `authorization_code` or `device_code` (for example, `client_credentials`-only services) cannot have non-empty user or group assignments. Clear any existing assignments before removing all user-based grants from a client.

#### Managing Assignments in the Admin Console
1. Navigate to **Identity & Access → Applications / Clients**.
2. On any client that supports user-based grants, click **Access** next to **Edit**.
3. Check the local users and/or groups permitted to sign in to the client.
4. Click **Save Access** to persist changes, or click **Clear Restrictions** followed by **Save Access** to return to unrestricted access for all tenant users.

#### Managing Assignments via Admin API
- `GET /t/{tenant_slug}/admin/clients/{client_id}/assignments` — Returns the current `{ "user_ids": [...], "group_ids": [...] }` restrictions.
- `PUT /t/{tenant_slug}/admin/clients/{client_id}/assignments` — Replaces the restrictions. Pass empty arrays (`{ "user_ids": [], "group_ids": [] }`) to clear restrictions.

```bash
# Restrict a client to specific local users and/or groups
curl -s -X PUT http://localhost:8080/t/my-tenant/admin/clients/my-app/assignments \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "user_ids": ["11111111-1111-1111-1111-111111111111"],
    "group_ids": ["22222222-2222-2222-2222-222222222222"]
  }'

# Clear all restrictions (allow all eligible tenant users)
curl -s -X PUT http://localhost:8080/t/my-tenant/admin/clients/my-app/assignments \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "user_ids": [], "group_ids": [] }'
```

### Client Secret Rotation

For confidential clients using `client_secret_basic` or `client_secret_post`, click **Secret Rotation** next to **Edit** in **Identity & Access → Applications / Clients** to open the **Client Secret Rotation** modal.

- **Status Summary**: Displays the client's effective rotation policy (client override or inherited from tenant), effective admin email, last rotation timestamp, next scheduled rotation, previous secret grace expiry, and whether the 7-day advance rotation notice has been sent.
- **Policy & Notification Overrides**:
  - **Rotation Policy Override**: Choose `Inherit tenant default`, `Manual only`, or an automatic interval (`Every 30 days`, `Every 60 days`, `Every 90 days`, `Every 180 days`, or `Every 365 days`).
  - **Client Admin Email (optional)**: Override the tenant fallback email for advance warnings and rotation notifications.
  - **Rotation Webhook URL (`https://`, optional)** & **Webhook Signing Secret (HMAC-SHA256, optional)**: Register a webhook notified on secret rotation. Leave the signing secret blank to keep the existing stored secret, or check **Clear stored webhook signing secret** to remove it. Click **Unregister Webhook** to delete the client webhook URL and signing secret.
- **Manual Rotation**: Click **Rotate Secret Now** and then **Confirm Rotation** to immediately generate a new `client_secret`. The plaintext secret is displayed **once** with a **Copy Secret** button and cleared when the modal closes. The previous secret remains valid during the tenant's configured grace period (or is invalidated immediately when the grace period is `0`).

---

## Dynamic Client Registration (DCR — RFC 7591)

Navigate to **Identity & Access → Dynamic Client Reg. (DCR)** to configure self-service client registration at `POST /oauth/register`.

![Dynamic Client Registration Policy](assets/03-dcr-policy.png)

Key controls include:
- **DCR Enabled**, **Require Initial Access Token** (default scope `rciam:dcr`), **Default Consent Required**, **Require HTTPS Redirect URIs**.
- **Allowed Auth Methods**, **Allowed Grants**, **Blocked Scopes**, and **Allowed Scopes**.
- **DCR Resource Default Access** (`Deny All`, `Allow Policy List`, `Allow All Tenant Resources`), plus **Allowed**, **Default**, and **Blocked** resource lists.
- **Trusted Software Statement JWKS (JSON)** for validating signed software statements.

Click **Save DCR Policy** to persist changes.

---

## CIMD Policy (Client ID Metadata Documents)

Navigate to **Identity & Access → CIMD Policy** to govern how `https://` URL-based `client_id` metadata documents are resolved.

![CIMD Policy](assets/03-cimd-policy.png)

Key controls include:
- **Enable CIMD** and **Block private, loopback, and internal networks (SSRF protection)**.
- **Allowed Domains** / **Blocked Domains**, **Allowed CIMD Scopes**, and **Allowed CIMD Grant Types**.
- **Require `private_key_jwt` for CIMD Token Exchange (OBO)**.
- **CIMD Resource Default Access**, **Honor CIMD Document `resources`**, and **Allowed / Blocked Resources**.

Click **Save CIMD Policy** to persist changes.
