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
