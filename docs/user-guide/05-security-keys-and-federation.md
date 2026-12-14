# 5. Signing Keys (JWKS) & Identity Providers

## Signing Keys (JWKS)

Navigate to **Security & Federation → Signing Keys (JWKS)** to manage the active tenant's cryptographic keys.

![Signing Keys and Client Credential Keys](assets/05-signing-keys.png)

### Tenant Token Signing Keys (Published JWKS)
These keys sign Access and ID tokens for the tenant and are published at `/.well-known/jwks.json`.
- **+ Generate Active Key**: Creates a new active signing key.
- **Rotate All Keys**: Rotates active keys while keeping previous keys in a grace period (configured in **Token Policy → Deactivated Key JWKS Grace**).
- **Deactivate**: Moves an `active` key into its retirement grace period.

### Client Credential Public Keys (`private_key_jwt`)
The lower card provides a read-only summary of all clients configured with `private_key_jwt`, showing their registered JWK `kid`s, algorithms, and `jwks_uri`. Click **Manage Keys** on any row to jump directly to that client's modal. *(These keys are never published in the tenant's `/.well-known/jwks.json`.)*

---

## External Identity Providers

Navigate to **Security & Federation → Identity Providers** to configure external OIDC or SAML 2.0 identity providers for federated login.

![External Identity Providers List](assets/05-idps-list.png)

Each row displays the IdP's **Slug**, **Display Name**, **Protocol** (`OIDC` / `SAML2`), **Tags**, **Status**, and generated **Login / ACS** endpoint (`/t/{tenant}/federation/{protocol}/{slug}/login`).

### Adding or Editing an OIDC Identity Provider
Click **+ Add Identity Provider** (or **Edit** on a row) and select **OIDC (Relying Party)**:

![OIDC Identity Provider Modal](assets/05-idp-modal-oidc.png)

- **Issuer URL + Discover Metadata**: Enter the upstream issuer URL and click **Discover Metadata** to auto-populate endpoints.
- **Client ID** & **Remote Client Auth Method**: `client_secret_post`, `client_secret_basic`, or `private_key_jwt` (with optional `kid` and PKCS#8 PEM private key).
- **Endpoints**: Authorization Endpoint, Token Endpoint, JWKS URI, and optional End Session Endpoint (RP-initiated logout).
- **Logout Capabilities**: `Front-Channel Logout Supported`, `Back-Channel Logout Supported`.
- **Scopes**, **Tags** (`key=val1,val2`), and **Identity Provider Enabled**.

### Adding or Editing a SAML 2.0 Identity Provider
Switch **Protocol** to **SAML 2.0 (Service Provider)**:

![SAML 2.0 Identity Provider Modal](assets/05-idp-modal-saml.png)

- **IdP Entity ID**, **IdP SSO URL**, optional **IdP Single Logout (SLO) URL**, and **IdP Signing Certificate (PEM)**.
- **Tags** and **Identity Provider Enabled**.
