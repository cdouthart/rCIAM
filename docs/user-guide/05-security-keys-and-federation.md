# 5. Signing Keys & Identity Providers

## Signing Keys

Navigate to **Auth & Security → Signing Keys** to manage the active tenant's cryptographic keys.

![Signing Keys and Client Credential Keys](assets/05-signing-keys.png)

### Tenant Token Signing & Encryption Keys (Published JWKS)
These keys sign Access and ID tokens (or provide post-quantum key encapsulation) for the tenant and are published at `/.well-known/jwks.json`. The table's **Use** column distinguishes signing keys (`sig`) from encryption keys (`enc`), each key ID (`kid`) includes a **Copy** button, and statuses clearly read **`Active — signing`** / **`Active — encrypting`** or **`Grace Period — verifying only`**.
- **Key Generation Algorithm**: Use the algorithm selector next to **+ Generate Active Key** to pick **Tenant default (sig)**, a specific signing (`sig`) algorithm (`EdDSA`, `ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`), or a post-quantum encryption (`enc`) algorithm (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`).
- **+ Generate Active Key**: Creates a new active key using the selected algorithm and corresponding `key_use` (`sig` or `enc`).
- **Rotate All Keys**: Opens a confirmation showing the selected tenant, algorithm/`key_use` selector, and the configured deactivated-key JWKS grace period. Confirming deactivates the tenant's active keys, generates a replacement using the chosen algorithm (or the tenant's configured default), and retains the previous keys in JWKS until the grace period expires. Cancel, Escape, or closing the confirmation makes no change.
- **Deactivate**: Moves an `active` key into its retirement grace period.

### Client Credential Public Keys (`private_key_jwt`)
The lower card provides a read-only summary of all clients configured with `private_key_jwt`, showing their registered JWK `kid`s, algorithms, and `jwks_uri`. Click **Manage Keys** on any row to jump directly to that client's modal. *(These keys are never published in the tenant's `/.well-known/jwks.json`.)*

---

## External Identity Providers

Navigate to **Auth & Security → Identity Providers** to configure external OIDC or SAML 2.0 identity providers for federated login.

![External Identity Providers List](assets/05-idps-list.png)

Each row displays the IdP's **Slug**, **Display Name** (with a count badge when claim mappings are configured), **Protocol** (`OIDC` / `SAML2`), **Tags**, **Status**, copyable **Login / ACS** endpoint (`/t/{tenant}/federation/{protocol}/{slug}/login`), and sticky **Dry Run** / **Edit** actions.

### Adding or Editing an OIDC Identity Provider
Click **+ Add Identity Provider** (or **Edit** on a row) and select **OIDC (Relying Party)**:

![OIDC Identity Provider Modal](assets/05-idp-modal-oidc.png)

- **Issuer URL + Discover Metadata**: Enter the upstream issuer URL and click **Discover Metadata** to auto-populate endpoints.
- **Client ID** & **Remote Client Auth Method**: `client_secret_post`, `client_secret_basic`, or `private_key_jwt` (with optional `kid` and PKCS#8 PEM private key).
- **Endpoints**: Authorization Endpoint, Token Endpoint, and JWKS URI.
- **Logout & Advanced OIDC Settings** (collapsible `<details>`): Optional End Session Endpoint (RP-initiated logout), `Front-Channel Logout Supported`, `Back-Channel Logout Supported`, and **Scopes**.
- **Attribute / Claim Mappings**, **Tags** (`key=val1,val2`), and **Identity Provider Enabled**. Required fields and incomplete claim mapping rows validate inline beneath the field.

### Adding or Editing a SAML 2.0 Identity Provider
Switch **Protocol** to **SAML 2.0 (Service Provider)**:

![SAML 2.0 Identity Provider Modal](assets/05-idp-modal-saml.png)

- **IdP Entity ID**, **IdP SSO URL**, optional **IdP Single Logout (SLO) URL**, and **IdP Signing Certificate (PEM)**.
- **Attribute / Claim Mappings**, **Tags**, and **Identity Provider Enabled**.

### Configuring Attribute / Claim Mappings
In the **Attribute / Claim Mappings** section of the Identity Provider modal, click **+ Add Claim Mapping** to map upstream OIDC claims or SAML `<saml:AttributeStatement>` attributes onto the transient federated session's mapped attributes:

- **Source Claim / Attribute** (`source_claim`): Exact claim key in the upstream OIDC `id_token` (e.g. `department`, `groups`) or SAML `<saml:Attribute Name="...">` identifier (e.g. `Department` or `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/department`).
- **Target Attribute** (`target_attribute`): Destination key stored on the transient federated session (alongside `upstream_idp_slug` and live `upstream_claims`) without creating a local `users` row, making it directly available to **Token Contracts** and **JS Lifecycle Hooks** (`ctx.user.attributes`).

### Running IDP Dry-Run Diagnostics
Before (or after) enabling an external Identity Provider for end users, you can execute a live end-to-end **Dry Run** to verify upstream credentials, certificates, redirect/ACS registration, and attribute mappings:

1. Click **Dry Run** on any row in **Auth & Security → Identity Providers**, or click **Save & Dry Run** directly inside the Identity Provider modal.
   - Dry runs work even when **Identity Provider Enabled** is unchecked, allowing you to validate a new IdP before exposing it on tenant login screens.
2. **Standard Callback / ACS Reuse & Zero Side Effects**:
   - Dry runs reuse the tenant's standard registered OIDC Redirect URI (`/t/{tenant}/federation/oidc/{slug}/callback`) or SAML Assertion Consumer Service URL (`/t/{tenant}/federation/saml/{slug}/acs`), routed via short-lived `state` / `RelayState` — no extra callback URLs need to be registered at the upstream IdP.
   - Completing authentication in the popup window performs **zero user or session side effects**: no transient federated session is persisted, no local `users` rows are created or updated, no `post_auth` hooks run, and your active Admin Console session cookie (`rciam_sid`) is never overwritten.
   - If the browser blocks the popup window, click **Open IDP Login Window** in the diagnostic modal. While polling is active, the pending banner displays an animated spinner (honoring reduced-motion preferences).
3. **Inspecting the Diagnostic Report**:
   - **Outcome & Upstream Errors**: Displays whether authentication succeeded cleanly, succeeded with missing claims/warnings, or failed — surfacing the exact failure stage (`authorization_callback`, `token_exchange`, `id_token_verification`, `saml_response_validation`), OAuth/SAML error code, HTTP status, and error description. Token endpoint error bodies and free-form descriptions are not retained.
   - **OIDC / OAuth 2.0 Payloads**: Shows authorization callback parameters, token endpoint HTTP status and OAuth metadata (`token_type`, `expires_in`, `scope`, token presence flags), granular `id_token` verification badges (`Signature`, `Issuer`, `Audience`, `Nonce`, `Not Expired`), decoded `id_token` JWT header & payload JSON (even when signature, `iss`, or `aud` verification fails), and decoded JWT `access_token` header & payload (or an opaque token indicator). Raw secret tokens are never persisted or rendered.
   - **SAML 2.0 Assertions & XML**: Shows `<samlp:Status>` (`StatusCode` and `StatusMessage`), `<saml:Assertion>` metadata (`Issuer`, `NameID` & format, `SessionIndex`, `AuthnInstant`, `NotBefore`/`NotOnOrAfter` conditions, `<saml:Audience>` restrictions), full **XML-DSig cryptographic signature verification** and X.509 certificate match status against the configured IdP signing PEM, extracted `<saml:AttributeStatement>` attributes, and the decoded `<samlp:Response>` XML.
   - **Claim Mapping Evaluation & Actionable Advice**: Evaluates every configured `source_claim → target_attribute` rule alongside core identity and logout claims (`sub`/`NameID`, `email`, `display_name`, `sid`/`SessionIndex`). When a mapped claim is missing, rCIAM highlights candidate claim names actually present in the upstream response (such as case-insensitive or URI-prefixed matches), flags missing OIDC scopes (e.g. `email` or `profile`), and lets you click **Edit IDP & Mappings** to adjust mappings and **Save & Dry Run** again immediately.

## End-User Passkeys, TOTP, Email OTP & Self-Service Security

When enabled by tenant policy (all new methods are **off by default** except TOTP), users interact with the unified authenticator model through:

- **Self-Registration (`/t/{tenant_slug}/auth/register/{start,verify}`):** Email-first registration creates a temporary `registration_intent` (preventing pre-registration takeover) and sends a verification code. After email verification, the account is activated and the user **must** enroll an MFA device (**Passkey** first, then **TOTP**). Email OTP alone never satisfies required MFA enrollment.
- **Security Page (`/t/{tenant_slug}/account/security`):**
  - Lists passkeys, security keys, TOTP devices, and email with status, synced vs. device-bound indicator, created, and last-used timestamps.
  - Supports adding multiple passkeys/security keys and TOTP devices (subject to tenant cap), renaming, removing, and a **Lost device** flow that revokes the authenticator and optionally terminates all active sessions.
  - Requires recent step-up authentication (default 5 minutes) at the same or higher assurance level and blocks removing the last factor that satisfies tenant policy.
  - **Connected Identity Providers:** Lists linked external OIDC/SAML accounts for `jit_linked` IdPs, lets users link additional providers, and enforces **last-auth-method protection** (cannot unlink the last federated identity unless a local password or active passkey exists).
  - Supports verified email address changes (new address verified via OTP; old address notified) and single-use recovery codes (shown once, stored hashed).
- **Persistent Federated Account Linking (`provisioning_mode: jit_linked`):**
  - Choose between **Transient** (default; zero shadow user rows) and **JIT-Linked** (creates/links local `users` rows in `user_federated_identities`).
  - Configure **Email Linking Policy** for `jit_linked` IdPs:
    - **Require Confirmation (default):** Prompts the user with a signed 10-minute confirmation screen to authenticate with their existing local password (or active session) before linking.
    - **Auto-Link Verified Email Only:** Links automatically **only** when both the upstream IdP and local account report `email_verified = true`. Unverified email claims are **never** auto-linked.
    - **Reject Conflict:** Rejects matching-email logins and instructs the user to link from `/t/{tenant_slug}/account/security`.
  - **IdP Provenance Sync:** Groups and tenant-scoped roles derived via **RBAC Group & Role Mapping** are stored with `source_idp_id` provenance, revoked when removed upstream or when the identity is unlinked, and never overwrite manual or User Store assignments.
  - **Admin Inspection & Unlink:** Open any user's details in **Users & Groups** to view **Linked Federated Identities** and unlink an external identity if needed.
- **Email OTP Assurance Notice:** Per NIST SP 800-63B-4, Email OTP sign-in is **not phishing-resistant** and is strictly capped at **AAL1**. It is disabled by default and never satisfies AAL2, admin sign-in, or step-up for sensitive actions.

For operational runbooks, alert thresholds, and the cross-platform WebAuthn test matrix, see [Authenticator Operations Runbook](../authenticator-runbook.md).
