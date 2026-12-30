# OAuth 2.0 & OpenID Connect Standards in rCIAM

This document describes the OAuth 2.0 and OpenID Connect (OIDC) standards supported by **rCIAM**, along with endpoint details and runnable examples.

All examples assume a local development server running at `http://localhost:8080` with a tenant `dev` (issuer `http://localhost:8080/t/dev`). Note that `config/admin-bootstrap.yaml` only bootstraps the control-plane tenant `admin` (and `config/bootstrap.example.yaml` defines `acme`); create a `dev` tenant first or substitute your tenant slug.

---

## 1. Supported Standards Overview

| Standard / Specification | Support in rCIAM | Key Endpoints / Identifiers |
|---|---|---|
| **OAuth 2.0 Core** (RFC 6749) | Authorization Code, Client Credentials, Refresh Token | `/oauth/authorize`, `/oauth/token` |
| **PKCE** (RFC 7636) | `S256` code challenge method (enforced for public clients by default) | `code_challenge`, `code_challenge_method=S256`, `code_verifier` |
| **Pushed Authorization Requests (PAR)** (RFC 9126) | Pushed authorization parameters returning `request_uri` | `/oauth/par`, `request_uri` |
| **OpenID Connect Core 1.0** | Authorization Code flow, `openid` scope, ID tokens, `nonce`, UserInfo | `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo` |
| **OIDC Single Logout 1.0** | OP-side RP-Initiated, Back-Channel (`logout+jwt`), & Front-Channel Logout | `/oauth/logout` (`end_session_endpoint`) |
| **OIDC Discovery 1.0** | Tenant-scoped provider metadata | `/.well-known/openid-configuration` |
| **OAuth 2.0 Authorization Server Metadata** (RFC 8414) | Tenant-scoped authorization server metadata | `/.well-known/oauth-authorization-server` |
| **OAuth 2.0 Protected Resource Metadata** (RFC 9728) | Tenant-scoped resource server & MCP discovery metadata | `/.well-known/oauth-protected-resource` |
| **JSON Web Key Set (JWKS)** (RFC 7517) | Per-tenant classical (`RS256`, `ES256`, `EdDSA`) & post-quantum (`ML-DSA-44/65/87`, `ML-KEM-512/768/1024`) keys | `/.well-known/jwks.json` |
| **OAuth 2.0 Token Revocation** (RFC 7009) | Revoke access or refresh tokens | `/oauth/revoke` |
| **OAuth 2.0 Token Introspection** (RFC 7662) | Inspect active/inactive token metadata | `/oauth/introspect` |
| **OAuth 2.0 Device Authorization Grant** (RFC 8628) | Device code + user verification UI + token polling | `/oauth/device_authorization`, `/oauth/device`, `/oauth/token` |
| **OAuth 2.0 Token Exchange** (RFC 8693) | Subject/actor token exchange with agentic On-Behalf-Of (OBO) policies | `urn:ietf:params:oauth:grant-type:token-exchange` |
| **JWT Profile for OAuth 2.0** (RFC 7523) | `private_key_jwt` client auth & `jwt-bearer` assertion grant | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| **SAML 2.0 Profile for OAuth 2.0** (RFC 7522) | `saml2-bearer` assertion grant | `urn:ietf:params:oauth:grant-type:saml2-bearer` |
| **Dynamic Client Registration (DCR)** (RFC 7591) | Per-tenant policy-controlled client registration | `/oauth/register` |
| **Client ID Metadata Documents (CIMD)** | `https://` URL `client_id` resolution with SSRF & domain policies | `client_id=https://...` |
| **Demonstrating Proof-of-Possession (DPoP)** (RFC 9449) | Sender-constrained access & refresh tokens, optional `DPoP-Nonce` | `DPoP` header, `dpop_jkt`, `DPoP` auth scheme |
| **Resource Indicators** (RFC 8707) | Target resource (`aud`) negotiation and downscoping | `resource` parameter |

> **Note:** OpenAPI 3.1 specifications for all HTTP endpoints are also served at `/openapi.json`, `/openapi.yaml`, and `/rapidoc`.

---

## 2. Tenant Routing & Discovery

rCIAM is multi-tenant. Tenants can be addressed via:
- **Path-based routing:** `/t/{tenant_slug}/...` (e.g., `http://localhost:8080/t/dev/oauth/token`)
- **Host-based routing:** Root paths (`/.well-known/openid-configuration`, `/oauth/token`, etc.) when the request `Host` matches a configured tenant issuer.

### OIDC Discovery & RFC 8414 Metadata

Both `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` return the tenant's discovery document:

```sh
curl -s http://localhost:8080/t/dev/.well-known/openid-configuration | jq
```

Example response:

```json
{
  "issuer": "http://localhost:8080/t/dev",
  "authorization_endpoint": "http://localhost:8080/t/dev/oauth/authorize",
  "token_endpoint": "http://localhost:8080/t/dev/oauth/token",
  "userinfo_endpoint": "http://localhost:8080/t/dev/oauth/userinfo",
  "jwks_uri": "http://localhost:8080/t/dev/.well-known/jwks.json",
  "revocation_endpoint": "http://localhost:8080/t/dev/oauth/revoke",
  "introspection_endpoint": "http://localhost:8080/t/dev/oauth/introspect",
  "device_authorization_endpoint": "http://localhost:8080/t/dev/oauth/device_authorization",
  "end_session_endpoint": "http://localhost:8080/t/dev/oauth/logout",
  "backchannel_logout_supported": true,
  "backchannel_logout_session_supported": true,
  "frontchannel_logout_supported": true,
  "frontchannel_logout_session_supported": true,
  "pushed_authorization_request_endpoint": "http://localhost:8080/t/dev/oauth/par",
  "require_pushed_authorization_requests": false,
  "response_types_supported": ["code"],
  "grant_types_supported": [
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:saml2-bearer"
  ],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": [
    "RS256",
    "ES256",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
  ],
  "id_token_encryption_alg_values_supported": [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024"
  ],
  "id_token_encryption_enc_values_supported": ["A256GCM"],
  "scopes_supported": [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
    "rciam:admin",
    "rciam:admin:global",
    "rciam:dcr"
  ],
  "claims_supported": [
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "sid",
    "amr",
    "acr",
    "email",
    "email_verified",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
    "address",
    "phone_number",
    "phone_number_verified"
  ],
  "token_endpoint_auth_methods_supported": [
    "none",
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt"
  ],
  "code_challenge_methods_supported": ["S256"],
  "client_id_metadata_document_supported": true,
  "dpop_signing_alg_values_supported": [
    "ES256",
    "ES384",
    "EdDSA",
    "RS256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
  ],
  "prompt_values_supported": ["login", "consent"],
  "acr_values_supported": [
    "urn:rciam:loa:1",
    "urn:rciam:loa:2",
    "urn:rciam:loa:fed"
  ]
}
```

*(Note: `registration_endpoint` is included when Dynamic Client Registration is enabled for the tenant, `pushed_authorization_request_endpoint` is included when PAR is enabled, `dpop_signing_alg_values_supported` is included when DPoP is enabled, and `prompt_values_supported` includes `"create"` when self-registration is enabled.)*

### Protected Resource Metadata (RFC 9728)

`GET /.well-known/oauth-protected-resource` (and `/t/{tenant_slug}/.well-known/oauth-protected-resource`) returns RFC 9728 metadata so OAuth 2.1 resource servers and MCP clients can discover the authorization server issuer, supported scopes, bearer methods, and DPoP signing algorithms.

### JWKS (RFC 7517)

```sh
curl -s http://localhost:8080/t/dev/.well-known/jwks.json | jq
```

---

## 3. Supported Grant Types

### 3.1 Authorization Code + PKCE & OIDC (RFC 6749, RFC 7636, OIDC Core 1.0)

rCIAM supports `response_type=code` with `code_challenge_method=S256`.

#### Step 1: Generate PKCE Verifier & Challenge

- `code_verifier`: 43–128 characters from `[A-Za-z0-9-._~]`.
- `code_challenge`: Base64url-encoded (no padding) SHA-256 digest of `code_verifier` (43 characters).

```sh
CODE_VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
```

#### Step 2: Redirect User to `/oauth/authorize`

```text
GET http://localhost:8080/t/dev/oauth/authorize
  ?response_type=code
  &client_id=dev-spa
  &redirect_uri=http://localhost:3000/callback
  &scope=openid%20profile%20email%20offline_access
  &state=xyz123
  &nonce=abc456
  &code_challenge=<CODE_CHALLENGE>
  &code_challenge_method=S256
```

If the user is not signed in, rCIAM redirects to `/t/dev/auth/login?return_to=...`. If client consent is required, rCIAM renders an interactive consent prompt (`POST /t/dev/oauth/consent`). Upon approval, the browser is redirected to:

```text
http://localhost:3000/callback?code=<AUTH_CODE>&state=xyz123
```

#### Step 3: Exchange Code for Tokens

For a public client (`auth_method: none`, e.g., `dev-spa`):

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -d "grant_type=authorization_code" \
  -d "client_id=dev-spa" \
  -d "code=<AUTH_CODE>" \
  -d "redirect_uri=http://localhost:3000/callback" \
  -d "code_verifier=$CODE_VERIFIER"
```

Example response (includes `id_token` when `openid` scope is granted, and `refresh_token` when `offline_access` is granted):

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid profile email offline_access",
  "refresh_token": "rt_...",
  "id_token": "eyJ..."
}
```

#### Optional: Pushed Authorization Requests (PAR, RFC 9126)

Instead of sending authorization parameters in the browser query string, clients can push them directly to `POST /t/{tenant_slug}/oauth/par`:

```sh
curl -X POST http://localhost:8080/t/dev/oauth/par \
  -u "dev-confidential:dev-secret" \
  -d "response_type=code" \
  -d "redirect_uri=http://localhost:3000/callback" \
  -d "scope=openid profile email" \
  -d "state=xyz123" \
  -d "code_challenge=<CODE_CHALLENGE>" \
  -d "code_challenge_method=S256"
```

Returns `201 Created` with a short-lived `request_uri`:

```json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:...",
  "expires_in": 90
}
```

Then redirect the user to `/t/dev/oauth/authorize?client_id=dev-confidential&request_uri=urn:ietf:params:oauth:request_uri:...`. If `require_pushed_authorization_requests` is enabled on the tenant or client, `/oauth/authorize` rejects requests without a valid `request_uri`.

---

### 3.2 Refresh Token with Rotation & Replay Detection (RFC 6749 §6)

rCIAM issues rotating refresh tokens and tracks token families. Reusing a previously rotated refresh token triggers replay detection and invalidates the token family.

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -d "grant_type=refresh_token" \
  -d "client_id=dev-spa" \
  -d "refresh_token=<REFRESH_TOKEN>"
```

You can optionally pass `scope` to downscope the refreshed token. If the original grant was DPoP-bound, the refresh request must include a `DPoP` proof signed by the same key (`jkt`).

---

### 3.3 Client Credentials (RFC 6749 §4.4)

Used for machine-to-machine (M2M) service authentication with confidential clients.

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -u "dev-confidential:dev-secret" \
  -d "grant_type=client_credentials" \
  -d "scope=read:users"
```

Example response:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:users"
}
```

---

### 3.4 Device Authorization Grant (RFC 8628)

Designed for input-constrained devices (CLIs, smart TVs, IoT).

#### Step 1: Request Device & User Codes

```sh
curl -X POST http://localhost:8080/t/dev/oauth/device_authorization \
  -d "client_id=dev-device-client" \
  -d "scope=openid profile"
```

Example response:

```json
{
  "device_code": "dc_...",
  "user_code": "WDJB-MJHT",
  "verification_uri": "http://localhost:8080/t/dev/oauth/device",
  "verification_uri_complete": "http://localhost:8080/t/dev/oauth/device?user_code=WDJB-MJHT",
  "expires_in": 600,
  "interval": 5
}
```

#### Step 2: User Approves in Browser

The user visits `verification_uri_complete` (or `verification_uri` and enters `user_code`), signs in if needed, and approves the requested scopes.

#### Step 3: Poll the Token Endpoint

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  -d "client_id=dev-device-client" \
  -d "device_code=<DEVICE_CODE>"
```

While pending, the endpoint returns `authorization_pending` (or `slow_down` if polling faster than `interval`). Once approved, it returns the standard token response.

---

### 3.5 Token Exchange & Agentic On-Behalf-Of (RFC 8693)

Supports exchanging an existing JWT or access token for a new downscoped token, with configurable On-Behalf-Of (OBO) delegation guardrails:
- Supported `subject_token_type` and `actor_token_type` values:
  - `urn:ietf:params:oauth:token-type:access_token`
  - `urn:ietf:params:oauth:token-type:jwt`
- Supports delegation chains via the `act` claim, `max_delegation_depth` enforcement, `require_scope_downscoping`, `blocked_scopes`, and `allowed_audiences`.

For full Admin Console and API configuration of multi-hop agentic OBO flows, see [agentic-flows.md](agentic-flows.md).

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -u "service-b:service-b-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=<USER_ACCESS_TOKEN>" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "actor_token=<SERVICE_B_TOKEN>" \
  -d "actor_token_type=urn:ietf:params:oauth:token-type:access_token" \
  -d "resource=https://api.downstream.example" \
  -d "scope=read:orders"
```

Example response:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "read:orders",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
}
```

---

### 3.6 JWT Bearer Assertion Grant (RFC 7523)

Exchanges a signed JWT assertion (`aud` matching the tenant's `/oauth/token` endpoint, verified against tenant or client JWKS) for an access token:

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -u "dev-confidential:dev-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
  -d "assertion=<SIGNED_JWT_ASSERTION>" \
  -d "scope=read:users"
```

---

### 3.7 SAML 2.0 Bearer Assertion Grant (RFC 7522)

Exchanges a base64url-encoded (or standard base64-encoded) SAML 2.0 XML `<Assertion>` for an access token:

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -u "dev-confidential:dev-secret" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer" \
  -d "assertion=<BASE64URL_SAML_ASSERTION>" \
  -d "scope=read:users"
```

---

## 4. Client Authentication Methods

rCIAM supports four client authentication methods at `/oauth/token`:

| Method | Description | Example |
|---|---|---|
| `none` | Public clients (no secret; PKCE `S256` enforced by default) | `-d "client_id=dev-spa"` |
| `client_secret_basic` | HTTP Basic authentication header | `-u "dev-confidential:dev-secret"` |
| `client_secret_post` | Credentials in form body | `-d "client_id=dev-confidential&client_secret=dev-secret"` |
| `private_key_jwt` | Asymmetric JWT client assertion (RFC 7523) verified against client `jwks` or `jwks_uri` | See below |

### `private_key_jwt` Example

```sh
curl -X POST http://localhost:8080/t/dev/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=my-jwt-client" \
  -d "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  -d "client_assertion=<SIGNED_CLIENT_ASSERTION_JWT>" \
  -d "scope=read:users"
```

---

## 5. Client Registration & Metadata

### 5.1 Dynamic Client Registration (RFC 7591)

When enabled in tenant settings (`dcr.enabled: true`), clients can be registered via `POST /oauth/register`. By default, `require_initial_access_token` is `true` and requires a bearer token with the `rciam:dcr` scope.

```sh
curl -X POST http://localhost:8080/t/dev/oauth/register \
  -H "Authorization: Bearer <INITIAL_ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "Example OIDC App",
    "redirect_uris": ["https://app.example.com/callback"],
    "token_endpoint_auth_method": "client_secret_basic",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scope": "openid profile email"
  }'
```

Returns `201 Created` with the assigned `client_id`, `client_secret` (for confidential clients), `client_id_issued_at`, and normalized metadata.

### 5.2 Client ID Metadata Documents (CIMD)

rCIAM supports `https://` URLs as `client_id` values. When an unknown `https://` `client_id` is presented at `/oauth/authorize` or `/oauth/token`, rCIAM fetches and caches the JSON metadata document from that URL (subject to per-tenant `cimd` policy: domain allow/block lists, private network SSRF protection, allowed scopes/grants, and `require_private_key_jwt_for_obo`).

Example document hosted at `https://app.example.com/oauth-client.json`:

```json
{
  "client_id": "https://app.example.com/oauth-client.json",
  "client_name": "Example CIMD App",
  "redirect_uris": ["https://app.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scope": "openid profile email",
  "token_endpoint_auth_method": "none"
}
```

---

## 6. Token Binding, Scoping & Lifecycle

### 6.1 DPoP — Demonstrating Proof-of-Possession (RFC 9449)

When enabled for a tenant (`dpop.enabled: true` by default), clients can bind tokens to an asymmetric key pair:
- **Token request:** Send a `DPoP: <PROOF_JWT>` header to `POST /oauth/token` (supported algorithms: `ES256`, `ES384`, `EdDSA`, `RS256`, and post-quantum `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
- **Authorization code binding:** Optionally pass `dpop_jkt=<JWK_THUMBPRINT>` to `GET /oauth/authorize`.
- **Nonce challenge:** If `dpop.require_nonce` is enabled and the proof lacks a valid `nonce`, `/oauth/token` returns `400 Bad Request` with `error: "use_dpop_nonce"` and a `DPoP-Nonce` response header.
- **Protected resource usage:** Present the token using `Authorization: DPoP <ACCESS_TOKEN>` alongside a fresh `DPoP: <PROOF_JWT>` header (e.g., on `GET /oauth/userinfo`).

### 6.2 Resource Indicators (RFC 8707)

Clients can pass one or more `resource` parameters on `/oauth/authorize`, `/oauth/device_authorization`, and `/oauth/token` to request audience-scoped tokens (`aud` claim). Requested resources are validated against the client's and tenant's `allowed_resources` policies.

### 6.3 Token Revocation (RFC 7009)

```sh
curl -X POST http://localhost:8080/t/dev/oauth/revoke \
  -d "token=<ACCESS_OR_REFRESH_TOKEN>"
```

Returns `200 OK`.

### 6.4 Token Introspection (RFC 7662)

Authenticated clients can inspect whether an access or refresh token is currently active and retrieve its associated metadata:

```sh
curl -X POST http://localhost:8080/t/dev/oauth/introspect \
  -u "dev-confidential:dev-secret" \
  -d "token=<ACCESS_OR_REFRESH_TOKEN>" \
  -d "token_type_hint=access_token"
```

Example response for an active token:

```json
{
  "active": true,
  "scope": "openid profile",
  "client_id": "dev-spa",
  "sub": "user-uuid",
  "exp": 1734199000,
  "iat": 1734198100,
  "iss": "http://localhost:8080/t/dev",
  "token_type": "Bearer",
  "sid": "session-uuid"
}
```

Inactive, expired, or revoked tokens return `{"active": false}`.

---

## 7. OpenID Connect Features

### 7.1 Scopes

rCIAM provides standard OIDC/OAuth scopes globally to every tenant, plus built-in administrative scopes and tenant-defined custom scopes:

| Scope | Standard | Purpose |
|---|---|---|
| `openid` | Yes | Required for OIDC; issues an `id_token` and enables `/oauth/userinfo` |
| `profile` | Yes | Basic user profile claims (`name`, etc.) |
| `email` | Yes | `email` and `email_verified` claims |
| `address` | Yes | Postal address claims |
| `phone` | Yes | Phone number and verification claims |
| `offline_access` | Yes | Issues rotating `refresh_token`s |
| `rciam:admin` | No | Tenant-scoped management API access |
| `rciam:admin:global` | No | Cross-tenant global management API access |
| `rciam:dcr` | No | Initial access token scope for Dynamic Client Registration |

### 7.2 UserInfo Endpoint

Supports both `Bearer` and `DPoP` authorization schemes:

```sh
curl -s http://localhost:8080/t/dev/oauth/userinfo \
  -H "Authorization: Bearer <ACCESS_TOKEN>" | jq
```

With DPoP:

```sh
curl -s http://localhost:8080/t/dev/oauth/userinfo \
  -H "Authorization: DPoP <ACCESS_TOKEN>" \
  -H "DPoP: <DPOP_PROOF_JWT>" | jq
```

---

## 8. `amr` and `acr` Assurance Claims

Per NIST SP 800-63B-4, `rCIAM` derives `amr` and `acr` from the factors actually verified during authentication:

| Verified Factor(s) | `amr` | `acr` |
| :--- | :--- | :--- |
| Password only | `["pwd"]` | `urn:rciam:aal1` |
| Email OTP (alone or with password) | `["otp_email"]` / `["pwd", "otp_email"]` | `urn:rciam:aal1` *(never AAL2+)* |
| Password + TOTP | `["pwd", "otp", "mfa"]` | `urn:rciam:aal2` |
| Passkey (UV verified) | `["fido", "uv"]` (+ `"hwk"` if device-bound) | `urn:rciam:aal2` (`aal3` if device-bound + attested) |
| Password + Security Key | `["pwd", "hwk", "mfa"]` (+ `"uv"` if UV) | `urn:rciam:aal2` (`aal3` if UV + attested) |

Email OTP sign-in is disabled by default per tenant (`authenticators.email_otp.enabled = false`) and is never accepted for AAL2+, admin sign-in, or step-up authorization.

---

## 9. OIDC Single Logout (OP-Side)

rCIAM implements OP-side **RP-Initiated Logout 1.0**, **Back-Channel Logout 1.0**, and **Front-Channel Logout 1.0**:

- **Discovery metadata:** `end_session_endpoint` (`/t/{tenant_slug}/oauth/logout`), `backchannel_logout_supported: true`, `backchannel_logout_session_supported: true`, `frontchannel_logout_supported: true`, `frontchannel_logout_session_supported: true`.
- **Client configuration:** Each OAuth/OIDC client can configure `post_logout_redirect_uris`, `backchannel_logout_uri`, `backchannel_logout_session_required`, `frontchannel_logout_uri`, and `frontchannel_logout_session_required` via the Admin API, Admin Console, bootstrap YAML, or RFC 7591 DCR.
- **Endpoint:** `GET` or `POST /t/{tenant_slug}/oauth/logout` (accepts `id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`, `ui_locales`).
  - Expired `id_token_hint` JWTs remain accepted when signed by an active or retiring tenant key with matching `iss`.
  - `post_logout_redirect_uri` must exactly match a registered entry for the resolved client; otherwise HTTP `400 invalid_request` is returned.
  - Participating clients with `backchannel_logout_uri` receive a form-encoded `logout_token` JWT (`typ: "logout+jwt"`, `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, and `events["http://schemas.openid.net/event/backchannel-logout"]`, with no `nonce`) over SSRF-pinned HTTP with redirects disabled. The `sid` claim is included only when `backchannel_logout_session_required` is true.
  - Participating clients with `frontchannel_logout_uri` are invoked via hidden iframes carrying `iss` and, when `frontchannel_logout_session_required` is true, `sid` before redirecting to `post_logout_redirect_uri`.

---

## 10. Error Responses

OAuth and OIDC endpoints return standard JSON error payloads:

```json
{
  "error": "invalid_request",
  "error_description": "only code_challenge_method=S256 is supported"
}
```
