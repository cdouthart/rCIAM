---
name: provision-tenant
description: >-
  Interactively interviews ("grills") the user on every tenant configuration choice—identity,
  security policies, signing keys, scopes, protected resources, applications/clients, groups,
  initial users, upstream identity providers, auth flows, and token contracts—and provisions
  the tenant end-to-end against a live rCIAM server using the `rciam` CLI. Use whenever the
  user asks to provision, onboard, bootstrap, create, or set up an rCIAM tenant.
---

# rCIAM Tenant Provisioning Skill

This skill guides you through **thoroughly interviewing ("grilling") the user** to resolve every design and configuration decision for an rCIAM tenant, previewing a complete blueprint with `--dry-run`, and **provisioning all resources in dependency order using the `rciam` CLI**.

For exact JSON request schemas, enum values, `rciam` subcommands vs `rciam api` routes, and `jq` recipes, consult [references/cli-payloads.md](./references/cli-payloads.md).

---

## Core Operating Rules

1. **Grill before mutating**: Never guess application grant types, redirect URIs, scopes, password policies, or access restrictions. Interview the user systematically until every choice is explicit or confirmed against a recommended default.
2. **CLI-only mutations**: Execute all reads, dry-runs, and writes through the `rciam` CLI (`rciam <resource> ...` or `rciam api ...`). When uncertain about an endpoint or field on a live server, verify with `rciam schema <filter>`.
3. **Zero secret leakage**:
   - Never ask the user to paste bearer tokens, client secrets, or user passwords into chat if an environment variable or local generation works instead.
   - Never pass `--token <RAW_TOKEN>` on process `argv`; rely on active `rciam` profiles (`~/.config/rciam/config.json`), `RCIAM_TOKEN`, or `rciam auth login`.
   - Pipe sensitive JSON payloads via `--input -` (`stdin`) rather than leaving secret files in the workspace.
4. **Confirm before live writes**: Always present a complete provisioning blueprint and get explicit user approval before running non-`--dry-run` mutating commands.

---

## Phase 1: CLI & Environment Preflight

Run a fast read-only preflight before (or alongside) Round 1 of the interview so your questions are grounded in the live environment:

1. **Locate `rciam`**:
   - Prefer `rciam` on `PATH`, then `./target/release/rciam`, then `./target/debug/rciam`.
   - If not built yet, build once with `cargo build --bin rciam` and invoke `./target/debug/rciam`.
2. **Inspect active CLI auth & target server**:
   ```bash
   rciam auth status
   ```
   - Note `url`, `profile`, `tenant` (the bootstrap admin tenant is normally `admin`), `authenticated`, and `token_source`.
3. **Check global admin reachability** (if `authenticated: true`):
   - Creating a tenant requires a token with **`rciam:admin:global`** scope (which also authorizes tenant-admin endpoints across all tenants).
   - Run:
     ```bash
     rciam --tenant admin tenant global-settings
     rciam --tenant admin tenant list --compact
     ```
   - Extract `effective_server_base_url` (or fall back to `url` from `rciam auth status`) to propose accurate default issuer URLs (`<base_url>/t/<slug>`), and note existing tenant slugs to prevent collisions.
   - If unauthenticated or exit code `3` (`401`/`403`), guide the user to authenticate via Device Flow before Phase 4:
     ```bash
     rciam auth login --url <SERVER_URL> --tenant admin --client-id rciam-cli \
       --scope "openid profile email offline_access rciam:admin rciam:admin:global"
     ```
     (or `printenv <TOKEN_ENV_VAR> | rciam auth login --url <SERVER_URL> --tenant admin --token-stdin`).

---

## Phase 2: Grill the User (Structured Multi-Round Interview)

Conduct an interactive, multi-round interview. **Ask 3–4 focused questions per round** (using `ask_question` with `(Recommended)` defaults where supported, plus concise open-ended prompts for names, URLs, and emails). Adapt each round based on earlier answers—probe implications, challenge risky choices (e.g., missing PKCE, overly broad `rciam:admin` scopes, unverified admin emails, wildcard-like redirects), and confirm cross-entity wiring.

### Round 1 — Target Environment, Tenant Identity & Archetype

1. **Server & Admin Context**: Confirm target `rciam-server` URL, CLI profile, and whether this is a **brand-new tenant** or an **idempotent update** to an existing tenant.
2. **Tenant Identity**:
   - `slug` (lowercase URL-safe identifier, e.g., `acme`)
   - `display_name` (human-friendly name, e.g., `"Acme Corp"`)
   - `issuer` URL (recommend `<effective_server_base_url>/t/<slug>`)
   - `enabled` (`true` recommended) and optional custom tenant `attributes` (e.g., `plan`, `region`, `customerId`).
3. **Workload Archetype** (shapes recommended defaults for Rounds 2–4):
   - **B2C Consumer App** (self-registration, hosted branding, public SPA/mobile PKCE, optional social/OIDC IdP)
   - **B2B / Enterprise SaaS** (closed registration, upstream OIDC/SAML SSO IdPs, group-based RBAC, confidential BFF/web app)
   - **Workforce / Platform + M2M APIs** (strict MFA flow, RFC 8707 protected resources, `client_credentials` & Device Flow CLI clients)
   - **Agentic / AI Platform** (CIMD, RFC 8693 Token Exchange / On-Behalf-Of downscoping, DPoP, custom token contracts)
   - **Custom / Minimal** (pick every knob explicitly)

### Round 2 — Security Posture, Keys, Scopes, Protected Resources & Branding

Grill the user on tenant-wide policies (`TenantSettings`):

1. **Cryptography & Token/Session Lifetimes**:
   - Signing algorithm: `EdDSA` (recommended default), `ES256`, `RS256`, or post-quantum `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`.
   - Optional post-quantum JWE encryption key: none (default) or `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024`.
   - Token TTLs: `access_token_ttl_secs` (`900`), `id_token_ttl_secs` (`900`), `refresh_token_ttl_secs` (`2592000` / 30d).
   - Session policy: `max_ttl_secs` (`43200` / 12h) and optional `inactivity_timeout_secs` (e.g., `1800` for high-security tenants).
2. **Authentication, Password & Self-Registration Posture**:
   - Default authentication flow: `browser-default` (recommended), `local-mfa-required` (enforces MFA), `federated-only` (upstream IdP only), or a custom `AuthFlow`.
   - Self-registration (`self_registration.enabled`, default `false`): if enabled, grill on `allowed_email_domains` / `blocked_email_domains`, `require_email_verification`, `default_groups` (must match groups in Round 4!), and CAPTCHA (`builtin`, `turnstile`, `hcaptcha`, `recaptcha`).
   - Password complexity overrides (default: 8–128 chars, upper + lower + digit + special, disallows email substring) and whether `groups` claims should be included in access/ID tokens (`include_groups_in_access_token`, `include_groups_in_id_token`).
3. **Custom Scopes & RFC 8707 Protected Resources**:
   - Note that standard global scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`, `rciam:admin`, `rciam:admin:global`, `rciam:dcr`) already exist.
   - Ask which **tenant custom scopes** (`supported_scopes`, e.g., `read:orders`, `write:orders`) and **RFC 8707 Protected Resources / APIs** (`identifier` URI, `allowed_scopes`, optional `token_ttl_secs` and `token_contract`) to register, plus `resource_policy.default_client_access` (`deny_by_default` recommended vs `allow_by_default`).
4. **Advanced Protocol Guards & Hosted UI Branding**:
   - Ask if they want non-default policies for **DPoP** (`require_dpop_for_public_clients`), **PAR** (`require_pushed_authorization_requests`), **DCR** (`dcr.enabled`), **CIMD** (`cimd.enabled`, `allowed_domains`), **Token Exchange / OBO** (`enabled`, `require_actor_token`, `max_delegation_depth`), or **automatic `client_secret` rotation** (`manual`, `30_days`, `60_days`, `90_days`, `180_days`, `365_days` + `default_admin_email` / HTTPS webhook).
   - Ask if they want **Hosted Login Branding** (`preset`: `modern`/`minimal`/`corporate`; `color_mode`: `auto`/`light`/`dark`; `layout`: `centered`/`split_screen`; hex colors like `#2563EB`; `logo_url`, `tagline`, `support_url`, `privacy_url`, `terms_url`).

### Round 3 — Applications (OAuth 2.0 / OIDC Clients)

Note to the user that `rciam-admin-bff` is auto-provisioned when a tenant is created. Then grill on **every application/client** they need:

For **each** application, pin down:
1. **Identity & Classification**:
   - `id` (`client_id`, e.g., `acme-web`, `acme-spa`, `acme-worker`, `acme-cli`) and `name`.
   - Archetype → `kind` & `auth_method`:
     - **Public SPA / Mobile / Native CLI**: `kind: "public"`, `auth_method: "none"` (PKCE enforced automatically for `authorization_code`).
     - **Confidential Web App / BFF / Server**: `kind: "confidential"`, `auth_method: "client_secret_basic"` (recommended), `"client_secret_post"`, or `"private_key_jwt"` (ask for `jwks_uri` or inline `jwks`).
     - **M2M Backend / Daemon**: `kind: "confidential"`, `allowed_grants: ["client_credentials"]`.
2. **Grants, Redirect URIs & Scopes**:
   - `allowed_grants`: `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:device_code`, `urn:ietf:params:oauth:grant-type:token-exchange`, `urn:ietf:params:oauth:grant-type:jwt-bearer`, `urn:ietf:params:oauth:grant-type:saml2-bearer`.
   - Exact `redirect_uris` (required whenever `authorization_code` is enabled).
   - `allowed_scopes` (space-delimited string; verify every custom scope is declared in Round 2's `supported_scopes`!).
3. **Consent, Sender-Constraining & Per-Client Overrides**:
   - `consent_required` (`false` typical for trusted first-party apps; `true` for third-party apps).
   - `dpop_bound_access_tokens` (`true`/`false`), optional `auth_flow_slug` override, optional `token_contract` override, and `resource_policy` (`inherit_tenant_default`, `allow_list` with rules, or `allow_all_registered`).
4. **Credentials, Secret Rotation & Login Assignments**:
   - For confidential secret-based clients: auto-generate a cryptographically random secret during provisioning (recommended) or read from an env var; optional `secret_rotation_policy`, `admin_email`, and HTTPS `secret_rotation_webhook_url`.
   - **Who can log in?** All tenant users (default empty assignments) or restricted via `client set-assignments` to specific **groups** and/or **users** from Round 4?

### Round 4 — Groups, Initial Users, Federation (IdPs) & Token Contracts

1. **Groups**:
   - Which groups to create (`name` and `description`, e.g., `tenant-admins`, `engineering`, `support`, `customers`)?
   - Cross-check: include any groups referenced by `self_registration.default_groups` or client login assignments!
2. **Initial Local Users**:
   - Ask whether to seed initial users (e.g., an initial tenant admin or test personas).
   - For each user: `email`, `display_name`, `email_verified` (`true`/`false`), `enabled` (`true`), group memberships, optional `attributes` (e.g., `{"department": "platform"}`) and runtime `tags`.
   - **Password handling**:
     - Auto-generate a strong random password satisfying the tenant's `PasswordPolicy` (min 8 chars, uppercase, lowercase, digit, special char, and **must not** contain the email or email local-part >= 3 chars),
     - Read from a user-specified environment variable, or
     - Omit password (federated/passkey-only user).
   - If a user needs **Tenant Admin Console / API access**, confirm that an admin-capable client allows `rciam:admin` and whether login to that client should be restricted to a `tenant-admins` group!
3. **Upstream Identity Providers (OIDC / SAML 2.0 Federation)**:
   - Need external SSO? For each IdP: `slug` (e.g., `okta-corp`), `display_name`, `protocol` (`oidc` or `saml2`), `attribute_mapping` (`source_claim` → `target_attribute`), and optional selection `tags`.
   - For **OIDC**: get `issuer_url`, `client_id`, `auth_method` (`client_secret_basic`, `client_secret_post`, `private_key_jwt`), and how secret/key will be supplied (env var); offer to auto-discover endpoints via `rciam idp discover <issuer_url>`.
   - For **SAML 2.0**: get `entity_id`, `sso_url`, optional `slo_url`, and `idp_certificate_pem` path.
4. **Custom Token Contracts**:
   - Need custom JWT claims beyond standard OIDC profile/email/groups? If yes, gather contract `slug`, `display_name`, optional `extends` (`global:<slug>` or `tenant:<slug>`), and claim rules (`name`, `target`: `access_token`/`id_token`/`both`, `claim_type`, `required`, `required_scope`, and `source`: `path`, `static`, or `cel`).

---

## Phase 3: Blueprint Review & Dry-Run Gate

Once all rounds are resolved:

1. **Present a concise Provisioning Blueprint** summarizing:
   - Target server URL, admin tenant used for bootstrap, and new tenant `slug`, `display_name`, and `issuer`
   - Keys, lifetimes, auth flow, self-registration, password/session policies, custom scopes, and branding
   - Protected resources, token contracts, and upstream IdPs
   - Groups, users (with group memberships & credential delivery method), and applications (with grants, redirect URIs, scopes, rotation policy, and user/group login assignments)
2. **Validate payloads with `--dry-run`** where appropriate (e.g., `rciam --tenant admin tenant upsert --input - --dry-run`) to catch CLI validation issues (invalid slugs, `client_id` syntax, UUID formats) before asking for final go-ahead.
3. **Ask for explicit confirmation** before executing live mutations. Decide with the user **where generated secrets/passwords should be written** if any confidential client secrets or user passwords will be auto-generated (recommended: write to a `0600` credentials summary file outside git or print once on explicit request—never commit to git).

---

## Phase 4: Provision in Dependency Order via `rciam` CLI

Execute mutations strictly in the order below so every referenced scope, contract, IdP, flow, group, resource, and user UUID exists before a downstream entity references it. See [references/cli-payloads.md](./references/cli-payloads.md) for exact JSON payloads.

> **Important `--tenant` Context Rule**:
> - **Step 1 (`tenant upsert`)** runs against an existing admin tenant (typically `--tenant admin`) with a `rciam:admin:global` token.
> - **Steps 2–11** MUST pass `--tenant <NEW_TENANT_SLUG>` so resources are created inside the newly provisioned tenant.

1. **Create / Upsert Tenant** (`rciam --tenant <ADMIN_TENANT> tenant upsert --input -`):
   - Automatically provisions the tenant record, an initial active signing key, and the default `rciam-admin-bff` client.
2. **Configure Signing & Encryption Keys** (only if non-default algorithm or JWE encryption key was requested):
   - Rotate signing key to desired algorithm: `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/keys/rotate --input -` with `{"algorithm": "<ALG>"}`.
   - Note: `tenant upsert` always generates an initial `EdDSA` signing key, so rotating on a greenfield tenant leaves it in `retiring` state. If JWKS should only publish the chosen algorithm, deactivate it via `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/keys/<INITIAL_EDDSA_KID>/deactivate`.
   - Generate post-quantum encryption key if requested: `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/keys/generate --input -` with `{"algorithm": "ML-KEM-768"}`.
3. **Upsert & Dry-Run Token Contracts** (before settings, resources, or clients reference `token_contract`):
   - `rciam --tenant <SLUG> contract upsert <CONTRACT_SLUG> --input -`
   - Verify CEL/path claims with `rciam --tenant <SLUG> contract test <CONTRACT_SLUG> --input -`.
4. **Discover & Upsert Upstream Identity Providers** (before custom auth flows reference `idp_slugs`):
   - For OIDC IdPs, run `rciam --tenant <SLUG> idp discover <ISSUER_URL>` first to populate `authorization_endpoint`, `token_endpoint`, `jwks_uri`, and logout capabilities.
   - Upsert via `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/idps --input -`.
5. **Create Custom Authentication Flows** (if any; before settings/clients reference `auth_flow_slug`):
   - `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/auth-flows --input -`
6. **Upsert Groups & Capture Group UUIDs** (before `self_registration.default_groups`, user memberships, or client assignments):
   - `rciam --tenant <SLUG> group upsert --input -` for each group; record each returned `.id` UUID mapped by group `.name`.
7. **Update Tenant Settings & Custom Scopes** (merges top-level keys by default):
   - `rciam --tenant <SLUG> tenant update-settings --input -`
   - Must include `supported_scopes` before resources or clients reference custom scopes, plus TTLs, `default_signing_algorithm`, `default_auth_flow_slug`, `default_token_contract`, `self_registration`, `password_policy`, `session_policy`, `resource_policy`, `cimd`, `dpop`, `par`, `dcr`, `token_exchange`, `client_secret_rotation`, and `branding`.
8. **Upsert RFC 8707 Protected Resources** (before client `resource_policy.rules` reference `resource_identifier`):
   - `rciam --tenant <SLUG> resource upsert --input -`
9. **Create Initial Users & Assign Group Memberships**:
   - Create each user: `rciam --tenant <SLUG> api POST /t/<SLUG>/admin/users --input -` and capture the returned user `.id` UUID.
   - Assign the user's groups: `rciam --tenant <SLUG> api PUT /t/<SLUG>/admin/users/<USER_UUID>/groups --input -` with `{"group_ids": ["<GROUP_UUID>", ...]}`.
10. **Upsert Applications (Clients) & Secret Rotation**:
    - `rciam --tenant <SLUG> client upsert --input -` for each client.
    - If additional rotation settings are needed post-upsert: `rciam --tenant <SLUG> client update-secret-rotation <CLIENT_ID> --input -`.
11. **Apply Client User/Group Login Assignments** (for any client with restricted login):
    - `rciam --tenant <SLUG> client set-assignments <CLIENT_ID> --input -` with `{"user_ids": [...], "group_ids": [...]}` using the UUIDs captured in Steps 6 & 9.

**Handling CLI Exit Codes**:
- `0`: Success
- `1`: API/validation/transport error (inspect `stderr` JSON error body—e.g., password policy violation or missing scope—fix payload and retry)
- `2`: CLI usage/input validation error (bad slug/UUID/`client_id` or missing `--yes`)
- `3`: Auth error (`401`/`403` — token expired or missing `rciam:admin:global`)
- `4`: Not found (`404`)

---

## Phase 5: Verification & Handoff Report

After provisioning completes, run read-only verification commands and report the verified live state:

```bash
rciam --tenant <SLUG> discovery openid
rciam --tenant <SLUG> key list
rciam --tenant <SLUG> tenant settings
rciam --tenant <SLUG> scope list
rciam --tenant <SLUG> group list
rciam --tenant <SLUG> user list
rciam --tenant <SLUG> client list
```

(Also run `resource list`, `contract list`, `idp list`, and `auth-flow list` when those entities were configured. If the user wants a GitOps snapshot of the provisioned tenant, export a redacted YAML manifest via `rciam api GET "/t/admin/admin/config/export?tenant=<SLUG>&format=yaml" --raw > <SLUG>-manifest.yaml`.)

Conclude with a clean **Provisioning Handoff Summary**:
- **Tenant Endpoints**: Issuer URL, OIDC Discovery URL (`/t/<slug>/.well-known/openid-configuration`), JWKS URL (`/t/<slug>/.well-known/jwks.json`), Authorize/Token URLs, and Hosted Login URL (`/t/<slug>/auth/login`).
- **Upstream IdP Callback / ACS URLs** (if federated):
  - OIDC Redirect URI: `<base_url>/t/<slug>/federation/oidc/<idp_slug>/callback`
  - SAML ACS URL: `<base_url>/t/<slug>/federation/saml/<idp_slug>/acs` & SP Metadata URL: `<base_url>/t/<slug>/federation/saml/<idp_slug>/metadata`
- **Applications Table**: `client_id`, kind, auth method, grants, redirect URIs, allowed scopes, login restrictions, and where generated secrets were stored.
- **Groups, Users, Protected Resources & Token Contracts**: summary of created records and UUIDs.
