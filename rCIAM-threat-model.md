# rCIAM Threat Model

## Executive summary

rCIAM is a multi-tenant OAuth 2.0 / OIDC authorization server, SAML/OIDC federation broker, and administration platform built in Rust with strong baseline memory safety (`unsafe_code = "forbid"`, `unwrap_used`/`expect_used`/`panic = "deny"` in `Cargo.toml`) and substantive security engineering (`SecretCipher` AES-256-GCM envelopes, `SsrfHttpClient` DNS/IP pinning, strict XML-DSig/XSW defenses, declarative `Authorized<S>` policies with DPoP support, and safety-gated `rciam-mcp` tools). The highest residual risk themes center on **(1) cross-tenant and control-plane privilege escalation** (`global_admin_tenant` pinning, `rciam:admin:global` token verification, and bulk config import/export), **(2) tenant-configured code execution and outbound egress** (`rquickjs` lifecycle hooks bridged to `SsrfHttpClient` and shared 4-worker pool saturation), **(3) federation protocol parsing and replay resilience** (SAML ACS/SLO XML-DSig, OIDC callbacks, and IdP dry-run flows), and **(4) operational/configuration fail-open edges** (disabled `SecretCipher` noop mode when `master_key` is unset, per-replica in-memory `RateLimiter`, dev defaults in `config/default.toml`, and `rciam-mcp` HTTP mode token/origin exposure).

## Scope and assumptions

### In scope (production/runtime)
- `apps/server` (`rciam-server`): composition root, layered config loader, background workers (expired-record GC, secret rotation sweep, audit dispatcher/consumer).
- `apps/bff` (`rciam-bff`) and `ui/`: OIDC Backend-for-Frontend, session store, CSRF/security-header middleware, and Admin Console SPA.
- `apps/mcp` (`rciam-mcp`) and `crates/client`: standalone MCP server (`stdio` and Streamable HTTP `/mcp`), RFC 9728 metadata, input/path validators, and HTTP client forwarding.
- `apps/cli` (`rciam`): `gh`-style CLI performing device-flow authentication and REST calls against `rciam-server`.
- `crates/jwt`, `crates/domain`, `crates/application`, `crates/adapters-inbound`, `crates/adapters-outbound`, and `migrations/`: core crypto/JWT primitives, domain models/policies, use cases, Axum router/handlers/extractors, PostgreSQL/Valkey repositories, federation/XML-DSig, MFA/SMTP, QuickJS engine, SSRF HTTP client, and audit pipeline.

### Out of scope (CI/build/dev tooling, tests, and host internals)
- CI/CD workflows (`.github/workflows/ci.yml`, `conformance.yml`, `release.yml`, `security.yml`, `wip-images.yml`), `tests/functional/`, `tests/conformance/`, `tests/performance/`, and `examples/`.
- Compromised host OS/kernel, malicious PostgreSQL/Valkey DBAs, and compromised upstream IdP operators beyond protocol-level validation.
- Physical access to client devices or developer workstations running `rciam` CLI / `rciam-mcp` in `stdio` mode.

### Explicit assumptions (user replied `1` without further context; assumptions remain active)
- **Exposure:** `rciam-server` is exposed to untrusted internet traffic (OAuth/OIDC/SAML, login/registration/MFA, JWKS/discovery, DCR). `rciam-bff` and `rciam-mcp` (HTTP mode) may be internet-facing or VPN-gated; recommendations that depend on network placement are marked **conditional**.
- **Tenancy:** Multiple tenants are served from one deployment and are treated as mutually untrusted. Only the control-plane tenant (`global_admin_tenant = "admin"` in `config/default.toml`) is permitted to issue `rciam:admin:global` tokens.
- **Tenant-admin trust boundary:** Tenant admins (`rciam:admin`) are **not** trusted with cross-tenant data, platform secrets, or cluster internals, even when permitted to configure `rquickjs` hooks, outbound REST hooks, IdPs, and token contracts within their own tenant.
- **Secrets & TLS:** TLS terminates at a reverse proxy/ingress; production deployments override `RCIAM_SECURITY__MASTER_KEY`, `RCIAM_AUDIT__PII_HMAC_SECRET`, `RCIAM_SECURITY__DPOP_NONCE_SECRET`, and `BFF_CLIENT_SECRET`, and keep `allow_localhost_outbound_http = false` and `log_sensitive_payloads = false`.
- **Scaling:** Multi-replica deployments enable `federation_state.backend = "valkey"`, Valkey-backed BFF sessions, and Valkey Streams audit transport.

### Open questions that would materially change risk ranking
1. Which components (`rciam-server`, `rciam-bff`, `rciam-mcp` HTTP mode) are directly internet-facing vs. restricted behind a VPN/zero-trust gateway with an external WAF and global rate limiter?
2. Are tenants external, mutually untrusted B2B/SaaS customers, or internal teams? If untrusted customers cannot deploy `rquickjs` hooks, **TM-002** and **TM-003** drop significantly in likelihood.
3. Are compliance regimes (SOC 2, PCI DSS, HIPAA, FedRAMP) applicable? Stricter PII/key custody requirements elevate **TM-006** and **TM-008** to mandatory release blockers.

## System model

### Primary components
- **Core Authorization & Admin Server (`apps/server`, `crates/adapters-inbound`, `crates/application`, `crates/domain`, `crates/jwt`):** Axum HTTP API serving OAuth 2.0/OIDC protocol endpoints, SAML/OIDC federation callbacks, interactive auth/MFA/passkey/registration flows, and multi-tenant admin REST APIs backed by OpenAPI 3.1 (`ApiDoc` in `crates/adapters-inbound/src/router.rs`).
- **Outbound Adapters & Sandboxed Engines (`crates/adapters-outbound`):** PostgreSQL repositories (`sqlx`), optional Valkey state/audit transport (`redis`), `SecretCipher` AES-256-GCM envelope encryption, `SsrfHttpClient`, pure-Rust SAML XML-DSig verifier (`xmldsig.rs`), MFA/WebAuthn/SMTP (`totp-rs`, `webauthn-rs`, `lettre`), and pooled QuickJS hook engine (`rquickjs`).
- **Admin Console SPA & BFF (`apps/bff`, `ui/`):** Separate Axum service implementing OIDC Authorization Code + PKCE login, cookie-backed session management (in-memory or Valkey), CSRF/security-header middleware, and reverse-proxy forwarding to `rciam-server`.
- **MCP Server (`apps/mcp`, `crates/client`):** Standalone Model Context Protocol server (`stdio` or Streamable HTTP `/mcp`) exposing read-only/diagnostic tools by default and curated write tools when `--allow-writes` / `MCP_ALLOW_WRITES=true`, forwarding caller `Authorization: Bearer` tokens to `rciam-server`.
- **CLI (`apps/cli`):** Local command-line client using OAuth Device Authorization flow (`apps/cli/src/auth.rs`) and `rciam-client` against the core REST API.
- **Background Workers (`apps/server/src/workers/mod.rs`):** Periodic expired-record GC (30s interval), PostgreSQL advisory-locked `client_secret` rotation sweep (300s interval), and `AuditDispatcher` + optional `StructuredAuditLogConsumer`.
- **Data Stores & External Systems:** PostgreSQL (primary source of truth; schema in `migrations/0001`–`0009`), Valkey/Redis (optional distributed federation state, audit streams, BFF sessions), SMTP relay, upstream OIDC/SAML IdPs, and external webhook/CIMD/JWKS/API targets.

### Data flows and trust boundaries
- **Internet / End-Users / Relying Parties → `rciam-server` (Public Protocol & Auth UI)**
  - Data types: credentials (passwords, TOTP codes, WebAuthn assertions), OAuth authorization codes, PKCE verifiers, client secrets/assertions, DPoP proofs, refresh/access/ID tokens, registration/email verification tokens.
  - Protocol: HTTP(S) (TLS terminated at ingress).
  - Guarantees: `RateLimiter` on auth/OAuth/registration routes (`crates/adapters-inbound/src/router.rs`), `TrustedClientIp` CIDR validation for `X-Forwarded-For` (`crates/adapters-inbound/src/rate_limit.rs`), Argon2 password hashing, PKCE/state/nonce checks, DPoP `htm`/`htu`/`cnf.jkt` verification.
  - Validation: typed Axum form/JSON deserialization, OpenAPI-aligned DTOs, URL/slug validation.
- **Browser Admin User → `rciam-bff` + `ui/` → `rciam-server` Admin API**
  - Data types: session cookies (`rciam_bff_sid`, `rciam_bff_tx`), OAuth tokens stored server-side in BFF session store, admin mutations (clients, users, groups, keys, IdPs, hooks, contracts, config import/export).
  - Protocol: HTTP(S) browser-to-BFF; internal HTTP(S) BFF-to-server.
  - Guarantees: `csrf_middleware` enforcing `X-Requested-With: rciam-console` and origin/fetch-site checks (`apps/bff/src/main.rs`), `security_headers_middleware` with CSP (`default-src 'self'; script-src 'self'; ... frame-ancestors 'none'`), `SecretString` client secret handling, non-default `BFF_CLIENT_SECRET` check for non-loopback `BFF_PUBLIC_URL`, `Authorized<TenantAdmin>` / `Authorized<GlobalAdmin>` enforcement on `rciam-server`.
  - Validation: `validate_tenant_slug`, body size cap (`DEFAULT_MAX_BODY_BYTES = 5 MiB`), PKCE transaction TTL/capacity bounds.
- **LLM / Agent Client → `rciam-mcp` → `rciam-server` Admin API**
  - Data types: MCP JSON-RPC tool arguments, caller `Authorization: Bearer` tokens, redacted admin metadata/responses.
  - Protocol: `stdio` or Streamable HTTP (`/mcp`) to MCP; HTTP(S) MCP-to-server.
  - Guarantees: read-only by default (`allow_writes = false`), high-risk routes excluded (`docs/mcp.md`), `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` checks in HTTP mode, RFC 9728 metadata with `401` challenge, DPoP headers explicitly rejected at MCP hop, `MCP_BEARER_TOKEN` never attached in HTTP mode.
  - Validation: `schemars`-generated JSON Schema 2020-12 input schemas, `validate_slug`, `validate_client_id`, `validate_uuid`, `ALLOWED_TENANT_SETTINGS_KEYS` allowlist in `apps/mcp/src/server.rs`.
- **Developer / Operator → `rciam` CLI → `rciam-server`**
  - Data types: device authorization codes, access/refresh tokens, admin API JSON payloads.
  - Protocol: HTTP(S).
  - Guarantees: `resolve_discovery_endpoint` origin matching (blocks cross-origin SSRF redirection during OIDC discovery in `apps/cli/src/auth.rs`).
- **Upstream OIDC/SAML IdPs → `rciam-server` Federation Callbacks**
  - Data types: SAML XML assertions/responses, X.509 certificates, OIDC authorization codes, ID tokens, logout tokens.
  - Protocol: HTTP(S) browser redirects and backchannel POSTs.
  - Guarantees: strict XML parser rejecting DTD/XXE/Billion Laughs, duplicate IDs, and XSW patterns; C14N verification; fail-closed configured IdP cert check; assertion-ID replay cache (`crates/adapters-outbound/src/federation/xmldsig.rs`); federation state fences (`migrations/0003_federation_state_fences.sql`).
  - Validation: `MAX_XML_BYTES = 2 MiB`, `MAX_XML_DEPTH = 64`, `MAX_XML_NODES = 50_000`, `MAX_XML_ATTRS = 256`, `MIN_RSA_BITS = 2048`.
- **`rciam-server` (`rquickjs`, Webhooks, CIMD, Remote JWKS, Federation) → External HTTP Targets**
  - Data types: hook `AuthContext` JSON, webhook payloads/signatures, client metadata, remote JWKS/discovery docs.
  - Protocol: Outbound HTTPS (or loopback HTTP only when explicitly opted in).
  - Guarantees: `SsrfHttpClient` (`crates/adapters-outbound/src/http_ssrf.rs`) enforcing `is_non_public_ip`, DNS resolution checks + IP pinning, `Policy::none()` redirect rejection, 10s timeout, and 1 MiB streaming body cap.
  - Validation: URL scheme and host parsing, `SsrfPolicy::strict()`.
- **`rciam-server` / `rciam-bff` → PostgreSQL / Valkey / SMTP**
  - Data types: encrypted private keys/secrets (`SecretCipher` `enc:v1:` envelopes), Argon2 password hashes, PII, sessions, federation state, HMAC-pseudonymized audit events, OTP/verification emails.
  - Protocol: PostgreSQL (`sqlx` with `tls-rustls`), Redis/Valkey (`tls-rustls`), SMTP (`lettre` `rustls-tls`, configurable `none`/`start_tls`/`tls`).
  - Guarantees: parameterized SQLx queries, AES-256-GCM with per-value AAD in `SecretCipher`, `pii_hmac_secret` pseudonymization, `log_sensitive_payloads = false` default.

#### Diagram

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted Internet Zone"]
    EndUser["End Users and RPs"]
    ExtIdP["Upstream OIDC and SAML IdPs"]
    ExtHTTP["External Webhooks and JWKS"]
    AdminBrowser["Admin Browser"]
    McpClient["MCP or Agent Client"]
  end

  subgraph Edge["Edge and Companion Apps"]
    BFF["rciam-bff and Admin UI"]
    MCP["rciam-mcp Server"]
    CLI["rciam CLI"]
  end

  subgraph Core["Core Identity Platform"]
    Server["rciam-server API"]
    Workers["Background Workers"]
    QuickJS["QuickJS Worker Pool"]
    SSRF["SsrfHttpClient Guard"]
  end

  subgraph Data["Private Data Plane"]
    PG["PostgreSQL"]
    Valkey["Valkey Streams and State"]
    SMTP["SMTP Relay"]
  end

  EndUser -->|HTTPS OAuth and Login| Server
  ExtIdP -->|HTTPS SAML and OIDC| Server
  AdminBrowser -->|HTTPS Cookies and CSRF| BFF
  BFF -->|Internal HTTP Bearer| Server
  McpClient -->|stdio or HTTP Bearer| MCP
  MCP -->|Internal HTTP Bearer| Server
  CLI -->|HTTPS Device Flow| Server
  Server -->|Hooks Execution| QuickJS
  QuickJS -->|Scoped HTTP Calls| SSRF
  Server -->|Federation and Webhooks| SSRF
  SSRF -->|HTTPS Public IPs Only| ExtHTTP
  Server -->|SQLx Parameterized| PG
  Workers -->|Advisory Lock and GC| PG
  Server -->|State and Audit| Valkey
  Workers -->|Audit Consumer| Valkey
  Server -->|Verification and OTP| SMTP
```

## Assets and security objectives

| Asset | Why it matters | Security objective (C/I/A) |
| --- | --- | --- |
| Tenant signing and encryption private keys (EdDSA, ES256, RS256, ML-DSA, ML-KEM) | Compromise allows forging tokens/ID tokens or decrypting JWEs for any user in a tenant (or platform-wide if control-plane tenant). | C / I |
| Control-plane global admin privileges (`rciam:admin:global`) | Grants cross-tenant read/write, tenant creation, global scopes/contracts, and full config import/export. | C / I |
| Client secrets, IdP credentials, webhook secrets, TOTP seeds, API credentials | Exfiltration enables client impersonation, upstream IdP abuse, webhook spoofing, or MFA bypass. | C / I |
| End-user PII, passwords (Argon2 hashes), passkeys, and active sessions | Core identity store; breach exposes customer accounts and enables account takeover or session hijacking. | C / I |
| `SecretCipher` master key, `dpop_nonce_secret`, `pii_hmac_secret`, `registration_hmac_secret`, `BFF_CLIENT_SECRET` | Compromise breaks encryption at rest, DPoP nonce/CAPTCHA forgery, audit pseudonymization, or BFF confidential client auth. | C / I |
| Authentication flow graphs, token contracts, and QuickJS hooks | Integrity compromise can silently strip MFA/step-up checks, mint arbitrary claims, or exfiltrate `AuthContext` data. | I / C |
| Audit event stream (`rciam:audit:events`) | Primary forensic record for auth decisions, rate-limit events, and admin actions. | I / A |
| Auth/token issuance availability & QuickJS worker pool | Outage blocks logins and API access across all relying parties sharing the deployment. | A |

## Attacker model

### Capabilities
- **Unauthenticated internet attacker:** Can send arbitrary HTTP requests to all public OAuth/OIDC/SAML, discovery, JWKS, DCR, login, passkey, MFA, registration, and verification endpoints; can inspect public OpenAPI (`/openapi.json`) and JWKS metadata; can spoof `X-Forwarded-For` / `X-Real-Ip` headers if reverse-proxy CIDRs are misconfigured.
- **Authenticated low-privilege user:** Holds valid user credentials or session in one tenant; can interact with `/account/*`, `/oauth/*`, and device verification; can attempt privilege escalation, token replay, CSRF, or session manipulation.
- **Malicious or compromised tenant admin (`rciam:admin`):** Controls clients, users, groups, IdPs, token contracts, auth flows, and (unless restricted) `rquickjs` hooks and outbound REST hooks within their assigned tenant. Can attempt cross-tenant access, SSRF, QuickJS sandbox abuse/DoS, or data exfiltration via webhooks.
- **Prompt-injected or over-privileged MCP/agent caller:** Can invoke exposed `rciam-mcp` tools within the scope of its forwarded `Authorization: Bearer` token, trying to exfiltrate secrets, overwrite settings, or abuse write tools if `--allow-writes` is enabled.
- **Malicious external IdP / federation responder (or MitM on misconfigured upstream):** Can send crafted XML/SAML responses attempting XXE, XSW, duplicate IDs, algorithm confusion, or assertion replay.

### Non-capabilities
- Cannot bypass Rust memory safety or execute arbitrary `unsafe` code (`unsafe_code = "forbid"` in `Cargo.toml`).
- Cannot directly read PostgreSQL, Valkey, or host environment variables unless another vulnerability grants access.
- Cannot forge cryptographic signatures under valid EdDSA/ES256/RS256/ML-DSA keys without key compromise.
- Cannot deploy JS hooks, rotate signing keys, or access bulk config import/export through `rciam-mcp` alone (excluded in `docs/mcp.md`).

## Entry points and attack surfaces

| Surface | How reached | Trust boundary | Notes | Evidence (repo path / symbol) |
| --- | --- | --- | --- | --- |
| OAuth/OIDC protocol endpoints (`/oauth/token`, `/oauth/par`, `/oauth/authorize`, `/oauth/device*`, `/oauth/revoke`, `/oauth/introspect`, `/oauth/register`, `/oauth/userinfo`) | Internet HTTP(S), optional `/t/{tenant_slug}` prefix | Internet → `rciam-server` | Token issuance, PKCE, DPoP, DCR, client auth; rate-limited on most POST routes. | `crates/adapters-inbound/src/router.rs`; `crates/adapters-inbound/src/handlers/oauth.rs` (`par`, `authorize`, `token`, `register_client`) |
| Interactive Auth, MFA, Passkey & Registration (`/auth/login*`, `/auth/mfa/*`, `/auth/passkey/*`, `/auth/flow/*`, `/auth/register*`, `/auth/verify-email*`, `/account/*`) | Internet browser / JSON API | Internet → `rciam-server` | Handles passwords, TOTP, WebAuthn, custom flow steps, email verification, password change. | `crates/adapters-inbound/src/router.rs`; `crates/adapters-inbound/src/handlers/auth_ui.rs`; `auth_flow.rs`; `registration.rs` |
| SAML & OIDC Federation callbacks (`/t/{slug}/federation/...` ACS, SLO, callback, metadata, logout) | Internet browser redirects & backchannel POSTs | External IdP → `rciam-server` | Complex XML DOM / C14N / XML-DSig parser and OIDC token validation. | `crates/adapters-inbound/src/handlers/federation.rs` (`oidc_callback`, `saml_acs`, `saml_slo_post`); `crates/adapters-outbound/src/federation/xmldsig.rs` |
| Tenant & Global Admin REST API (`/t/{tenant_slug}/admin/*`, `/admin/*`) | Bearer or DPoP JWT from BFF, CLI, MCP, or automation | Admin caller → `rciam-server` | Enforces `Authorized<TenantAdmin>` / `Authorized<GlobalAdmin>`. Includes high-impact endpoints (`update_hooks`, `import_config`, `export_config`, `rotate_key`, `upsert_tenant`). | `crates/adapters-inbound/src/security.rs` (`Authorized`); `crates/adapters-inbound/src/handlers/admin.rs` |
| QuickJS Hook Runtime (`__rciam_http_call`, `__rciam_input`) | Tenant admin writes JS via `PUT /t/{slug}/admin/hooks`; invoked during auth/token flows | Tenant admin → `rciam-server` worker pool → external HTTP | Shared 4-worker pool (`QUICKJS_POOL_WORKERS = 4`), queue 64, 16 MiB heap, 5s timeout. | `crates/adapters-outbound/src/scripting/mod.rs` (`QuickJsWorkerPool`, `execute_quickjs_job`) |
| Outbound HTTP clients (webhooks, CIMD, remote JWKS, OIDC discovery, REST hooks) | Triggered by admin actions, auth flows, or background workers | `rciam-server` → network/external targets | Routed through `SsrfHttpClient`; risk if `allow_localhost_outbound_http = true` or DNS/IP edge cases. | `crates/adapters-outbound/src/http_ssrf.rs` (`SsrfPolicy`, `is_non_public_ip`) |
| Admin Console BFF & SPA (`apps/bff`, `ui/`) | Admin browser HTTP(S) | Browser → `rciam-bff` → `rciam-server` | Cookie sessions, OIDC PKCE callback, CSRF header check, CSP, proxy forwarding. | `apps/bff/src/main.rs` (`csrf_middleware`, `security_headers_middleware`, `validate_bff_client_secret`) |
| MCP Server (`/mcp` HTTP or `stdio`) | AI agents / IDEs / HTTP clients | Agent → `rciam-mcp` → `rciam-server` | Read-only default; curated `--allow-writes` tools; forwards `Bearer` token; rejects `DPoP` and unallowlisted `Origin`. | `apps/mcp/src/server.rs` (`RciamMcpServer`, `ALLOWED_TENANT_SETTINGS_KEYS`); `apps/mcp/src/config.rs` |
| CLI (`rciam`) | Local operator/agent shell | Local user → `rciam` → `rciam-server` | Device flow login, profile credential storage, OIDC discovery origin pinning. | `apps/cli/src/auth.rs` (`resolve_discovery_endpoint`, `cmd_login`) |
| Background workers | Internal Tokio timers | Internal scheduler → PostgreSQL / Valkey / Webhooks | GC (30s), advisory-locked secret rotation (300s), audit dispatcher/consumer. | `apps/server/src/workers/mod.rs` (`spawn_workers`) |

## Top abuse paths

1. **Cross-tenant takeover via control-plane / `rciam:admin:global` misconfiguration**
   1. Operator disables `global_admin_tenant` pinning (sets `RCIAM_SERVER__GLOBAL_ADMIN_TENANT=""`) or grants `rciam:admin:global` scope to a client in a non-control-plane tenant.
   2. Compromised tenant admin mints a token carrying `rciam:admin:global` from their tenant.
   3. Attacker calls `POST /t/{other_tenant}/admin/config/import` or `GET /admin/config/export` across tenants.
   4. Impact: full platform confidentiality and integrity compromise across all tenants.

2. **Cross-tenant DoS via QuickJS worker-pool exhaustion**
   1. Malicious tenant admin deploys a slow or CPU-burning JS hook (e.g., tight loop up to 5s or slow external HTTP calls consuming remaining deadline).
   2. Attacker triggers parallel logins/token requests against their own tenant.
   3. All 4 shared `rciam-quickjs-*` threads and the 64-slot queue (`crates/adapters-outbound/src/scripting/mod.rs`) saturate.
   4. Impact: hook-dependent authentication and token issuance fail with `"QuickJS worker pool queue is saturated"` for **all** tenants on that replica.

3. **Data exfiltration / SSRF probing via tenant-authored JS or REST hooks**
   1. Tenant admin configures an external API or JS hook receiving `AuthContext` (`__rciam_input`) and invoking `__rciam_http_call`.
   2. In environments where `allow_localhost_outbound_http = true` (accidental prod carry-over) or against public services without egress allowlisting, attacker probes internal/loopback services or exfiltrates user attributes and session metadata.
   3. Impact: PII/claim exfiltration or internal service probing from the `rciam-server` network position.

4. **SAML XML-DSig / assertion replay or parser DoS**
   1. Attacker obtains or crafts a large/deeply nested SAML response (up to 2 MiB / 50,000 nodes) or attempts an XSW variant / replayed assertion ID across multiple replicas.
   2. If a subtle edge case exists in C14N/namespace normalization or replay state is not shared across replicas, authentication is forged or replayed; repeated large XML posts consume CPU on `saml_acs`.
   3. Impact: federated account takeover or degraded availability on ACS endpoints.

5. **Silent plaintext-at-rest and audit-pseudonymization downgrade**
   1. Production deployment starts with `config/default.toml` values unchanged (`master_key` unset → `SecretCipher::noop()`, `pii_hmac_secret = "dev-audit-hmac-secret-change-in-prod"`, `email.smtp.tls = "none"`).
   2. Read-only leak of a database backup, log archive, or audit stream exposes unencrypted private signing keys, client secrets, TOTP seeds, webhook secrets, and reversible HMAC-hashed PII.
   3. Impact: retroactive token forgery, MFA bypass, and PII disclosure.

6. **Per-replica rate-limit bypass & credential stuffing**
   1. Attacker distributes login, MFA verify, or `/oauth/token` requests across multiple replicas (each holding an independent in-memory `RateLimiter` map capped at `10_000` keys) or floods distinct keys to evict/saturate buckets.
   2. If `trusted_proxies` is overly broad (e.g., `0.0.0.0/0`), attacker rotates `X-Forwarded-For` headers to bypass IP bucketing entirely.
   3. Impact: credential stuffing, TOTP brute-force, or outbound email bombing via `/auth/verify-email/resend`.

7. **Prompt-injected MCP agent abuse under `--allow-writes`**
   1. An LLM agent connected to `rciam-mcp` with `MCP_ALLOW_WRITES=true` and an overly broad `rciam:admin` bearer token processes untrusted content (e.g., user display name or external ticket).
   2. Injected instructions invoke `upsert_client`, `set_client_assignments`, `update_tenant_settings`, `upsert_contract`, or `extend_session`.
   3. Impact: weakened tenant policy (e.g., disabling `require_pkce_for_public_clients` or extending TTLs/sessions) or unauthorized client/assignment changes without triggering excluded high-risk routes.

8. **Admin Console BFF session hijack or CSRF downgrade (conditional on exposure/config)**
   1. Misconfigured reverse proxy omits HTTPS enforcement or `BFF_ALLOW_DEV_SECRET=true` is left enabled on a non-loopback `BFF_PUBLIC_URL`.
   2. Attacker compromises `bff-dev-secret`, intercepts non-`Secure` cookies, or leverages an XSS gadget in `ui/` if CSP is weakened.
   3. Impact: administrative takeover of the BFF session and tenant/global console actions.

## Threat model table

| Threat ID | Threat source | Prerequisites | Threat action | Impact | Impacted assets | Existing controls (evidence) | Gaps | Recommended mitigations | Detection ideas | Likelihood | Impact severity | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TM-001 | Malicious tenant admin or misconfigured control-plane tenant | `global_admin_tenant` cleared or `rciam:admin:global` mis-issued outside `admin` tenant | Use `rciam:admin:global` token to invoke cross-tenant admin routes, `import_config`, or `export_config` | Full cross-tenant read/write and platform compromise | Global admin privileges, all tenant keys/users/config | `global_admin_tenant = "admin"` default (`config/default.toml`); `Authorized<GlobalAdmin>` & `Authorized<TenantAdmin>` (`crates/adapters-inbound/src/security.rs`) | Operators can disable pinning with empty string; high-impact `import_config`/`export_config` share the same scope as routine global reads | Refuse empty `global_admin_tenant` in production mode without explicit override; require step-up/separate scope or mTLS/network ACL for `import_config`/`export_config` and `rotate_key`; consider disabling `export_config` with secrets in prod | Alert on any `rciam:admin:global` token issued outside `global_admin_tenant`, and on every `import_config` / `export_config` / `upsert_tenant` audit event | low | high | high |
| TM-002 | Malicious tenant admin (multi-tenant SaaS) | Tenant admin has permission to call `PUT /t/{slug}/admin/hooks` | Deploy JS hook consuming 5s timeout or stalling on external HTTP calls; flood own tenant logins to fill all 4 worker threads and 64-slot queue | Cross-tenant authentication/token outage on shared replica | Auth/token issuance availability across all tenants | 16 MiB heap, 1 MiB stack, 5s interrupt deadline, 128 global HTTP semaphore (`crates/adapters-outbound/src/scripting/mod.rs`) | Worker pool and queue are shared globally with no per-tenant concurrency cap, circuit breaker, or isolated quota | Add per-tenant in-flight hook semaphore and failure/timeout circuit breaker in `QuickJsWorkerPool`; consider feature-flagging QuickJS off for untrusted tenants; expose Prometheus queue-depth and saturation metrics | Alert on `QuickJS worker pool queue is saturated` errors, per-tenant hook timeout rate, and p99 hook latency | medium | high | high |
| TM-003 | Malicious tenant admin or compromised hook endpoint | `PUT /t/{slug}/admin/hooks` or external API configured; `allow_localhost_outbound_http = true` increases severity | Exfiltrate `AuthContext` claims/PII to external host or probe internal/loopback services via `__rciam_http_call` | Sensitive claim/PII leakage; internal SSRF if localhost flag or IP edge case allows | End-user PII, tokens/claims, internal service metadata | `SsrfHttpClient` checks `is_non_public_ip`, pins resolved IPs, disables redirects, caps body at 1 MiB (`crates/adapters-outbound/src/http_ssrf.rs`); `allow_localhost_outbound_http = false` default | No per-tenant outbound host allowlist or egress firewall policy; `allow_localhost_outbound_http` can be toggled via env without hard prod guard | Fail startup if `allow_localhost_outbound_http = true` with non-loopback `server.base_url`; support per-tenant domain allowlists for webhooks/REST hooks; minimize `AuthContext` fields passed to hooks | Audit every `update_hooks` change with diff hash; alert on repeated `SsrfHttpError::BlockedHost` or unexpected egress destinations | medium | medium | medium |
| TM-004 | External IdP / unauthenticated internet attacker | Tenant has SAML IdP enabled | Send crafted XML-DSig/XSW payloads, huge XML documents (up to 2 MiB), or replay assertion IDs across replicas | Federated account takeover (if bypass found) or ACS CPU exhaustion | User accounts, sessions, ACS availability | DTD/XXE/Billion Laughs rejection, unique ID check, C14N, configured-cert pinning, bounded replay cache (`crates/adapters-outbound/src/federation/xmldsig.rs`) | In-process replay cache must be consistent across multi-replica deployments; XML parsing is CPU-intensive on untrusted POSTs | Verify assertion-ID replay persistence uses PostgreSQL/Valkey across replicas; enforce stricter ingress body size/rate limits on `/federation/*/acs` and `/slo`; run fuzzing (`cargo-fuzz`) on `xmldsig.rs` | Alert on spikes in `duplicate_id`, `invalid_signature_structure`, `certificate_mismatch`, and `ReplayedAssertionId` | low | high | high |
| TM-005 | Unauthenticated internet attacker | Multi-replica deployment or misconfigured `trusted_proxies` | Distribute credential-stuffing / MFA / OTP-resend traffic across replicas, or spoof `X-Forwarded-For` to evade IP buckets | Account takeover via brute force, email bombing, or memory churn in rate limiter | User accounts, SMTP quota, auth availability | `RateLimiter` with `DEFAULT_MAX_KEYS = 10_000` and `TrustedClientIp` CIDR validation (`crates/adapters-inbound/src/rate_limit.rs`) | In-memory buckets are per-replica and not shared via Valkey; single global bucket config rather than tighter per-endpoint limits (e.g., `/auth/mfa/verify`, `/auth/verify-email/resend`) | Back rate limiting with Valkey (or enforce at ingress/WAF) for multi-replica deployments; add tighter per-account + per-IP limits on MFA verify, password login, and resend endpoints; verify `trusted_proxies` contains only exact LB CIDRs | Alert on `RateLimit.Exceeded` surges, per-user failed login/MFA streaks, and high 429 ratios | medium | high | high |
| TM-006 | Attacker with read access to DB backups, logs, or audit streams | Production deployed without overriding `config/default.toml` secret defaults | Decrypt/read unencrypted signing keys, client secrets, TOTP seeds, webhook secrets, or correlate PII using known dev HMAC secret | Retroactive token forgery, MFA bypass, PII exposure | Private keys, client/IdP/webhook secrets, TOTP seeds, audit logs | `SecretCipher` AES-256-GCM with AAD (`crates/adapters-outbound/src/secret_cipher.rs`); `log_sensitive_payloads = false` default | `SecretCipher::noop()` silently passes plaintext when `master_key` is unset; `config/default.toml` ships placeholder `pii_hmac_secret` | Add fail-fast startup check rejecting empty `master_key`, default `pii_hmac_secret`, and `smtp.tls = "none"` when `server.base_url` is non-loopback HTTPS (unless explicit dev flag is set) | Startup health/readiness check reporting `encryption_at_rest_enabled`; alert on rows lacking `enc:v1:` prefix in DB audits | medium | high | high |
| TM-007 | Prompt-injected LLM / compromised agent caller | `rciam-mcp` run with `--allow-writes` / `MCP_ALLOW_WRITES=true` and broad admin token | Abuse curated write tools (`update_tenant_settings`, `upsert_client`, `upsert_contract`, `extend_session`) to weaken PKCE/token TTLs or modify assignments | Tenant security-policy weakening or unauthorized access changes | Tenant settings, clients, token contracts, sessions | Read-only default; high-risk routes excluded (`docs/mcp.md`); `ALLOWED_TENANT_SETTINGS_KEYS` allowlist and secret overwrite guard (`apps/mcp/src/server.rs`); `Origin`/`Host` validation | `MCP_ALLOW_WRITES=true` grants broad mutation surface with no per-tool allowlist or human-in-the-loop confirmation; HTTP mode forwards bearer tokens without DPoP | Keep production MCP read-only; if writes are needed, issue narrowly scoped tokens, deploy behind VPN/zero-trust proxy (conditional on exposure), and log MCP caller identity + tool name in audit events | Alert on `update_tenant_settings`, `upsert_client`, and `upsert_contract` originating from MCP user-agent/client IDs | medium | medium | medium |
| TM-008 | Network attacker or XSS / CSRF attacker | Non-HTTPS deployment, `BFF_ALLOW_DEV_SECRET=true`, or weakened CSP | Steal `rciam_bff_sid` cookie, spoof BFF client authentication, or execute unauthorized admin mutations via browser | Admin Console takeover for global or tenant scope | BFF sessions, `BFF_CLIENT_SECRET`, admin privileges | `csrf_middleware`, strict CSP (`script-src 'self'`, `frame-ancestors 'none'`), `SecretString`, non-loopback secret check (`apps/bff/src/main.rs`) | `style-src 'unsafe-inline'` in `BFF_CSP_HEADER`; session store defaults to in-memory unless Valkey is configured | Enforce TLS end-to-end and Valkey session store in HA prod; keep `BFF_ALLOW_DEV_SECRET` unset; restrict `rciam-bff` behind VPN/SSO where possible (conditional on exposure); eliminate `unsafe-inline` styles if feasible | Monitor BFF CSRF rejections, unexpected `Origin` headers, and concurrent session use from distinct IPs | low | high | medium |
| TM-009 | Malicious authenticated user / OAuth client | Valid account or client registration (DCR enabled) | Abuse `POST /oauth/register`, `/oauth/par`, or `/auth/register` to exhaust DB rows, redirect users to attacker URIs, or bypass consent/PKCE | Phishing via open redirect, DB bloat, or unauthorized token issuance | OAuth flow integrity, DB availability, end-user accounts | Redirect URI matching, PKCE policy, `cleanup_expired_records` worker (`apps/server/src/workers/mod.rs`), `RateLimiter` on `/oauth/register` | Open DCR (if enabled on a tenant) lets anonymous callers create clients; verify strict HTTPS and no wildcard redirect matching across all grant flows | Keep DCR disabled or gated by initial access token (`dcr` policy) on public tenants; enforce strict per-tenant client/PAR/session quotas; alert on sudden client creation bursts | Monitor `oauth/register` creation rate, failed PKCE/redirect_uri errors, and `cleanup_expired_records` timeouts | medium | medium | medium |
| TM-010 | Compromised dependency or CI/build pipeline (separate from runtime) | Supply-chain compromise in crates.io dependency or GitHub Actions workflow | Inject malicious code into `rciam-server`, `rciam-bff`, `rciam-mcp`, or container images during release | Full compromise of deployed identity infrastructure | Build artifacts, all runtime assets | `Cargo.lock`, `.github/workflows/security.yml`, `unsafe_code = "forbid"` (`Cargo.toml`) | Native/container dependencies (`rquickjs`, `sqlx`, `rustls`, `webauthn-rs`) carry fast-moving upstream security advisories | Pin GitHub Actions to commit SHAs, run `cargo audit`/`cargo deny` in CI, publish SBOMs and signed container images (cosign/SLSA) in `release.yml` | Alert on new `cargo audit` advisories, unexpected `Cargo.lock` diffs, and unsigned image deployments | low | high | medium |

## Criticality calibration

- **Critical:** Pre-auth remote code execution, unauthenticated cross-tenant data access, or trivial forging of `rciam:admin:global` tokens across default production configs. *Examples for rCIAM:* bypassing `Authorized<GlobalAdmin>` signature/issuer validation to read all tenants; unauthenticated arbitrary code execution inside `rciam-server`.
- **High:** Cross-tenant privilege escalation requiring specific misconfiguration, shared-resource DoS across all tenants, silent plaintext secret storage in prod, or bypass of SAML/OAuth/MFA verification. *Examples for rCIAM:* **TM-001** (control-plane pinning disabled), **TM-002** (QuickJS 4-worker pool starvation), **TM-004** (SAML XML-DSig/replay flaw), **TM-005** (multi-replica rate-limit bypass), **TM-006** (`SecretCipher::noop()` in prod).
- **Medium:** Scoped data exfiltration/SSRF requiring tenant-admin privileges, weakened policy via opt-in MCP writes, conditional BFF config downgrades, or targeted DoS with partial mitigations. *Examples for rCIAM:* **TM-003** (hook egress/SSRF with localhost flag), **TM-007** (`MCP_ALLOW_WRITES=true` misuse), **TM-008** (BFF misconfig), **TM-009** (DCR/PAR abuse).
- **Low:** Low-sensitivity metadata disclosure, noisy unauthenticated probing blocked by existing rate limits, or issues requiring highly unlikely local preconditions. *Examples for rCIAM:* enumerating public OIDC discovery fields or `/.well-known/jwks.json`; noisy invalid-token floods already rejected at the extractor boundary.

## Focus paths for security review

| Path | Why it matters | Related Threat IDs |
| --- | --- | --- |
| `crates/adapters-inbound/src/security.rs` | Declarative `Authorized<S>` extractor, `DPoP` `htu` construction, and tenant/global policy boundary. | TM-001 |
| `crates/adapters-inbound/src/handlers/admin.rs` | High-blast-radius admin endpoints (`update_hooks`, `import_config`, `export_config`, `rotate_key`, `upsert_tenant`, `update_global_settings`). | TM-001, TM-002, TM-003 |
| `crates/adapters-outbound/src/scripting/mod.rs` | Shared 4-worker `QuickJsWorkerPool`, deadline/interrupt handling, and `__rciam_http_call` bridge. | TM-002, TM-003 |
| `crates/adapters-outbound/src/http_ssrf.rs` | DNS resolution, `is_non_public_ip`, IP pinning, redirect rejection, and `allow_localhost` handling. | TM-003 |
| `crates/adapters-outbound/src/federation/xmldsig.rs` | Pure-Rust XML parser, C14N, XML-DSig verification, XSW defenses, and assertion replay cache. | TM-004 |
| `crates/adapters-outbound/src/federation/mod.rs` | OIDC/SAML callback flows, claim mapping, and dry-run session handling. | TM-004 |
| `crates/adapters-inbound/src/rate_limit.rs` | Fixed-window `RateLimiter` capacity/eviction behavior and `extract_trusted_client_ip` header parsing. | TM-005 |
| `crates/adapters-outbound/src/secret_cipher.rs` | AES-256-GCM envelope encryption, AAD binding, key rotation, and `noop` passthrough behavior. | TM-006 |
| `apps/server/src/config.rs` | Startup config loading and missing fail-fast production guards for dev defaults (`master_key`, `pii_hmac_secret`, `allow_localhost_outbound_http`, `global_admin_tenant`). | TM-001, TM-003, TM-006 |
| `apps/mcp/src/server.rs` | Tool authorization forwarding, `ALLOWED_TENANT_SETTINGS_KEYS`, and safety guards on `--allow-writes` tools. | TM-007 |
| `apps/mcp/src/config.rs` | `MCP_ALLOWED_HOSTS`, `MCP_ALLOWED_ORIGINS`, `MCP_BEARER_TOKEN` isolation in HTTP mode. | TM-007 |
| `apps/bff/src/main.rs` | `csrf_middleware`, `security_headers_middleware`, cookie `Secure`/`SameSite` flags, and `validate_bff_client_secret`. | TM-008 |
| `crates/adapters-inbound/src/handlers/oauth.rs` | OAuth grant handlers, `par`, `authorize`, `token`, `register_client` (DCR), and redirect/PKCE validation. | TM-005, TM-009 |
| `apps/server/src/workers/mod.rs` | Background GC timeout behavior and advisory-locked secret rotation sweep. | TM-006, TM-009 |
| `apps/cli/src/auth.rs` | Device flow login and `resolve_discovery_endpoint` origin check. | TM-008 |
| `.github/workflows/security.yml` | CI security scanning coverage and supply-chain verification posture. | TM-010 |

## Notes on use

- Every major architectural claim and control is anchored to a repository path or symbol verified directly in this workspace.
- Because the assumption-validation check-in received only `1`, all six stated assumptions remain active; re-evaluate **TM-002**, **TM-003**, **TM-007**, and **TM-008** if tenants are strictly internal, QuickJS hooks are restricted to platform admins, or `rciam-bff` / `rciam-mcp` are placed behind a private VPN/WAF.
- **Quality check:** All discovered runtime entry points (`rciam-server` OAuth/Auth/Federation/Admin, `rciam-bff`, `rciam-mcp`, `rciam` CLI, QuickJS, outbound HTTP, background workers) are mapped; every trust boundary in the Mermaid diagram appears in at least one threat; runtime risks are separated from CI/build tooling (**TM-010**); assumptions and open questions are explicit.
