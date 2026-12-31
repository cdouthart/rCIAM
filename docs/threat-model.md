# rCIAM Threat Model & External Penetration Test Scope

**Version:** 1.0 (Phase 1 Production & Security Hardening Gate, December 2026)  
**Scope:** Runtime services, APIs, downstream consumer apps, persistence boundaries, and outbound integrations in the rCIAM workspace.  
**Related Docs:** [security.md](security.md) · [oauth.md](oauth.md) · [observability.md](observability.md) · [mcp.md](mcp.md) · [audit-events.md](audit-events.md) · [authenticator-runbook.md](authenticator-runbook.md)

---

## 1. System Model & Scope

### In-Scope Runtime Components

| Component | Path | Exposure | Primary Role |
| :--- | :--- | :--- | :--- |
| `rciam-server` | `apps/server/`, `crates/adapters-inbound/`, `crates/application/`, `crates/domain/`, `crates/adapters-outbound/` | Public HTTP(S) (`8080`), Internal telemetry (`127.0.0.1:9090`) | Multi-tenant OAuth 2.0 / OIDC OP, SAML/OIDC federation SP, AuthFlow engine, DCR, WebAuthn L3, Admin REST API |
| `rciam-bff` + Admin Console SPA | `apps/bff/`, `ui/` | Public HTTP(S) (`3000`) | OIDC Confidential Client BFF + static browser console over `rciam-server` REST API |
| `rciam-mcp` | `apps/mcp/`, `crates/client/` | Local `stdio` or Streamable HTTP (`8090`) | MCP server forwarding caller Bearer tokens to `rciam-server` REST API |
| `rciam` CLI | `apps/cli/`, `crates/client/` | Operator/agent workstation | `gh`-style CLI over the core REST API & live OpenAPI 3.1 spec |
| `rciam-jwt` | `crates/jwt/` | Shared library | Classical (`EdDSA`, `ES256`, `RS256`) and post-quantum (`ML-DSA-*`, `ML-KEM-*`) JWS/JWK/JWE primitives |
| PostgreSQL 16 | `migrations/0001`–`0014` | Private network only | Authoritative multi-tenant store, sessions, refresh families, replay fences, audit hash chain, background jobs |
| Valkey 8 (standalone / cluster) | `crates/adapters-outbound/` | Private network only | Distributed sliding-window HTTP/OTP rate limiting, BFF sessions/PKCE, audit streams, optional federation state |
| Outbound Integrations | `crates/adapters-outbound/src/http_ssrf.rs` | Egress via `SsrfHttpClient` | Upstream OIDC/SAML IdPs, remote JWKS/CIMD, HIBP k-anonymity API, back-channel logout, webhooks, QuickJS/REST hooks, SMTP |

### Out of Scope
- CI/CD workflows (`.github/workflows/`), local build scripts, `tests/functional/`, `tests/conformance/`, and `tests/performance/`.
- Physical host security, cloud IAM, Kubernetes control-plane hardening, and upstream third-party IdP availability.

---

## 2. Trust Boundaries & Entry Points

| ID | Boundary Edge | Protocol / Auth | Key Controls |
| :--- | :--- | :--- | :--- |
| **TB-1** | Internet / RP / Browser → `rciam-server` public listener (`8080`) | HTTP(S); OAuth2, OIDC, PAR, DCR, Device, Token Exchange, SAML ACS, AuthFlow, Self-Service, WebAuthn | Tenant slug routing, PKCE, DPoP (RFC 9449), `ValkeyRateLimitStore` sliding-window limiting, `LockoutPolicy` atomic `FOR UPDATE` CTE, `HttpOnly`/`SameSite=Lax` cookies, `correlation_middleware` |
| **TB-2** | Browser → `rciam-bff` (`3000`) → `rciam-server` | Session cookie (`rciam_bff_sid`) + `X-Requested-With: rciam-console` CSRF header | Strict CSP (`script-src 'self'; frame-ancestors 'none'; object-src 'none'`), XSS escaping in `ui/`, startup guard rejecting `bff-dev-secret` on non-loopback `BFF_PUBLIC_URL`, Valkey-backed BFF sessions |
| **TB-3** | Admin / M2M Caller → Admin REST API (`/t/{slug}/admin/*`) | `Authorization: Bearer` or `DPoP` JWT | `Authorized<TenantAdmin>` (`TENANT_ADMIN_POLICY` with strict tenant binding) vs. `Authorized<GlobalAdmin>` (`GLOBAL_ADMIN_POLICY`); `PrivilegeTier` & phishing-resistant step-up on authenticator mutations |
| **TB-4** | Internal Scraper → `rciam-server` metrics listener (`127.0.0.1:9090`) | Unauthenticated HTTP on private port only | Separate `TcpListener` excluded from OpenAPI 3.1 and Helm Ingress; optional `NetworkPolicy` `metricsNamespaceSelector`; `Cache-Control: no-store`; low-cardinality labels (`tenant_id` and raw UUIDs excluded) |
| **TB-5** | `rciam-server` → External HTTP targets | Outbound HTTP(S) via `SsrfHttpClient` | HTTPS required by default (`allow_localhost_outbound_http = false`), DNS resolution + non-public IP blocking (RFC 1918, loopback, link-local, ULA, IPv4-mapped IPv6), per-request IP pinning (blocks DNS rebinding TOCTOU), `Policy::none()` redirect rejection, 1 MiB streaming body cap |
| **TB-6** | `rciam-server` → QuickJS Hook Sandbox | In-process `rquickjs` worker pool | 4 workers, bounded queue (`64`), 16 MiB memory limit, 1 MiB stack, 5 s hard timeout, HTTP egress restricted to `SsrfHttpClient` with 128-permit concurrency semaphore |
| **TB-7** | AI Client / Browser → `rciam-mcp` (`8090` / `stdio`) → `rciam-server` | Streamable HTTP Bearer + RFC 9728 metadata, or `stdio` | Read-only default; writes gated by `--allow-writes` / `MCP_ALLOW_WRITES=true`; `Host` allowlist + `Origin` validation; high-risk operations excluded (key rotation, plaintext secret rotation, JS hook deployment, bulk deletes); caller JWT forwarded unchanged |
| **TB-8** | `rciam-server` → PostgreSQL 16 & Valkey 8 | TCP/TLS parameterized SQL (`sqlx`) & Redis protocol | `SecretCipher` (`enc:v1:` AES-256-GCM), Argon2 password hashing, HMAC-SHA256 OTP codes, SHA-256 per-tenant audit hash chain, hash-tagged cluster keys (`{tenant:bucket:key}`) |

---

## 3. Critical Assets & Attacker Profiles

### Critical Assets
1. **Tenant signing keys** (Ed25519, ES256, RS256, ML-DSA-44/65/87) — compromise enables arbitrary token forgery across a tenant.
2. **`RCIAM_SECURITY__MASTER_KEY`** (`enc:v1:` AES-256-GCM) — compromise exposes encrypted private signing keys, TOTP seeds, IdP secrets, client webhook secrets, and external API credentials.
3. **Authentication credentials & factors** — Argon2 password hashes, WebAuthn credentials/handles, TOTP secrets, pending OTPs, and `registration_intents`.
4. **Session & grant artifacts** — OP `rciam_sid` cookies, refresh token families, authorization codes, PKCE verifiers, DPoP proofs, and federation state nonces.
5. **Tenant isolation & global control-plane privileges** (`rciam:admin:global`, `bootstrap.d` manifests).
6. **Tamper-evident audit chain** (`audit_events`) and telemetry integrity (`/metrics`, OTLP spans).

### Realistic Attacker Profiles
- **Unauthenticated internet attacker:** Targets public `/oauth/*`, `/auth/*`, `/federation/*`, `/oauth/register` (when DCR is enabled), WebAuthn ceremonies, and password-reset endpoints.
- **Malicious authenticated end user:** Attempts privilege escalation, session fixation, cross-tenant ID probing, MFA/lockout bypass, or replay attacks.
- **Compromised tenant administrator (`rciam:admin`):** Attempts cross-tenant lateral movement, privilege escalation to `rciam:admin:global`, SSRF via IdP/webhook/JWKS URLs, or malicious QuickJS hook deployment.
- **Malicious relying party (RP) or upstream IdP:** Returns crafted JWTs, SAML assertions, oversized/redirecting HTTP responses, DNS-rebinding payloads, or manipulated `post_logout_redirect_uri` / `backchannel_logout_uri` values.
- **Prompt-injected MCP client:** Attempts to abuse exposed MCP tools beyond caller scopes or trigger excluded destructive operations.

**Explicit non-capabilities (out of threat ranking unless stated):** Attackers are assumed not to have host root access, Kubernetes secret-store read access, or PostgreSQL superuser credentials.

---

## 4. Prioritized Abuse Paths

| ID | Threat / Abuse Path | Boundary | Likelihood | Impact | Priority | Existing Mitigations (Repo Evidence) | Residual / Recommended Mitigations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Cross-tenant access or control-plane escalation** via tampered `iss`/`tenant_slug` claims or cross-tenant UUID substitution | TB-3, TB-8 | Low | Critical | **High** | `TENANT_ADMIN_POLICY` binds `tenant_id` & `tenant_slug` to URI; `GLOBAL_ADMIN_POLICY` required on global routes; cross-tenant authenticator IDs return `404`; `non_control_plane_tenant_cannot_mint_accepted_global_admin_token` test | Verify PostgreSQL row-level isolation invariants and test every new Phase 2+ tenant/org endpoint with negative cross-tenant tests |
| **T-02** | **SSRF & DNS rebinding** via tenant-configured `jwks_uri`, OIDC discovery, CIMD, webhooks, back-channel logout, HIBP, or QuickJS HTTP | TB-5, TB-6 | Medium | High | **High** | `SsrfHttpClient` (`crates/adapters-outbound/src/http_ssrf.rs`): HTTPS default, blocks private/loopback/link-local/ULA/IPv4-mapped IPs, per-request `resolve_to_addrs` pinning, `Policy::none()`, 1 MiB streaming cap | Deploy egress firewall/NetworkPolicy denying cloud metadata (`169.254.169.254`) and cluster-internal CIDRs as defense-in-depth; ensure `allow_localhost_outbound_http` stays `false` in production |
| **T-03** | **OAuth/OIDC token, logout, or DCR abuse** (open redirect on `post_logout_redirect_uri`, forged `logout_token`, unauthenticated DCR spam, `id_token_hint` confusion) | TB-1 | Medium | High | **High** | Strict registered URI matching for `redirect_uris` and `post_logout_redirect_uris`; `logout+jwt` signed with tenant key, `events` claim, `jti`, no `nonce`; DCR disabled by default (`dcr.enabled = false`) and gated by `DynamicClientRegistrationPolicy` + initial access token | Keep DCR disabled or IAT-gated in production; restrict `dcr.allowed_auth_methods` and `allowed_scopes`; complete OIDF dynamic & logout conformance suite gates |
| **T-04** | **Password spraying, brute force & account lockout bypass** via parallel auth flows, spoofed `X-Forwarded-For`, or Valkey outage fallback | TB-1, TB-8 | Medium | Medium | **Medium** | Atomic `FOR UPDATE` CTE on `users` (`PostgresUserRepository::record_failed_login`) prevents parallel flow bypass; `ValkeyRateLimitStore` hash-tagged sliding-window Lua; `HibpKAnonymityChecker` (`Add-Padding: true`, 5-char SHA-1 prefix); `Account.Locked` audit events | Locked accounts return the same error and comparable timing as wrong passwords (reason only in audit); per-account lockout still permits targeted lock-out DoS by design — mitigated by IP rate limits, capped backoff, and admin unlock. Configure `server.trusted_proxies` strictly to exact ingress CIDRs; monitor `rciam_rate_limit_decisions_total{outcome="fallback"}` and alert on Valkey failover |
| **T-05** | **QuickJS hook sandbox abuse / resource exhaustion** via infinite loops, memory bombs, or slow external API calls | TB-6 | Low | High | **Medium** | `QuickJsScriptEngine` enforces 16 MiB memory cap, 1 MiB stack, 5 s timeout, 4-worker bounded queue (64), and 128-permit HTTP semaphore; JS hook deployment excluded from `rciam-mcp` | Restrict JS hook authoring permission tightly; enforce Kubernetes CPU/memory limits; alert on hook latency spikes |
| **T-06** | **WebAuthn credential takeover, cloned-key replay, or origin confusion** | TB-1 | Low | High | **Medium** | `webauthn-rs 0.5.5`; immutable `rp_id_locked` after enrollment; exact HTTPS origin allowlists (no wildcards); `rciam_webauthn_tx` `HttpOnly` `SameSite=Lax` `Secure` cookie; signature counter regression emits `Authenticator.CounterAnomaly`; optional FIDO MDS3 fail-closed | Complete physical cross-platform matrix (Safari/macOS, iOS, Android, Firefox, hardware FIDO2 keys) and alert P2 on any `counter_anomaly` metric |
| **T-07** | **Admin Console BFF XSS, CSRF, or session theft** | TB-2 | Low | Critical | **Medium** | Strict CSP (`script-src 'self'; frame-ancestors 'none'`), static XSS test suite (`tests/ui/xss.test.mjs`), `X-Requested-With: rciam-console` CSRF header, Valkey-backed BFF sessions, startup guard against default `BFF_CLIENT_SECRET` | Enforce TLS (`Secure` cookie flag via `https://` `BFF_PUBLIC_URL`), short session TTLs, and periodic CSP header audits |
| **T-08** | **MCP Streamable HTTP DNS rebinding, cross-origin abuse, or unsafe write actions** | TB-7 | Low | High | **Medium** | `Host` allowlist + `Origin` validation rejecting unexpected browsers (`403`); read-only default (`MCP_ALLOW_WRITES=false`); high-risk ops excluded (documented in `docs/mcp.md`); forwards caller Bearer token without ambient privileges | Issue least-privilege, short-lived scoped tokens for MCP agents; never set `MCP_ALLOW_WRITES=true` with `rciam:admin:global` tokens unless required |
| **T-09** | **Telemetry exposure or cardinality DoS** via `/metrics` or trace logs | TB-4 | Low | Medium | **Low** | Dedicated internal port (`127.0.0.1:9090`), excluded from OpenAPI/Ingress, `MatchedPath` route templating, explicit drop of `tenant_id` in `RciamMetricsBridgeLayer`, `Cache-Control: no-store` | Enable Helm `NetworkPolicy.metricsNamespaceSelector` in Kubernetes; verify ingress rules never route to port `9090` |
| **T-10** | **Cryptographic key / master key compromise or weak rotation** | TB-8 | Low | Critical | **High** | `SecretCipher` (`enc:v1:` AES-256-GCM envelope with key ID), `unsafe_code = "forbid"`, RustCrypto primitives, optional FIPS 204 `ML-DSA` / FIPS 203 `ML-KEM`, SHA-256 audit hash chain | Manage `RCIAM_SECURITY__MASTER_KEY` via external KMS/Vault/Sealed Secrets; establish documented key-rotation runbook and periodic `audit/verify-chain` monitoring |

---

## 5. External Penetration Test Scope & Rules of Engagement

### Target Staging Topology
- Dedicated, isolated staging deployment mirroring production:
  - TLS-terminated `rciam-server` (public port `443` → `8080`, `allow_localhost_outbound_http = false`, strict `trusted_proxies`)
  - Dedicated internal `/metrics` port (`9090`) verified unreachable from external ingress
  - `rciam-bff` + Admin Console SPA over HTTPS (`BFF_ALLOW_DEV_SECRET = false`)
  - `rciam-mcp` Streamable HTTP instance (both read-only and `--allow-writes` configurations tested separately)
  - PostgreSQL 16 (clean `0001`–`0014` schema) and multi-node Valkey 8 Cluster
  - Dedicated test SMTP sink (Mailpit or sandbox provider) — never real customer addresses

### Test Accounts & Fixtures
- Two isolated standard tenants (`pentest-a`, `pentest-b`) plus the control-plane tenant (`admin`).
- Per tenant: standard user (password + TOTP + passkey), `rciam:admin` tenant admin (with and without phishing-resistant MFA), confidential client (`client_secret_basic` and `private_key_jwt`), public PKCE client, mock OIDC/SAML upstream IdP, and one global admin (`rciam:admin:global`) in a separate restricted scope.

### Priority Test Cases
1. **Multi-tenant isolation:** Token swapping, `iss`/`tenant_slug` mismatch, UUID enumeration across `pentest-a`/`pentest-b`, and privilege escalation from `rciam:admin` to `rciam:admin:global`.
2. **OAuth 2.0 / OIDC protocol matrix:** PKCE downgrade, `redirect_uri` / `post_logout_redirect_uri` parser differentials, refresh-token rotation replay, `token_exchange` scope escalation, DPoP proof replay/binding, `private_key_jwt` `jti` replay, back-channel `logout_token` validation, and DCR policy bypass.
3. **SAML & OIDC federation:** XML-DSig signature wrapping (XSW), comment injection, XXE, assertion replay, IdP mix-up, and `state`/nonce fixation.
4. **Account takeover & threat protection:** Parallel lockout races, Email OTP brute-force/resend abuse, password reset token replay & enumeration timing, HIBP warn/block/fail-closed behavior, and pre-registration takeover.
5. **WebAuthn L3 & step-up enforcement:** Cross-origin assertions, missing/swapped `rciam_webauthn_tx` cookie, counter regression handling, revoked credential replay, and admin authenticator mutation without phishing-resistant step-up.
6. **SSRF & sandbox escape:** IPv4-mapped IPv6 (`::ffff:127.0.0.1`), octal/decimal IP literals, DNS rebinding, `302` redirect chains, oversized chunked responses, and QuickJS CPU/memory exhaustion.
7. **BFF, UI & MCP:** Stored/reflected XSS across branding/names/attributes, CSRF header bypass, cookie flag audit, DNS rebinding against `rciam-mcp`, and `Host`/`Origin` enforcement.

### Out of Scope for External Testers
- Destructive volumetric DDoS against shared infrastructure.
- Social engineering of personnel or third-party upstream providers (e.g., HIBP public API).

### Exit Criteria
- Zero unresolved **Critical** or **High** findings.
- Every **Medium** finding either remediated with a regression test or formally risk-accepted with compensating controls and an owner/deadline.
- Clean retest of all remediated findings plus green CI (`cargo fmt`, `clippy`, unit/integration tests, `tests/functional/run.sh`, `cargo audit`, `cargo deny check`, and OIDF conformance plans).

---

## 6. Assumptions & Review Cadence
- Assumptions affecting severity: `rciam-server` is internet-facing for OAuth/OIDC/AuthFlow; `server.metrics_bind_addr` is never publicly routed; `allow_localhost_outbound_http` is `false` outside local tests; `RCIAM_SECURITY__MASTER_KEY` is provisioned outside git and rotated operationally.
- Re-review this threat model before every major phase gate (next: Phase 2 — Event Webhooks, B2B Organizations & HRD, First-Class RBAC, and Social/Magic Link Connectors).
